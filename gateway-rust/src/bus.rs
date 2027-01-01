// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! One way onto the bus.
//!
//! The gateway has always connected to NATS with the cluster CA and, when
//! present, its client certificate; the node-hosted harness needs exactly
//! the same connection under the node's principal. So the block moved
//! here from `state.rs` unchanged, and both callers pass what differs:
//! the credential, the inbox prefix their principal may subscribe to, and
//! the request timeout.

use std::time::Duration;

use anyhow::Result;

use crate::nats_credentials::NatsCredential;

/// Connect to `url` over TLS: with the install's CA and client certificate
/// (`NOO_TLS_*`), or not at all when they are set and cannot be used
/// ([`tls_options`]).
///
/// `in_background`: return at once and keep connecting (the gateway, i301
/// a.3: it serves degraded without NATS instead of exiting, and catches up
/// when the bus comes up). Without it the first connect must succeed (the
/// node harness, whose supervisor restarts it).
pub async fn connect(
    url: &str,
    cred: Option<NatsCredential>,
    inbox_prefix: &str,
    request_timeout: Duration,
    in_background: bool,
) -> Result<async_nats::Client> {
    let mut opts = tls_options()?
        .request_timeout(Some(request_timeout))
        .custom_inbox_prefix(inbox_prefix)
        .event_callback(crate::state::nats_event_logger);
    tracing::info!(url = %crate::redact::scrub_url_userinfo(url), "NATS connecting with TLS");
    if let Some(c) = cred {
        opts = opts.user_and_password(c.user, c.password);
    }
    if in_background {
        opts = opts.retry_on_initial_connect();
    }
    Ok(opts.connect(url).await?)
}

/// The bus connection's trust and identity, from the install's material
/// ([`crate::tls::cluster_material`]): the cluster CA as the only root, and
/// the client certificate when there is one. Material that is set and cannot
/// be used is an error naming the setting. With none of `NOO_TLS_*` set, TLS
/// is still required, against the system store.
fn tls_options() -> Result<async_nats::ConnectOptions> {
    let [cert, key] = ["NOO_TLS_CERT", "NOO_TLS_KEY"].map(|v| std::env::var(v).unwrap_or_default());
    let ca = crate::tls::ca_path().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    // First: it names the unit that did not load the file.
    if let Some(why) = missing_credential(&[&ca, &cert, &key], |p| std::path::Path::new(p).exists()) {
        anyhow::bail!(why);
    }
    let Some(material) = crate::tls::cluster_material_or_refusal()? else {
        tracing::warn!("NATS connecting WITHOUT cluster CA — set NOO_TLS_CA for full TLS");
        return Ok(async_nats::ConnectOptions::new().require_tls(true));
    };

    // Hand async-nats the PATHS and let it build the TLS config, rather
    // than building a rustls ClientConfig ourselves.
    //
    // Not a simplification for its own sake. async-nats 0.49.1 loads the
    // platform trust store whenever `tls_client_config` is set —
    //
    //     // load native system certs only if user did not specify them.
    //     if options.tls_client_config.is_some() || options.certificates.is_empty() {
    //         ... if !certs_result.errors.is_empty() { return Err(...) }
    //
    // — which is the opposite of what its own comment says, and it then
    // throws the result away, because a supplied config wins further down.
    // Worse, ANY unreadable file in /etc/ssl/certs is fatal there, though
    // `load_native_certs` returns partial results by design.
    //
    // That bit host3 on 2026-09-20: a stale `noomesh-cluster-ca.crt` left
    // 0640 root:root by an earlier era made the whole store unreadable to
    // an unprivileged process, and the harness — the first component to
    // run as a non-root user — could not reach the bus at all. The
    // gateway never saw it: the file is not in its container.
    //
    // Taking the `certificates` path instead means `tls_client_config` is
    // None and `certificates` is non-empty, so the platform store is never
    // touched. It is also the right posture: this connection trusts the
    // CLUSTER CA and nothing else, so the system store has no business
    // being consulted, readable or not.
    tracing::info!(ca = %material.ca.display(), "NATS trusts the cluster CA only");
    let opts = async_nats::ConnectOptions::new().require_tls(true).add_root_certificates(material.ca);
    Ok(match material.identity {
        Some(id) => opts.add_client_certificate(id.cert, id.key),
        None => opts,
    })
}

/// The systemd credentials directories (`LoadCredential=`). The node harness
/// reads its CA and pair there (finding 116).
const CREDENTIALS_ROOT: &str = "/run/credentials/";

/// Why a TLS path that names a systemd credential is not usable: it is in a
/// credentials directory and not there, so the unit did not load it. The
/// harness then stops and says so, naming the unit, instead of connecting
/// without the cluster CA (the restart loop of finding 116). Any other path is
/// [`crate::tls::cluster_material`]'s to judge.
fn missing_credential(paths: &[&str], exists: impl Fn(&str) -> bool) -> Option<String> {
    let p = paths.iter().find(|p| p.starts_with(CREDENTIALS_ROOT) && !exists(p))?;
    let unit = p.trim_start_matches(CREDENTIALS_ROOT).split('/').next().unwrap_or("");
    Some(format!(
        "{p} is not there: it is a systemd credential of {unit}, which did not load it. \
         Check its LoadCredential= lines (`systemctl cat {unit}`) and that each source file exists"
    ))
}

#[cfg(test)]
mod tests {
    use super::{connect, missing_credential, tls_options};
    use crate::tls::cluster_client_material_tests::{with_settings, Files};
    use futures::FutureExt as _;

    /// What a NATS server says first: it wants TLS and a client certificate.
    const INFO: &[u8] = b"INFO {\"server_id\":\"t\",\"server_name\":\"t\",\"version\":\"2.12.0\",\"go\":\"go1.25\",\"host\":\"localhost\",\"port\":4222,\"headers\":true,\"max_payload\":1048576,\"proto\":1,\"tls_required\":true,\"tls_verify\":true}\r\n";

    /// The client completes a handshake with a server of the install's CA that
    /// requires a client certificate of that CA.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_bus_client_uses_the_installs_ca_and_certificate() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let f = Files::new("bus");
        let (port, accepted) = f.service(INFO).await;
        let opts = f.with_valid(tls_options).unwrap();
        // The server closes after the handshake: only that is judged here.
        let client = tokio::spawn(async move { opts.connect(format!("tls://localhost:{port}")).await.map(|_| ()) });
        let accepted = tokio::time::timeout(std::time::Duration::from_secs(20), accepted).await.expect("no handshake").unwrap();
        client.abort();
        assert!(accepted, "the server refused the client's certificate, or the client the server's");
    }

    /// Unusable material: no connection is tried, and the error names the
    /// setting. `now_or_never`: the refusal comes before the first await.
    #[test]
    fn the_bus_client_refuses_unusable_material_by_name() {
        let f = Files::new("bus-refusal");
        for (what, ca, cert, key, named) in f.unusable() {
            let t = std::time::Duration::from_secs(1);
            let done = with_settings(ca, cert, key, || connect("tls://127.0.0.1:1", None, "_INBOX_t", t, false).now_or_never());
            let e = done.unwrap_or_else(|| panic!("{what}: it went on to connect")).err().unwrap_or_else(|| panic!("{what}: connected")).to_string();
            assert!(e.contains(named) && e.contains("cannot be used"), "{what}: {e}");
        }
        assert!(with_settings(None, None, None, tls_options).is_ok(), "no material is not a refusal");
    }

    /// Finding 116: a credential the unit did not load stops the connect,
    /// naming the unit, instead of a silent connect without the cluster CA.
    #[test]
    fn a_credential_the_unit_did_not_load_stops_the_connect_naming_the_unit() {
        let ca = "/run/credentials/noo-harness.service/ca.crt";
        let why = missing_credential(&[ca, "", ""], |_| false).expect("refused");
        assert!(why.contains(ca) && why.contains("noo-harness.service") && why.contains("LoadCredential="), "{why}");
        assert!(missing_credential(&[ca, "", ""], |_| true).is_none(), "a loaded credential connects");
        let key = "/run/credentials/noo-harness.service/node.key";
        assert!(missing_credential(&["", "", key], |p| p != key).is_some(), "the key is checked too");
    }

    /// Any other path is not this check's to refuse.
    #[test]
    fn a_path_outside_the_credentials_directories_is_not_judged_here() {
        assert!(missing_credential(&["/etc/noo/pki/ca.crt", "", ""], |_| false).is_none());
        assert!(missing_credential(&["", "", ""], |_| false).is_none());
    }
}
