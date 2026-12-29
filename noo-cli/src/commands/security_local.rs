// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo security` LOCAL surface (no gateway) — WP-B1 port of
//! `noomesh/security_cli.py` + `noomesh/onboard/ca_trust.py`:
//!
//!   - `generate-secret [TYPE] [--length N]` — token_urlsafe / Fernet key.
//!   - `scan` — env/config posture checks (same check list, wording and
//!     severities as the Python scan).
//!   - `pki rotate-all` — the former deliberate Python holdout: rotate every
//!     expiring leaf cert (crate::pki), restart the running consumer
//!     containers (gateway last), health-probe, and AUTO-REVERT from the
//!     backup + restart again if consumers come up unhealthy.
//!   - `trust-ca` / `untrust-ca` — OS trust-store install/remove with native
//!     elevation (WSL2 `certutil.exe` via PowerShell RunAs, Linux
//!     pkexec/sudo + `update-ca-certificates`, macOS `security
//!     add-trusted-cert` via osascript). Command construction is pure and
//!     unit-tested; only the thin runners actually execute anything.
//!
//! Python-parity notes:
//!   - `scan` checks the REPO `.env` (envfile::repo_root()) rather than the
//!     cwd `.env` Python uses — the vars being scanned were loaded from the
//!     repo `.env` by `ensure_repo_env`, so that is the file whose
//!     permissions matter. Everything else matches check-for-check.
//!   - `rotate-all` keeps Python's `--force` flag and adds `--yes/-y` as the
//!     repo-wide agent-first confirm alias (see `commands::confirm_destructive`).
//!   - ca_trust.py's macOS elevation calls `shutil.quote`, which does not
//!     exist (it's `shlex.quote`) — the Python macOS path crashes before
//!     running anything. The Rust port quotes properly (POSIX single-quote
//!     escaping); macOS remains untested in CI.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::args::{ArgError, Args};
use crate::ui::{self, Col, Glyph};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::commands::provision::{restore_self_birth_cert, self_node_name, BirthSync, SELF_BIRTH_CRT};
use crate::host_exec::which;
use crate::output::{fail, ExitCode};
use crate::pki::{addon_of_leaf, chains_to, check_anchor, first_pem_block, pki_dir, CertInfo, ClusterCa, RotateResult};
use crate::{Globals, Unhandled};

// ─────────────────────────────────────────────────────────────────────────
// noo security generate-secret
// ─────────────────────────────────────────────────────────────────────────

/// `--length` is 1..=4096 bytes.
pub(crate) fn parse_generate_secret_with(a: &mut Args) -> Result<(String, Option<usize>), ArgError> {
    let length = a.number::<usize>(&["--length"])?;
    if length.is_some_and(|n| n == 0 || n > 4096) {
        return Err(ArgError::new("--length needs a number from 1 to 4096"));
    }
    let secret_type = a.maybe_one("<type>")?.unwrap_or_else(|| "general".to_string());
    Ok((secret_type, length))
}

/// A strictly positive day count for the first of `names`.
fn positive_days(a: &mut Args, names: &[&str], default: i64) -> Result<i64, ArgError> {
    match a.number::<i64>(names)? {
        None => Ok(default),
        Some(d) if d > 0 => Ok(d),
        Some(_) => Err(ArgError::new(format!("{} needs a number above 0", names[0]))),
    }
}

/// `noo security generate-secret [TYPE] [--length N]` — TYPE in
/// {general, jwt, cluster, fernet}, default "general". Non-fernet types all
/// print `secrets.token_urlsafe(length)` (length = bytes of entropy,
/// default 32 → 43 chars); `fernet` prints `Fernet.generate_key()` — 32
/// urandom bytes as PADDED urlsafe base64 (44 chars ending `=`).
pub fn security_generate_secret(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (secret_type, length) = parse_generate_secret_with(&mut Args::new(args))?;
    if let Some((kind, msg)) = secret_args_problem(&secret_type, length) {
        fail(
            g.json,
            ExitCode::Usage,
            kind,
            &msg,
            Some("noo security generate-secret [general|fernet] [--length <bytes>]"),
        );
    }
    let secret = if secret_type == "fernet" {
        fernet_key()
    } else {
        token_urlsafe(length.unwrap_or(32))
    };
    if g.json {
        println!(
            "{}",
            serde_json::json!({ "type": secret_type, "secret": secret })
        );
    } else {
        ui::value(&secret);
    }
    Ok(0)
}

/// `jwt` and `cluster` print exactly what `general` prints (a URL-safe
/// token); they are kept as names so existing scripts keep working. Only
/// `fernet` differs.
const SECRET_TYPES: &[&str] = &["general", "jwt", "cluster", "fernet"];

/// What is wrong with the arguments, as (error kind, message). A type that
/// is not one of ours used to fall through to `general`, so a typo
/// ("fernat") printed a secret of the WRONG shape without a word; and a
/// `--length` given with `fernet` (always 32 bytes) was ignored.
pub(crate) fn secret_args_problem(secret_type: &str, length: Option<usize>) -> Option<(&'static str, String)> {
    if !SECRET_TYPES.contains(&secret_type) {
        return Some((
            "unknown_secret_type",
            format!("unknown secret type '{secret_type}' (want one of: {})", SECRET_TYPES.join(", ")),
        ));
    }
    if secret_type == "fernet" && length.is_some() {
        return Some(("length_not_applicable", "--length does not apply to fernet: a Fernet key is always 32 bytes".into()));
    }
    None
}

fn urandom(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("read /dev/urandom");
    buf
}

/// `secrets.token_urlsafe(nbytes)` parity: urlsafe base64, padding stripped.
pub(crate) fn token_urlsafe(nbytes: usize) -> String {
    b64url(&urandom(nbytes), false)
}

/// `cryptography.fernet.Fernet.generate_key()` parity:
/// `base64.urlsafe_b64encode(os.urandom(32))` — 32 bytes, PADDED (44 chars).
fn fernet_key() -> String {
    b64url(&urandom(32), true)
}

/// URL-safe base64 (RFC 4648 §5), with or without `=` padding.
fn b64url(data: &[u8], pad: bool) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        } else if pad {
            out.push_str("==");
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        } else if pad && chunk.len() == 2 {
            out.push('=');
        }
    }
    out
}

// ─────────────────────────────────────────────────────────────────────────
// noo security scan
// ─────────────────────────────────────────────────────────────────────────

/// Everything the scan looks at, gathered up front so the check list itself
/// (`scan_findings`) is a pure, unit-testable function.
pub(crate) struct ScanInputs {
    pub jwt_secret: String,
    pub cluster_secret: String,
    pub redis_password: String,
    pub node_agent_token: String,
    /// `.env` st_mode when the file exists
    /// like Python's `stat().st_mode`).
    pub env_mode: Option<u32>,
    /// Is `.env` on an NTFS/drvfs mount where chmod is a no-op?
    pub env_on_ntfs: bool,
    pub tls_cert: String,
    pub pki_ca_exists: bool,
    /// The gateway base URL this CLI would talk to, and what
    /// `http::resolve_trust` makes of it. `Err` means there is no anchor at
    /// all — a plain-http gateway, or an unusable CA. Both are CRITICAL: the
    /// CLI attaches an operator bearer token to nearly every request.
    pub gateway_url: String,
    pub gateway_trust: Result<crate::http::Trust, String>,
    /// Plaintext backup-passphrase files still sitting under `secrets/`
    /// (repo-relative paths). `noo onboard` used to write
    /// `secrets/age_backup_passphrase.txt` and tell the operator to copy it
    /// into a password manager; nothing ever removed it, so the passphrase
    /// that opens the age-key backup — the key to every other secret — lived
    /// in the clear on the controller forever. `noo security secrets reveal`
    /// replaced that path; this finding is how an install that predates the
    /// change finds out it still has the file.
    pub lingering_passphrase_files: Vec<String>,
    /// Grafana's admin password. Scanned for PLACEHOLDERS as well as
    /// emptiness — the security review found `changeme` shipped in `.env.example` and
    /// `admin` written by `scripts/cluster-init.sh`, and every check in the
    /// fleet (this scan included) treated a published word as "configured".
    pub grafana_password: String,
    /// Private keys under the PKI dir whose mode says more than their
    /// reader (`pki::KeyReader`): `"<rel> <mode> (<reader>)"`, one per key.
    /// A 0644 leaf key is a credential every container uid can read through
    /// a bind mount — the gateway, mounting the whole tree, read every
    /// node's and service's key that way until 2026-09-28.
    pub pki_exposed_keys: Vec<String>,
    /// Service leaf keys with no row in `pki::SERVICE_KEY_READERS`, left
    /// 0644 on purpose so an unknown consumer keeps starting.
    pub pki_unknown_reader_keys: Vec<String>,
    /// Postgres roles still reachable with a leaf that is not their own
    /// (i132): a role leaf missing, with the wrong CN or without a key, or a
    /// role the shipped pg_hba.conf does not hold to `clientcert=verify-full`
    /// (`pki::pg_identity_gaps`). One entry per gap. Empty on a clean install,
    /// and when the PKI or the compose file is not there to judge.
    pub pg_identity_gaps: Vec<String>,
    /// `Some(why)` when `secrets/env.sops` EXISTS and the startup loader
    /// could not read it (`envfile::secret_store_state`). Every credential
    /// above was then read from an environment the store never filled, so
    /// their emptiness is the reader's failure, not the store's word — and
    /// the scan must say THAT, once, instead of "unset" six times. Found
    /// 2026-09-28: `ssh host8 noo security scan` reported "JWT secret
    /// unset" CRITICAL because `sops` lives in `~/.local/bin`, which a
    /// non-interactive PATH does not carry.
    pub store_unreadable: Option<String>,
    /// Registries whose login sits base64-encoded inline in
    /// `~/.docker/config.json` with no credential helper covering them.
    /// Names only, never the blobs.
    pub docker_inline_auth_registries: Vec<String>,
    /// Which of the RETIRED shared-bus names (`NATS_USER`, `NATS_PASSWORD`,
    /// `NOO_NATS_LEGACY_SHARED_CREDS`) are still set in this
    /// host's environment, i.e. the secret store or `.env`. Names only.
    pub retired_nats_names: Vec<String>,
    /// Files under `secrets/.runtime/` (repo-relative). The launcher used to
    /// materialise file-shaped credentials there at every start; nothing
    /// writes or reads that directory any more, so anything in it is a
    /// plaintext copy of a stored credential that outlived its mechanism
    /// (a Google SA key sat there 0644 for five days, 2026-09-23→28).
    pub runtime_residue: Vec<String>,
    /// Retired credentials (`secrets::RETIRED_STORE_KEYS`) that still hold a
    /// value as this host resolves them. Names only.
    pub retired_store_keys: Vec<String>,
    /// `Some(why)` when the repo `.env` holds a secret-class value
    /// (`plaintext_env::AtRest::plaintext_problem`) — names only.
    pub env_plaintext_secrets: Option<String>,
    /// Ports this install's containers publish on every interface
    /// (`container host_port`), and the recorded NOO_BIND_MODE (i515a).
    /// `None` when docker could not be read: not checked, never "confined".
    pub open_ports: Option<(Vec<String>, String)>,
    /// The posture-class checks (audit key, mTLS, hatches, gateway gates).
    /// `Default` is "nothing to report", so a fixture that does not care
    /// about them stays quiet; `security_scan` fills every field it could
    /// actually see and lists what it could not in `not_checked`.
    pub posture: PostureInputs,
}

/// What the scan saw of the install's POSTURE, as opposed to its secrets.
/// Every field is "no finding" at its default; an `Option` is `None` when the
/// thing was not seen (the scan then says so — see [`not_checked_line`]).
#[derive(Debug, Default, Clone)]
pub(crate) struct PostureInputs {
    /// `NOO_CONTROLLER_SECRET` as this host resolves it; `None` = not read.
    pub controller_secret: Option<String>,
    /// `NOO_ADMIN_PASSWORD` when set (never printed).
    pub admin_password: Option<String>,
    /// `NOO_AUDIT_HMAC_KEY` is absent or blank in the store/env.
    pub audit_key_missing: bool,
    /// Why mTLS enforcement is not on, from [`mtls_off_reason`]. `None` = on.
    pub mtls_off: Option<String>,
    /// Raw `NOO_CSP` (`None` = unset).
    pub csp_raw: Option<String>,
    /// Env-only hatches that are set (names from [`ENV_HATCHES`]).
    pub env_hatches: Vec<String>,
    /// The gateway's RUNNING `NOO_EXEC_APPROVAL_MODE` (`None` = unset =
    /// the code default, `strict`) and the DB row (desired), when the
    /// gateway answered.
    pub exec_approval_running: Option<String>,
    pub exec_approval_desired: Option<String>,
    /// Raw `NOO_SANDBOX_ISOLATION`.
    pub sandbox_isolation: Option<String>,
    /// `docker inspect` of the node-agent container: is it privileged NOW.
    pub node_agent_privileged: Option<bool>,
}

/// An escape hatch that exists ONLY as an environment variable: no posture
/// row governs it, and setting it removes a layer. (name, what it removes,
/// remedy). (`NOO_SELF_CALL_SHARED_SECRET` was one until the gateway deleted
/// that bridge: a leftover value is inert and is not a hatch.)
pub(crate) const ENV_HATCHES: &[(&str, &str, &str)] = &[
    (
        "NOO_NATS_ALLOW_ANONYMOUS",
        "bus clients may connect without a per-principal credential",
        "remove it from .env / compose_env and recreate the services (`noo stack restart --force`)",
    ),
    (
        "NOO_ALLOW_LOCAL_PYTHON_EXEC",
        "the Python worker runs python_exec in-process with no sandbox",
        "remove it from the environment; it is refused outside a dev profile",
    ),
];

/// Is an env-style flag value "on"?
pub(crate) fn flag_is_on(v: &str) -> bool {
    matches!(v.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on" | "open")
}

/// Why mTLS enforcement is NOT on, or `None` when it is. The gateway's own
/// rule (`tls::mtls_mode_of`): `false/0/no/off` is an explicit opt-out;
/// unset/empty/anything else is ON when a usable CA exists and OFF without
/// one. `raw` is the value as the gateway's environment carries it, so the
/// default flip in the gateway needs no change here — only the EFFECTIVE
/// result is judged, never the env literal alone.
pub(crate) fn mtls_off_reason(raw: Option<&str>, ca_usable: bool) -> Option<String> {
    let v = raw.unwrap_or("").trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
    match v.as_str() {
        "0" | "false" | "no" | "off" => Some(format!("NOO_MTLS_GATEWAY={v} switches client-certificate enforcement off")),
        "1" | "true" | "yes" | "on" => None, // on (a missing CA is the gateway's own boot refusal)
        _ if ca_usable => None,
        _ => Some("no cluster CA exists, so there is nothing to verify client certificates against".into()),
    }
}

/// Values that are published somewhere in this repository, its docs, or the
/// wider world, and therefore are not secrets whatever field they sit in.
///
/// Compared case-insensitively after trimming. Keep it short and literal: a
/// fuzzy "looks weak" heuristic would fire on real generated secrets and
/// train operators to ignore the scan.
pub(crate) const PUBLISHED_PLACEHOLDERS: &[&str] = &[
    "changeme",
    "change-me",
    "change_me",
    "admin",
    "password",
    "secret",
    "test",
    "example",
    "dev-secret-change-in-production",
];

pub(crate) fn is_published_placeholder(v: &str) -> bool {
    let v = v.trim().to_ascii_lowercase();
    PUBLISHED_PLACEHOLDERS.iter().any(|p| *p == v)
}

pub(crate) type Finding = (&'static str, &'static str, String); // (severity, check, detail)

/// The check list from `security_cli.py::security_scan`, finding-for-finding
/// (same wording, same severities). Returns findings in insertion order;
/// the caller sorts by severity (stable, like Python's `sorted`).
/// What `docker ps` shows this install's containers publishing on every
/// interface, with the recorded bind mode. `None` when docker does not answer.
fn open_ports_seen() -> Option<(Vec<String>, String)> {
    use crate::commands::doctor::{docker_lines, is_our_container, parse_published, Reach};
    let up = Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !up {
        return None;
    }
    let mut open: Vec<String> = docker_lines(&["ps", "--format", "{{.Names}}\t{{.Ports}}"])
        .iter()
        .flat_map(|l| parse_published(l))
        .filter(|p| is_our_container(&p.container) && p.reach == Reach::AnyInterface)
        .map(|p| format!("{} {}", p.container, p.host_port))
        .collect();
    open.sort();
    open.dedup();
    Some((open, crate::commands::doctor::bind_mode_setting()))
}

pub(crate) fn scan_findings(i: &ScanInputs) -> Vec<Finding> {
    let mut issues: Vec<Finding> = Vec::new();

    // The store could not be read: ONE finding, and none of the "unset"
    // findings below — they would all be the same failure wearing six
    // scarier hats. HIGH rather than CRITICAL: the posture is unknown, not
    // known-bad, and a verdict the scan could not reach must not fail a
    // gate the way a real finding does (`--strict` still fails it).
    let store_readable = match &i.store_unreadable {
        Some(why) => {
            issues.push((
                "HIGH",
                "Secret Store",
                format!(
                    "secrets/env.sops is present but could not be decrypted: {why} — the credential \
                     checks were skipped; nothing in this scan is evidence that a secret is unset. \
                     Fix the reader and re-run"
                ),
            ));
            false
        }
        None => true,
    };

    if store_readable {
        // JWT secret
        if i.jwt_secret.is_empty() || is_published_placeholder(&i.jwt_secret) {
            issues.push(("CRITICAL", "JWT Secret", "Default or unset — set NOO_JWT_SECRET".into()));
        }

        // NOTE: gateway auth is always on (invariant since config-graduation) — the old NOO_AUTH_ENABLED knob was removed.

        // Cluster secret
        if i.cluster_secret.is_empty() {
            issues.push(("HIGH", "Cluster Secret", "Empty — set NOO_CLUSTER_SECRET".into()));
        } else if is_published_placeholder(&i.cluster_secret) {
            issues.push((
                "CRITICAL",
                "Cluster Secret",
                "A published placeholder, not a secret — every node's credential is forgeable; rotate it: noo security secrets rotate NOO_CLUSTER_SECRET".into(),
            ));
        }

        // Redis password
        if i.redis_password.is_empty() {
            issues.push(("MEDIUM", "Redis Password", "Unset — set REDIS_PASSWORD".into()));
        }

        // (No "NATS Password" check: the shared bus password was retired by
        // An earlier release — every principal has its own, verified by digest.)

        // Node agent token
        if i.node_agent_token.is_empty() {
            issues.push(("HIGH", "Node Agent Token", "Unset — set NOO_NODE_AGENT_TOKEN".into()));
        }

        // Controller secret: the gateway refuses to boot without it, and a
        // published placeholder is no better than none.
        match i.posture.controller_secret.as_deref() {
            Some("") => issues.push((
                "HIGH",
                "Controller Secret",
                "Empty — the gateway refuses to start without NOO_CONTROLLER_SECRET; mint it: noo security secrets rotate NOO_CONTROLLER_SECRET".into(),
            )),
            Some(v) if is_published_placeholder(v) => issues.push((
                "CRITICAL",
                "Controller Secret",
                "A published placeholder, not a secret — whoever knows it is the operator; rotate it: noo security secrets rotate NOO_CONTROLLER_SECRET".into(),
            )),
            _ => {}
        }

        // Bootstrap admin password (only a fallback until the first admin
        // row exists, but a published word there is a login).
        if let Some(pw) = i.posture.admin_password.as_deref().filter(|p| !p.trim().is_empty()) {
            if is_published_placeholder(pw) {
                issues.push((
                    "CRITICAL",
                    "Admin Password",
                    "NOO_ADMIN_PASSWORD is a published placeholder — reset it: noo security admin-password reset".into(),
                ));
            } else if pw.trim().chars().count() < 12 {
                issues.push((
                    "HIGH",
                    "Admin Password",
                    "NOO_ADMIN_PASSWORD is shorter than 12 characters — reset it: noo security admin-password reset".into(),
                ));
            }
        }

        // The audit log's signing key.
        if i.posture.audit_key_missing {
            issues.push((
                "CRITICAL",
                "Audit Key",
                "NOO_AUDIT_HMAC_KEY is not set: the gateway refuses to start, and no security audit row can be written — mint it: noo upgrade --stack (or noo stack restart, which mints it into the encrypted store)".into(),
            ));
        }
    }

    // mTLS enforcement, judged on its EFFECTIVE value (env or .env, plus
    // whether a CA exists), not on the literal alone.
    if let Some(why) = &i.posture.mtls_off {
        issues.push((
            "HIGH",
            "mTLS Enforcement",
            format!("not enforced: {why} — a node can present a fleet token naming another node; remove NOO_MTLS_GATEWAY=false from .env and recreate the gateway (noo stack restart --force)"),
        ));
    }

    // CSP: opt-in by default (the dashboard is a prebuilt artifact), so only
    // an EXPLICIT off is a finding — somebody turned it off.
    if let Some(v) = i.posture.csp_raw.as_deref() {
        if matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false" | "no") {
            issues.push((
                "MEDIUM",
                "CSP",
                format!("NOO_CSP={} turns the Content-Security-Policy off — remove it or set NOO_CSP=1, then recreate the gateway", v.trim()),
            ));
        }
    }

    // Env-only hatches.
    for name in &i.posture.env_hatches {
        let (what, fix) = ENV_HATCHES
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, w, f)| (*w, *f))
            .unwrap_or(("a security layer is removed", "unset it"));
        issues.push(("HIGH", "Escape Hatch", format!("{name} is set: {what} — {fix}")));
    }

    // Exec approval. `auto` removes the human from HIGH-risk calls.
    let bad_mode = |m: &str| !matches!(m.trim().to_ascii_lowercase().as_str(), "strict" | "approval");
    if let Some(m) = i.posture.exec_approval_running.as_deref().filter(|m| bad_mode(m)) {
        issues.push((
            "HIGH",
            "Exec Approval",
            format!("the gateway is RUNNING exec approval mode '{m}': HIGH-risk tool calls proceed without a human — noo security posture set NOO_EXEC_APPROVAL_MODE strict, then noo stack restart gateway"),
        ));
    } else if let Some(m) = i.posture.exec_approval_desired.as_deref().filter(|m| bad_mode(m)) {
        issues.push((
            "MEDIUM",
            "Exec Approval",
            format!("posture is set to '{m}' (takes effect at the next gateway restart) — noo security posture set NOO_EXEC_APPROVAL_MODE strict"),
        ));
    }

    // Sandbox isolation downgrade.
    if i.posture.sandbox_isolation.as_deref().map(|v| v.trim().eq_ignore_ascii_case("process")) == Some(true) {
        issues.push((
            "MEDIUM",
            "Sandbox Isolation",
            "NOO_SANDBOX_ISOLATION=process: per-call isolation is dropped to the container alone (bwrap is the default) — remove the override and recreate the sandbox".into(),
        ));
    }

    // The node-agent container, as docker reports it.
    if i.posture.node_agent_privileged == Some(true) {
        issues.push((
            "HIGH",
            "Node Agent Privileged",
            "the node-agent container is running --privileged (docker inspect) — noo security posture set NOO_NODE_AGENT_PRIVILEGED false (this recreates the node-agent; a GPU node may need the device reservation instead)".into(),
        ));
    }

    // The RETIRED shared NATS credential. Every principal has
    // its own bcrypt user in `monitoring/nats/users.conf`; the shared
    // `NATS_USER`/`NATS_PASSWORD` pair and its bridge are gone from every
    // compose service, the renderer and every reader. What survives on an
    // install that predates the retirement is the stored VALUE — a plaintext
    // credential nothing reads. Nothing deletes a store key automatically,
    // so the scan says where it is and how to remove it. LOW: hygiene, not
    // an exposure that grew today.
    if store_readable && !i.retired_nats_names.is_empty() {
        issues.push(("LOW", "Retired NATS Credential", retired_nats_detail(&i.retired_nats_names)));
    }

    // A secret in plaintext .env. CRITICAL like the plaintext files below:
    // it is a credential in the clear now. The plaintext backend is retired
    // The remedy moves the install onto the store and
    // blanks the copies.
    if let Some(why) = &i.env_plaintext_secrets {
        issues.push((
            "CRITICAL",
            "Secrets At Rest",
            format!(
                "{why} — run '{}', then 'noo security secrets tidy'",
                crate::commands::plaintext_env::REMEDY_ONBOARD
            ),
        ));
    }

    // .env permissions (skip on NTFS/drvfs where chmod is a no-op)
    if let Some(mode) = i.env_mode {
        if mode & 0o044 != 0 && !i.env_on_ntfs {
            issues.push((
                "MEDIUM",
                ".env Permissions",
                format!("World-readable (0o{mode:o}) — chmod 600 .env"),
            ));
        }
    }

    // TLS
    if i.tls_cert.is_empty() {
        issues.push(("MEDIUM", "TLS", "Not configured — set NOO_TLS_CERT + NOO_TLS_KEY".into()));
    }

    // Grafana admin password. Two findings, not one: unset means
    // the launcher will refuse to start the profile, which is loud; a
    // placeholder means it WILL start, with an admin UI whose password is
    // in the repository.
    if !store_readable {
        // Skipped for the same reason as the credentials above.
    } else if is_published_placeholder(&i.grafana_password) {
        issues.push((
            "CRITICAL",
            "Grafana Password",
            format!(
                "'{}' is a published placeholder, not a secret — run 'noo onboard' or set GRAFANA_PASSWORD (and change it inside Grafana, which copied the old one on first boot)",
                i.grafana_password.trim()
            ),
        ));
    } else if i.grafana_password.is_empty() {
        issues.push((
            "MEDIUM",
            "Grafana Password",
            "Unset — the controller/monitoring profiles refuse to start; set GRAFANA_PASSWORD".into(),
        ));
    }

    // Plaintext backup passphrases left on disk.
    //
    // CRITICAL, at the same level as a published Grafana placeholder, and for
    // the same reason: the file is not a risk that might materialise, it is a
    // credential in the clear right now, on the one box whose compromise opens
    // everything else. It is also trivially fixable — read it once, store it
    // off-box, shred it — which is exactly the kind of finding that deserves a
    // loud severity, because nobody will chase a LOW.
    //
    // Since an earlier release the same applies to every credential file an older
    // wizard wrote beside the store. The passphrases are for a human, so the
    // remedy is to read and shred; the rest have a process reader in the
    // store already, so the remedy is one verb that verifies and shreds.
    for rel in &i.lingering_passphrase_files {
        let key = crate::commands::secrets_reveal::LEGACY_PLAINTEXT_FILES
            .iter()
            .find(|(_, p)| *p == rel.as_str())
            .map(|(k, _)| *k)
            .unwrap_or("NOO_AGE_BACKUP_PASSPHRASE");
        let is_passphrase = crate::commands::secrets_reveal::PLAINTEXT_PASSPHRASE_FILES
            .iter()
            .any(|(k, _)| *k == key);
        let (title, detail) = if is_passphrase {
            (
                "Backup Passphrase Plaintext",
                format!(
                    "{rel} holds a backup passphrase in the clear — run 'noo security secrets reveal \
                     {key}' to read it once, store it off this machine, and let the command shred the file"
                ),
            )
        } else {
            (
                "Secret File Plaintext",
                format!(
                    "{rel} holds {key} in the clear beside the encrypted store — run \
                     'noo security secrets absorb-files' to fold it into env.sops and shred it"
                ),
            )
        };
        issues.push(("CRITICAL", title, detail));
    }

    // Files under secrets/.runtime/. The launcher (`scripts/lib-secrets.sh`)
    // used to decode file-shaped credentials there at every start and
    // `noomesh-stop.sh` removed them at stop; the write side is gone (the
    // gateway parses GOOGLE_CHAT_CREDENTIALS_JSON in memory) but a file
    // written before that change outlives it until the next stop — and a
    // controller is not stopped often. Same severity as the other plaintext
    // copies: it is a credential in the clear now, on the controller.
    for rel in &i.runtime_residue {
        issues.push((
            "CRITICAL",
            "Runtime Residue Plaintext",
            format!(
                "{rel} is a materialised copy of a stored credential — nothing writes or reads \
                 secrets/.runtime/ any more (the value lives in env.sops and is parsed in memory) — \
                 run 'shred -u {rel}' (then 'rmdir secrets/.runtime')"
            ),
        ));
    }

    // A retired credential still held. Nothing reads it — the gateway warns
    // at boot and ignores it — so it is hygiene, not exposure: LOW, with the
    // one command that removes it. It must not linger, because a live
    // secret nothing consumes is one nobody will ever think to rotate.
    for key in &i.retired_store_keys {
        let why = crate::commands::secrets::retired_store_key(key).unwrap_or("retired");
        issues.push((
            "LOW",
            "Retired Credential",
            format!(
                "{key} is retired and ignored ({why}) — remove it: '{}'",
                crate::commands::secrets::RETIRED_REMOVE_CMD
            ),
        ));
    }

    // Registry logins stored inline. `docker login` without a credential
    // helper writes `user:token` base64 (not encrypted) into
    // ~/.docker/config.json, readable by every process running as that
    // user; an expired Docker Hub PAT sat there and broke two CI steps.
    // Names only — the blobs are the finding, never the detail.
    if !i.docker_inline_auth_registries.is_empty() {
        let (needed, spare): (Vec<&String>, Vec<&String>) = i
            .docker_inline_auth_registries
            .iter()
            .partition(|r| r.contains("ghcr.io"));
        let mut detail = format!(
            "~/.docker/config.json stores the login for {} inline (base64, no credential helper) — \
             readable by every process running as you",
            i.docker_inline_auth_registries.join(", ")
        );
        if !needed.is_empty() {
            detail.push_str(
                " — ghcr.io is the one the launcher needs (it pulls with YOUR docker login; there is \
                 no registry token in the secret store): keep it behind a credential helper \
                 (set \"credsStore\" to pass or secretservice, then log in again)",
            );
        }
        if !spare.is_empty() {
            detail.push_str(&format!(
                " — nothing in the stack pulls from {}: 'docker logout <registry>' each",
                spare.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
        issues.push(("MEDIUM", "Registry Credentials", detail));
    }

    // PKI
    if !i.pki_ca_exists {
        issues.push(("LOW", "Cluster PKI", "No CA — run 'noo security pki init'".into()));
    }

    // Private-key modes. CRITICAL like the plaintext passphrase: a key that
    // is readable beyond its one reader is not a risk that might
    // materialise, it is every container uid holding the identity now, and
    // the fix is one idempotent verb.
    if !i.pki_exposed_keys.is_empty() {
        issues.push((
            "CRITICAL",
            "PKI Key Modes",
            format!(
                "{} private key(s) readable beyond their reader: {} — run 'noo security pki fix-modes' (it prints the sudo line for a key it cannot hand over itself)",
                i.pki_exposed_keys.len(),
                i.pki_exposed_keys.join(", ")
            ),
        ));
    }
    if !i.pki_unknown_reader_keys.is_empty() {
        issues.push((
            "MEDIUM",
            "PKI Key Reader",
            format!(
                "no reader entry for {}, readable beyond its owner — run 'noo security pki fix-modes' (a key with no reader entry is owner-only)",
                i.pki_unknown_reader_keys.join(", ")
            ),
        ));
    }

    // Postgres role identity (i132). A role is reachable only with the client
    // certificate issued for it when it has the leaf AND pg_hba.conf holds it
    // to `clientcert=verify-full`; either half missing leaves any cluster-CA
    // leaf one password away from that role. MEDIUM: the leaves are
    // infrastructure on a network of their own, and the fix is one roll.
    if !i.pg_identity_gaps.is_empty() {
        issues.push((
            "MEDIUM",
            "Postgres Role Identity",
            format!(
                "{} role(s) still on a shared leaf or without one: {} — run 'noo upgrade --stack' (it issues the role leaves, then re-materialises pg_hba.conf)",
                i.pg_identity_gaps.len(),
                i.pg_identity_gaps.join("; ")
            ),
        ));
    }

    // Gateway transport. Two CRITICALs, because the CLI sends a
    // bearer credential on nearly every request and both states hand it to
    // an unauthenticated peer:
    //   * a plain-http gateway (this machine's included: there is no
    //     plaintext lane, 1242 finding 7), and
    //   * an https gateway with no usable trust anchor.
    // The CLI already refuses both at request time; the scan is how an
    // operator finds out BEFORE a command fails, and how a fleet audit sees
    // it at all.
    if let Err(why) = &i.gateway_trust {
        issues.push(("CRITICAL", "Gateway Transport", format!("{} — {why}", i.gateway_url)));
    }

    // i515a: a cluster-plane port on every interface. With no recorded
    // NOO_BIND_MODE=all nobody decided it: CRITICAL, so the scan fails. With
    // it, the decision is named at LOW, so a box that chose it is not red.
    if let Some((open, mode)) = &i.open_ports {
        let list = open.join(", ");
        match crate::commands::doctor::open_verdict(open.len(), mode) {
            crate::commands::doctor::OpenVerdict::Confined => {}
            crate::commands::doctor::OpenVerdict::Decided => issues.push((
                "LOW",
                "Port Exposure",
                format!("{} port(s) on every interface by the recorded decision NOO_BIND_MODE={mode} ({list}); the tailnet policy does not govern them", open.len()),
            )),
            crate::commands::doctor::OpenVerdict::Undecided => issues.push((
                "CRITICAL",
                "Port Exposure",
                format!("{} port(s) on every interface with no NOO_BIND_MODE=all recorded ({list}): set NOO_BIND_MODE=tailnet in .env, then noo stack restart --force", open.len()),
            )),
        }
    }

    issues
}

/// The names an earlier release retired. A value under any of them is read by
/// nothing — not the gateway, the workers, the node agent, nats, nor any
/// compose service.
pub(crate) const RETIRED_NATS_NAMES: &[&str] = &["NATS_USER", "NATS_PASSWORD", "NOO_NATS_LEGACY_SHARED_CREDS"];

/// The "Retired NATS Credential" finding text for the names still set.
/// `noo security secrets tidy` removes them (they are
/// `secrets::RETIRED_STORE_KEYS` rows); it never carries a value.
pub(crate) fn retired_nats_detail(names: &[String]) -> String {
    format!(
        "{} still set — RETIRED: nothing mints, delivers or reads \
         them, and nats no longer defines the user. Remove them: `noo security secrets tidy` (drops them \
         from secrets/env.sops and blanks them in .env). Nodes keep a stale NATS_USER/NATS_PASSWORD in /etc/noo-node-agent.env until \
         re-provisioned (`noo cluster provision <node>`); inert — the agent never presents it",
        names.join(", ")
    )
}

/// Registries in a docker `config.json` whose credential is stored INLINE:
/// an `auths.<registry>` entry with a non-empty `auth` (or a username +
/// password pair) that no `credHelpers[<registry>]` and no `credsStore`
/// covers. Pure over the file text; names only. Unparseable text is no
/// finding — the scan reports posture, not JSON syntax.
pub(crate) fn docker_inline_auth_registries(config_text: &str) -> Vec<String> {
    let Ok(cfg) = serde_json::from_str::<serde_json::Value>(config_text) else {
        return Vec::new();
    };
    let has_store = cfg
        .get("credsStore")
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let Some(auths) = cfg.get("auths").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (registry, entry) in auths {
        let helper = cfg
            .pointer(&format!("/credHelpers/{}", registry.replace('/', "~1")))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if has_store || helper {
            continue;
        }
        let inline_auth = entry
            .get("auth")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let inline_pair = entry.get("password").and_then(|v| v.as_str()).is_some();
        if inline_auth || inline_pair {
            out.push(registry.clone());
        }
    }
    out.sort();
    out
}

/// Every regular file under `<root>/secrets/.runtime/`, as repo-relative
/// paths, sorted. Directories alone are not residue.
pub(crate) fn runtime_residue_files(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, root, out);
            } else if p.is_file() {
                if let Ok(rel) = p.strip_prefix(root) {
                    out.push(rel.to_string_lossy().into_owned());
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&root.join("secrets/.runtime"), root, &mut out);
    out.sort();
    out
}

/// `$DOCKER_CONFIG/config.json`, else `~/.docker/config.json` — the same
/// resolution `scripts/noomesh-start.sh` and the docker CLI use.
fn docker_config_path() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("DOCKER_CONFIG") {
        if !d.is_empty() {
            return Some(PathBuf::from(d).join("config.json"));
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".docker/config.json"))
}

fn severity_rank(sev: &str) -> usize {
    ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        .iter()
        .position(|s| *s == sev)
        .unwrap_or(4)
}

/// `_is_ntfs_mount` parity: longest /proc/mounts mount-point string-prefix of
/// the resolved path, fs type in {drvfs, 9p, ntfs, ntfs3}. Pure over the
/// mounts text so it's unit-testable.
pub(crate) fn is_ntfs_fs(mounts: &str, resolved: &str) -> bool {
    let mut best_fs = "";
    let mut best_len = 0usize;
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            let mount_point = parts[1];
            if resolved.starts_with(mount_point) && mount_point.len() > best_len {
                best_fs = parts[2];
                best_len = mount_point.len();
            }
        }
    }
    matches!(best_fs, "drvfs" | "9p" | "ntfs" | "ntfs3")
}

fn env_var(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// What one scan mode yields: findings, the NOT CHECKED lines, what was
/// read, the rows that do not apply on this host, and a store load problem.
type ScanParts<'a> = (
    Vec<Finding>,
    Vec<String>,
    Vec<String>,
    Vec<&'a str>,
    Option<crate::commands::secrets::StoreLoadError>,
);

/// `noo security scan` — local posture scan.
///
/// this used to exit 0 no matter what it found, on "Python
/// parity" grounds, and the comment beside the CRITICAL banner said so.
/// A gate written from that banner would have passed silently on a
/// critical finding, which is the same silent-success shape this repo
/// keeps finding. The exit code is now the verdict:
///
///   0  nothing above the threshold
///   1  at least one CRITICAL (or, with `--strict`, anything at all)
///
/// `--strict` is what a pre-commit hook or a CI job wants: MEDIUM findings
/// are real posture problems, they are just not outages. The default stays
/// CRITICAL-only so `noo security scan` on a dev box does not fail a script
/// over "TLS not configured".
/// `[--strict]` → strict.
pub(crate) fn parse_scan(args: &[String]) -> Result<bool, Unhandled> {
    crate::args::refuse_lone_dash(args)?;
    Ok(parse_scan_with(&mut Args::new(args))?)
}

pub(crate) fn parse_scan_with(a: &mut Args) -> Result<bool, ArgError> {
    let strict = a.flag(&["--strict"]);
    a.finish()?;
    Ok(strict)
}

pub fn security_scan(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    crate::ui::auto_page(); // long output: $PAGER on a TTY (no-op otherwise)
    let strict = parse_scan(args)?;

    // WHAT is being scanned comes first, in the output and in the JSON. The
    // root is chosen by a ranking (envfile::repo_root_source); an operator
    // who is told only "JWT unset" cannot tell a bad install from a scan
    // pointed at the wrong directory.
    let (root, source) = crate::envfile::repo_root_source();
    let enrolled = Path::new(crate::envfile::ENROLLED_CONTROLLER_URL).exists();
    let mode = scan_mode(install_present(&root), enrolled);
    let root_line = scanned_line(&root, source, mode);

    let (mut issues, not_checked, checked, not_applicable, store_problem): ScanParts = match mode {
        ScanMode::Nothing => {
            let why = format!(
                "{root_line}: there is no noomesh install here and this host is not an enrolled node \
                 (no {}), so there is nothing to scan — a verdict would describe an install that does not exist",
                crate::envfile::ENROLLED_CONTROLLER_URL
            );
            if g.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "scanned": scanned_json(&root, source, mode),
                        "issues": [], "criticals": 0, "strict": strict, "ok": false,
                        "store_problem": null, "not_checked": [why],
                    })
                );
            } else {
                println!("{}", ui::muted(&root_line));
                println!("{}", ui::status_line(Glyph::Err, &why));
                ui::guide(&[("noo onboard", "set up an install here, or enroll this host as a node")]);
            }
            return Ok(1);
        }
        ScanMode::Node => {
            let report = super::security_scan_node::node_report(&super::security_scan_node::gather_node_facts());
            (
                report.findings,
                report.not_checked,
                report.checked,
                super::security_scan_node::NOT_APPLICABLE_ON_A_NODE.to_vec(),
                None,
            )
        }
        ScanMode::Install => {
            let (findings, nc, ck, sp) = install_findings(g, &root);
            (findings, nc, ck, Vec::new(), sp)
        }
    };
    issues.sort_by_key(|(sev, _, _)| severity_rank(sev)); // stable, Python parity

    if g.json {
        let items: Vec<serde_json::Value> = issues
            .iter()
            .map(|(sev, check, detail)| {
                serde_json::json!({ "severity": sev, "check": check, "detail": detail })
            })
            .collect();
        let criticals = issues.iter().filter(|(s, _, _)| *s == "CRITICAL").count();
        println!(
            "{}",
            serde_json::json!({
                "scanned": scanned_json(&root, source, mode),
                "issues": items,
                "criticals": criticals,
                "strict": strict,
                "ok": scan_exit(&issues, strict) == 0,
                // A gate reading this must know when the credential checks
                // did not run at all (null = the store was read or absent).
                "store_problem": store_problem.as_ref().map(|e| e.kind()),
                // What could not be seen: never to be read as a pass.
                "not_checked": not_checked,
                "checked": checked,
                "not_applicable": not_applicable,
            })
        );
        return Ok(scan_exit(&issues, strict));
    }

    println!("{}", ui::muted(&root_line));
    let print_unseen = || {
        if !checked.is_empty() {
            println!("{}", ui::muted(&format!("checked: {}", checked.join("; "))));
        }
        for n in &not_checked {
            println!("{}", ui::status_line(Glyph::Warn, &not_checked_line(n)));
        }
        if !not_applicable.is_empty() {
            println!("{}", ui::muted(&format!("not applicable on a node: {}", not_applicable.join(", "))));
        }
    };

    if issues.is_empty() {
        print_unseen();
        // "no issues" is a statement about what was seen; with unseen
        // surfaces it must not read as the whole picture.
        let msg = if not_checked.is_empty() {
            "no security issues found".to_string()
        } else {
            format!("no security issues found in what was checked ({} surface(s) NOT checked, above)", not_checked.len())
        };
        println!("{}", ui::status_line(if not_checked.is_empty() { Glyph::Ok } else { Glyph::Warn }, &msg));
        return Ok(0);
    }

    let criticals = issues.iter().filter(|(s, _, _)| *s == "CRITICAL").count();
    println!("{}", ui::header("security scan", Some(&format!("{} findings · {criticals} critical", issues.len()))));
    println!("{}", ui::section("findings"));
    let rows: Vec<Vec<String>> = issues
        .iter()
        .map(|(sev, check, detail)| {
            let (glyph, word) = match *sev {
                "CRITICAL" => (Glyph::Err, ui::err("critical")),
                "HIGH" | "MEDIUM" | "WARNING" => (Glyph::Warn, ui::warn(&sev.to_ascii_lowercase())),
                _ => (Glyph::Bullet, ui::muted(&sev.to_ascii_lowercase())),
            };
            vec![ui::glyph_cell(glyph), word, check.to_string(), detail.to_string()]
        })
        .collect();
    print!("{}", ui::table(&[Col::left(""), Col::left("severity"), Col::left("check"), Col::left("detail")], &rows));
    print_unseen();
    if criticals > 0 {
        println!("{}", ui::status_line(Glyph::Err, &format!("{criticals} critical issue(s) found")));
        ui::guide(&[("noo security scan --json", "machine-readable findings for a ticket or a CI gate")]);
    } else if strict {
        println!("{}", ui::status_line(Glyph::Warn, &format!("{} finding(s); --strict fails on any of them", issues.len())));
    }
    Ok(scan_exit(&issues, strict))
}

/// What the scan is looking at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanMode {
    /// A controller / standalone install: files, store, gateway.
    Install,
    /// An enrolled node with no install of its own: the node's surfaces.
    Node,
    /// Neither. Nothing to scan.
    Nothing,
}

/// The decision. An enrolled node with no install is a NODE even though a
/// `~/.noo` directory name resolves; an install wins whenever one exists
/// (a controller is enrolled with itself and has both).
pub(crate) fn scan_mode(install_present: bool, enrolled: bool) -> ScanMode {
    match (install_present, enrolled) {
        (true, _) => ScanMode::Install,
        (false, true) => ScanMode::Node,
        (false, false) => ScanMode::Nothing,
    }
}

/// Does `root` hold a noomesh install, or does this process carry the
/// install's secrets in its environment?
fn install_present(root: &Path) -> bool {
    root.join("docker-compose.cluster.yml").exists()
        || root.join(".env").exists()
        || root.join("secrets/env.sops").exists()
        || !env_var("NOO_JWT_SECRET").is_empty()
}

/// The first line of the output: what was scanned and how it was chosen.
pub(crate) fn scanned_line(root: &Path, source: crate::envfile::RootSource, mode: ScanMode) -> String {
    match mode {
        ScanMode::Node => format!(
            "scanning this host as an enrolled node (controller url in {}); no install at {} (root chosen by {})",
            crate::envfile::ENROLLED_CONTROLLER_URL,
            root.display(),
            source.describe()
        ),
        _ => format!("scanning {} (chosen by {})", root.display(), source.describe()),
    }
}

fn scanned_json(root: &Path, source: crate::envfile::RootSource, mode: ScanMode) -> serde_json::Value {
    serde_json::json!({
        "root": root.display().to_string(),
        "chosen_by": source.label(),
        "mode": match mode { ScanMode::Install => "install", ScanMode::Node => "node", ScanMode::Nothing => "nothing" },
    })
}

/// One "could not see this" line.
fn not_checked_line(what: &str) -> String {
    format!("NOT CHECKED: {what}")
}

/// A flag env var that is on: the process env, else the install's `.env`.
fn env_or_dotenv(root: &Path, key: &str) -> Option<String> {
    let v = env_var(key);
    if !v.is_empty() {
        return Some(v);
    }
    let text = std::fs::read_to_string(root.join(".env")).ok()?;
    crate::envfile::dotenv_last(&text, key)
}

/// Read `posture list`'s JSON for the two rows the scan judges.
/// `(exec running, exec desired)`.
pub(crate) fn posture_view(body: &serde_json::Value) -> (Option<String>, Option<String>) {
    let empty = Vec::new();
    let gates = body["posture"].as_array().unwrap_or(&empty);
    let row = |k: &str| gates.iter().find(|g| g["key"] == k);
    let exec = row("NOO_EXEC_APPROVAL_MODE");
    (
        exec.and_then(|g| g["running"].as_str()).map(String::from),
        exec.and_then(|g| g["db_value"].as_str()).map(String::from),
    )
}

/// The controller / standalone install scan: gather every input, judge it,
/// and report what could not be seen. `(findings, not checked, checked,
/// store problem)`.
fn install_findings(
    g: &Globals,
    root: &Path,
) -> (Vec<Finding>, Vec<String>, Vec<String>, Option<crate::commands::secrets::StoreLoadError>) {
    let mut not_checked: Vec<String> = Vec::new();
    let mut checked: Vec<String> = Vec::new();
    let env_path = root.join(".env");
    let (env_mode, env_on_ntfs) = match std::fs::metadata(&env_path) {
        Ok(md) => {
            use std::os::unix::fs::MetadataExt as _;
            let resolved = std::fs::canonicalize(&env_path).unwrap_or(env_path.clone());
            let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
            (
                Some(md.mode()),
                is_ntfs_fs(&mounts, &resolved.to_string_lossy()),
            )
        }
        Err(_) => (None, false),
    };

    let gateway_url = crate::envfile::gateway_url(&g.gateway_override);
    let key_issues = crate::pki::ClusterCa::new(pki_dir()).audit_key_modes();
    // Postgres role identity: judged only where there is a CA and a compose
    // file to run Postgres from; an unreadable pg_hba.conf is NOT CHECKED,
    // never "fine".
    let pg_identity_gaps = {
        let ca = crate::pki::ClusterCa::new(pki_dir());
        if ca.ca_exists() && root.join("docker-compose.cluster.yml").exists() {
            let hba = std::fs::read_to_string(root.join("docker/postgres/pg_hba.conf")).ok();
            if hba.is_none() {
                not_checked.push(format!(
                    "Postgres role identity: {} could not be read, so whether pg_hba.conf holds each role to its own certificate is unknown (the role leaves themselves were checked)",
                    root.join("docker/postgres/pg_hba.conf").display()
                ));
            }
            checked.push("Postgres role identity (role leaves; pg_hba.conf clientcert=verify-full)".into());
            crate::pki::pg_identity_gaps(&ca, hba.as_deref())
        } else {
            Vec::new()
        }
    };
    let store_problem = match crate::envfile::secret_store_state() {
        crate::envfile::StoreState::Unreadable(e) => Some(e),
        _ => None,
    };

    // Gateway-side posture, read the way `cluster verify` reads it. Needs an
    // operator login; without one the rows below are NOT CHECKED, not fine.
    // An untrusted transport is its own CRITICAL row below; asking that
    // gateway anything would make the HTTP layer refuse the whole command
    // (exit 3) before the scan could report the finding.
    let transport_refused = crate::http::resolve_trust(&gateway_url).err();
    let posture_body = if transport_refused.is_some() { None } else { get_posture(g) };
    let (exec_running, exec_desired) = match &posture_body {
        Some(b) => {
            checked.push("gateway posture (exec approval mode)".into());
            posture_view(b)
        }
        None if transport_refused.is_some() => {
            not_checked.push(
                "gateway posture (exec approval mode): not asked, the gateway's transport \
                 is refused (see Gateway Transport)"
                    .into(),
            );
            (None, None)
        }
        None => {
            not_checked.push(
                "gateway posture (exec approval mode): the gateway did not answer or no \
                 operator login is stored — noo auth login, then re-run"
                    .into(),
            );
            (None, None)
        }
    };

    // The node-agent container, as docker reports it.
    let privileged = if root.join("docker-compose.cluster.yml").exists() {
        match super::security::node_agent_privileged_actual() {
            Ok(p) => {
                checked.push("node-agent container privilege (docker inspect)".into());
                Some(p)
            }
            Err(why) => {
                not_checked.push(format!("node-agent container privilege: {why}"));
                None
            }
        }
    } else {
        None
    };

    let hatches: Vec<String> = ENV_HATCHES
        .iter()
        .filter(|(n, _, _)| env_or_dotenv(root, n).is_some_and(|v| flag_is_on(&v)))
        .map(|(n, _, _)| n.to_string())
        .collect();
    let ca_usable = pki_dir().join("ca.crt").exists();
    let mtls_raw = env_or_dotenv(root, "NOO_MTLS_GATEWAY");

    let inputs = ScanInputs {
        jwt_secret: env_var("NOO_JWT_SECRET"),
        cluster_secret: crate::credentials::cluster_secret_from_env(),
        redis_password: env_var("REDIS_PASSWORD"),
        node_agent_token: env_var("NOO_NODE_AGENT_TOKEN"),
        env_mode,
        env_on_ntfs,
        tls_cert: env_var("NOO_TLS_CERT"),
        pki_ca_exists: ca_usable,
        gateway_url: gateway_url.clone(),
        gateway_trust: crate::http::resolve_trust(&gateway_url),
        grafana_password: env_var("GRAFANA_PASSWORD"),
        lingering_passphrase_files: crate::commands::secrets_reveal::lingering_plaintext(|rel| {
            root.join(rel).exists()
        })
        .into_iter()
        .map(String::from)
        .collect(),
        pki_exposed_keys: key_issues
            .iter()
            .filter(|k| k.kind == crate::pki::KeyIssueKind::Exposed || (k.kind == crate::pki::KeyIssueKind::RetiredLeaf && k.mode & 0o077 != 0))
            .map(|k| format!("{} {:04o} ({})", k.rel, k.mode, k.reader.describe()))
            .collect(),
        pki_unknown_reader_keys: key_issues
            .iter()
            .filter(|k| k.kind == crate::pki::KeyIssueKind::UnknownReader)
            .map(|k| k.rel.clone())
            .collect(),
        pg_identity_gaps,
        store_unreadable: store_problem.as_ref().map(|e| e.to_string()),
        docker_inline_auth_registries: docker_config_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| docker_inline_auth_registries(&t))
            .unwrap_or_default(),
        retired_nats_names: RETIRED_NATS_NAMES
            .iter()
            .filter(|k| !env_var(k).trim().is_empty())
            .map(|k| k.to_string())
            .collect(),
        runtime_residue: runtime_residue_files(root),
        // The shared-NATS names have their own finding ("Retired NATS
        // Credential", which also names the stale node-side lines); keep
        // them out of the generic one so a key is reported once.
        retired_store_keys: crate::commands::secrets::RETIRED_STORE_KEYS
            .iter()
            .filter(|(k, _)| !RETIRED_NATS_NAMES.contains(k))
            .filter(|(k, _)| !env_var(k).trim().is_empty())
            .map(|(k, _)| (*k).to_string())
            .collect(),
        env_plaintext_secrets: crate::commands::plaintext_env::AtRest::read(root).plaintext_problem(),
        open_ports: open_ports_seen(),
        posture: PostureInputs {
            controller_secret: Some(env_var("NOO_CONTROLLER_SECRET")),
            admin_password: Some(env_var("NOO_ADMIN_PASSWORD")).filter(|p| !p.is_empty()),
            audit_key_missing: env_var("NOO_AUDIT_HMAC_KEY").trim().is_empty(),
            mtls_off: mtls_off_reason(mtls_raw.as_deref(), ca_usable),
            csp_raw: env_or_dotenv(root, "NOO_CSP"),
            env_hatches: hatches,
            exec_approval_running: exec_running,
            exec_approval_desired: exec_desired,
            sandbox_isolation: env_or_dotenv(root, "NOO_SANDBOX_ISOLATION"),
            node_agent_privileged: privileged,
        },
    };
    (scan_findings(&inputs), not_checked, checked, store_problem)
}

/// The gateway's posture list, or `None` when it could not be read.
fn get_posture(g: &Globals) -> Option<serde_json::Value> {
    crate::http::get_json_opt(g, "/api/security/posture", true, 5)
}

/// The verdict. Kept apart from the printing so it can be tested without a
/// terminal, and so the `--json` path and the human path cannot disagree
/// about what "ok" means.
pub(crate) fn scan_exit(issues: &[Finding], strict: bool) -> i32 {
    if strict {
        return i32::from(!issues.is_empty());
    }
    i32::from(issues.iter().any(|(sev, _, _)| *sev == "CRITICAL"))
}

// ─────────────────────────────────────────────────────────────────────────
// noo security pki rotate-all
// ─────────────────────────────────────────────────────────────────────────

/// Which containers consume which certificates — port of
/// `noomesh/pki/consumers.py::cert_consumers`. `name` is the pki-relative
/// path (e.g. `services/nats/service.crt`); worker node certs are shipped by
/// ansible and reloaded on the worker, so only the controller-local
/// node-agent is returned (and only when the node cert belongs to
/// `local_hostname`).
pub(crate) fn cert_consumers(name: &str, role: &str, local_hostname: &str) -> Vec<String> {
    let parent_name = |n: &str| -> String {
        Path::new(n)
            .parent()
            .and_then(|p| p.file_name())
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    // A Postgres role leaf (`gateway/pg/<role>.crt`, `services/<owner>/pg/
    // <role>.crt`) is presented by the owner's container, which is not named
    // for the leaf's directory (`pg`): restart the owner, or it keeps dialling
    // Postgres with the certificate that was just replaced.
    if let Some(l) = crate::pki::pg_leaf_at(name) {
        return l.consumers.iter().map(|c| (*c).to_string()).collect();
    }
    match role {
        "gateway" => vec!["noo-gateway".into()],
        "service" => {
            let svc = parent_name(name);
            let mut v = vec![format!("noo-{svc}"), format!("noo-stunnel-{svc}")];
            // vllm-secondary's door mounts the SAME `services/vllm` leaf
            // (its compose service has no leaf of its own).
            if svc == "vllm" {
                v.push("noo-stunnel-vllm-secondary".to_string());
                v.push("noo-vllm-secondary".to_string());
            }
            v
        }
        "node" if !local_hostname.is_empty() && parent_name(name) == local_hostname => {
            vec!["noo-node-agent".into()]
        }
        _ => vec![],
    }
}

/// Running replicas of a service that share its leaf but carry no
/// `container_name` (compose names them `<project>-<service>-<n>`), so
/// [`cert_consumers`]' fixed names never match them. Today: the
/// `sandbox-extra` executors, which mount `services/sandbox` and would
/// otherwise keep serving the old leaf after a rotation.
pub(crate) fn replica_consumers(name: &str, running: &[String]) -> Vec<String> {
    let svc = Path::new(name)
        .parent()
        .and_then(|p| p.file_name())
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    // worker-extra shares the worker's compose anchor, so it presents the
    // worker's role leaf too (and has no container_name either).
    let svc = if crate::pki::pg_leaf_at(name).is_some_and(|l| l.owner == "worker") { "worker-pg".to_string() } else { svc };
    let replica = match svc.as_str() {
        "worker-pg" => "-worker-extra-",
        "sandbox" if name.starts_with("services/") => "-sandbox-extra-",
        _ => return Vec::new(),
    };
    running
        .iter()
        .filter(|c| {
            c.split_once(replica)
                .is_some_and(|(_, n)| !n.is_empty() && n.chars().all(|ch| ch.is_ascii_digit()))
        })
        .cloned()
        .collect()
}

/// The containers a set of rotated certificates needs restarted, in restart
/// order: running consumers (`cert_consumers`, remapped to this instance by
/// `remap`) plus running replicas (`replica_consumers`), each once, the
/// gateway last. `rotated` is `(pki-relative name, role)`. Both `rotate-all`
/// paths use it: the reload path restarts exactly this list, and `--no-reload`
/// prints the follow-up for exactly this list.
///
/// `running` is `None` when Docker could not be asked: the list is then every
/// consumer of a rotated certificate, running or not (replicas cannot be
/// known), so a follow-up built from it can only over-name, never omit.
pub(crate) fn restart_list(
    rotated: &[(&str, &str)],
    local_hostname: &str,
    running: Option<&[String]>,
    remap: impl Fn(&str) -> String,
) -> Vec<String> {
    let mut to_restart: Vec<String> = Vec::new();
    for (name, role) in rotated {
        for c in cert_consumers(name, role, local_hostname) {
            // cert_consumers speaks default-instance names; remap ONCE
            // here so the running-set match, the restarts and the health
            // probe all see this instance's real container names.
            let c = remap(&c);
            if running.is_none_or(|r| r.contains(&c)) && !to_restart.contains(&c) {
                to_restart.push(c);
            }
        }
        for c in replica_consumers(name, running.unwrap_or_default()) {
            if !to_restart.contains(&c) {
                to_restart.push(c);
            }
        }
    }
    // Suffix compare: instance prefixes vary (noo-gateway / noo-galaxy-gateway).
    to_restart.sort_by_key(|c| c.ends_with("-gateway")); // stable: gateway last
    to_restart
}

/// Run `restart` on each container of `list`, in order: the reload and the
/// revert loops both go through here, so what restarts is exactly the list.
fn restart_each(list: &[String], mut restart: impl FnMut(&str)) {
    for c in list {
        restart(c);
    }
}

fn docker_restart(container: &str) {
    let _ = Command::new("docker").args(["restart", container]).output();
}

// ─────────────────────────────────────────────────────────────────────────
// Door sidecars: reloaded in place, backend untouched
// ─────────────────────────────────────────────────────────────────────────

/// The model-backend doors: `stunnel-<door>` sidecars whose backend container
/// (`<door>`) shares the sidecar's network namespace (`network_mode:
/// service:stunnel-<door>`, `depends_on ... restart: true`). Only the sidecar
/// mounts the certificate, and stunnel re-reads cert, key and CA on SIGHUP,
/// so a rotation reloads the sidecar in place and leaves the backend (a model
/// server that can take minutes to load) running. A test pins this list to
/// `docker-compose.cluster.yml`: a new `stunnel-*` service there that is not
/// named here fails it.
pub(crate) const DOOR_SIDECARS: [&str; 6] = ["llamacpp", "ollama", "ollama-embed", "ollama-embed-cpu", "vllm", "vllm-secondary"];

/// The bound on one `docker kill` / `docker logs` call of a reload.
const DOCKER_RELOAD_SECS: u64 = 15;
/// How long to wait for stunnel to log the outcome of a reload.
const RELOAD_WAIT: Duration = Duration::from_secs(10);
/// stunnel 5.x lines that end a reload. Observed on stunnel 5.75: the
/// success line "Configuration successful" and that a broken pair logs
/// "Failed to reload" while the old configuration (and certificate) keeps
/// serving. "configuration failed" is the assumed primary failure marker (it
/// also catches "Reloading configuration failed"); not yet seen verbatim.
const RELOAD_OK_MARKER: &str = "configuration successful";
const RELOAD_FAILED_MARKERS: [&str; 2] = ["configuration failed", "failed to reload"];

/// The door a container is the sidecar of (`noo-stunnel-ollama` is `ollama`),
/// when it is one of [`DOOR_SIDECARS`].
fn door_of(container: &str, prefix: &str) -> Option<&'static str> {
    let svc = stack_service_of(container, prefix)?;
    let door = svc.strip_prefix("stunnel-")?;
    DOOR_SIDECARS.iter().copied().find(|d| *d == door)
}

/// One door sidecar to reload and the backend that shares its namespace
/// (present only when the backend is among the consumers).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DoorReload {
    sidecar: String,
    backend: Option<String>,
}

/// Each consumer of a rotated certificate, classified: RELOAD (a door
/// sidecar, its backend left out) or RESTART (everything else, in the order
/// [`restart_list`] gave, the gateway last).
#[derive(Debug, Default, PartialEq, Eq)]
struct RotationPlan {
    reload: Vec<DoorReload>,
    restart: Vec<String>,
}

fn rotation_plan(consumers: &[String], prefix: &str) -> RotationPlan {
    let mut reload: Vec<DoorReload> = Vec::new();
    let mut held: Vec<String> = Vec::new();
    for c in consumers {
        let Some(door) = door_of(c, prefix) else { continue };
        let backend = format!("{prefix}-{door}");
        let backend = consumers.contains(&backend).then_some(backend);
        held.push(c.clone());
        held.extend(backend.iter().cloned());
        reload.push(DoorReload { sidecar: c.clone(), backend });
    }
    let restart = consumers.iter().filter(|c| !held.contains(c)).cloned().collect();
    RotationPlan { reload, restart }
}

/// What a reload came to. Only `Reloaded` is evidence the sidecar serves the
/// new certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReloadOutcome {
    Reloaded,
    /// stunnel said the reload failed (or the signal could not be sent): it
    /// keeps serving the old certificate.
    Failed,
    /// No outcome line within the wait: nothing shows the certificate changed.
    Unknown,
}

/// The outcome in the sidecar's log text since the signal. Any failure line
/// wins over a success line; no evidence is `Unknown`, never success.
fn parse_reload_log(log: &str) -> ReloadOutcome {
    let low = log.to_ascii_lowercase();
    if RELOAD_FAILED_MARKERS.iter().any(|m| low.contains(m)) {
        ReloadOutcome::Failed
    } else if low.contains(RELOAD_OK_MARKER) {
        ReloadOutcome::Reloaded
    } else {
        ReloadOutcome::Unknown
    }
}

/// The containers to restart for one door after its reload: nothing when it
/// reloaded; otherwise the SIDECAR first, then the backend: the backend
/// shares the sidecar's network namespace, so restarting the sidecar after
/// it would leave the backend without networking.
fn door_fallback(door: &DoorReload, outcome: ReloadOutcome) -> Vec<String> {
    if outcome == ReloadOutcome::Reloaded {
        return Vec::new();
    }
    std::iter::once(door.sidecar.clone()).chain(door.backend.iter().cloned()).collect()
}

/// `list` with every door pair (sidecar and backend both present) ordered
/// sidecar first, backend right after it. The backend shares the sidecar's
/// network namespace, so a backend restarted BEFORE its sidecar is left with
/// a dead namespace. Other entries keep their order (the gateway stays last).
fn sidecar_first(list: &[String], prefix: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in list {
        if out.contains(c) {
            continue;
        }
        let pair = DOOR_SIDECARS.iter().find_map(|d| {
            let (sidecar, backend) = (format!("{prefix}-stunnel-{d}"), format!("{prefix}-{d}"));
            (*c == sidecar || *c == backend).then_some((sidecar, backend))
        });
        match pair {
            Some((sidecar, backend)) if list.contains(&sidecar) => {
                out.push(sidecar);
                if list.contains(&backend) {
                    out.push(backend);
                }
            }
            _ => out.push(c.clone()),
        }
    }
    out
}

/// What [`apply_consumers`] did.
#[derive(Debug, Default, PartialEq, Eq)]
struct Applied {
    /// Door sidecars reloaded in place and verified.
    reloaded: Vec<String>,
    /// Every container restarted, fallbacks included.
    restarted: Vec<String>,
    /// Door sidecars whose reload was not verified, with why.
    fell_back: Vec<(String, ReloadOutcome)>,
}

/// Reload each door, restart its backend and sidecar when the reload is not
/// verified, then restart the rest of the plan (the gateway last). Doors go
/// first so the gateway is always the last thing touched.
fn apply_consumers(plan: &RotationPlan, mut reload: impl FnMut(&str) -> ReloadOutcome, mut restart: impl FnMut(&str)) -> Applied {
    let mut done = Applied::default();
    for door in &plan.reload {
        let outcome = reload(&door.sidecar);
        let fallback = door_fallback(door, outcome);
        if fallback.is_empty() {
            done.reloaded.push(door.sidecar.clone());
        } else {
            restart_each(&fallback, &mut restart);
            done.restarted.extend(fallback);
            done.fell_back.push((door.sidecar.clone(), outcome));
        }
    }
    restart_each(&plan.restart, &mut restart);
    done.restarted.extend(plan.restart.iter().cloned());
    done
}

/// The line the reload path prints for one door's outcome.
fn reload_outcome_line(sidecar: &str, outcome: ReloadOutcome) -> String {
    match outcome {
        ReloadOutcome::Reloaded => format!("{sidecar} reloaded in place (stunnel logged a successful reload); its backend was not restarted"),
        ReloadOutcome::Failed => format!("{sidecar} did NOT reload (stunnel kept the old certificate): restarted it, then its backend, instead"),
        ReloadOutcome::Unknown => format!("{sidecar} showed no reload outcome within {} s, so the new certificate is unconfirmed: restarted it, then its backend, instead", RELOAD_WAIT.as_secs()),
    }
}

/// SIGHUP one door sidecar, then read its log since the signal for stunnel's
/// outcome. Both docker calls are bounded.
fn reload_door_sidecar(container: &str) -> ReloadOutcome {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| format!("{}.{:09}", d.as_secs(), d.subsec_nanos()))
        .unwrap_or_else(|_| "0".to_string());
    let limit = Duration::from_secs(DOCKER_RELOAD_SECS);
    match crate::bounded::docker(&["kill", "-s", "HUP", container], limit) {
        crate::bounded::Bounded::Answered(o) if o.status.success() => {}
        _ => return ReloadOutcome::Failed,
    }
    let start = std::time::Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        if let crate::bounded::Bounded::Answered(o) = crate::bounded::docker(&["logs", "--since", &since, container], limit) {
            // stunnel logs to stderr; `docker logs` replays both streams.
            let text = format!("{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            let outcome = parse_reload_log(&text);
            if outcome != ReloadOutcome::Unknown {
                return outcome;
            }
        }
        if start.elapsed() >= RELOAD_WAIT {
            return ReloadOutcome::Unknown;
        }
    }
}

/// [`apply_consumers`] against Docker, printing each door's outcome.
fn apply_to_stack(plan: &RotationPlan, json: bool) -> Applied {
    let done = apply_consumers(
        plan,
        |c| {
            let outcome = reload_door_sidecar(c);
            if !json && outcome == ReloadOutcome::Reloaded {
                ui::done(&reload_outcome_line(c, outcome));
            }
            outcome
        },
        docker_restart,
    );
    if !json {
        for (c, outcome) in &done.fell_back {
            ui::warned(&reload_outcome_line(c, *outcome));
        }
    }
    done
}

const NO_RESTART_NEEDED: &str = "on this machine no running service uses a rotated certificate: no restart is needed";
const NO_CONSUMERS: &str = "on this machine no service consumes a rotated certificate";
const RELOAD_ONLY_NOTE: &str = "on this machine nothing needs restarting: the door sidecars above take the new certificate on a reload, and their backend containers keep running";
const RELOAD_CHECK_NOTE: &str = "a door sidecar's backend does not need restarting; after the reload its log shows `Configuration successful` when the new certificate is served, and `Failed to reload` when stunnel kept the old one (then restart the sidecar and its backend)";
const NOTHING_ELSE_TO_RESTART: &str = "on this machine nothing else needs restarting";
/// The bound on `docker ps`, and the number the refusals name.
const DOCKER_PS_SECS: u64 = 15;
const DOCKER_DID_NOT_ANSWER: &str = "`docker ps` did not answer within 15 s, so which containers are running is unknown: these are EVERY consumer of a rotated certificate, running or not, plus any replica containers of the services above (running sandbox/worker replicas cannot be named without Docker)";
const AGENT_COPY_NOTE: &str = "the agent's copy of its certificate under /etc/noo/pki is synced only by the reload path; --no-reload did not sync it";
const OTHER_NODES_NOTE: &str = "certificates rotated for other machines are not restarted from here: they were delivered over the pull rail above (--no-deliver skips that, and says so above)";

/// The compose service a container is, when `noo stack restart <service>`
/// can name it: containers are `<prefix>-<service>` (`noo-gateway` is
/// `gateway`, `noo-stunnel-nats` is `stunnel-nats`). A replica
/// (`<project>-sandbox-extra-1`) has no container_name and no service of its
/// own to name, so it has none.
fn stack_service_of(container: &str, prefix: &str) -> Option<String> {
    if container.contains("-extra-") {
        return None;
    }
    container
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
        .filter(|svc| !svc.is_empty())
        .map(str::to_string)
}

/// What `rotate-all --no-reload` tells the operator, as data.
struct NoReloadInputs<'a> {
    /// From [`rotation_plan`]: what is restarted, gateway last.
    restart: &'a [String],
    /// From [`rotation_plan`]: door sidecars reloaded in place.
    reload: &'a [String],
    /// Whether Docker answered when the list was made.
    docker_answered: bool,
    /// The instance's container prefix (`noo`, or `noo-<name>`).
    prefix: &'a str,
    /// The named instance (`--instance`), empty for the default one.
    instance: &'a str,
    /// This machine's node certificate rotated and `noo-node-agent` is a
    /// host unit: the reload path restarts it with systemctl.
    local_agent_unit: bool,
    /// The reload path runs systemctl directly as root, `sudo -n` otherwise.
    am_root: bool,
    /// A node certificate for another machine was rotated.
    other_nodes_rotated: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct NoReloadReport {
    warning: Option<String>,
    /// Per door sidecar, `docker kill -s HUP <c>` then the log check: its
    /// backend is not restarted.
    reload_commands: Vec<String>,
    /// Commands to run on this machine, in order, gateway last.
    commands: Vec<String>,
    /// Muted closing lines.
    notes: Vec<String>,
}

fn no_reload_report(p: &NoReloadInputs) -> NoReloadReport {
    let noo = if p.instance.is_empty() { "noo".to_string() } else { format!("noo --instance {}", shquote(p.instance)) };
    let mut services: Vec<String> = Vec::new();
    let mut docker: Vec<String> = Vec::new();
    let mut gateway: Option<String> = None;
    for c in p.restart {
        match stack_service_of(c, p.prefix) {
            Some(svc) if c.ends_with("-gateway") => gateway = Some(svc),
            Some(svc) => services.push(svc),
            None => docker.push(format!("docker restart {}", shquote(c))),
        }
    }
    let mut commands: Vec<String> = Vec::new();
    if p.local_agent_unit {
        // What the reload path runs: systemctl as root, `sudo -n systemctl` otherwise.
        commands.push(if p.am_root { "systemctl restart noo-node-agent".into() } else { "sudo systemctl restart noo-node-agent".into() });
    }
    if !services.is_empty() {
        commands.push(format!("{noo} stack restart {}", services.join(" ")));
    }
    commands.extend(docker);
    if let Some(g) = gateway {
        commands.push(format!("{noo} stack restart {g}"));
    }
    let mut reload_commands: Vec<String> = Vec::new();
    for c in p.reload {
        reload_commands.push(format!("docker kill -s HUP {}", shquote(c)));
        reload_commands.push(format!("docker logs --since 1m {}", shquote(c)));
    }
    let mut notes: Vec<String> = Vec::new();
    if !commands.is_empty() {
        notes.push(NOTHING_ELSE_TO_RESTART.to_string());
    } else if !reload_commands.is_empty() {
        notes.push(RELOAD_ONLY_NOTE.to_string());
    } else if p.docker_answered {
        notes.push(NO_RESTART_NEEDED.to_string());
    } else {
        notes.push(NO_CONSUMERS.to_string());
    }
    if p.local_agent_unit {
        notes.push(AGENT_COPY_NOTE.to_string());
    }
    if p.other_nodes_rotated {
        notes.push(OTHER_NODES_NOTE.to_string());
    }
    if !reload_commands.is_empty() {
        notes.push(RELOAD_CHECK_NOTE.to_string());
    }
    NoReloadReport { warning: (!p.docker_answered).then(|| DOCKER_DID_NOT_ANSWER.to_string()), reload_commands, commands, notes }
}

/// `--no-reload` JSON: `would_restart` names, in order, the containers the
/// reload path would have restarted (every consumer when Docker did not
/// answer), and `docker_answered` says which.
fn with_would_restart(mut summary: serde_json::Value, restart: &[String], docker_answered: bool) -> serde_json::Value {
    summary["would_restart"] = serde_json::json!(restart);
    summary["docker_answered"] = serde_json::json!(docker_answered);
    summary
}

/// `--no-reload` JSON: `would_reload` names, in order, the door sidecars the
/// reload path would have reloaded in place (their backends are not restarted).
fn with_would_reload(mut summary: serde_json::Value, reload: &[String]) -> serde_json::Value {
    summary["would_reload"] = serde_json::json!(reload);
    summary
}

/// Reload-path JSON: `restarted` is every container restarted (door
/// fallbacks included), `reloaded_in_place` the door sidecars reloaded and
/// verified, `reload_fallbacks` the doors whose reload was not verified.
fn with_applied(mut summary: serde_json::Value, done: &Applied) -> serde_json::Value {
    summary["restarted"] = serde_json::json!(done.restarted);
    summary["reloaded_in_place"] = serde_json::json!(done.reloaded);
    summary["reload_fallbacks"] = serde_json::json!(done
        .fell_back
        .iter()
        .map(|(c, o)| serde_json::json!({ "container": c, "outcome": format!("{o:?}").to_lowercase() }))
        .collect::<Vec<_>>());
    summary
}

/// Reload-path JSON: `restarted` names the containers that were restarted.
fn with_restarted(mut summary: serde_json::Value, restart: &[String]) -> serde_json::Value {
    summary["restarted"] = serde_json::json!(restart);
    summary
}

fn local_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
}

/// The running container names, or `None` when Docker could not be asked
/// (not runnable, a failed `docker ps`, or no answer in time): an empty list
/// and "could not ask" must never read the same.
fn docker_running_names() -> Option<Vec<String>> {
    match crate::bounded::docker(&["ps", "--format", "{{.Names}}"], Duration::from_secs(DOCKER_PS_SECS)) {
        crate::bounded::Bounded::Answered(o) if o.status.success() => {
            Some(String::from_utf8_lossy(&o.stdout).split_whitespace().map(str::to_string).collect())
        }
        _ => None,
    }
}

fn running_containers() -> Vec<String> {
    docker_running_names().unwrap_or_default()
}

/// What the gateway's `/health` probe found.
#[derive(Debug, PartialEq, Eq, Clone)]
enum GwHealth {
    /// No gateway among the restarted containers: nothing to probe.
    NotApplicable,
    /// Answered 200 over a verified TLS connection.
    Ok,
    /// Answered a status other than 200 over a verified TLS connection.
    Answered(u16),
    /// Nothing answered (refused, reset, unreachable, timed out): the error.
    NothingAnswered(String),
    /// Something answered, but this CLI could not verify it (name mismatch,
    /// unknown issuer, protocol error): the error. A client-side failure:
    /// it says nothing about the gateway.
    BadAnswer(String),
    /// No trust anchor to verify with: the probe could not even be made.
    NoTrust(String),
    /// No address to probe could be determined (see [`health_probe_url`]).
    NoAddress(String),
}

/// What docker reports about one restarted container.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum DockerState {
    /// `docker inspect` said the container is not running (an explicit `false`).
    NotRunning,
    /// `docker inspect` failed or said nothing parseable (docker missing,
    /// daemon hiccup, unknown name): neither healthy nor bad. Alone, it ends
    /// Blind; it is never a reason to revert.
    Unknown,
    /// Running, healthcheck says `unhealthy`.
    Unhealthy,
    /// Running, healthcheck has not passed yet.
    Starting,
    /// Running, healthcheck says `healthy`.
    Healthy,
    /// Running, the image has no healthcheck.
    NoCheck,
}

/// Parse `docker inspect -f '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}'`.
/// The health word is compared whole: `unhealthy` contains `healthy`.
/// Only an explicit `false` first word is [`DockerState::NotRunning`]; empty
/// or unparseable output is [`DockerState::Unknown`].
fn parse_docker_state(out: &str) -> DockerState {
    let mut w = out.split_whitespace();
    match w.next() {
        Some("true") => {}
        Some("false") => return DockerState::NotRunning,
        _ => return DockerState::Unknown,
    }
    match w.next() {
        Some("healthy") => DockerState::Healthy,
        Some("unhealthy") => DockerState::Unhealthy,
        Some("starting") => DockerState::Starting,
        None => DockerState::NoCheck,
        // A health state this CLI does not know is not evidence of health.
        Some(_) => DockerState::Starting,
    }
}

/// The state a `docker inspect` run says: `None` when it could not be
/// spawned, else (exit succeeded, stdout). A failed inspect says nothing
/// about the container, so it is Unknown, never "not running".
fn docker_state_of(ran: Option<(bool, &str)>) -> DockerState {
    match ran {
        Some((true, stdout)) => parse_docker_state(stdout),
        _ => DockerState::Unknown,
    }
}

fn docker_state_word(s: DockerState) -> &'static str {
    match s {
        DockerState::NotRunning => "not running",
        DockerState::Unknown => "state unknown (docker inspect gave no answer)",
        DockerState::Unhealthy => "running; health: unhealthy",
        DockerState::Starting => "running; health: starting",
        DockerState::Healthy => "running; health: healthy",
        DockerState::NoCheck => "running; health: none",
    }
}

/// `name: running; health: starting, other: running; health: none`.
fn docker_summary(dockers: &[(String, DockerState)]) -> String {
    dockers
        .iter()
        .map(|(n, s)| format!("{n}: {}", docker_state_word(*s)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// How a health gate ended.
#[derive(Debug, PartialEq, Eq)]
enum GateOutcome {
    Healthy(String),
    /// Docker says a restarted container is not running or unhealthy, or
    /// `/health` answered a failure status over a verified connection.
    Unhealthy(String),
    /// Docker does not condemn the consumers and nothing confirmed them
    /// either: the gate could not tell.
    Blind(String),
}

/// What `rotate-all` does with a gate's verdict.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum GateAction {
    /// Keep the rotation, report it applied.
    Accept,
    /// Restore the backup and restart the consumers.
    Revert,
    /// Keep the rotated certificates, touch nothing more, exit non-zero and
    /// tell the operator how to confirm or go back. A gate that could not
    /// see is no evidence against the new certificates.
    KeepUnconfirmed,
}

/// The decision, pure: only an Unhealthy gate reverts. A blind one never does.
fn gate_action(outcome: &GateOutcome) -> GateAction {
    match outcome {
        GateOutcome::Healthy(_) => GateAction::Accept,
        GateOutcome::Unhealthy(_) => GateAction::Revert,
        GateOutcome::Blind(_) => GateAction::KeepUnconfirmed,
    }
}

/// Where the gateway is bound, as far as the configuration says.
#[derive(Debug, PartialEq, Eq)]
enum BindTarget {
    /// A specific address (the tailnet IP, or a pinned one).
    Address(String),
    /// Loopback or every interface: the loopback address answers.
    Local,
    /// The configuration does not say, or says something that is not an
    /// address; the reason.
    Unknown(String),
}

/// One key out of `.env` exactly as `scripts/lib-bind-addr.sh`
/// (`_bind_env_value`) reads it: the last line starting with the key
/// (spaces allowed around `=`), everything after the first `=`, with spaces,
/// tabs, carriage returns and double quotes deleted. No `export `, no
/// inline comments and no single quotes are understood there, so none are
/// here: a value the launcher cannot read is not an address.
fn launcher_env_value(content: &str, key: &str) -> String {
    let mut found = String::new();
    for line in content.lines() {
        let rest = line.trim_start_matches([' ', '\t']);
        let Some(rest) = rest.strip_prefix(key) else { continue };
        let rest = rest.trim_start_matches([' ', '\t']);
        let Some(value) = rest.strip_prefix('=') else { continue };
        found = value.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r' | '"')).collect();
    }
    found
}

/// An IP literal (v4, or v6 with or without brackets): the launcher binds an
/// address, so a host name or anything else is not one.
fn ip_literal(s: &str) -> bool {
    s.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>().is_ok()
}

/// The address the launcher (`scripts/lib-bind-addr.sh`) binds the gateway
/// to, from `NOO_BIND_ADDR` (explicit, wins), else `NOO_BIND_MODE`, compared
/// the way the launcher's `case` does (exact, lower case): `all` / `0.0.0.0`
/// and `local` / `loopback` / `127.0.0.1` answer on loopback, `tailnet` is
/// this node's tailnet IP, any other value is a literal address, and a value
/// that is not an IP literal (a host name, a mode in the wrong case) is unknown. Pure: the settings and the tailnet
/// IP come in as arguments.
fn bind_target(addr: &str, mode: &str, tailnet_ip: Option<&str>) -> BindTarget {
    let loopback_or_wildcard = |a: &str| {
        let bare = a.trim_matches(|c| c == '[' || c == ']');
        bare == "0.0.0.0" || bare == "::" || bare == "::1" || bare.starts_with("127.")
    };
    let addr = addr.trim();
    if !addr.is_empty() {
        return if loopback_or_wildcard(addr) {
            BindTarget::Local
        } else if ip_literal(addr) {
            BindTarget::Address(addr.to_string())
        } else {
            BindTarget::Unknown(format!("NOO_BIND_ADDR={addr:?} is not an IP address"))
        };
    }
    let mode = mode.trim();
    match mode {
        "" => BindTarget::Unknown("neither NOO_BIND_ADDR nor NOO_BIND_MODE is set".to_string()),
        "all" | "0.0.0.0" | "local" | "loopback" | "127.0.0.1" => BindTarget::Local,
        "tailnet" => match tailnet_ip.map(str::trim).filter(|ip| !ip.is_empty()) {
            Some(ip) => BindTarget::Address(ip.to_string()),
            None => BindTarget::Unknown(
                "NOO_BIND_MODE=tailnet, but tailscale reports no address for this host".to_string(),
            ),
        },
        _ if ip_literal(mode) => BindTarget::Address(mode.to_string()),
        _ => BindTarget::Unknown(format!("NOO_BIND_MODE={mode:?} is neither a mode nor an IP address")),
    }
}

/// The host part of an `http(s)://` URL (no brackets), or "".
fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    if let Some(v6) = auth.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_string();
    }
    auth.split(':').next().unwrap_or("").to_string()
}

/// True when `url`'s host is this machine itself: the literal `localhost`, a
/// loopback IP (v4 or v6), or its tailnet IP. A configured gateway URL can name another host or a
/// tailscale-serve front, whose answer says nothing about this gateway.
fn host_is_this_machine(url: &str, tailnet_ip: Option<&str>) -> bool {
    let h = url_host(url);
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // A DNS name is never this machine, whatever it starts with
    // (`127.0.0.1.example.com`): only an IP literal is compared.
    let Ok(ip) = h.parse::<std::net::IpAddr>() else { return false };
    ip.is_loopback()
        || tailnet_ip
            .and_then(|t| t.trim().parse::<std::net::IpAddr>().ok())
            .is_some_and(|t| t == ip)
}

/// The URL the gateway's `/health` is probed at, and whether an answer from
/// it counts as this gateway's. Pure.
///
/// A gateway bound to a specific address (a controller onboarded on a
/// tailnet binds ONLY its tailnet IP) refuses loopback, so that address is
/// probed. `Local` probes `127.0.0.1`, the address the launcher binds for
/// `local` mode (the gateway certificate carries it as a SAN). When the bind
/// is not known, the CLI's configured gateway URL (`CONTROLLER_URL` /
/// `NOO_GATEWAY_URL`, an enrolled record) is probed instead, and counts only
/// when its host is this machine; with none, there is no address and the
/// caller says so.
fn health_probe_url(
    configured: &str,
    source: &crate::envfile::GatewaySource,
    target: &BindTarget,
    port_offset: u32,
    tailnet_ip: Option<&str>,
) -> Result<(String, bool), String> {
    let port = 8080 + port_offset;
    match target {
        BindTarget::Address(a) => {
            let bare = a.trim_matches(|c| c == '[' || c == ']');
            let host = if bare.contains(':') { format!("[{bare}]") } else { bare.to_string() };
            Ok((format!("https://{host}:{port}/health"), true))
        }
        BindTarget::Local => Ok((format!("https://127.0.0.1:{port}/health"), true)),
        BindTarget::Unknown(why) => {
            if matches!(source, crate::envfile::GatewaySource::Default) {
                Err(format!("{why}, and no gateway URL is configured"))
            } else {
                Ok((
                    format!("{}/health", configured.trim_end_matches('/')),
                    host_is_this_machine(configured, tailnet_ip),
                ))
            }
        }
    }
}

/// [`health_probe_url`] on this host's own settings.
fn gateway_health_url() -> Result<(String, bool), String> {
    let offset = crate::envfile::port_offset();
    let (configured, source) = crate::envfile::gateway_url_source(&None);
    let env_file = std::fs::read_to_string(crate::envfile::repo_root().join(".env")).unwrap_or_default();
    // The launcher's order: the environment, then `.env`.
    let setting = |key: &str| match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => launcher_env_value(&env_file, key),
    };
    let addr = setting("NOO_BIND_ADDR");
    let mode = setting("NOO_BIND_MODE");
    let tailnet_ip = crate::tailnet_serve::tailnet_ip();
    health_probe_url(
        &configured,
        &source,
        &bind_target(&addr, &mode, tailnet_ip.as_deref()),
        offset,
        tailnet_ip.as_deref(),
    )
}

/// The gateway's part of a gate's text: what the probe found and where.
fn gw_note(gw: &GwHealth, url: &str, own: bool) -> String {
    match gw {
        GwHealth::NotApplicable => String::new(),
        GwHealth::Ok if !own => format!(
            "/health at {url} answered 200, but that address is not this machine's own, so it does not count"
        ),
        GwHealth::Ok => format!("/health at {url} answered 200"),
        GwHealth::Answered(st) if !own => format!(
            "/health at {url} answered HTTP {st}, but that address is not this machine's own, so it does not count"
        ),
        GwHealth::Answered(st) => format!("/health at {url} answered HTTP {st}"),
        GwHealth::NothingAnswered(e) | GwHealth::NoTrust(e) => {
            format!("the CLI could not reach /health at {url}: {e}")
        }
        GwHealth::BadAnswer(e) => {
            format!("/health at {url} answered, but this CLI could not verify the answer: {e}")
        }
        GwHealth::NoAddress(why) => format!("/health was not probed: no address to probe ({why})"),
    }
}

/// The gate's decision. Pure, so the whole table is tested. Docker's own
/// health is the authority for reverting; the CLI's HTTP probe can confirm,
/// never condemn on a client-side failure.
///
/// - Healthy, as soon as it holds: no container is not-running or
///   `unhealthy`, and either every container is running with a healthcheck
///   that says `healthy` (or none), or `/health` answered 200 at an address
///   that is this machine's own. (A container still `starting` is not
///   healthy; `healthy` is stricter than "not unhealthy".)
/// - Unhealthy, at the deadline: a container is not running or `unhealthy`,
///   or `/health` answered a non-200 status over verified TLS at an address
///   that is this machine's own.
/// - Blind, at the deadline, for everything else: a container still
///   `starting`; no address; no trust anchor; nothing answering; every
///   client-side TLS failure (name mismatch, unknown issuer, protocol error).
///
/// `None` means keep polling.
fn decide_gate(
    timeout_secs: u64,
    dockers: &[(String, DockerState)],
    gw: &GwHealth,
    own: bool,
    url: &str,
    at_deadline: bool,
) -> Option<GateOutcome> {
    let bad: Vec<String> = dockers
        .iter()
        .filter(|(_, s)| matches!(s, DockerState::NotRunning | DockerState::Unhealthy))
        .map(|(n, s)| format!("{n} ({})", docker_state_word(*s)))
        .collect();
    let verified_failure = match gw {
        GwHealth::Answered(st) if own => Some(*st),
        _ => None,
    };
    let docker_ok = bad.is_empty()
        && dockers.iter().all(|(_, s)| matches!(s, DockerState::Healthy | DockerState::NoCheck));
    let probe_200 = own && matches!(gw, GwHealth::Ok);
    if bad.is_empty() && verified_failure.is_none() && (docker_ok || probe_200) {
        return Some(GateOutcome::Healthy("all consumers healthy".into()));
    }
    if !at_deadline {
        return None;
    }
    let url = &mask_userinfo(url);
    let note = gw_note(gw, url, own);
    let tail = if note.is_empty() { String::new() } else { format!("; {note}") };
    if !bad.is_empty() {
        return Some(GateOutcome::Unhealthy(format!("unhealthy after {timeout_secs}s: {}{tail}", bad.join(", "))));
    }
    if let Some(st) = verified_failure {
        return Some(GateOutcome::Unhealthy(format!(
            "gateway /health at {url} answered HTTP {st} after {timeout_secs}s (docker reports {})",
            docker_summary(dockers)
        )));
    }
    let confirm = if note.is_empty() {
        "no probe confirmed them".to_string()
    } else {
        format!("the CLI could not confirm: {note}")
    };
    Some(GateOutcome::Blind(format!(
        "after {timeout_secs}s docker reports {}; {confirm}",
        docker_summary(dockers)
    )))
}

/// Wait for the restarted containers: poll docker's health and the gateway's
/// `/health` (at the address it listens on, certificate verified) until
/// [`decide_gate`] says it is healthy or the deadline passes.
fn probe_health_gate(containers: &[String], timeout_secs: u64) -> GateOutcome {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let has_gateway = containers.iter().any(|c| c.ends_with("-gateway"));
    let target = if has_gateway { gateway_health_url() } else { Ok((String::new(), false)) };
    let shown_url = target.clone().map(|(u, _)| u).unwrap_or_default();
    let own = target.as_ref().is_ok_and(|(_, o)| *o);
    loop {
        let dockers: Vec<(String, DockerState)> = containers
            .iter()
            .map(|c| {
                let out = Command::new("docker")
                    .args([
                        "inspect",
                        "-f",
                        "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                        c,
                    ])
                    .output();
                let ran = out.ok().map(|o| (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned()));
                (c.clone(), docker_state_of(ran.as_ref().map(|(ok, text)| (*ok, text.as_str()))))
            })
            .collect();
        let gw = match (&target, has_gateway) {
            (_, false) => GwHealth::NotApplicable,
            (Ok((u, _)), true) => https_health_check(u),
            (Err(why), true) => GwHealth::NoAddress(why.clone()),
        };
        if let Some(outcome) = decide_gate(timeout_secs, &dockers, &gw, own, &shown_url, Instant::now() >= deadline) {
            return outcome;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// [`probe_health_gate`] as `(healthy, detail)`, for callers that only warn
/// (the CA rotation reports `rotated_with_warnings` and never reverts).
fn probe_health(containers: &[String], timeout_secs: u64) -> (bool, String) {
    match probe_health_gate(containers, timeout_secs) {
        GateOutcome::Healthy(d) => (true, d),
        GateOutcome::Unhealthy(d) | GateOutcome::Blind(d) => (false, d),
    }
}

/// GET with a 4s timeout, VERIFIED against the resolved trust anchor. The
/// Python original passed `verify=False`; the gateway cert names `localhost`,
/// `127.0.0.1` and the address it was issued for (`pki::issue_gateway_cert`),
/// and this code runs on the controller, which holds the CA, so verification
/// costs nothing and a probe that cannot tell WHO answered proves nothing
/// about the rollout it gates. A failure on this side (no anchor, name
/// mismatch, unknown issuer) is reported as such and never as the gateway
/// failing.
fn https_health_check(url: &str) -> GwHealth {
    let agent = match crate::http::agent_for(url, 4) {
        Ok(a) => a,
        Err(e) => return GwHealth::NoTrust(format!("no trust anchor to verify it with: {e}")),
    };
    // Never follow a redirect: an answer from somewhere else is not this
    // gateway's. A 3xx comes back as a status and is "answered, not 200".
    let call = agent.get(url).config().max_redirects(0).build().call();
    gw_from_probe(match call {
        Ok(resp) => Ok(resp.status().as_u16()),
        Err(e) => {
            let class = match crate::http::classify_send_error(&e) {
                crate::http::SendFailure::SlowAnswer => "timed out after connecting",
                crate::http::SendFailure::Unreachable => "connection failed",
            };
            Err(ProbeError { nothing_answered: crate::http::nothing_answered(&e), text: format!("{class}: {e}") })
        }
    })
}

/// A failed `/health` request, reduced to what the gate needs.
#[derive(Debug, PartialEq, Eq, Clone)]
struct ProbeError {
    /// Nothing answered (refused, reset, unreachable, timed out), as against
    /// something answering that this CLI could not accept (TLS, protocol).
    nothing_answered: bool,
    text: String,
}

/// A request's result as the gate's [`GwHealth`]. Pure: a status of 200 is
/// Ok and any other status (a 3xx included) is Answered; a failure is
/// NothingAnswered or BadAnswer, never Answered, so a client-side failure
/// can not be mistaken for the gateway failing.
fn gw_from_probe(r: Result<u16, ProbeError>) -> GwHealth {
    match r {
        Ok(200) => GwHealth::Ok,
        Ok(st) => GwHealth::Answered(st),
        Err(e) if e.nothing_answered => GwHealth::NothingAnswered(e.text),
        Err(e) => GwHealth::BadAnswer(e.text),
    }
}

/// `https://user:secret@host/x` as `https://***@host/x`: a configured URL
/// may carry credentials and this text is printed.
fn mask_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else { return url.to_string() };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..auth_end].rfind('@') {
        Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// The copy-back the operator can run to go back to the backup: restore the
/// files, re-sync `pki/public/` (`fix-modes` does), restart the consumers.
/// `instance` is the named instance in use, "" for the default.
fn copy_back_command(backup: &str, pki: &str, consumers: &[String], instance: &str) -> String {
    let noo = if instance.is_empty() {
        "noo".to_string()
    } else {
        format!("noo --instance {}", shquote(instance))
    };
    format!(
        "cp -a {}/. {}/ && {noo} security pki fix-modes && docker restart {}",
        shquote(backup),
        shquote(pki),
        consumers.iter().map(|c| shquote(c)).collect::<Vec<_>>().join(" ")
    )
}

/// Copy every file under `src_root` to the same relative path under
/// `dst_root` (used for both taking the backup and reverting from it).
fn copy_tree(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(src_root, &mut files);
    for src in files {
        let rel = src.strip_prefix(src_root).map_err(|e| e.to_string())?;
        let dst = dst_root.join(rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        std::fs::copy(&src, &dst)
            .map_err(|e| format!("copy {} → {}: {e}", src.display(), dst.display()))?;
    }
    Ok(())
}

/// `noo security pki rotate-all [--warn-days N] [--new-days N] [--force|-y/--yes]
///  [--reload/--no-reload]` — rotate all leaf certs expiring soon and reload
/// their consumers. Semantics preserved from the Python command exactly:
/// scan → confirm → backup → rotate → restart consumers (gateway LAST) →
/// health-probe → on failure RESTORE the backup and restart again, exit 1.
/// The CA is never rotated. `--force` is Python's skip-confirm flag;
/// `--yes/-y` is the repo-wide agent-first alias for the same thing.
/// The fleet as the GATEWAY knows it: `(node_id, host, ssh_user)`.
///
/// Replaced the ansible-inventory parser at every call site that asked "who is in
/// this fleet and how do I reach them". That parsed `ansible/inventory/hosts`
/// — a file in the tree deleted in 3695e129 — so on every install since it
/// returned an EMPTY list, and each caller then took its not-found branch
/// while believing it had looked. The registry is the only thing that knows
/// what is enrolled.
///
/// `ssh_user` falls back to the invoking user, matching what the inventory's
/// `ansible_user=` used to supply.
pub(crate) fn fleet_nodes_from_registry(g: &Globals) -> Vec<(String, String, String)> {
    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".to_string());
    crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10)
        .and_then(|b| b["nodes"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|n| {
            let id = n["id"].as_str().or_else(|| n["hostname"].as_str())?.to_string();
            let host = n["ip"]
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    n["agent_url"].as_str().and_then(|u| {
                        u.split("//").nth(1).and_then(|h| h.split(':').next()).map(str::to_string)
                    })
                })
                .unwrap_or_else(|| id.clone());
            let user = n["ssh_user"].as_str().unwrap_or(&default_user).to_string();
            Some((id, host, user))
        })
        .collect()
}




/// The signed manifest header (bundle format v2).
///
/// A v1 manifest was signed but ANONYMOUS and UNDATED, so a valid bundle
/// was valid anywhere, forever. A cert bundle carries the node's own
/// `node.key`; captured on its way to node A and applied to node B, it
/// handed B node A's private key and, with it, A's identity -- which is
/// now what decides whether a caller may command a box at all
/// (node-agent-go/internal/auth/principal.go). Undated, the same bundle
/// could also be replayed months later to put a rotated cert or a
/// superseded agent-env back on a node.
///
/// The header rides inside the manifest, so the existing signature covers
/// it with no change to the crypto. Comment lines, so an older applier's
/// `while read sum kind` loop cannot mistake a header for a payload line:
/// it refuses the bundle as an unknown kind, which is the right answer
/// from an applier that could not enforce the binding anyway.
///
/// `noo-apply.sh` §1a and `node_fetch::verify_bundle` are the two
/// enforcers; `scripts/sign-bundle.sh` is the third producer and writes
/// the identical three lines.
fn manifest_header(node: &str) -> String {
    let issued = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("#noo-bundle 2\n#node {node}\n#issued {issued}\n")
}

/// Build a CA-signed cert bundle for one node (§7b): a tar of
/// `manifest` (sha256 per kind) + `manifest.sig` (openssl dgst -sha256
/// signed with ca.key) + `files/<kind>`. noo-apply on the node verifies the
/// signature against the ca.crt it already trusts before touching anything —
/// the SSH key authenticates transport, this signature authenticates
/// content. Returns the bundle path inside `work` on success.
///
/// `with_leaves`: also carry the node's backend door leaves (`svc-<x>.crt`
/// / `.key`) — whatever pairs are on disk under
/// `nodes/<node>/services/`, so a `rotate-all` that re-issued one delivers
/// it. False only for a Mac whose applier predates the kinds
/// (`node_leaves::applier_knows_leaf_kinds`): an unknown kind refuses the
/// whole bundle there, certs included.
fn build_signed_cert_bundle(
    ca: &crate::pki::ClusterCa,
    node: &str,
    work: &Path,
    with_leaves: bool,
) -> Result<PathBuf, String> {
    let files_dir = work.join("files");
    std::fs::create_dir_all(&files_dir).map_err(|e| e.to_string())?;
    let node_dir = ca.dir.join("nodes").join(node);
    let mut manifest = manifest_header(node);
    let mut payloads: Vec<(String, Vec<u8>)> = Vec::new();
    for (src, kind) in [
        (ca.dir.join("ca.crt"), "ca.crt"),
        (node_dir.join("node.crt"), "node.crt"),
        (node_dir.join("node.key"), "node.key"),
    ] {
        let bytes = std::fs::read(&src).map_err(|e| format!("{}: {e}", src.display()))?;
        payloads.push((kind.to_string(), bytes));
    }
    if with_leaves {
        let (leaves, _skipped) = crate::commands::node_leaves::leaf_payloads(ca, node)?;
        for (kind, bytes) in leaves {
            payloads.push((kind.to_string(), bytes));
        }
    }
    // The applier rides a cert push too, for the same reason it rides every
    // provision bundle: a node still running an older noo-apply refuses the
    // v2 header as an unknown kind (exit 76), and §1b self-updates the
    // applier BEFORE the kind loop runs, so carrying it here is what makes
    // a cert push survive the format change on an already-enrolled node.
    //
    // i908: the applier is root code, which a node installs only with the
    // release's signed list beside it. Without a verified list in this
    // controller's cache the push goes WITHOUT the applier: certs need no
    // list, and the next provision carries the applier with its own.
    let apply = crate::commands::enroll::asset_apply();
    if !apply.is_empty() {
        let applier: Vec<(&str, Vec<u8>)> = vec![("applier", apply.as_bytes().to_vec())];
        if let Some(proof) = crate::commands::provision::cached_release_proof(&applier) {
            payloads.push(("applier".to_string(), apply.as_bytes().to_vec()));
            payloads.extend(proof.into_iter().map(|(k, b)| (k.to_string(), b)));
        }
    }
    // refresh the node's copy of the fleet signing public key on
    // every cert push, but ONLY once it has adopted one — a node whose
    // applier predates the `signing-pub` kind refuses the whole bundle
    // with exit 76, and `rotate-signing-key` is the verb that upgrades the
    // applier and installs the key together.
    //
    // A node that has NOT adopted gets it too, because the
    // CA-signed lane that used to carry its bundles is retired — a CA
    // signature now authorises only a bundle that carries `signing-pub` (a
    // rollover), so every CA-signed bundle is one. The node adopts on the
    // same apply, and the next bundle is signed by the signing key.
    ca.ensure_signing_key()?;
    let key = ca.bundle_signing_key(node);
    if ca.is_ca_key(&key) {
        return Err(not_adopted(node));
    }
    if ca.signing_adopted(node) {
        let pubkey = std::fs::read(ca.signing_pub_path())
            .map_err(|e| format!("{}: {e}", ca.signing_pub_path().display()))?;
        payloads.push(("signing-pub".to_string(), pubkey));
    }
    for (kind, bytes) in &payloads {
        let kind = kind.as_str();
        let sum = {
            use sha2::{Digest as _, Sha256};
            let mut h = Sha256::new();
            h.update(bytes);
            hex::encode(h.finalize())
        };
        std::fs::write(files_dir.join(kind), bytes).map_err(|e| e.to_string())?;
        manifest.push_str(&format!("{sum}  {kind}\n"));
    }
    let manifest_path = work.join("manifest");
    std::fs::write(&manifest_path, &manifest).map_err(|e| e.to_string())?;
    sign_and_tar(ca, work, &key)
}

/// Sign `work/manifest` with `key` into `manifest.sig` and tar the bundle.
///
/// openssl rather than a rust crate: the signing key is PKCS#8 PEM (rcgen),
/// the node side verifies with the openssl CLI, and using the SAME tool on
/// both ends removes a whole class of encoding mismatches.
///
/// When `key` is the CA key — a rollover, the only bundle the CA may still
/// authorise — the manifest is also COUNTERSIGNED with every signing key this
/// controller retains (`manifest.xsig.<n>`, current first). A
/// node that already holds a signing key accepts a CA-signed rollover only
/// with its own key's countersignature, so a stolen CA key alone can no
/// longer replace the key that authorises code.
fn sign_and_tar(ca: &crate::pki::ClusterCa, work: &Path, key: &Path) -> Result<PathBuf, String> {
    let manifest_path = work.join("manifest");
    let sign = |k: &Path, out: &str| -> bool {
        Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(k)
            .args(["-out"])
            .arg(work.join(out))
            .arg(&manifest_path)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if !sign(key, "manifest.sig") {
        return Err("openssl signing failed (is openssl installed?)".into());
    }
    let mut members: Vec<String> = vec!["manifest".into(), "manifest.sig".into()];
    if ca.is_ca_key(key) {
        for (n, k) in ca.retained_signing_keys().iter().enumerate() {
            let name = format!("manifest.xsig.{n}");
            if !sign(k, &name) {
                return Err(format!("openssl could not countersign with {}", k.display()));
            }
            members.push(name);
        }
    }
    members.push("files".into());
    let bundle = work.join("bundle.tar");
    let tar_ok = Command::new("tar")
        .arg("-cf")
        .arg(&bundle)
        .arg("-C")
        .arg(work)
        .args(&members)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !tar_ok {
        return Err("tar failed".into());
    }
    Ok(bundle)
}

/// Build a CA-signed bundle from arbitrary (kind, bytes) pairs — the general
/// form of build_signed_cert_bundle, for kinds that are not certs (teardown).
pub(crate) fn build_signed_bundle(
    ca: &crate::pki::ClusterCa,
    node: &str,
    files: &[(&str, Vec<u8>)],
    work: &Path,
) -> Result<PathBuf, String> {
    ca.ensure_signing_key()?;
    let key = ca.bundle_signing_key(node);
    if ca.is_ca_key(&key) {
        return Err(not_adopted(node));
    }
    build_signed_bundle_with_key(ca, node, files, work, &key)
}

/// An earlier release (review item 7): the CA key signs a signing-key ROLLOVER
/// carrying `signing-pub` and nothing else, so a bundle for a node that has
/// not adopted the signing key cannot be built. The node adopts first.
pub(crate) fn not_adopted(node: &str) -> String {
    format!(
        "{node} has not adopted the fleet signing key, and the CA may sign nothing but the key \
         itself — run `noo security pki rotate-signing-key {node} --deliver-only` \
         first (`noo cluster provision {node}` does this for you)"
    )
}

/// The same builder with the signing key named explicitly. Only the
/// signing-key ROLLOVER uses this directly, to force `ca.key` — the one
/// anchor a node that has not adopted (or is being moved off a retired
/// signing key) can still verify. Everything else goes through
/// `build_signed_bundle`, which picks the key from the node's adoption
/// state and must not be bypassed.
pub(crate) fn build_signed_bundle_with_key(
    ca: &crate::pki::ClusterCa,
    node: &str,
    files: &[(&str, Vec<u8>)],
    work: &Path,
    signing_key: &Path,
) -> Result<PathBuf, String> {
    let files_dir = work.join("files");
    std::fs::create_dir_all(&files_dir).map_err(|e| e.to_string())?;
    // The CA signs a signing-key ROLLOVER and nothing
    // else — `signing-pub` alone. The applier refuses anything more, so it
    // is refused here first, where the error is readable.
    if ca.is_ca_key(signing_key) && !(files.len() == 1 && files[0].0 == "signing-pub") {
        return Err("a CA-signed bundle may carry signing-pub and nothing else".into());
    }
    let mut manifest = manifest_header(node);
    for (kind, bytes) in files {
        let sum = {
            use sha2::{Digest as _, Sha256};
            let mut h = Sha256::new();
            h.update(bytes);
            hex::encode(h.finalize())
        };
        std::fs::write(files_dir.join(kind), bytes).map_err(|e| e.to_string())?;
        manifest.push_str(&format!("{sum}  {kind}\n"));
    }
    std::fs::write(work.join("manifest"), &manifest).map_err(|e| e.to_string())?;
    sign_and_tar(ca, work, signing_key)
}

// ═══ fu72 Batch C: cert delivery over the rails ═══════════════════════
//
// `pki rotate-all` used to re-issue a REMOTE node's cert on the controller's
// disk, print "rotated", and deliver nothing — the node kept serving its old
// cert while the expiry alert cleared.
// Delivery now rides the same rails everything else does: pull-first
// (encrypted bundle staged at the gateway, the node's fetch timer collects,
// noo-apply installs + restarts the agent), gate/SSH fallback for pre-pull
// nodes — teardown's ordering, not push-nodes' gate-first.

/// How a re-issued node cert reached (or failed to reach) its node.
#[derive(Debug)]
pub(crate) enum CertDelivery {
    /// Pull: collected AND the node's heartbeat now reports the new cert's
    /// NotAfter (positive proof it is PRESENTING the re-issued cert).
    Verified,
    /// Pull: the node RAN noo-apply on this exact bundle and reported
    /// exit 0. Direct proof of installation, from the apply-report path
    ///  rather than an inference about it.
    Applied,
    /// Pull: bundle fetched; the agent build predates BOTH cert_not_after
    /// and apply reporting, so presentation is inferred from the node
    /// staying online. Only reachable for a node that has never reported
    /// an apply — see `deliver_signed_bundle`.
    Collected,
    /// Pull: staged, but the node did not fetch within the wait.
    Staged,
    /// Pull: the node FETCHED the bundle (the gateway stamped `fetched_at`
    /// from the node's signed receipt) but no apply report arrived inside
    /// the verify window. Not `Staged` (that is a claim the node never
    /// collected it, which is false here) and not a success: a fetch is not
    /// a delivery (#83). Whatever judges the effect decides from here.
    FetchedUnconfirmed,
    /// A provision bundle is staged-but-uncollected for this node; the
    /// staging slot is one row per node and clobbering it would eat the
    /// pending provision. Deliver the certs after it is collected.
    SkippedPending,
    Failed(String),
}

/// One narration line per node delivery: glyph from the outcome, the
/// node name, the outcome label muted.
/// Per-node delivery outcome, as a sub-line under the node's `ui::item`
/// (the caller has already named the node above it).
fn delivery_line(_node: &str, outcome: &CertDelivery) {
    let glyph = if outcome.ok() { Glyph::Ok } else { Glyph::Err };
    println!("{}", ui::sub(&ui::status_line(glyph, &outcome.label())));
}

impl CertDelivery {
    pub(crate) fn ok(&self) -> bool {
        matches!(
            self,
            CertDelivery::Verified
                | CertDelivery::Applied
                | CertDelivery::Collected
        )
    }
    pub(crate) fn label(&self) -> String {
        match self {
            CertDelivery::Verified => "delivered (node presents the new cert)".into(),
            CertDelivery::Applied => "delivered (node applied the bundle, exit 0)".into(),
            CertDelivery::Collected => "delivered (collected; agent predates cert reporting)".into(),
            CertDelivery::Staged => format!(
                "STAGED, not confirmed within {} s — the node fetches every ~70 s (an idle node every ~3rd tick); \
                 it may have applied since — re-run to check", FETCH_WAIT.as_secs()),
            CertDelivery::FetchedUnconfirmed =>
                "fetched, apply NOT confirmed — the node collected the bundle but no apply report arrived in 150 s; \
                 check the effect (`noo cluster verify <node>`)".into(),
            CertDelivery::SkippedPending =>
                "SKIPPED — a provision bundle is pending for this node; re-run after it collects".into(),
            CertDelivery::Failed(e) => format!("UNDELIVERED — {e}"),
        }
    }
}

/// The node's entry from /api/cluster/nodes, matched id → node_id → name
/// (the #78 lesson: the KV entry uses "id").
pub(crate) fn cluster_node_entry(g: &Globals, name: &str) -> Option<serde_json::Value> {
    crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10).and_then(|doc| {
        doc.get("nodes")?.as_array()?.iter().find_map(|nd| {
            let id = nd.get("id").and_then(|v| v.as_str())
                .or_else(|| nd.get("node_id").and_then(|v| v.as_str()))
                .or_else(|| nd.get("name").and_then(|v| v.as_str()))?;
            if id.eq_ignore_ascii_case(name) { Some(nd.clone()) } else { None }
        })
    })
}

/// NotAfter (unix secs) of a PEM cert on disk; None on any parse trouble.
fn cert_not_after_unix(path: &Path) -> Option<i64> {
    let data = std::fs::read(path).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&data).ok()?;
    let cert = pem.parse_x509().ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// Deliver an already-built signed bundle to `node`: pull-first, gate
/// fallback. `expected_not_after` (when known) upgrades a pull collection to
/// Verified once the node's heartbeat reports it is presenting a cert with
/// that expiry.
/// Did the node run noo-apply on the CURRENTLY staged bundle and report
/// success? Compares the reported sha against the staged one, so a stale
/// report from a previous bundle can never be read as proof for this one.
fn applied_ok(g: &Globals, node: &str) -> bool {
    let Some(st) = crate::http::get_json_opt(
        g, &format!("/api/cluster/provision-bundle/{node}/status"), true, 10) else {
        return false;
    };
    let staged = st.get("sha256").and_then(|v| v.as_str());
    let applied = st.get("applied_sha").and_then(|v| v.as_str());
    let rc = st.get("apply_rc").and_then(|v| v.as_i64());
    matches!((staged, applied, rc), (Some(s), Some(a), Some(0)) if s == a)
}

/// The node ran noo-apply on the CURRENTLY staged bundle and reported a
/// NON-zero exit: the refusal, in words, or None (not reported yet / ok /
/// a stale report for an earlier bundle). Exit 76 is the applier saying a
/// kind is newer than it is; before this was read, that report sat in the
/// status row while the delivery loop waited out its window and printed
/// "STAGED only", and noo-fetch (which records the refused sha, so it stops
/// retrying) went quiet for good.
fn apply_refusal(st: &serde_json::Value, node: &str) -> Option<String> {
    let staged = st.get("sha256").and_then(|v| v.as_str())?;
    let applied = st.get("applied_sha").and_then(|v| v.as_str())?;
    let rc = st.get("apply_rc").and_then(|v| v.as_i64())?;
    if staged != applied || rc == 0 {
        return None;
    }
    if rc == 76 {
        return Some(format!(
            "the node refused the bundle (noo-apply exit 76) — its applier is too old for this kind; \
             run `noo cluster upgrade-applier {node}`"));
    }
    let msg = st.get("apply_msg").and_then(|v| v.as_str()).unwrap_or("").trim();
    Some(format!("the node's noo-apply failed (exit {rc}){}",
        if msg.is_empty() { String::new() } else { format!(": {msg}") }))
}

/// Has this node EVER reported an apply? Distinguishes an agent that simply
/// has not applied yet from one whose build predates apply reporting — the
/// second is the only case allowed to fall back to a weaker signal.
fn node_reports_applies(g: &Globals, node: &str) -> bool {
    crate::http::get_json_opt(
        g, &format!("/api/cluster/provision-bundle/{node}/status"), true, 10)
        .and_then(|st| st.get("applied_at").map(|v| !v.is_null()))
        .unwrap_or(false)
}

/// How long a delivery waits for the node to FETCH a staged bundle. An idle
/// node's noo-fetch timer (60 s + jitter, ~70 s a tick) fetches every 3rd tick
/// — ~210 s — when no poke lands, so the window is two such cadences.
pub(crate) const FETCH_WAIT: Duration = Duration::from_secs(420);
/// How long a fetched cert bundle gets to prove itself (the node presents the
/// new cert, or reports the apply) before the delivery reads "unconfirmed".
const CERT_PROOF_WAIT_SECS: u64 = 150;
/// A node too old to report applies is judged by being online only after this long.
const LEGACY_ONLINE_AFTER_SECS: u64 = 60;
pub(crate) const POLL_STEP: Duration = crate::commands::provision::STATUS_POLL;

/// Probe every `step` until `probe` yields a value or `total` of waiting is
/// spent. The probe runs first (a result already there is not slept on) and
/// the budget counts the sleeps, so a test with a no-op `sleep` is exact.
pub(crate) fn poll_until<T>(
    total: Duration,
    step: Duration,
    sleep: &mut dyn FnMut(Duration),
    probe: &mut dyn FnMut() -> Option<T>,
) -> Option<T> {
    let mut waited = Duration::ZERO;
    loop {
        if let Some(v) = probe() {
            return Some(v);
        }
        if waited >= total {
            return None;
        }
        sleep(step);
        waited += step;
    }
}

/// Has the node collected the CURRENT staging? `fetched_at` (the node's signed
/// fetch receipt; reset on every stage), or an apply report for exactly the
/// staged sha — which proves a fetch even where the receipt was not stamped.
pub(crate) fn fetch_seen(st: &serde_json::Value) -> bool {
    if st.get("fetched_at").and_then(|v| v.as_str()).is_some() {
        return true;
    }
    match (st.get("sha256").and_then(|v| v.as_str()), st.get("applied_sha").and_then(|v| v.as_str())) {
        (Some(staged), Some(applied)) => staged == applied,
        _ => false,
    }
}

pub(crate) fn deliver_signed_bundle(
    g: &Globals,
    node: &str,
    bundle: &Path,
    work: &Path,
    expected_not_after: Option<i64>,
) -> CertDelivery {
    // Gateway reachability, NON-fatally: the certs are already re-issued on
    // disk by the time delivery runs, and the http helpers under
    // stage_bundle_pull hard-exit on an unreachable gateway — which would
    // kill the command mid-report. Unreachable = a delivery failure to
    // record, not a reason to die.
    if crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10).is_none() {
        return CertDelivery::Failed(
            "gateway unreachable — cert re-issued locally only; re-run when it is back".into(),
        );
    }
    // Staging-slot collision guard: one row per node. A pending
    // (staged-but-unfetched) PROVISION bundle must not be clobbered by a
    // cert refresh — the node would lose its provisioning.
    if let Some(st) = crate::http::get_json_opt(
        g, &format!("/api/cluster/provision-bundle/{node}/status"), true, 10)
    {
        if st.get("staged_at").and_then(|v| v.as_str()).is_some()
            && st.get("fetched_at").map(|v| v.is_null()).unwrap_or(false)
        {
            return CertDelivery::SkippedPending;
        }
    }

    match crate::commands::provision::stage_bundle_pull(g, node, bundle, work) {
        Some(Ok(())) => {
            // Ask the node to fetch NOW over the bus (best effort), then wait
            // for it. An idle node's timer only fetches every 3rd tick
            // (~3-5 min; noo-fetch.sh's steady-state throttle), so the old
            // 180 s window with no poke printed "STAGED only" for nodes that
            // fetched and applied a minute later (host3, v0.2.93 roll). The
            // window is two idle cadences, and an apply report counts as a
            // fetch even when the fetch receipt could not be stamped.
            crate::commands::provision::poke_fetch(g, node);
            let status_path = format!("/api/cluster/provision-bundle/{node}/status");
            let fetched = poll_until(FETCH_WAIT, POLL_STEP, &mut |d| std::thread::sleep(d), &mut || {
                let st = crate::http::get_json_opt(g, &status_path, true, 10)?;
                fetch_seen(&st).then_some(())
            }).is_some();
            if !fetched {
                return CertDelivery::Staged;
            }
            // Fetched is NOT delivered (#83). Two positive proofs, in
            // order of strength, and a fetch alone is neither:
            //
            //   1. the heartbeat reports the served cert's NotAfter matching
            //      what we just issued — the node IS presenting it;
            //   2. the node ran noo-apply on this exact bundle and reported
            //      exit 0.
            //
            // The old code fell through to `Collected` — which `ok()` counts
            // as delivered — when neither arrived inside the window. A
            // TIMEOUT was therefore indistinguishable from a success, which
            // is the same defect fu72 #6 fixed one layer up: rotation that
            // reports delivery it cannot demonstrate. A timeout is `FetchedUnconfirmed`
            // (never `ok()`; `Staged` is only for a bundle nobody collected).
            //
            // The "online implies collected" inference is gone for any node
            // that reports applies. It was never sound — node status is
            // asserted by the node's own outbound heartbeat, so a node whose
            // INBOUND connections all fail still reads online (host9,
            // 2026-09-04: online for hours while every request to it failed
            // on a rejected handshake). It survives only for agents too old
            // to report an apply, where nothing better exists.
            let legacy_agent = !node_reports_applies(g, node);
            let vstart = Instant::now();
            let proved = crate::commands::provision::poll_event(
                Duration::from_secs(CERT_PROOF_WAIT_SECS), POLL_STEP,
                &mut || vstart.elapsed(), &mut |d| std::thread::sleep(d),
                &mut |elapsed| {
                    if let Some(nd) = cluster_node_entry(g, node) {
                        if let (Some(expect), Some(have)) =
                            (expected_not_after, nd.get("cert_not_after").and_then(|v| v.as_i64()))
                        {
                            if have >= expect - 60 {
                                return Some(CertDelivery::Verified);
                            }
                        }
                    }
                    if applied_ok(g, node) {
                        return Some(CertDelivery::Applied);
                    }
                    if let Some(why) = crate::http::get_json_opt(
                        g, &format!("/api/cluster/provision-bundle/{node}/status"), true, 10)
                        .and_then(|st| apply_refusal(&st, node))
                    {
                        return Some(CertDelivery::Failed(why));
                    }
                    if legacy_agent
                        && elapsed > LEGACY_ONLINE_AFTER_SECS
                        && cluster_node_entry(g, node)
                            .and_then(|nd| {
                                nd.get("status").and_then(|v| v.as_str()).map(|s| {
                                    s == "online" || s == "busy"
                                })
                            })
                            .unwrap_or(false)
                    {
                        return Some(CertDelivery::Collected);
                    }
                    None
                });
            if let Some(d) = proved {
                return d;
            }
            // `fetched` is true here: the loop above returned `Staged` for a
            // node that never collected. A timeout is still not a success
            // (#83), but it is not "not fetched" either — `fetched_at` WAS
            // stamped. Say what is known: collected, outcome unreported.
            CertDelivery::FetchedUnconfirmed
        }
        Some(Err(e)) => CertDelivery::Failed(format!("pull staging failed: {e}")),
        // No birth cert on record = a node enrolled before the pull rail
        // existed. This used to fall back to `noo-gate apply` over SSH; the
        // controller no longer has a privileged path into a node (operator,
        // 2026-09-05), so the answer is to give the node a birth cert rather
        // than to reach in. Re-enrolling is the fix and it is one command.
        None => CertDelivery::Failed(
            "no birth cert on record — this node predates the pull rail and cannot \
             collect a bundle. Re-enroll it (`noo enroll` on the node) so certs \
             can be delivered over the rail.".into(),
        ),
    }
}

/// Build the cert-only bundle for `node` and deliver it
/// step). Used by rotate-all; rotate-ca drives deliver_signed_bundle with
/// its own transition bundles.
fn deliver_node_certs(g: &Globals, ca: &ClusterCa, node: &str) -> CertDelivery {
    // i689: a fresh 0700 dir (mkdtemp); what is staged here is CA-signed.
    let work = match crate::private_tmp::dir(&format!("noo-certs-{node}")) {
        Ok(d) => d,
        Err(e) => return CertDelivery::Failed(format!("could not create a work dir: {e}")),
    };
    let expected = cert_not_after_unix(&ca.dir.join("nodes").join(node).join("node.crt"));
    let out = match build_signed_cert_bundle(ca, node, &work, node_takes_leaf_kinds(g, node)) {
        Ok(bundle) => deliver_signed_bundle(g, node, &bundle, &work, expected),
        Err(e) => CertDelivery::Failed(format!("bundle build failed: {e}")),
    };
    let _ = std::fs::remove_dir_all(&work);
    out
}

/// Can this node's applier take the `svc-*` leaf kinds? Reads the node's
/// reported OS and version; a node the registry cannot describe is treated
/// as able (the Linux answer, and the one that never withholds a leaf).
fn node_takes_leaf_kinds(g: &Globals, node: &str) -> bool {
    let Some(nd) = cluster_node_entry(g, node) else { return true };
    let darwin = nd.get("capabilities").and_then(|c| c.get("os")).and_then(|v| v.as_str())
        .is_some_and(|o| o.eq_ignore_ascii_case("darwin") || o.eq_ignore_ascii_case("macos"));
    let version = nd.get("app_version").and_then(|v| v.as_str()).unwrap_or("");
    crate::commands::node_leaves::applier_knows_leaf_kinds(darwin, version)
}

/// "nodes/<name>/node.crt" → Some("<name>"). A node's backend door leaf
/// ("nodes/<name>/services/<x>/service.crt") names the same node: it is
/// delivered in that node's cert bundle.
fn cert_node_name(cert_name: &str) -> Option<&str> {
    let mut parts = cert_name.split('/');
    if parts.next() == Some("nodes") { parts.next() } else { None }
}

/// Non-fatal interactive y/N (stderr prompt, default No). False on any
/// non-TTY/read trouble — optional offers must never block a pipe.
/// What teardown-node says when it keeps the node's tailnet device record
/// (i677a 3b). Without a TTY, `-y` or not, the answer is No: deleting a
/// device record is outward and hard to undo, so it is never assumed. The
/// line says what that costs and the one flag that does it next time.
/// What teardown does with the node's tailnet device record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TailnetRecord {
    Delete,
    /// The node has not collected its teardown: it still needs the tailnet.
    KeepNotDismantled,
    /// This box's own device: the controller's tailnet identity.
    KeepSelf,
    /// `--keep-tailnet-record`.
    KeepRequested,
}

/// Teardown is a full cleanup (operator, 2026-11-12): the record is deleted
/// once the dismantle is confirmed, attended or not. Pure.
pub(crate) fn tailnet_record_action(dismantled: bool, self_node: bool, keep_record: bool) -> TailnetRecord {
    if self_node {
        TailnetRecord::KeepSelf
    } else if !dismantled {
        TailnetRecord::KeepNotDismantled
    } else if keep_record {
        TailnetRecord::KeepRequested
    } else {
        TailnetRecord::Delete
    }
}

/// The line when the record is kept, saying why and what it costs.
pub(crate) fn tailnet_kept_note(name: &str, why: TailnetRecord) -> String {
    match why {
        TailnetRecord::KeepNotDismantled => "device record kept in the tailnet: the teardown was not confirmed, and the node needs the tailnet to collect it".to_string(),
        TailnetRecord::KeepSelf => "device record kept: this box's tailnet identity is the controller's, not the node's".to_string(),
        TailnetRecord::KeepRequested => format!("device record KEPT in the tailnet (--keep-tailnet-record): the next enroll registers as {name}-1"),
        TailnetRecord::Delete => String::new(),
    }
}


/// Finding #108 (live, first CA rotation): the controller's SELF-AGENT
/// reads its trust plane from /etc/noo/pki — the same node-shaped anchor
/// remote nodes get via bundles — and NOTHING synced it after a local
/// re-issue: the agent kept the old CA, the gateway presented a new-CA
/// leaf, TLS died, and the controller showed OFFLINE in its own status.
/// Quiet sudo; manual recipe on failure (the #106 posture).
fn sync_self_agent_trust_plane(ca: &ClusterCa, hostname: &str, json: bool) -> bool {
    let etc_node = format!("/etc/noo/pki/nodes/{hostname}");
    if !std::path::Path::new("/etc/noo/pki").is_dir() {
        return true; // no host trust plane (no self-agent) — nothing to sync
    }
    let script = format!(
        "install -m 640 -g noo-agent '{ca_crt}' /etc/noo/pki/ca.crt && \
         mkdir -p '{etc_node}' && \
         install -m 640 -g noo-agent '{crt}' '{etc_node}/node.crt' && \
         install -m 640 -g noo-agent '{key}' '{etc_node}/node.key'",
        ca_crt = ca.ca_cert_path().display(),
        crt = ca.dir.join("nodes").join(hostname).join("node.crt").display(),
        key = ca.dir.join("nodes").join(hostname).join("node.key").display(),
    );
    let ok = Command::new("sudo").args(["-n", "sh", "-c", &script])
        .stdin(std::process::Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false);
    if ok {
        if !json {
            ui::done("self-agent trust plane synced (/etc/noo/pki)");
        }
    } else if !json {
        ui::warned("self-agent trust plane NOT synced (sudo needs a password): the agent goes offline until you run");
        let nodes = ca.dir.join("nodes").join(hostname);
        for cmd in [
            format!("sudo install -m 640 -g noo-agent {} /etc/noo/pki/ca.crt", ca.ca_cert_path().display()),
            format!("sudo install -m 640 -g noo-agent {}/node.crt {etc_node}/node.crt", nodes.display()),
            format!("sudo install -m 640 -g noo-agent {}/node.key {etc_node}/node.key", nodes.display()),
            "sudo systemctl restart noo-node-agent".to_string(),
        ] {
            println!("    {}", ui::cmd(&cmd));
        }
    }
    ok
}

/// Is `unit` a real unit on this host? (`systemctl cat` exits 0 for any
/// loaded/loadable unit, container-only controllers have none.)
fn systemd_unit_known(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["cat", unit])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Restart a host unit (plain systemctl first — we may BE root under the
/// watcher — sudo -n fallback), then poll is-active. push-nodes' remote
/// recipe, localized
/// "No running consumers" success on every systemd controller).
fn systemd_restart_unit(unit: &str) -> bool {
    // Finding #106 (live 2026-08-28): a plain `systemctl restart` of a
    // SYSTEM unit as a user triggers polkit's INTERACTIVE auth — a
    // password prompt erupting mid-rotation, then a timeout. Order:
    // root runs systemctl directly; everyone else tries `sudo -n`
    // (quiet, never prompts); failure is reported for a manual restart,
    // never a surprise prompt.
    let am_root = unsafe { libc::geteuid() } == 0;
    let restarted = if am_root {
        Command::new("systemctl").args(["restart", unit]).status()
            .map(|s| s.success()).unwrap_or(false)
    } else {
        Command::new("sudo").args(["-n", "systemctl", "restart", unit])
            .stdin(std::process::Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false)
    };
    if !restarted {
        ui::warned(&format!("could not restart {unit} without prompting"));
        ui::guide(&[(&format!("sudo systemctl restart {unit}"), "restart it yourself; this box's sudo is the operator's")]);
        return false;
    }
    for _ in 0..20 {
        if Command::new("systemctl").args(["is-active", "--quiet", unit]).status()
            .map(|s| s.success()).unwrap_or(false)
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// The node's tailnet IP as the cluster registry has it (a `100.x` address).
///
/// Resolve the device OFF THE TAILNET'S OWN KNOWLEDGE (finding #52c): the
/// recorded enrollment address can be the docker bridge (#52b), but the
/// agent registered with its true tailnet IP, so the cluster table is the
/// reliable source. Read it BEFORE anything forgets the node — forgetting
/// removes the row this reads.
pub(crate) fn registered_tailnet_ip(g: &Globals, name: &str) -> Option<String> {
    crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10)
        .and_then(|doc| {
            doc.get("nodes")?.as_array()?.iter().find_map(|nd| {
                let id = nd.get("id").and_then(|v| v.as_str())
                    .or_else(|| nd.get("node_id").and_then(|v| v.as_str()))
                    .or_else(|| nd.get("name").and_then(|v| v.as_str()))?;
                if id.eq_ignore_ascii_case(name) {
                    nd.get("ip").and_then(|v| v.as_str()).map(str::to_string)
                } else {
                    None
                }
            })
        })
        .filter(|ip| ip.starts_with("100."))
}

/// Delete a node's device record from the tailnet through the gateway
/// (`POST /api/cluster/delete-tailscale-device`), matched by `ip` when known
/// and by the node NAME otherwise (the name is adopted, so the Tailscale
/// hostname may differ — the IP is the better key). Returns one line for the
/// operator; a failure names the console as the fallback rather than failing
/// the verb that called it.
pub(crate) fn delete_tailnet_device(g: &Globals, name: &str, ip: Option<&str>) -> String {
    let mut body = serde_json::json!({"hostname": name});
    if let Some(ip) = ip.filter(|s| !s.is_empty()) {
        body["ip"] = serde_json::Value::String(ip.to_string());
    }
    tailnet_delete_line(crate::http::post_json_try(g, "/api/cluster/delete-tailscale-device", &body, true, 30), name)
}

/// The teardown summary's tailnet line for the gateway's answer. Three
/// different truths: removed (or already gone); nothing to remove because
/// this controller holds no Tailscale credential (it put no device on a
/// tailnet); and NOT removed, with the cause and the console as the way on,
/// when a credential failed or the delete errored. rc.6 rehearsal: a
/// controller with no credential got the last one, telling the operator to
/// delete a device that never existed.
pub(crate) fn tailnet_delete_line<E: std::fmt::Display>(sent: Result<serde_json::Value, E>, name: &str) -> String {
    match sent {
        Ok(v) => match v["status"].as_str().unwrap_or("") {
            "deleted" => format!("device removed from tailnet ({})",
                v["device_name"].as_str().unwrap_or(name)),
            "not_found" => "device already gone from tailnet".to_string(),
            "no_credential" => "nothing to remove — this controller holds no Tailscale credential, \
                                so it put no device on a tailnet".to_string(),
            _ => "device deletion returned an unexpected status".to_string(),
        },
        Err(e) => format!("NOT removed ({e}) — delete it in the Tailscale admin console"),
    }
}

#[cfg(test)]
mod tailnet_delete_line_tests {
    use super::tailnet_delete_line;
    use serde_json::json;

    #[test]
    fn no_credential_is_nothing_to_remove_and_a_failure_still_sends_the_operator_to_the_console() {
        let none = tailnet_delete_line::<String>(Ok(json!({"status": "no_credential"})), "rhx-node2");
        assert!(none.starts_with("nothing to remove — this controller holds no Tailscale credential"), "{none}");
        assert!(!none.contains("NOT removed") && !none.contains("admin console"), "{none}");
        let failed = tailnet_delete_line(Err("internal error (ref 2489b5b6)"), "rhx-node2");
        assert_eq!(failed, "NOT removed (internal error (ref 2489b5b6)) — delete it in the Tailscale admin console");
        assert_eq!(tailnet_delete_line::<String>(Ok(json!({"status": "not_found"})), "n"), "device already gone from tailnet");
        assert_eq!(tailnet_delete_line::<String>(Ok(json!({"status": "deleted", "device_name": "n.ts.net"})), "n"),
            "device removed from tailnet (n.ts.net)");
    }
}

/// `noo cluster teardown-node <node> [--yes]` — graceful node destroy
/// (operator, 2026-08-18). Stages a CA-signed `teardown` bundle on the pull
/// rail: the node dismantles ITSELF (agent, trust, noo-agent), detached,
/// after fetching and acking. Then clears the controller-side state (certs,
/// inventory line). The controller has no privileged path into a node
/// (operator, 2026-09-05), so there is no fallback lane to run a remote
/// teardown over — this is the sanctioned path, and it never touches user
/// data on the node. A node with no birth cert on record predates the pull
/// rail and must be re-enrolled before it can be torn down this way.
/// What `noo cluster teardown-node` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TeardownArgs {
    pub node: Option<String>,
    pub all: bool,
    pub yes: bool,
    pub purge_data: bool,
    pub purge_ts: bool,
    /// Keep the node's tailnet device record (the default deletes it).
    pub keep_record: bool,
}

/// `[NODE | --all] [-y|--yes] [--purge-data] [--purge-tailscale] [--factory] [--keep-tailnet-record]`;
/// `--all` with a node is refused.
pub(crate) fn parse_teardown_node(args: &[String]) -> Result<TeardownArgs, Unhandled> {
    crate::args::refuse_lone_dash(args)?;
    Ok(parse_teardown_node_with(&mut Args::new(args))?)
}

pub(crate) fn parse_teardown_node_with(a: &mut Args) -> Result<TeardownArgs, ArgError> {
    let yes = a.flag(&["--yes", "-y"]);
    // Every enrolled node except this box, one confirmation, one tailnet answer.
    let all = a.flag(&["--all"]);
    // Also delete the node's data root (models/caches). Off by default: a
    // rebirth usually WANTS the cached models.
    let mut purge_data = a.flag(&["--purge-data"]);
    // Also uninstall tailscale, but noo-apply only acts on it if the node's
    // marker says PAI installed it (never a pre-existing one). docker/nvidia
    // are deliberately not offered: pre-existing, high blast radius.
    let mut purge_ts = a.flag(&["--purge-tailscale"]);
    // Everything: de-enroll + data + tailscale. The full reversal.
    if a.flag(&["--factory"]) {
        purge_data = true;
        purge_ts = true;
    }
    // Teardown is a full cleanup (operator, 2026-11-12): the node's tailnet
    // device record is deleted once the dismantle is confirmed, attended or
    // not. This keeps it, for whoever wants the name kept.
    let keep_record = a.flag(&["--keep-tailnet-record"]);
    let node = a.maybe_one("<node>")?;
    if all && node.is_some() {
        return Err(ArgError::new("give a node or --all, not both"));
    }
    Ok(TeardownArgs { node, all, yes, purge_data, purge_ts, keep_record })
}

pub fn cluster_teardown_node(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let TeardownArgs { node, all, yes, purge_data, purge_ts, keep_record } = parse_teardown_node(args)?;
    if all {
        let me = crate::role::detect().node.map(|n| n.name);
        let inventory = fleet_nodes_from_registry(g);
        let targets: Vec<(String, String, String)> = inventory.iter()
            .filter(|(n, _, _)| !me.as_deref().is_some_and(|m| m.eq_ignore_ascii_case(n)))
            .cloned()
            .collect();
        if targets.is_empty() {
            crate::output::fail(g.json, crate::output::ExitCode::Generic, "no_nodes",
                "no enrolled nodes to tear down (this box is never included — `noo offboard` dismantles a controller)", None);
        }
        let names: Vec<&str> = targets.iter().map(|(n, _, _)| n.as_str()).collect();
        super::confirm_destructive(g, yes, "tear down (dismantle the agent on) ALL of", &names.join(", "));
        let mut worst = 0;
        let mut rows: Vec<(String, String)> = Vec::new();
        for (name, host, _) in &targets {
            println!("{}", ui::section(&format!("Teardown  {name}")));
            let rc = teardown_one(g, name, host, purge_data, purge_ts, keep_record)?;
            worst = worst.max(rc);
            rows.push((name.clone(), if rc == 0 { "dismantled".to_string() } else { ui::warn("still alive — see above") }));
        }
        if !g.json {
            println!("{}", ui::section("Fleet teardown"));
            let refs: Vec<(&str, String)> = rows.iter().map(|(n, r)| (n.as_str(), r.clone())).collect();
            eprint!("{}", ui::kv(&refs));
        }
        return Ok(worst);
    }
    let Some(node) = node else { return Err(Unhandled) };
    let inventory = fleet_nodes_from_registry(g);
    let Some((name, host, _)) = inventory.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(&node)).cloned() else {
        // The inventory name is the NODE name (what enroll bound), not the
        // tailnet hostname — `host3` vs `host3-wsl` cost a retry on
        // 2026-09-01. List what IS known instead of pointing at the file.
        let known: Vec<&str> = inventory.iter().map(|(n, _, _)| n.as_str()).collect();
        let hint = if known.is_empty() {
            "the node inventory is empty".to_string()
        } else {
            format!("known nodes: {}", known.join(", "))
        };
        crate::output::fail(g.json, crate::output::ExitCode::Generic, "no_node",
            &format!("'{node}' is not an enrolled node ({hint})"), None);
    };
    super::confirm_destructive(g, yes, "tear down (dismantle the agent on)", &name);
    teardown_one(g, &name, &host, purge_data, purge_ts, keep_record)
}

/// The node's `capabilities.os` as its agent last reported it (linux /
/// darwin). Read BEFORE the teardown is staged: once the node is gone the
/// registry no longer knows. None for an older agent that sent no map.
fn node_os(g: &Globals, name: &str) -> Option<String> {
    crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10)
        .and_then(|doc| {
            doc.get("nodes")?.as_array()?.iter().find_map(|nd| {
                let id = nd.get("id").and_then(|v| v.as_str())
                    .or_else(|| nd.get("node_id").and_then(|v| v.as_str()))
                    .or_else(|| nd.get("name").and_then(|v| v.as_str()))?;
                if !id.eq_ignore_ascii_case(name) { return None; }
                nd.get("capabilities")?.get("os")?.as_str().map(|o| o.to_ascii_lowercase())
            })
        })
}

/// What to run on the box when a collected teardown did not dismantle it.
/// The linux hint is `noo-deenroll`; a Mac has neither that nor a cgroup
/// story — it has two LaunchDaemons and an identity tree.
fn dismantle_hint(name: &str, os: Option<&str>) -> Vec<(String, String)> {
    if os == Some("darwin") {
        vec![
            ("sudo launchctl bootout system/net.noomesh.node-agent; sudo launchctl bootout system/net.noomesh.fetch".to_string(),
             "on the Mac: stop both daemons (a fetcher older than noo-cli 0.5.4 accepts the teardown kind and ignores it)".to_string()),
            ("sudo rm -f /Library/LaunchDaemons/net.noomesh.*.plist; rm -rf ~/noomesh; tailscale logout".to_string(),
             "on the Mac: remove the plists, the identity tree and the tailnet login".to_string()),
            (format!("noo cluster forget {name}"), "then on the controller: clear the row it kept".to_string()),
        ]
    } else {
        vec![("sudo noo-deenroll".to_string(), "on the node: dismantles it by hand when the fetched teardown did not run".to_string())]
    }
}

/// One node's teardown: stage on the rail, wait for the fetch, verify the
/// heartbeats stop, then the controller-side cleanup, which deletes the
/// node's tailnet device record unless `keep_record` ([`tailnet_record_action`]).
fn teardown_one(g: &Globals, name: &str, host: &str, purge_data: bool, purge_ts: bool, keep_record: bool) -> Result<i32, Unhandled> {
    let name = name.to_string();
    let host = host.to_string();
    let os = node_os(g, &name);
    let mut purge_ts = purge_ts;
    let self_node = crate::role::is_self_node(&name);
    if self_node {
        ui::warned(&format!("'{name}' is THIS box: the agent you are dismantling is the one under your feet"));
        if purge_ts {
            // This device's tailnet identity is the CONTROLLER's
            // (tag:controller); leaving the tailnet would strand the fleet.
            ui::warned("--purge-tailscale ignored for the controller's own device: its tailnet identity is the controller's, not the node's");
            purge_ts = false;
        }
    }

    let ca = crate::pki::ClusterCa::new(pki_dir());
    let work = crate::private_tmp::dir(&format!("noo-teardown-{name}"))
        .unwrap_or_else(|e| crate::output::fail(g.json, crate::output::ExitCode::Generic, "bundle_failed", &e, None));
    let mut directives: Vec<&str> = Vec::new();
    if purge_data { directives.push("purge-data"); }
    if purge_ts { directives.push("purge-tailscale"); }
    let payload = if directives.is_empty() {
        name.clone()
    } else {
        format!("{name}\n{}", directives.join(","))
    };
    let mut via_pull = false;
    let sent = match build_signed_bundle(&ca, &name, &[("teardown", payload.into_bytes())], &work) {
        // PULL delivery first (finding #52): a pull-only node has NO pinned
        // controller key by design (#47), so the SSH/gate lane can never
        // reach it — and the recorded enrollment address may be the docker
        // bridge (172.18.0.1: the gateway container's view of the redeem),
        // i.e. the controller itself. Death rides the same rail as birth:
        // encrypt the directive to the birth cert, stage it, let noo-fetch
        // collect it. A node with no birth cert must be re-enrolled — the
        // controller has no SSH path to fall back to.
        Ok(bundle) => match crate::commands::provision::stage_bundle_pull(g, &name, &bundle, &work) {
            Some(Ok(())) => {
                via_pull = true;
                ui::done(&format!("teardown staged on the pull rail  {}", ui::muted(&format!("{name}'s fetch cadence is ~60s"))));
                true
            }
            // No gate lane to fall back to. Both of these are real
            // failures now, and saying so beats reaching in: a staging
            // failure is the gateway's problem, and a node with no birth
            // cert predates the rail and must be re-enrolled.
            Some(Err(e)) => {
                ui::failed(&format!("pull staging failed: {e}"), None);
                false
            }
            None => {
                ui::failed(
                    &format!("{name} has no birth cert on record — it predates the pull rail \
                              and cannot collect a teardown bundle"),
                    Some("re-enroll it (`noo enroll` on the node), then tear it down"),
                );
                false
            }
        },
        Err(e) => { let _ = std::fs::remove_dir_all(&work);
            crate::output::fail(g.json, crate::output::ExitCode::Generic, "bundle_failed", &e, None); }
    };
    let _ = std::fs::remove_dir_all(&work);
    if !sent {
        crate::output::fail(g.json, crate::output::ExitCode::Generic, "teardown_undelivered",
            &format!("could not stage the teardown bundle for {name} on the pull rail"), None);
    }

    // The teardown RIDES the tailnet (finding #77, live on host4
    // 2026-08-27): deleting the node's device before it has FETCHED the
    // bundle cuts the transport out from under the very directive that
    // dismantles it — the node survived intact, stranded off-mesh, and the
    // closer claimed "delivered". Once fetched, the apply is purely local,
    // so wait for fetched_at (v0.1.81 status route) before touching
    // anything the node still needs.
    let mut fetched = !via_pull; // no gate lane exists any more; this is only true when staging itself failed
    if via_pull {
        let mut poll = ui::Poll::start(&format!("waiting for {name} to fetch the teardown before cutting its transport (4 min max)"));
        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(240);
        while std::time::Instant::now() < deadline {
            if let Some(st) = crate::http::get_json_opt(
                g, &format!("/api/cluster/provision-bundle/{name}/status"), true, 10)
            {
                if st.get("fetched_at").and_then(|v| v.as_str()).is_some() {
                    fetched = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(10));
            poll.tick(started.elapsed().as_secs());
        }
        if fetched {
            poll.done(&format!("{name} fetched the teardown: dismantling is local from here"));
        } else {
            poll.warned(&format!("{name} has not fetched the teardown after 240s"));
            println!("{}", ui::note("its tailnet device is kept so it still can; an older gateway without the status route reports the same way"));
            ui::guide(&[
                ("noo cluster status", "shows whether the node has gone quiet; re-check before removing its tailnet device"),
                ("noo cluster forget <node>", "controller-side cleanup once the node is confirmed gone"),
            ]);
        }
    }

    // Finding #83: "collected" is a FETCH signal, not an APPLY signal — the
    // node downloaded the bundle, and then (for every pull teardown before
    // the noo-apply cgroup fix) the dismantle died silently while this
    // closer declared victory. Fetched is necessary but not sufficient:
    // verify the dismantle by watching the node's heartbeats STOP. A node
    // still heartbeating is still alive, whatever the bundle status says.
    let mut dismantled = false;
    if fetched {
        let vstart = std::time::Instant::now();
        let vdeadline = vstart + std::time::Duration::from_secs(240);
        // One live line (TTY) / one line per minute (piped) — guide §5 Rhythm.
        let mut vpoll = ui::Poll::start(&format!("verifying the dismantle: waiting for {name}'s heartbeats to stop (up to 240s)"));
        while std::time::Instant::now() < vdeadline {
            let alive = crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10)
                .and_then(|doc| {
                    doc.get("nodes")?.as_array()?.iter().find_map(|nd| {
                        let id = nd.get("id").and_then(|v| v.as_str())
                            .or_else(|| nd.get("node_id").and_then(|v| v.as_str()))
                            .or_else(|| nd.get("name").and_then(|v| v.as_str()))?;
                        if id.eq_ignore_ascii_case(&name) {
                            nd.get("status").and_then(|v| v.as_str()).map(str::to_string)
                        } else {
                            None
                        }
                    })
                });
            match alive.as_deref() {
                // Gone from the view, or aged into a dead bucket: stopped.
                None | Some("offline") | Some("unknown") => {
                    dismantled = true;
                    vpoll.done(&format!("{name} stopped heartbeating: dismantle confirmed"));
                    break;
                }
                _ => {}
            }
            vpoll.tick(vstart.elapsed().as_secs());
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
        if !dismantled {
            let why = if os.as_deref() == Some("darwin") {
                "a Mac fetcher older than noo-cli 0.5.4 accepts the teardown kind and ignores it; \
                 re-provision it on a newer CLI before the next teardown"
            } else {
                "a pre-#83 noo-apply loses the detached dismantle to the noo-fetch cgroup; \
                 upgrading the stack fixes future teardowns"
            };
            ui::close_warned(&format!("{name} is STILL HEARTBEATING 240s after collecting the teardown: \
                       the dismantle did NOT run ({why})"));
            let hint = dismantle_hint(&name, os.as_deref());
            let refs: Vec<(&str, &str)> = hint.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            ui::guide(&refs);
        }
    }

    let node_pki = ca.dir.join("nodes").join(&name);
    let _ = std::fs::remove_dir_all(&node_pki);
    // (the node's ansible/inventory row used to be stripped here; that
    // file went with the playbook tree in 3695e129 — the gateway registry
    // is what `noo cluster forget` clears)

    // Delete the node's tailnet device via the gateway (which owns the
    // Tailscale credential — OAuth client preferred, personal key fallback;
    // the CLI never sees it). Teardown is a full cleanup (operator,
    // 2026-11-12): deleted by default once the dismantle is confirmed,
    // attended or not; --keep-tailnet-record keeps it. Never this box's own
    // device (the controller's identity), never before the node has
    // collected its teardown (it needs the tailnet to do so).
    let ts_device: String = match tailnet_record_action(dismantled, self_node, keep_record) {
        TailnetRecord::Delete => {
            // Resolve the device OFF THE TAILNET'S OWN KNOWLEDGE (finding
            // #52c): the recorded enrollment address can be the docker
            // bridge (see #52b), but the AGENT registered with its true
            // tailnet IP — the cluster table is the reliable source. The
            // recorded host stays as a fallback candidate; the node NAME
            // rides along for hostname matching.
            let ip = registered_tailnet_ip(g, &name).unwrap_or_else(|| host.clone());
            delete_tailnet_device(g, &name, Some(&ip))
        }
        keep => tailnet_kept_note(&name, keep),
    };

    // Forget the node controller-side (finding #76): DB row + mesh KV, via
    // the agent-less forget route — the old closer said "still yours: clear
    // the cluster DB row" without naming a command, because none existed.
    // Gated on `dismantled` (#77, tightened by #83): a node that is still
    // heartbeating re-registers on its next beat anyway — forgetting it
    // would just fake the cleanup the dismantle failed to do.
    // The gateway's answer decides by its HTTP status (a node that never
    // registered answers 404 and is still revoked if this install holds its
    // bus credential).
    let forgot: Result<serde_json::Value, String> = if dismantled {
        let holds = crate::commands::nats_users::bus_holds(&name);
        match crate::http::delete_status(g, &format!("/api/cluster/nodes/{name}/forget"), true, 15) {
            Ok((status, body)) => match crate::commands::nats_users::forget_step(status, holds) {
                crate::commands::nats_users::ForgetStep::Forgotten => Ok(body),
                crate::commands::nats_users::ForgetStep::NotRegisteredButHeld => Ok(serde_json::json!({"status": "not registered"})),
                crate::commands::nats_users::ForgetStep::Refused => Err(format!("HTTP {status}: {body}")),
            },
            Err(e) => Err(e),
        }
    } else {
        Err("teardown not yet collected".to_string())
    };
    let mut bus_report = crate::commands::nats_users::forget_report(&None);
    let db_note = match &forgot {
        Ok(_) => {
            bus_report = crate::commands::nats_users::forget_report(&crate::commands::nats_users::revoke_for_forget(g, &name));
            let bus = match (&bus_report.line, &bus_report.remedy) {
                (Some(l), Some(r)) => format!("; {l} — run: {r}"),
                (Some(l), None) => format!("; {l}"),
                _ => String::new(),
            };
            format!("DB row + mesh entry cleared — the name is first-contact fresh{bus}")
        }
        Err(e) if !dismantled => format!("DB row kept ({e}) — forget it after the node dismantles"),
        Err(e) => format!("DB row NOT cleared ({e}) — an older gateway lacks the \
                           forget route; it ages out of the mesh view on its own"),
    };

    if g.json {
        println!("{}", serde_json::json!({"status":"ok","node":name,"tailscale_device":ts_device,
            "fetched": fetched, "dismantled": dismantled,
            "forgotten": forgot.is_ok(),
            "note":"node dismantling itself; certs+inventory cleared"}));
    } else {
        if dismantled {
            ui::done(&format!("{name}: teardown verified: collected, and the node stopped heartbeating"));
        } else if fetched {
            ui::warned(&format!("{name}: teardown collected but the node is STILL ALIVE: dismantle it on the box"));
            let hint = dismantle_hint(&name, os.as_deref());
            let refs: Vec<(&str, &str)> = hint.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            ui::guide(&refs);
        } else {
            ui::warned(&format!("{name}: teardown staged but not yet collected: the node keeps its tailnet access until it fetches it"));
        }
        eprint!(
            "{}",
            ui::kv(&[
                ("  data root", if purge_data { ui::warn("purged") } else { "kept (models/caches)".to_string() }),
                ("  tailscale (node)", (if purge_ts { "uninstall requested (only if PAI installed it)" } else { "logged out, package kept" }).to_string()),
                ("  tailscale (tailnet)", ts_device.to_string()),
                ("  controller-side", "certs removed, inventory line dropped".to_string()),
                ("  cluster registry", db_note.clone()),
            ])
        );
    }
    // 0 only when the dismantle was VERIFIED (heartbeats stopped); a staged
    // or collected-but-alive node is 1 so `--all` and scripts can tell.
    Ok(crate::commands::nats_users::teardown_exit(dismantled, &bus_report))
}

pub(crate) fn parse_rotate_ca_with(a: &mut Args) -> Result<(i64, i64, bool, bool), ArgError> {
    let ca_days = positive_days(a, &["--ca-days"], 3650)?;
    let leaf_days = positive_days(a, &["--leaf-days"], crate::pki::DEFAULT_DAYS)?;
    let yes = a.flag(&["--yes", "--force", "-y"]);
    let retire_old = a.flag(&["--retire-old"]);
    a.finish()?;
    Ok((ca_days, leaf_days, yes, retire_old))
}

/// `noo security pki rotate-ca [--ca-days N] [--leaf-days N] [--yes]
/// [--retire-old]` — REAL cross-signed CA rotation
/// header promised this for months while nothing could produce it, and a
/// bare CA regen bricked both delivery rails with exit 77 fleet-wide).
///
/// Trust-union transition, hard-gated at every step:
///   1. Mint the next CA into pki/ca-next (idempotent — a partial run
///      resumes with the same CA).
///   2. Per remote node: re-issue its leaf UNDER THE NEW CA, and ship a
///      transition bundle {ca.crt = NEW||OLD concat, node.crt, node.key}
///      signed with the OLD key — verified by the anchor the node already
///      trusts, exactly the contract noo-apply documents. After install the
///      node trusts BOTH CAs (Go/curl load the whole PEM pool) and future
///      bundles verify against the FIRST cert in the file: the new one.
///   3. Only when EVERY node's delivery lands: promote locally — anchor
///      NEW||OLD in, new key in, old pair backed up (+ pki/ca-old.crt kept
///      for --retire-old), local leaves re-issued under the new CA, local
///      consumers reloaded. Any node failing = NOTHING promotes; re-run.
///      Add-on leaves are listed: each is re-issued at its add-on's next
///      start (`addons::resources`).
///   4. Later, `--retire-old` ships a NEW-only anchor everywhere and drops
///      the old cert from the local anchor — after verifying every leaf on
///      disk, the add-ons' included, chains to the new CA alone.
pub fn pki_rotate_ca(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (ca_days, leaf_days, yes, retire_old) = parse_rotate_ca_with(&mut Args::new(args))?;

    let ca = ClusterCa::new(pki_dir());
    if !ca.ca_exists() {
        fail(g.json, ExitCode::Generic, "no_ca",
            "no cluster CA found — run 'noo security pki init' (or 'noo onboard') first", None);
    }
    if retire_old {
        return rotate_ca_retire(g, &ca, yes);
    }

    let hostname = local_hostname();
    let nodes_dir = ca.dir.join("nodes");
    let remote_nodes: Vec<String> = std::fs::read_dir(&nodes_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().join("node.crt").exists())
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| !n.eq_ignore_ascii_case(&hostname))
                .collect()
        })
        .unwrap_or_default();

    if !g.json {
        println!("{}", ui::emph("CA rotation (cross-signed transition)"));
        eprint!(
            "{}",
            ui::kv(&[
                ("  new CA lifetime", format!("{ca_days} days")),
                ("  re-issued leaves", format!("{leaf_days} days")),
                ("  nodes to transition", if remote_nodes.is_empty() { ui::muted("none") } else { remote_nodes.join(", ") }),
            ])
        );
        println!("  {}", ui::muted("nothing on this controller changes until every node confirms"));
    }
    super::confirm_destructive(g, yes, "rotate the cluster CA (transition every node to", "a new CA)");

    // 1. Next CA — idempotent across partial runs.
    let next = ClusterCa::new(ca.dir.join("ca-next"));
    if !next.ca_exists() {
        if let Err(e) = next.generate_ca("Mesh Cluster CA", ca_days) {
            fail(g.json, ExitCode::Generic, "ca_mint", &format!("could not mint the next CA: {e}"), None);
        }
        if !g.json {
            ui::done(&format!("next CA minted at {}", next.dir.display()));
        }
    } else if !g.json {
        println!("{}", ui::status_line(Glyph::Bullet, &format!("resuming with the next CA already at {}", next.dir.display())));
    }

    let new_pem = std::fs::read_to_string(next.ca_cert_path()).unwrap_or_default();
    let old_pem = std::fs::read_to_string(ca.ca_cert_path()).unwrap_or_default();
    if new_pem.is_empty() || old_pem.is_empty() {
        fail(g.json, ExitCode::Generic, "ca_read", "could not read CA certs", None);
    }
    // NEW first: noo-apply (and every future verifier) reads the FIRST cert
    // in the anchor file, so post-transition bundles are signed by the new
    // key; TLS stacks load the whole pool and trust both during transition.
    let transition_anchor = format!("{}\n{}", new_pem.trim_end(), old_pem.trim_start());

    // 2. Per-node: re-issue the leaf under the NEW CA, ship the transition
    //    bundle signed with the OLD key.
    let mut outcomes: Vec<(String, CertDelivery)> = Vec::new();
    if !g.json && !remote_nodes.is_empty() {
        println!("{}", ui::phase("transition nodes"));
    }
    for node in &remote_nodes {
        if !g.json {
            println!("{}", ui::item(node));
            println!("{}", ui::sub(&ui::status_line(Glyph::Step, "transition bundle (new-CA leaf, old-key signature)")));
        }
        let next_node_dir = next.dir.join("nodes").join(node);
        let _ = std::fs::create_dir_all(&next_node_dir);
        let src_dir = nodes_dir.join(node);
        let outcome = (|| -> Result<CertDelivery, String> {
            for f in ["node.crt", "node.key"] {
                std::fs::copy(src_dir.join(f), next_node_dir.join(f))
                    .map_err(|e| format!("copy {f}: {e}"))?;
            }
            next.reissue_in_place(&next_node_dir.join("node.crt"), leaf_days, &crate::pki::NodeRole::Worker)
                .map_err(|e| format!("re-issue under next CA: {e}"))?;
            let work = crate::private_tmp::dir(&format!("noo-rotate-ca-{node}"))?;
            let files: Vec<(&str, Vec<u8>)> = vec![
                ("ca.crt", transition_anchor.clone().into_bytes()),
                ("node.crt", std::fs::read(next_node_dir.join("node.crt")).map_err(|e| e.to_string())?),
                ("node.key", std::fs::read(next_node_dir.join("node.key")).map_err(|e| e.to_string())?),
            ];
            // Signed with the OLD key (`ca`, not `next`) — the one anchor
            // the node can verify TODAY. That is the cross-sign.
            let bundle = build_signed_bundle(&ca, node, &files, &work)?;
            let expected = cert_not_after_unix(&next_node_dir.join("node.crt"));
            let d = deliver_signed_bundle(g, node, &bundle, &work, expected);
            let _ = std::fs::remove_dir_all(&work);
            Ok(d)
        })()
        .unwrap_or_else(CertDelivery::Failed);
        if !g.json {
            delivery_line(node, &outcome);
        }
        outcomes.push((node.clone(), outcome));
    }

    let blocked: Vec<&String> = outcomes.iter().filter(|(_, d)| !d.ok()).map(|(n, _)| n).collect();
    if !blocked.is_empty() {
        let detail = format!(
            "{} node(s) did not confirm the transition: {} — NOTHING was promoted; \
             this controller still runs the old CA. Fix the nodes (or teardown/forget \
             truly dead ones) and re-run `noo security pki rotate-ca` — it resumes \
             with the same next CA.",
            blocked.len(),
            blocked.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        );
        fail(g.json, ExitCode::Generic, "transition_incomplete", &detail, None);
    }

    // 3. Promote. Every node now trusts both CAs and presents a new-CA leaf.
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let backup_dir = ca.dir.join(format!(".rotate-backup-ca-{now_ts}"));
    let _ = std::fs::create_dir_all(&backup_dir);
    for f in ["ca.crt", "ca.key"] {
        if let Err(e) = std::fs::copy(ca.dir.join(f), backup_dir.join(f)) {
            fail(g.json, ExitCode::Generic, "backup_failed",
                &format!("could not back up {f}: {e} — aborting before promotion"), None);
        }
    }
    let promote = (|| -> Result<(), String> {
        std::fs::write(ca.dir.join("ca-old.crt"), &old_pem).map_err(|e| e.to_string())?;
        std::fs::write(ca.dir.join("ca.crt"), &transition_anchor).map_err(|e| e.to_string())?;
        std::fs::copy(next.ca_key_path(), ca.dir.join("ca.key")).map_err(|e| e.to_string())?;
        // The transitioned node leaves become canonical.
        for node in &remote_nodes {
            for f in ["node.crt", "node.key"] {
                std::fs::copy(next.dir.join("nodes").join(node).join(f),
                              nodes_dir.join(node).join(f))
                    .map_err(|e| format!("{node}/{f}: {e}"))?;
            }
        }
        Ok(())
    })();
    if let Err(e) = promote {
        fail(g.json, ExitCode::Generic, "promote_failed",
            &format!("promotion failed midway: {e} — old CA pair is backed up at {}", backup_dir.display()),
            None);
    }

    // Local leaves (gateway, services, this host's node cert) re-issue under
    // the new CA: load_ca now reads the NEW cert (first in the anchor) with
    // the NEW key.
    let mut local_reissue_errs: Vec<String> = Vec::new();
    for info in local_leaves(&ca, &hostname) {
        // i11a: this host's node cert is the controller's own: keep (and
        // restore) the controller names across the CA rotation.
        let role = match ca.node_of_cert(&info.path) {
            Some(n) if info.role == "node" => crate::pki::NodeRole::of(&n),
            _ => crate::pki::NodeRole::Worker,
        };
        if let Err(e) = ca.reissue_in_place(&info.path, leaf_days, &role) {
            local_reissue_errs.push(format!("{}: {e}", info.name));
        }
    }
    let _ = std::fs::remove_dir_all(&next.dir);
    let addon_leaves = addon_stragglers(&ca, |cert| ca.leaf_is_current(cert).unwrap_or(false));
    // A leaf that could not be checked is listed; this says why it could not.
    let addon_check_err = if addon_leaves.is_empty() { None } else { ca.check_current_ca().err() };

    // Reload local consumers: systemd node-agent + every running container
    // consumer of any leaf (they ALL changed).
    let mut reloaded: Vec<String> = Vec::new();
    if systemd_unit_known("noo-node-agent") {
        let _ = sync_self_agent_trust_plane(&ca, &hostname, g.json);
        if systemd_restart_unit("noo-node-agent") {
            reloaded.push("noo-node-agent (systemd)".to_string());
        }
    }
    let running = running_containers();
    let mut to_restart: Vec<String> = Vec::new();
    for info in ca.list_certs() {
        for c in cert_consumers(&info.name, info.role, &hostname) {
            let c = crate::envfile::instanced(&c);
            if running.contains(&c) && !to_restart.contains(&c) {
                to_restart.push(c);
            }
        }
        for c in replica_consumers(&info.name, &running) {
            if !to_restart.contains(&c) {
                to_restart.push(c);
            }
        }
    }
    to_restart.sort_by_key(|c| c.ends_with("-gateway"));
    let to_restart = sidecar_first(&to_restart, &crate::envfile::container_prefix());
    for c in &to_restart {
        let _ = Command::new("docker").args(["restart", c]).output();
    }
    let (healthy, health_detail) = if to_restart.is_empty() {
        (true, "no container consumers running".to_string())
    } else {
        probe_health(&to_restart, 150)
    };
    reloaded.extend(to_restart.iter().cloned());

    // Finding #107 (live 2026-08-28): the OS trust store still held ONLY
    // the old CA after promotion — the gateway's new-CA leaf broke the
    // tailnet dashboard's chain. Refresh the anchor + tailscaled; quiet
    // sudo, manual recipe on failure (never an interactive prompt).
    let trust_dst = "/usr/local/share/ca-certificates/mesh-cluster-ca.crt";
    let trust_ok = Command::new("sudo")
        .args(["-n", "sh", "-c"])
        .arg(format!(
            "cp '{}' {trust_dst} && update-ca-certificates >/dev/null && systemctl restart tailscaled",
            ca.ca_cert_path().display()
        ))
        .stdin(std::process::Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false);
    if trust_ok {
        if !g.json {
            ui::done("OS trust store + tailscaled refreshed onto the new anchor");
        }
    } else if !g.json {
        ui::warned("trust store NOT refreshed (sudo needs a password): the tailnet dashboard's chain breaks until you run");
        println!("    {}", ui::cmd(&format!("sudo cp {} {trust_dst} && sudo update-ca-certificates && sudo systemctl restart tailscaled", ca.ca_cert_path().display())));
    }

    if g.json {
        println!("{}", serde_json::json!({
            "status": if healthy && local_reissue_errs.is_empty() { "rotated" } else { "rotated_with_warnings" },
            "nodes": outcomes.iter().map(|(n, d)| serde_json::json!({
                "node": n, "delivered": d.ok(), "detail": d.label() })).collect::<Vec<_>>(),
            "local_reissue_errors": local_reissue_errs,
            "addon_leaves_on_old_ca": addon_leaves.iter().map(AddonLeaf::json).collect::<Vec<_>>(),
            "addon_leaves_check_error": addon_check_err,
            "reloaded": reloaded,
            "healthy": healthy,
            "backup": backup_dir.to_string_lossy(),
        }));
    } else {
        println!();
        ui::done("CA rotated: every node transitioned, controller promoted, leaves re-issued");
        if !local_reissue_errs.is_empty() {
            ui::warned("local re-issue warnings:");
            for e in &local_reissue_errs {
                println!("    {}", ui::muted(e));
            }
        }
        if !healthy {
            ui::warned(&format!("consumers unhealthy after reload ({health_detail}): investigate; old CA pair backed up at {}", backup_dir.display()));
        }
        if !addon_leaves.is_empty() {
            println!("  add-on leaves are re-issued at each add-on's next start, and --retire-old waits for them:");
            println!("    {}", addon_leaf_list(&addon_leaves));
            println!("  {RESTART_EVERY_ADDON}");
        }
        if let Some(e) = &addon_check_err {
            ui::warned(&format!("the add-on leaves could not be checked, so all of them are listed: {e}"));
        }
        println!("  {}", ui::muted("the old CA stays trusted (transition anchor) until you finish with"));
        ui::guide(&[("noo security pki rotate-ca --retire-old", "drops the old CA once every node has confirmed the new one")]);
    }
    Ok(if healthy && local_reissue_errs.is_empty() { 0 } else { 1 })
}

/// The leaves `rotate-ca` re-issues on this controller: every rotatable one
/// except another node's, which was re-issued and delivered on its own.
fn local_leaves(ca: &ClusterCa, hostname: &str) -> Vec<CertInfo> {
    ca.list_certs()
        .into_iter()
        .filter(|c| {
            c.rotatable()
                && (c.role != "node" || cert_node_name(&c.name).is_none_or(|n| n.eq_ignore_ascii_case(hostname)))
        })
        .collect()
}

/// The mesh's own leaves that keep the old CA from being retired: every
/// rotatable certificate that `chains` says does not verify against the new
/// CA alone. The add-ons' are [`addon_stragglers`].
fn retire_stragglers(ca: &ClusterCa, chains: impl Fn(&Path) -> bool) -> Vec<String> {
    ca.list_certs().into_iter().filter(|c| c.rotatable() && !chains(&c.path)).map(|c| c.name).collect()
}

/// An add-on's leaf that a CA rotation waits for.
struct AddonLeaf {
    /// Its path under the PKI dir.
    name: String,
    /// The add-on it belongs to, when the path names one.
    addon: Option<String>,
}

impl AddonLeaf {
    fn new(name: String) -> Self {
        let addon = addon_of_leaf(&name).map(str::to_string);
        Self { name, addon }
    }

    /// What re-issues it. `None` without a plain add-on name: nothing else
    /// from a path is put into a command.
    fn command(&self) -> Option<String> {
        self.addon.as_ref().map(|a| format!("noo stack restart {a} --force"))
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({ "leaf": self.name, "addon": self.addon, "command": self.command() })
    }
}

/// The add-on leaves that keep the old CA from being retired: every
/// certificate under `addons/` that `chains` says does not verify against
/// the new CA alone.
fn addon_stragglers(ca: &ClusterCa, chains: impl Fn(&Path) -> bool) -> Vec<AddonLeaf> {
    ca.list_certs().into_iter().filter(|c| c.is_addon_leaf() && !chains(&c.path)).map(|c| AddonLeaf::new(c.name)).collect()
}

/// `<leaf> (<command>), <leaf>, …`
fn addon_leaf_list(leaves: &[AddonLeaf]) -> String {
    leaves
        .iter()
        .map(|l| match l.command() {
            Some(c) => format!("{} ({c})", l.name),
            None => l.name.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

const RESTART_EVERY_ADDON: &str = "restart every add-on: a running add-on uses its new certificate only after it is recreated";

/// Why `--retire-old` does not retire yet: the message, and the JSON fields
/// beside it. `None` when no leaf is waited for. `<addon>` in the message is
/// a placeholder: only [`AddonLeaf::command`] puts a name into a command.
fn retire_refusal(pki: &Path, mesh: &[String], addons: &[AddonLeaf]) -> Option<(String, serde_json::Map<String, serde_json::Value>)> {
    let mut why = Vec::new();
    if !mesh.is_empty() {
        why.push(format!(
            "{} leaf cert(s) do not chain to the new CA alone: {} — re-run \
             `noo security pki rotate-all --warn-days 36500 --yes` (or rotate-ca) first",
            mesh.len(),
            mesh.join(", ")
        ));
    }
    if !addons.is_empty() {
        why.push(format!(
            "{} add-on leaf cert(s) do not chain to the new CA alone: {}\n  \
             each is re-issued when its add-on starts\n  \
             for an add-on that was only provisioned, run `noo addons enable <addon> --provision-only`\n  \
             for an add-on that is off and was not only provisioned, or a certificate its bundle no longer declares, \
             remove that .crt and its .key under {}/<addon>/: an add-on that needs one gets a new one at its start\n  \
             {RESTART_EVERY_ADDON}",
            addons.len(),
            addon_leaf_list(addons),
            pki.join("addons").display()
        ));
    }
    if why.is_empty() {
        return None;
    }
    let mut extra = serde_json::Map::new();
    extra.insert("leaves".into(), serde_json::json!(mesh));
    extra.insert("addon_leaves".into(), addons.iter().map(AddonLeaf::json).collect());
    Some((why.join("; "), extra))
}

/// The --retire-old finisher: verify every leaf chains to the new CA alone,
/// ship NEW-only anchors to every node, then drop the old cert locally.
fn rotate_ca_retire(g: &Globals, ca: &ClusterCa, yes: bool) -> Result<i32, Unhandled> {
    let old_path = ca.dir.join("ca-old.crt");
    if !old_path.exists() {
        fail(g.json, ExitCode::Generic, "nothing_to_retire",
            "no ca-old.crt on record — either no rotation is in transition, or it was already retired",
            None);
    }
    let anchor = std::fs::read_to_string(ca.ca_cert_path()).unwrap_or_default();
    let Some(new_only) = first_pem_block(&anchor) else {
        fail(g.json, ExitCode::Generic, "anchor_parse", "could not parse the current CA anchor", None);
    };
    // Every leaf must verify against the NEW CA alone before the old trust
    // goes away — a straggler would go dark the moment its anchor narrows.
    let work = crate::private_tmp::dir("noo-retire")
        .unwrap_or_else(|e| fail(g.json, ExitCode::Generic, "retire_incomplete", &e, None));
    let new_only_path = work.join("ca-new-only.crt");
    let _ = std::fs::write(&new_only_path, &new_only);
    if let Err(e) = check_anchor(&new_only_path, &ca.ca_cert_path()) {
        let _ = std::fs::remove_dir_all(&work);
        fail(g.json, ExitCode::Generic, "ca_check",
            &format!("the leaves could not be checked against the new CA, so the old CA is not retired: {e}"), None);
    }
    // An add-on's leaf counts as one of them.
    let chains = |cert: &Path| chains_to(&new_only_path, cert).unwrap_or(false);
    if let Some((why, extra)) = retire_refusal(&ca.dir, &retire_stragglers(ca, chains), &addon_stragglers(ca, chains)) {
        let _ = std::fs::remove_dir_all(&work);
        crate::output::fail_with(g.json, ExitCode::Generic, "stragglers", &why, None, extra);
    }
    super::confirm_destructive(g, yes, "retire the OLD cluster CA from", "every trust anchor");

    let hostname = local_hostname();
    let mut failures: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ca.dir.join("nodes")) {
        for e in rd.filter_map(|e| e.ok()) {
            let Some(node) = e.file_name().to_str().map(str::to_string) else { continue };
            if node.eq_ignore_ascii_case(&hostname) || !e.path().join("node.crt").exists() {
                continue;
            }
            if !g.json {
                println!("{}", ui::item(&node));
                println!("{}", ui::sub(&ui::status_line(Glyph::Step, "shipping the new-only anchor")));
            }
            let nwork = work.join(&node);
            let _ = std::fs::create_dir_all(&nwork);
            let files: Vec<(&str, Vec<u8>)> = vec![("ca.crt", new_only.clone().into_bytes())];
            let outcome = match build_signed_bundle(ca, &node, &files, &nwork) {
                Ok(bundle) => deliver_signed_bundle(g, &node, &bundle, &nwork, None),
                Err(e) => CertDelivery::Failed(e),
            };
            if !g.json {
                delivery_line(&node, &outcome);
            }
            if !outcome.ok() {
                failures.push(node);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&work);
    if !failures.is_empty() {
        fail(g.json, ExitCode::Generic, "retire_incomplete",
            &format!("{} node(s) did not confirm the narrowed anchor: {} — the old CA stays \
                      trusted locally; re-run --retire-old when they are reachable",
                failures.len(), failures.join(", ")),
            None);
    }
    let _ = std::fs::write(ca.ca_cert_path(), &new_only);
    let _ = std::fs::remove_file(&old_path);
    if g.json {
        println!("{}", serde_json::json!({"status": "retired"}));
    } else {
        ui::done("old CA retired: single-CA trust everywhere");
        println!("  add-ons take the new CA file when they are recreated (`noo stack restart <addon> --force`)");
    }
    Ok(0)
}

/// `noo security secrets absorb-files` — fold file-shaped credentials into
/// the SOPS store
/// because bind-mounts need files and the sops rail only fed env vars).
/// Shells the script, which verifies the round-trip before shredding.
/// `[--yes|-y]` → yes.
pub(crate) fn parse_absorb_files(args: &[String]) -> Result<bool, Unhandled> {
    crate::args::refuse_lone_dash(args)?;
    Ok(parse_absorb_files_with(&mut Args::new(args))?)
}

pub(crate) fn parse_absorb_files_with(a: &mut Args) -> Result<bool, ArgError> {
    let yes = a.flag(&["--yes", "-y"]);
    a.finish()?;
    Ok(yes)
}

pub fn secrets_absorb_files(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let yes = parse_absorb_files(args)?;
    // It shreds the source files (after reading each back from the store),
    // so say so before touching anything.
    super::confirm_prompt(
        g,
        yes,
        "Fold plaintext credential files into env.sops and SHRED each one that reads back from the store?",
    );
    let root = crate::envfile::repo_root();
    let script = root.join("scripts/noo-secrets-absorb-files.sh");
    if !script.is_file() {
        fail(g.json, ExitCode::Generic, "script_missing",
            &format!("{} not found — upgrade the install (assets ride the binary)", script.display()),
            None);
    }
    let status = Command::new("bash").arg(&script).current_dir(&root).status();
    let script_rc = match status {
        Ok(s) if s.success() => 0,
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => fail(g.json, ExitCode::Generic, "spawn", &format!("could not run the absorb script: {e}"), None),
    };
    let residue_rc = absorb_plaintext_residue(g, &root);
    Ok(script_rc.max(residue_rc))
}

/// What to do with one legacy plaintext file, given what the store holds
/// for its key. Pure, so the rule is testable without a store.
#[derive(Debug, PartialEq, Eq)]
pub enum Residue {
    /// The store already holds this value (or the file is empty): the file
    /// is a dead copy.
    Shred,
    /// The store has no value: the file is the only copy, so it goes INTO
    /// the store first, and is shredded only after the store reads back.
    Absorb,
    /// The store holds a DIFFERENT value. The store is what the launcher
    /// loads, so the file is stale — but a stale copy is also the only
    /// evidence of what ran before, so it is named and left for a human.
    Conflict,
}

pub fn residue_decision(file_value: &str, stored: Option<&str>, is_hash: bool) -> Residue {
    let file_value = file_value.trim();
    let stored = stored.map(str::trim).filter(|v| !v.is_empty());
    if file_value.is_empty() {
        return Residue::Shred;
    }
    if is_hash {
        // A bcrypt hash cannot be turned back into the password; it is
        // disposable exactly when the password itself is stored.
        return if stored.is_some() { Residue::Shred } else { Residue::Conflict };
    }
    match stored {
        None => Residue::Absorb,
        Some(v) if v == file_value => Residue::Shred,
        Some(_) => Residue::Conflict,
    }
}

/// Fold every `secrets/<name>.txt` an older wizard left behind
/// into the store, then shred it. Nothing at runtime reads those files —
/// the launcher loads the store — so each is either a dead copy of a stored
/// value (shredded), the only copy (absorbed, verified, then shredded), or
/// a copy that disagrees with the store (reported, left alone, exit 1).
fn absorb_plaintext_residue(g: &Globals, root: &Path) -> i32 {
    use crate::commands::secrets::SecretStore;
    use crate::commands::secrets_reveal::{shred_file, ADMIN_HASH_FILE, LEGACY_PLAINTEXT_FILES};

    let present: Vec<(&str, &str)> = LEGACY_PLAINTEXT_FILES
        .iter()
        .copied()
        .filter(|(_, rel)| root.join(rel).is_file())
        .collect();
    if present.is_empty() {
        if !g.json {
            ui::done("no plaintext secret files beside the store");
        }
        return 0;
    }
    let store_path = root.join("secrets/env.sops");
    if !store_path.exists() {
        fail(g.json, ExitCode::Generic, "no_store",
            &format!("{} plaintext secret file(s) present but no encrypted store to fold them into — \
                      run 'noo onboard --only secrets' first", present.len()),
            None);
    }
    let mut store = match SecretStore::load_sops(&store_path) {
        Ok(s) => s,
        Err(e) => fail(g.json, ExitCode::Generic, "store_unreadable", &e, None),
    };

    let mut shredded: Vec<&str> = Vec::new();
    let mut absorbed: Vec<&str> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    for (key, rel) in present {
        let path = root.join(rel);
        // A retired credential has no reader to fold it in for: shred it,
        // never absorb it (absorbing would put a dead secret back in the
        // store for `secrets tidy` to remove again).
        if crate::commands::secrets::retired_store_key(key).is_some() {
            match shred_file(&path) {
                Ok(()) => shredded.push(rel),
                Err(e) => conflicts.push(format!("{rel}: could not shred: {e}")),
            }
            continue;
        }
        let file_value = std::fs::read_to_string(&path).unwrap_or_default();
        match residue_decision(&file_value, store.get(key), rel == ADMIN_HASH_FILE) {
            Residue::Shred => match shred_file(&path) {
                Ok(()) => shredded.push(rel),
                Err(e) => conflicts.push(format!("{rel}: could not shred: {e}")),
            },
            Residue::Absorb => {
                let value = file_value.trim().to_string();
                if let Err(e) = crate::commands::secrets::store_upsert(&[(key.to_string(), value.clone())]) {
                    conflicts.push(format!("{rel}: {key} could not be written to the store: {e}"));
                    continue;
                }
                // Verify the round-trip on a FRESH decrypt before touching
                // the only copy.
                store = match SecretStore::load_sops(&store_path) {
                    Ok(s) => s,
                    Err(e) => {
                        conflicts.push(format!("{rel}: store written but did not read back ({e}); file kept"));
                        continue;
                    }
                };
                if store.get(key).map(str::trim) != Some(value.as_str()) {
                    conflicts.push(format!("{rel}: {key} did not round-trip through the store; file kept"));
                    continue;
                }
                match shred_file(&path) {
                    Ok(()) => absorbed.push(rel),
                    Err(e) => conflicts.push(format!("{rel}: absorbed but could not shred: {e}")),
                }
            }
            Residue::Conflict => conflicts.push(format!(
                "{rel}: holds a value that is NOT what the store has for {key}. The store is what runs; \
                 if the file is right, 'noo security secrets rotate {key} --set-from-stdin < {rel}' \
                 makes them agree, then re-run this. Left in place."
            )),
        }
    }

    if g.json {
        println!("{}", serde_json::json!({
            "shredded": shredded, "absorbed": absorbed, "conflicts": conflicts,
        }));
    } else {
        for rel in &shredded {
            ui::done(&format!("{rel} shredded (the store already held it)"));
        }
        for rel in &absorbed {
            ui::done(&format!("{rel} absorbed into secrets/env.sops and shredded"));
        }
        for c in &conflicts {
            println!("{}", ui::bad(&format!("✗ {c}")));
        }
    }
    if conflicts.is_empty() { 0 } else { 1 }
}

pub(crate) fn parse_issue_node_with(a: &mut Args) -> Result<(String, Option<String>, i64, bool), ArgError> {
    let days = positive_days(a, &["--days"], crate::pki::DEFAULT_DAYS)?;
    let mint_only = a.flag(&["--mint-only"]);
    let mut pos = a.positionals()?.into_iter();
    let Some(node) = pos.next() else { return Err(ArgError::new("missing <node>")) };
    let ip = pos.next();
    if let Some(extra) = pos.next() {
        return Err(ArgError::new(format!("unexpected argument `{extra}`")));
    }
    Ok((node, ip, days, mint_only))
}

/// `noo security pki issue-node <node> [ip] [--days N] [--mint-only]` —
/// issue a node cert AND deliver it over the pull rail, waiting for the node
/// to report it applied.
///
/// Delivery is the default. Issuing
/// writes the CONTROLLER's disk and touches no node, so the old two-step
/// form left the operator holding a fresh cert while the node carried on
/// presenting the old one — exactly what happened re-issuing host9 for an
/// address change: every inference to it kept failing on a rejected
/// handshake until a provision carried the cert over. Nobody wants a cert
/// that exists only on the controller, so that is no longer what the verb
/// does by default.
///
/// `--mint-only` keeps the local-only primitive for the cases that genuinely
/// need it: provisioning a FRESH node (the bundle carries the certs itself,
/// and push-nodes is the wrong tool there — it is a RE-KEY that restarts an
/// agent which does not exist yet; found live 2026-08-18 when push-nodes
/// aborted a provision trying to restart a missing unit), and pre-minting
/// for a node that is offline now and will collect later.
pub fn pki_issue_node(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (node, ip, days, mint_only) = parse_issue_node_with(&mut Args::new(args))?;
    issue_node_with(g, node, ip, days, mint_only, &[])
}

/// The one mint path for a node leaf: `pki issue-node`, and provision's
/// re-issue (i1074 C), which passes the `carried` IPs (`provision::carry_for`:
/// the current leaf's IPs this node is still registered or dialed at,
/// never the node's own report). `carried` is empty for every other caller.
pub(crate) fn issue_node_with(g: &Globals, node: String, ip: Option<String>, days: i64, mint_only: bool, carried: &[String]) -> Result<i32, Unhandled> {
    // The address goes into the cert's SANs, and the gateway rejects a
    // handshake to a name or address the cert does not carry — so getting
    // this wrong is not cosmetic.
    //
    // It used to read the ansible inventory and fall back to "0.0.0.0"
    // when the node was not in it. That file is retired, so the fallback
    // had become the normal path: certs were being issued naming an
    // address no node has. Worse, it defeats the drift check that
    // re-issues on a changed address — the re-issue would produce the
    // same useless SAN and the node would still fail every inbound
    // handshake.
    //
    // Resolve from the tailnet, which is the address the agent actually
    // registers, and REFUSE rather than invent one.
    //
    // i11a: the controller's own node keeps the controller names on every
    // re-issue, and its tailnet address is this device's, not whichever
    // tailnet device happens to share its node name.
    let role = crate::pki::NodeRole::of(&node);
    let Some(ip) = ip.or_else(|| role.tailnet_ip4(&node)) else {
        fail(
            g.json,
            ExitCode::Generic,
            "no_address",
            &format!(
                "cannot determine an address for '{node}' — pass it explicitly \
                 (`noo security pki issue-node {node} <ip>`). Issuing a cert without \
                 the node's real address produces one that fails every inbound \
                 handshake by name"
            ),
            None,
        );
    };

    let ca = ClusterCa::new(pki_dir());
    if !ca.ca_exists() {
        fail(g.json, ExitCode::Generic, "no_ca", "no cluster CA found — run 'noo onboard' first", None);
    }
    // #79: the tailnet IP is the address the agent registers — a node
    // cert without it fails every gpu_health/dispatch probe by name.
    let mut ts_ip: Vec<String> = role.tailnet_ip4(&node).into_iter().collect();
    ts_ip.extend(carried.iter().cloned());
    match ca.issue_node_cert(&node, &ip, days, &["node-agent".to_string()], &ts_ip, &role) {
        Ok((crt, key)) => {
            if !mint_only {
                // Deliver over the rail and let the NODE be the judge:
                // `ok()` is true only for a cert the node presents or a
                // bundle it reported applying. A staged-but-unconfirmed
                // delivery exits non-zero, because "the cert exists on the
                // controller" is not the outcome anyone ran this for.
                let d = deliver_node_certs(g, &ca, &node);
                let ok = d.ok();
                if g.json {
                    println!("{}", serde_json::json!({
                        "status": if ok { "ok" } else { "undelivered" },
                        "node": node, "crt": crt, "key": key,
                        "delivered": ok, "delivery": d.label(),
                    }));
                } else {
                    ui::done(&format!("issued cert for {node}: {}", crt.display()));
                    delivery_line(&node, &d);
                    if !ok {
                        ui::guide(&[
                            (&format!("noo cluster provision {node} --wait"), "retry delivery over the rail"),
                            (&format!("noo security pki push-nodes {node}"), "re-stages the cert on the pull rail for this node"),
                        ]);
                    }
                }
                return Ok(if ok { 0 } else { 1 });
            }
            if g.json {
                // `delivered` is stated, not implied. Issuing writes the
                // controller's disk and touches no node — a caller that
                // reads "status: ok" as "the node has it" is the fu72 #6
                // mistake in a different colour.
                println!("{}", serde_json::json!({
                    "status": "ok", "node": node, "crt": crt, "key": key,
                    "delivered": false,
                }));
            } else {
                // The sibling `pki rotate` has said "the node still runs its
                // old cert" since fu72 #6; this one said only "issued", and
                // its hint called provision "the full bundle path, if the
                // node is not enrolled yet" — wrong, and the reason a
                // re-issue for an ADDRESS CHANGE reads as finished when the
                // node has not been told anything (host9, 2026-09-04:
                // re-issued, still presenting the old cert, every inference
                // to it failing).
                ui::done(&format!(
                    "issued cert for {node}: {}  {}",
                    crt.display(),
                    ui::muted("local files only: the node still runs its old cert")
                ));
                ui::guide(&[
                    (&format!("noo security pki issue-node {node}"), "issue AND deliver — the normal form; this run wrote local files only"),
                    (&format!("noo cluster provision {node} --wait"), "delivers what is already on disk and waits for the node to confirm"),
                    ("noo security pki status", "confirms the new expiry"),
                ]);
            }
            Ok(0)
        }
        Err(e) => fail(g.json, ExitCode::Generic, "issue_failed", &e, None),
    }
}

/// `push-nodes`' arguments.
pub(crate) struct PushNodesArgs {
    pub only: Option<String>,
    pub days: i64,
    pub yes: bool,
    pub allow: Vec<String>,
    pub prove: bool,
}

pub(crate) fn parse_push_nodes_with(a: &mut Args) -> Result<PushNodesArgs, ArgError> {
    let days = positive_days(a, &["--days"], crate::pki::DEFAULT_DAYS)?;
    let yes = a.flag(&["--yes", "--force", "-y"]);
    let allow = a.values(&["--allow-shared-address"])?;
    let prove = a.flag(&["--prove"]);
    let only = a.maybe_one("<node>")?;
    Ok(PushNodesArgs { only, days, yes, allow, prove })
}

/// The address and port `--prove` dials: the host and port of the node's
/// `agent_url` in the registry, the address the gateway dials. Loopback is
/// never proven (every leaf carries it). Pure.
pub(crate) fn prove_target(node: &str, registry: &[serde_json::Value]) -> Result<(String, u16), String> {
    let n = registry
        .iter()
        .find(|n| n["id"].as_str().is_some_and(|id| id.eq_ignore_ascii_case(node)))
        .ok_or_else(|| format!("node '{node}' is not registered with this controller"))?;
    let url = n["agent_url"].as_str().ok_or_else(|| format!("'{node}' has reported no agent_url yet: nothing to prove"))?;
    let host = url_host_of(url).ok_or_else(|| format!("'{node}''s agent_url {url} has no host"))?;
    // An IP literal only: a name would prove whatever DNS answered at that
    // moment, slip past the claim check (which compares addresses), and be
    // routed as public in verify (97, #1457).
    if host.parse::<std::net::IpAddr>().is_err() {
        return Err(format!(
            "'{node}''s agent_url {url} names a host name, not an address: --prove needs an address. \
             Set the node's agent_url to its IP; the plain `noo security pki push-nodes {node}` mints only \
             its enrollment, tailnet or current-leaf address"
        ));
    }
    if is_loopback_addr(&host) {
        return Err(format!("'{node}''s agent_url {url} is a loopback address: there is nothing to prove there"));
    }
    let authority = url.split("//").nth(1).and_then(|r| r.split('/').next()).unwrap_or("");
    // `[v6]:port` takes the port after `]:`; `host:port` after the last `:`.
    let port_text = match authority.strip_prefix('[') {
        Some(rest) => rest.split_once("]:").map(|(_, p)| p),
        None => authority.rsplit_once(':').map(|(_, p)| p),
    };
    let port = match port_text {
        Some(p) => p.parse::<u16>().map_err(|_| format!("'{node}''s agent_url {url} has no valid port"))?,
        None => 443,
    };
    Ok((host, port))
}

/// `push-nodes <node> --prove` (i1074 A): re-issue the node's leaf for the
/// address the gateway dials it at, only once that address is PROVEN to be
/// served by this node (`node_prove::prove_node_at`: the node's current key,
/// pinned by SPKI, signs a TLS 1.3 handshake there). In order: the address
/// is refused if another node claims it; the dial-back; the claim checked
/// AGAIN (a registration may have raced the dial); the mint, for exactly the
/// dialled address (plus the controller's own view of its tailnet IP); the
/// delivery over the birth-key rail. A fresh key pair every time. A leaf that
/// already covers the dialled address is still dialled back (i1310): a proven
/// one answers "nothing to re-issue" (exit 0, `proven: true`), one that does
/// not prove fails `not_proven`, so `--prove` never succeeds unproven.
fn pki_push_node_prove(g: &Globals, node: &str, days: i64, yes: bool) -> Result<i32, Unhandled> {
    use crate::output::{fail, ExitCode};
    let ca = ClusterCa::new(pki_dir());
    if !ca.ca_exists() {
        fail(g.json, ExitCode::Generic, "no_ca", "no cluster CA found — run 'noo security pki init' (or 'noo onboard') first", None);
    }
    let local_hostname = Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if node.eq_ignore_ascii_case(&local_hostname) {
        fail(g.json, ExitCode::Generic, "self_node",
            &format!("'{node}' is this controller's own node: its cert rides its provision bundle, not this push"),
            Some(&format!("noo cluster provision {node}")));
    }
    let registry = || -> Vec<serde_json::Value> {
        crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10).and_then(|b| b["nodes"].as_array().cloned()).unwrap_or_default()
    };
    let before = registry();
    let (host, port) = match prove_target(node, &before) {
        Ok(t) => t,
        Err(e) => fail(g.json, ExitCode::Generic, "no_target", &e, Some("noo cluster status")),
    };
    // (a) Never an address another node holds.
    if let Some(other) = address_claimed_by_other(node, &host, &node_address_claims(&before, &local_leaf_ips)) {
        fail(g.json, ExitCode::Generic, "address_claimed",
            &format!("{host} is also {other}'s (registered, dialed, or in its leaf): a certificate for it would let {node} answer as {other}. Investigate; nothing was issued"),
            None);
    }
    let leaf = ca.dir.join("nodes").join(node).join("node.crt");
    let leaf_pem = match std::fs::read(&leaf) {
        Ok(b) => b,
        Err(e) => fail(g.json, ExitCode::Generic, "no_leaf",
            &format!("{}: {e}: there is no current leaf to prove with", leaf.display()),
            Some(&format!("noo cluster provision {node}"))),
    };
    let covered = ClusterCa::cert_names(&leaf).is_ok_and(|n| n.ips.iter().chain(n.dns.iter()).any(|a| a.eq_ignore_ascii_case(&host)));
    if !g.json {
        println!("{}", ui::phase("plan"));
        let then = if covered { "its certificate already covers the address, so nothing is re-issued" } else { "then re-issue its certificate for it" };
        println!("  {}", ui::muted(&format!("prove that {host}:{port} is served by {node}; {then}")));
    }
    // (b) The dial-back, pinned to the node's own current leaf. It runs for
    // a leaf that already covers the address too (i1310): only a proven one
    // is "nothing to re-issue".
    let ca_pem = std::fs::read(ca.ca_cert_path()).unwrap_or_default();
    if let Err(why) = super::node_prove::prove_node_at(&ca_pem, &leaf_pem, &host, port, std::time::Duration::from_secs(10)) {
        // A leaf that has EXPIRED cannot prove (the chain check is at now):
        // that node is re-keyed with the explicit push (97, #1457).
        let expired = why.to_ascii_lowercase().contains("expired");
        fail(g.json, ExitCode::Generic, "not_proven",
            &format!("{host}:{port} did not prove to be {node}: {why}. Nothing was issued"),
            expired.then(|| format!("noo security pki push-nodes {node}   # an expired leaf cannot prove; the explicit push re-keys it")).as_deref());
    }
    if !g.json {
        println!("{}", ui::sub(&ui::status_line(Glyph::Ok, &format!("{host}:{port} answered with {node}'s own key"))));
    }
    if covered {
        if g.json {
            println!("{}", serde_json::json!({"ok": true, "node": node, "address": host, "changed": false, "proven": true}));
        } else {
            ui::close_done(&format!("{node}'s certificate already covers {host}, and {host}:{port} answered with {node}'s own key: nothing to re-issue"));
        }
        return Ok(0);
    }
    // Asked only before a mint: the proof itself changes nothing.
    super::confirm_destructive(g, yes, "re-key", node);
    // (c) The claim again, at mint time: a registration may have raced the dial.
    if let Some(other) = address_claimed_by_other(node, &host, &node_address_claims(&registry(), &local_leaf_ips)) {
        fail(g.json, ExitCode::Generic, "address_claimed",
            &format!("{host} was claimed by {other} while {node} was being proven. Nothing was issued"),
            None);
    }
    // The mint: exactly the dialled address (and the controller's own view
    // of the node's tailnet IP, as every issue carries), with a fresh key.
    let ts_ip: Vec<String> = ClusterCa::tailscale_ip4(node).into_iter().collect();
    if let Err(e) = ca.issue_node_cert(node, &host, days, &["node-agent".to_string()], &ts_ip, &crate::pki::NodeRole::Worker) {
        fail(g.json, ExitCode::Generic, "issue_failed", &format!("cert issuance failed: {e}"), None);
    }
    // (d) Delivery over the birth-key rail, as every push.
    let outcome = deliver_node_certs(g, &ca, node);
    if g.json {
        println!("{}", serde_json::json!({"ok": outcome.ok(), "node": node, "address": host, "changed": true, "proof": "dialback-leaf"}));
    } else {
        delivery_line(node, &outcome);
        if outcome.ok() {
            ui::close_done(&format!("{node} proven at {host} and re-keyed for it"));
            ui::guide(&[("noo cluster verify", "the agent certificate row reads OK once the node applies its bundle")]);
        } else {
            ui::close_failed(&format!("{node}: the certificate was issued but not delivered"), Some(&format!("noo cluster provision {node}")));
        }
    }
    Ok(if outcome.ok() { 0 } else { 1 })
}

/// The host of an `agent_url` (`https://HOST:PORT`): brackets and port off.
pub(crate) fn url_host_of(url: &str) -> Option<String> {
    let authority = url.split("//").nth(1)?.split('/').next()?;
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty()).then(|| host.to_string())
}

fn is_loopback_addr(a: &str) -> bool {
    a.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Each node's claim on addresses: its registered `ip` / `ip_address`, the
/// host of its `agent_url`, and the IP SANs of its leaf in this controller's
/// PKI (`leaf_ips`). Loopback is left out: every leaf carries 127.0.0.1.
pub(crate) fn node_address_claims(nodes: &[serde_json::Value], leaf_ips: &dyn Fn(&str) -> Vec<String>) -> Vec<(String, Vec<String>)> {
    nodes
        .iter()
        .filter_map(|n| {
            let id = n["id"].as_str()?.to_string();
            let mut addrs: Vec<String> = ["ip", "ip_address"].iter().filter_map(|k| n[*k].as_str().map(|a| a.trim().to_string())).collect();
            addrs.extend(n["agent_url"].as_str().and_then(url_host_of));
            addrs.extend(leaf_ips(&id));
            addrs.retain(|a| !a.is_empty() && !is_loopback_addr(a));
            addrs.sort();
            addrs.dedup();
            Some((id, addrs))
        })
        .collect()
}

/// The OTHER node, if any, that already claims `addr` (registered, dialed, or
/// a SAN in its leaf). A leaf naming another node's address lets its holder
/// answer as that node to whatever dials the address: the gateway pins no
/// node identity, only the SAN. So a certificate for such an address is never
/// issued on a remedy's word (i1045).
pub(crate) fn address_claimed_by_other(node: &str, addr: &str, claims: &[(String, Vec<String>)]) -> Option<String> {
    let addr = addr.trim();
    if addr.is_empty() || is_loopback_addr(addr) {
        return None;
    }
    claims
        .iter()
        .find(|(id, addrs)| !id.eq_ignore_ascii_case(node) && addrs.iter().any(|a| a.eq_ignore_ascii_case(addr)))
        .map(|(id, _)| id.clone())
}

/// May push-nodes mint a leaf for `node` at `host` (i1174)? Only for a
/// VETTED address: the node's enrollment address (`used_by_ip`, seen by the
/// controller when the node redeemed its token), its tailnet address, an
/// address its current CA-signed leaf already carries, or its own name. The
/// dialed host is what the node's heartbeat reported; an address that is
/// none of these is refused with the proof remedy (`--prove` mints it once
/// the node at that address shows it holds the node's current key).
pub(crate) fn vetted_push_address(
    node: &str,
    host: &str,
    enrollment_ip: Option<&str>,
    tailnet_ips: &[String],
    leaf_ips: &[String],
) -> Result<(), String> {
    let norm = |s: &str| s.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    let h = norm(host);
    let vetted = h == norm(node)
        || enrollment_ip.is_some_and(|e| norm(e) == h)
        || tailnet_ips.iter().any(|t| norm(t) == h)
        || leaf_ips.iter().any(|l| norm(l) == h);
    if vetted {
        return Ok(());
    }
    Err(format!(
        "{host} is not {node}'s enrollment, tailnet or current-leaf address; if {node} moved there, prove it: `noo security pki push-nodes {node} --prove`"
    ))
}

/// The leaf IP SANs of `node` in this controller's PKI (empty when unreadable).
pub(crate) fn local_leaf_ips(node: &str) -> Vec<String> {
    ClusterCa::cert_names(&pki_dir().join("nodes").join(node).join("node.crt")).map(|n| n.ips).unwrap_or_default()
}

/// `noo security pki push-nodes [NODE] [--days N] [--yes]` — re-issue each
/// registered fleet node's cert (plus the current ca.crt) and stage a
/// CA-signed cert bundle on the pull rail for it to collect.
///
/// This is the missing half of CA rotation: re-onboard regenerates the
/// cluster CA, and every remote agent then crash-retries with "certificate
/// signed by unknown authority" while `cluster status` just shows OFFLINE —
/// certs only ever reached nodes during a full node provisioning run
/// (2026-08-06, handoff item 10). Delivery is the pull rail, and only the
/// pull rail (operator, 2026-09-05): the controller has no privileged path
/// into a node any more, so there is no SSH or scp fallback. A node with no
/// birth cert on record predates the rail and must be re-enrolled
/// (`noo enroll` on the node) before its certs can be delivered.
///
/// `deliver_node_certs` is the same helper `pki issue-node` uses, so the two
/// cannot drift. The node applies the bundle and restarts its own
/// node-agent (host unit or container, whichever the node runs) — nothing
/// here reaches into the node to restart anything.
pub fn pki_push_nodes(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let PushNodesArgs { only, days, yes, allow, prove } = parse_push_nodes_with(&mut Args::new(args))?;
    if prove {
        let Some(node) = only.as_deref() else {
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "usage", "--prove takes exactly one node: noo security pki push-nodes <node> --prove", None);
        };
        if !allow.is_empty() {
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "usage",
                "--prove and --allow-shared-address do not go together: a proven address is never one another node holds", None);
        }
        return pki_push_node_prove(g, node, days, yes);
    }

    let ca = ClusterCa::new(pki_dir());
    if !ca.ca_exists() {
        crate::output::fail(
            g.json,
            crate::output::ExitCode::Generic,
            "no_ca",
            "no cluster CA found — run 'noo security pki init' (or 'noo onboard') first",
            None,
        );
    }

    let local_hostname = Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let nodes: Vec<(String, String, String)> = fleet_nodes_from_registry(g)
        .into_iter()
        // The controller's own certs are local files — nothing to push.
        .filter(|(name, _, _)| !name.eq_ignore_ascii_case(&local_hostname))
        .filter(|(name, _, _)| only.as_deref().is_none_or(|o| o.eq_ignore_ascii_case(name)))
        .collect();
    if nodes.is_empty() {
        // i11a: the controller's own node is not "unregistered", it is
        // delivered by a different lane. Say which.
        if let Some(o) = only.as_deref().filter(|o| o.eq_ignore_ascii_case(&local_hostname)) {
            crate::output::fail(
                g.json,
                crate::output::ExitCode::Generic,
                "self_node",
                &format!("'{o}' is this controller's own node: its cert rides its provision bundle, not this push"),
                Some(&format!("noo cluster provision {o}   (re-issues it with the controller names and stages it over the rail)")),
            );
        }
        let msg = match &only {
            Some(o) => format!("node '{o}' is not registered with this controller"),
            None => "no remote nodes registered with this controller".to_string(),
        };
        crate::output::fail(g.json, crate::output::ExitCode::Generic, "no_nodes", &msg, None);
    }

    if !g.json {
        println!("{}", ui::phase("plan"));
        println!("  {}", ui::muted(&format!("pushing cluster CA + node certs to {} node(s)", nodes.len())));
        for (name, host, user) in &nodes {
            println!("  {}  {name}  {}", ui::glyph(Glyph::Bullet), ui::muted(&format!("{user}@{host}")));
        }
    }
    super::confirm_destructive(g, yes, "re-key and restart the agent on", "these nodes");

    if !g.json {
        println!("{}", ui::phase("push"));
    }
    // Every node's claim on an address, read once: a leaf is never issued for
    // an address another node registered, is dialed at, or holds a SAN for.
    let registry: Vec<serde_json::Value> = crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10)
        .and_then(|b| b["nodes"].as_array().cloned())
        .unwrap_or_default();
    let claims = node_address_claims(&registry, &local_leaf_ips);
    // The enrollment records, read once: each node's enrollment address is
    // one of the addresses push-nodes may mint (i1174).
    let tokens: Vec<serde_json::Value> = crate::http::get_json_opt(g, "/api/security/bootstrap-tokens", true, 15)
        .and_then(|b| b["tokens"].as_array().cloned())
        .unwrap_or_default();
    let mut failed: Vec<String> = Vec::new();
    for (name, host, _user) in &nodes {
        if let Some(other) = address_claimed_by_other(name, host, &claims) {
            if !allow.iter().any(|a| a.trim() == host.trim()) {
                if !g.json {
                    println!("{}", ui::item(name));
                    println!("{}", ui::sub(&ui::status_line(Glyph::Err, &format!(
                        "REFUSED: {host} is also {other}'s (registered, dialed, or in its leaf); a certificate for it would let {name} answer as {other}. \
                         Investigate; if it is really shared: --allow-shared-address {host}"))));
                }
                failed.push(name.clone());
                continue;
            }
        }
        // i1174: mint only a vetted address. `--allow-shared-address`
        // answers a claim only; it never waives the vetted-address rule.
        // `--prove` (#1457) is the only exemption, by not entering this loop.
        let ts_ip: Vec<String> = ClusterCa::tailscale_ip4(name).into_iter().collect();
        let enrolled = super::provision::latest_redemption(&tokens, name)
            .and_then(|t| t.get("used_by_ip").and_then(|v| v.as_str()))
            .map(str::to_string);
        if let Err(why) = vetted_push_address(name, host, enrolled.as_deref(), &ts_ip, &local_leaf_ips(name)) {
            if !g.json {
                println!("{}", ui::item(name));
                println!("{}", ui::sub(&ui::status_line(Glyph::Err, &format!("REFUSED: {why}"))));
            }
            failed.push(name.clone());
            continue;
        }
        if !g.json {
            println!("{}", ui::item(name));
            println!("{}", ui::sub(&ui::status_line(Glyph::Step, "issuing the node certificate")));
        }
        // The local controller node is filtered out above; this is a worker.
        let role = crate::pki::NodeRole::Worker;
        if let Err(e) = ca.issue_node_cert(name, host, days, &["node-agent".to_string()], &ts_ip, &role) {
            if !g.json {
                println!("{}", ui::sub(&ui::status_line(Glyph::Err, &format!("cert issuance failed: {e}"))));
            }
            failed.push(name.clone());
            continue;
        }
        // Delivery is the pull rail, and only the pull rail: the CA-signed
        // bundle is staged end-to-end encrypted to the node's birth cert and
        // the node's fetch timer collects it. `deliver_node_certs` is the
        // same helper `pki issue-node` uses, so the two cannot drift.
        //
        // This replaced two SSH lanes — `noo-gate apply` over the controller
        // key, and an ATTENDED scp + `sudo install` that prompted for a
        // password on every node. Both are gone: the controller has no
        // privileged path into a node (operator, 2026-09-05). The rail is
        // also strictly better here, because it reaches a node that is
        // offline right now — the bundle waits, and SSH never could.
        let outcome = deliver_node_certs(g, &ca, name);
        if !g.json {
            delivery_line(name, &outcome);
        }
        if !outcome.ok() {
            failed.push(name.clone());
        }
    }

    if g.json {
        let pushed: Vec<&str> = nodes
            .iter()
            .map(|(n, _, _)| n.as_str())
            .filter(|n| !failed.iter().any(|f| f == n))
            .collect();
        println!(
            "{}",
            serde_json::json!({"ok": failed.is_empty(), "pushed": pushed, "failed": failed})
        );
    } else if failed.is_empty() {
        ui::close_done(&format!("all {} node(s) re-keyed", nodes.len()));
        ui::guide(&[("noo security pki status", "confirms every node cert is on the new expiry")]);
    } else {
        ui::close_failed(&format!("{} node(s) failed: {}", failed.len(), failed.join(", ")), Some("noo security pki push-nodes"));
    }
    Ok(if failed.is_empty() { 0 } else { 1 })
}

// ── who a signing-key rollout is FOR, and what counts as proof ──────────
//
// Both of these are pure, and both are pure because the first cut of each
// was wrong in a way only a live run showed.

/// The controller's PKI node directories, split against the node REGISTRY.
///
/// Live finding on host8, 2026-09-12: the first cut enumerated
/// `<pki>/nodes/*`, and `host8` had been removed from the registry by
/// `noo cluster forget` months earlier while its key material stayed on
/// disk. The rollout counted that directory as a node, could never deliver
/// to it, and reported it as a STRAGGLER — so the operator was told the
/// fleet was not rolled, with a node name that no longer exists, and the
/// only way through was to delete the directory by hand.
///
/// The registry is the authority for "which nodes exist" — it is what
/// `noo cluster status` shows and what the gateway will stage a bundle
/// for. A directory is only ever *material*. The two disagree in both
/// directions and each direction means something different:
///
///   * dir, no registry entry  → ORPHANED MATERIAL. Not a straggler:
///     there is no node to fail. Report it with the purge command.
///   * registry entry, no dir  → a node whose cert was never issued on
///     this controller. It is still a rollout target (the signing key is
///     not a certificate and needs no `node.crt`), so it is not called
///     out as a problem — but it is surfaced, because it usually means
///     this is not the controller that provisioned it.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct RolloutTargets {
    /// Registered, not this host, and matching `only` if one was given.
    pub(crate) nodes: Vec<String>,
    /// PKI dirs with no registered node.
    pub(crate) orphaned: Vec<String>,
    /// Registered nodes with no PKI dir on this controller.
    pub(crate) no_material: Vec<String>,
}

/// May a rollout name `name` although the registry does not know it yet?
///
/// Only an agent registers, and a pull-rail node has no agent until its
/// first bundle; that bundle needs the signing key, and the key went only
/// to registered nodes. A first-time pull node could therefore never be
/// provisioned (i545 finding 102, an outside tester's second machine: three
/// good redeems, `'ctrl' is not a registered node` every time). Our fleet
/// never hit it because every node adopted before the rule existed.
///
/// The answer is yes only for the node's NEWEST redeemed record, and only
/// when that record is live (`is_live_enrollment`: used, a birth cert the
/// bundle is encrypted to, not revoked) and names this exact node. The
/// newest record of ANY state is the one judged: `latest_redemption` skips
/// revoked rows first, so a node forgotten after an earlier enrollment
/// would otherwise fall back to the older, still-unrevoked one. A token
/// minted but never redeemed, another node's record, a record with no
/// birth cert, and a forgotten node are all refused. This key decides who
/// receives the fleet signing key.
pub(crate) fn admit_enrolled_target(toks: &[serde_json::Value], name: &str) -> bool {
    toks.iter()
        .filter(|t| t.get("node_name").and_then(|v| v.as_str()) == Some(name))
        .filter(|t| t.get("used_at").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()))
        .max_by_key(|t| t.get("used_at").and_then(|v| v.as_str()).unwrap_or("").to_string())
        .is_some_and(|t| {
            crate::commands::provision::is_live_enrollment(t)
                && t.get("used_by_ip").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty())
        })
}

/// The names a rollout may target: the registry, plus the ONE node named on
/// the command line when the registry does not know it but
/// `admit_enrolled_target` does. A whole-fleet rollout stays the registry:
/// an enrollment is admitted by name, never swept in.
pub(crate) fn rollout_names(
    mut registered: Vec<String>,
    only: Option<&str>,
    toks: &[serde_json::Value],
) -> Vec<String> {
    if let Some(o) = only {
        if !registered.iter().any(|r| r.eq_ignore_ascii_case(o)) && admit_enrolled_target(toks, o) {
            registered.push(o.to_string());
        }
    }
    registered
}

pub(crate) fn split_rollout_targets(
    registered: &[String],
    pki_dirs: &[String],
    hostname: &str,
    only: Option<&str>,
) -> RolloutTargets {
    let is_self = |n: &str| n.eq_ignore_ascii_case(hostname);
    let wanted = |n: &str| only.is_none_or(|o| o.eq_ignore_ascii_case(n));
    let known = |n: &str| registered.iter().any(|r| r.eq_ignore_ascii_case(n));

    // The controller's own box is a TARGET when it is a registered node.
    //
    // It used to be filtered out by hostname, from back when a controller was
    // never also a node. The self-node lane made it one, and the exclusion
    // then became a hole with a deadline: the controller's own node polls and
    // applies bundles like any other, but could never be handed the fleet
    // signing key, so it verified every bundle on the CA-signed compatibility
    // lane — and that lane is removed next release. host8 on 2026-09-12:
    // `rotate-signing-key host8` answered "not registered with this
    // controller" while `cluster status` listed it Online, and its stored
    // apply message was the CA-lane warning. Closing the arm would have
    // stopped the controller's own node applying anything, on every
    // standalone install, which is the default shape.
    //
    // It stays out of `orphaned` either way: the controller's own key
    // material is not a forgotten node's leftovers.
    let mut t = RolloutTargets {
        nodes: registered.iter().filter(|n| wanted(n)).cloned().collect(),
        // The controller's own material is not orphaned, whether or not the
        // controller registers itself as a node.
        orphaned: pki_dirs.iter().filter(|d| !is_self(d) && !known(d)).cloned().collect(),
        no_material: registered
            .iter()
            .filter(|n| !is_self(n) && wanted(n))
            .filter(|n| !pki_dirs.iter().any(|d| d.eq_ignore_ascii_case(n)))
            .cloned()
            .collect(),
    };
    t.nodes.sort();
    t.orphaned.sort();
    t.no_material.sort();
    t
}

/// Did this delivery PROVE the node installed the signing key — and if
/// not, is that the NODE's fault or the REPORT LANE's?
///
/// Three findings shaped this, and all three are the same mistake in
/// different clothes: treating an absent signal as a signal.
///
/// **1. `ok()` is not proof.** `CertDelivery::ok()` counts `Collected` —
/// "the node fetched the bundle and is still online" — as delivered. That
/// is right for a cert, because the node's own heartbeat will contradict
/// it if it is wrong. It is wrong here: writing the `signing-adopted`
/// marker on a collection makes the controller sign every later bundle
/// with a key the node may not hold, and a node that cannot verify a
/// bundle refuses ALL of them.
///
/// **2. Some nodes cannot report at all.** The darwin fetcher never POSTed
/// `/bootstrap/bundle/<node>/applied` (R46, fixed on dev in `53e1495e`) —
/// but every Mac still running `noo-cli` ≤ 0.5.27 sends nothing, on
/// success OR failure. host6 is one.
///
/// **3. So "no report" must not be a straggler.** If it were, those Macs
/// would be permanent stragglers, and they would block the C4 gate that
/// closes the CA-signed bundle lane next release — a gate held open
/// forever by nodes that are very probably fine. The blocking set has to
/// be the nodes that *can* speak and did not say yes, not the nodes that
/// cannot speak.
///
/// Hence the classification takes TWO inputs: the delivery outcome, and
/// whether this node has ever reported an apply at all. The second is what
/// separates "silent because it cannot talk" from "silent because it
/// failed", and it is a property of the node's build, not of this bundle.
///
/// One thing deliberately NOT excused: a bundle that was never collected.
/// `fetched_at` is recorded by the GATEWAY when the fetcher pulls the
/// blob, so it is observable whether or not the node can report — an
/// un-collected bundle is a real delivery failure even on a silent node.
#[derive(Debug, PartialEq)]
pub(crate) enum Adoption {
    /// The node ran noo-apply on this exact bundle and reported exit 0.
    Adopted,
    /// The bundle reached the node, and this node has never reported an
    /// apply for anything — its CLI predates the report lane. The marker
    /// is NOT written (so it keeps receiving CA-signed bundles, the safe
    /// direction), and it is NOT a straggler: there is no evidence against
    /// it, only an absence of evidence for it.
    NoReport,
    /// A node that CAN report and did not adopt, or any node whose bundle
    /// was never collected. The only class that blocks.
    NotAdopted,
}

impl Adoption {
    /// Does this outcome hold the CA-signed lane open? Only a real
    /// straggler does. `NoReport` is unresolved, not failing.
    pub(crate) fn blocks_the_gate(&self) -> bool {
        matches!(self, Adoption::NotAdopted)
    }
}

/// `reports_applies` — has this node EVER reported an apply, for any
/// bundle (`node_reports_applies`)? Not "did it report this one".
pub(crate) fn adoption_of(d: &CertDelivery, reports_applies: bool) -> Adoption {
    match d {
        CertDelivery::Applied | CertDelivery::Verified => Adoption::Adopted,
        // It got there. Whether that silence means anything depends on
        // whether this node can speak.
        CertDelivery::Collected if !reports_applies => Adoption::NoReport,
        CertDelivery::Collected => Adoption::NotAdopted,
        // Never collected, or never staged. Gateway-side facts, true
        // regardless of what the node can say.
        CertDelivery::Staged
        | CertDelivery::FetchedUnconfirmed
        | CertDelivery::SkippedPending
        | CertDelivery::Failed(_) => {
            Adoption::NotAdopted
        }
    }
}

/// `noo security pki rotate-signing-key` — mint (or re-mint) the fleet
/// code-signing key and deliver its PUBLIC half to every node.
///
/// Until this ran, one key did two jobs: it issued every mTLS
/// identity in the cluster AND it signed the bundles that put root code
/// (`noo-node-agent`, `noo-hostd`, `noo-apply` itself, fleet secrets) on
/// every box. Splitting them means the code-signing half can be rotated
/// without re-issuing a single certificate — which is what this verb does.
///
/// The rollover bundle is signed with the **CA key**, on purpose: it is the
/// only anchor a node that has not adopted (or is being moved off a retired
/// signing key) can still verify. It carries `signing-pub` and NOTHING else
/// The CA delivers a public key, never code. A node that
/// already holds a signing key also needs that key's countersignature
/// (`sign_and_tar` writes one per retained key).
///
/// Adoption is per-node and recorded on this controller
/// (`<pki>/nodes/<node>/signing-adopted`). A node that does not confirm
/// keeps getting CA-signed bundles — nothing breaks, it just has not moved
/// yet. Re-run for the stragglers.
/// `[NODE] [--force|--yes|-y] [--deliver-only]` → (only, yes, reuse).
pub(crate) fn parse_rotate_signing_key(args: &[String]) -> Result<(Option<String>, bool, bool), Unhandled> {
    crate::args::refuse_lone_dash(args)?;
    Ok(parse_rotate_signing_key_with(&mut Args::new(args))?)
}

pub(crate) fn parse_rotate_signing_key_with(a: &mut Args) -> Result<(Option<String>, bool, bool), ArgError> {
    // `--force` is an old spelling of `--yes`, still accepted, not documented.
    let yes = a.flag(&["--yes", "-y", "--force"]);
    // The bootstrap case: a cluster that has a signing key already (minted
    // with the CA, or lazily on a push) but whose nodes have never been
    // handed the public half. Nothing is rotated; the existing key is
    // delivered.
    let reuse = a.flag(&["--deliver-only"]);
    Ok((a.maybe_one("<node>")?, yes, reuse))
}

pub fn pki_rotate_signing_key(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (only, yes, reuse) = parse_rotate_signing_key(args)?;

    let ca = ClusterCa::new(pki_dir());
    if !ca.ca_exists() {
        fail(g.json, ExitCode::Generic, "no_ca",
            "no cluster CA found — run 'noo security pki init' (or 'noo onboard') first", None);
    }

    let hostname = local_hostname();

    // The REGISTRY is the authority for which nodes exist, not the PKI
    // directory (see `split_rollout_targets`). An unreachable gateway must
    // fail here: `fleet_nodes_from_registry` returns an empty vec on any
    // transport trouble, and "no nodes" would otherwise read as "the whole
    // fleet is rolled" and exit 0.
    if crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10).is_none() {
        fail(g.json, ExitCode::Generic, "gateway_unreachable",
            "cannot reach the gateway, so the node registry cannot be read — refusing to \
             report a rollout against an empty fleet. Start the gateway and re-run.",
            Some("noo health"));
    }
    let registered: Vec<String> =
        fleet_nodes_from_registry(g).into_iter().map(|(n, _, _)| n).collect();
    // A named node the registry does not know yet may still be a first-time
    // pull node waiting for this very key (`admit_enrolled_target`). The
    // enrollment list is read only then; an unreadable list admits nobody.
    let named_unregistered = only
        .as_deref()
        .is_some_and(|o| !registered.iter().any(|r| r.eq_ignore_ascii_case(o)));
    let toks: Vec<serde_json::Value> = if named_unregistered {
        crate::http::get_json_opt(g, "/api/security/bootstrap-tokens", true, 15)
            .and_then(|d| d["tokens"].as_array().cloned())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let registered = rollout_names(registered, only.as_deref(), &toks);
    let pki_dirs: Vec<String> = std::fs::read_dir(ca.dir.join("nodes"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    let targets = split_rollout_targets(&registered, &pki_dirs, &hostname, only.as_deref());
    let nodes = targets.nodes.clone();

    if let Some(o) = only.as_deref() {
        if nodes.is_empty() {
            let detail = if targets.orphaned.iter().any(|d| d.eq_ignore_ascii_case(o)) {
                format!(
                    "'{o}' is not a registered node — but {} holds key material for that name. \
                     That is orphaned material from a forgotten node, not a node to roll; \
                     purge it with `rm -rf {}`.",
                    ca.dir.join("nodes").display(),
                    ca.dir.join("nodes").join(o).display()
                )
            } else {
                format!(
                    "'{o}' is not registered with this controller and holds no live enrollment \
                     (a redeemed bootstrap token with a birth cert, not revoked)"
                )
            };
            fail(g.json, ExitCode::Generic, "no_such_node", &detail,
                Some("noo cluster status"));
        }
    }

    if !g.json {
        println!("{}", ui::emph(if reuse {
            "fleet signing key — delivering the current public key"
        } else {
            "fleet signing key rotation"
        }));
        println!("{}", ui::kv(&[
            ("  signing key", ca.signing_key_path().display().to_string()),
            ("  public key", ca.signing_pub_path().display().to_string()),
            ("  nodes", if nodes.is_empty() { ui::muted("none") } else { nodes.join(", ") }),
        ]));
        println!("  {}", ui::muted("the rollover bundle is signed by the cluster CA — the anchor every node already has"));
        // Named BEFORE the rollout, not folded into the failures after it.
        // An orphaned directory cannot be rolled and is not a straggler —
        // there is no node behind it to fail.
        if !targets.orphaned.is_empty() {
            println!("{}", ui::section("orphaned material (not stragglers)"));
            for d in &targets.orphaned {
                println!("  {}", ui::warn(&format!(
                    "{d}: key material on this controller, no such node in the registry"
                )));
                println!("    {}", ui::muted(&format!(
                    "rm -rf {}", ca.dir.join("nodes").join(d).display()
                )));
            }
            println!("  {}", ui::muted("left in place — this command never deletes key material"));
        }
        if !targets.no_material.is_empty() {
            println!("  {}", ui::muted(&format!(
                "registered with no cert on this controller (still rolled — the signing key is not a certificate): {}",
                targets.no_material.join(", ")
            )));
        }
    }
    if !reuse {
        super::confirm_destructive(g, yes, "mint a NEW fleet signing key and re-deliver it to",
            "every node (bundles signed by the old key stop verifying)");
    }

    if reuse {
        if let Err(e) = ca.ensure_signing_key() {
            fail(g.json, ExitCode::Generic, "signing_key", &e, None);
        }
    } else {
        // Clear adoption BEFORE minting. `bundle_signing_key` reads these
        // markers, so a marker that outlived its key would have the
        // controller sign with a key the node cannot verify — the exact
        // silent-success shape this repo keeps finding.
        for node in &nodes {
            let _ = std::fs::remove_file(ca.signing_adopted_path(node));
        }
        if only.is_none() {
            if let Ok(rd) = std::fs::read_dir(ca.dir.join("nodes")) {
                for e in rd.flatten() {
                    let _ = std::fs::remove_file(e.path().join("signing-adopted"));
                }
            }
        }
        if let Err(e) = ca.mint_signing_key() {
            fail(g.json, ExitCode::Generic, "signing_key", &format!("could not mint the signing key: {e}"), None);
        }
        if !g.json {
            ui::done("new fleet signing key minted");
        }
    }

    let pubkey = match std::fs::read(ca.signing_pub_path()) {
        Ok(b) if !b.is_empty() => b,
        _ => fail(g.json, ExitCode::Generic, "signing_pub",
            &format!("could not read {}", ca.signing_pub_path().display()), None),
    };

    let mut failed: Vec<String> = Vec::new();
    let mut no_report: Vec<String> = Vec::new();
    if !g.json && !nodes.is_empty() {
        println!("{}", ui::phase("rollover"));
    }
    for node in &nodes {
        if !g.json {
            println!("{}", ui::item(node));
            println!("{}", ui::sub(&ui::status_line(Glyph::Step, "CA-signed rollover bundle (signing-pub only)")));
        }
        let work = match crate::private_tmp::dir(&format!("noo-signkey-{node}")) {
            Ok(d) => d,
            Err(_) => {
                failed.push(node.clone());
                continue;
            }
        };
        // The key and nothing else: the CA delivers a public
        // key, never code — not even the applier. Every applier on the
        // fleet since #119 knows the `signing-pub` kind.
        let files: Vec<(&str, Vec<u8>)> = vec![("signing-pub", pubkey.clone())];
        // Forced onto the CA key: `build_signed_bundle` would pick the new
        // signing key the moment a marker said the node had adopted, and a
        // rollover must never depend on the key it is rolling.
        let outcome = match build_signed_bundle_with_key(&ca, node, &files, &work, &ca.ca_key_path()) {
            Ok(bundle) => deliver_signed_bundle(g, node, &bundle, &work, None),
            Err(e) => CertDelivery::Failed(e),
        };
        let _ = std::fs::remove_dir_all(&work);
        if !g.json {
            delivery_line(node, &outcome);
        }
        // `outcome.ok()` is NOT the test — see `adoption_of`. A `Collected`
        // is a delivery success and an adoption non-answer, and writing the
        // marker on it would have the controller sign with a key the node
        // may not hold.
        // Asked BEFORE the classification and independently of this
        // bundle: can this node report an apply at all? A `false` here is a
        // property of its build (a Mac on noo-cli <= 0.5.27), not evidence
        // about the rollover.
        let reports = node_reports_applies(g, node);
        let adoption = adoption_of(&outcome, reports);

        // The marker needs POSITIVE proof. Everything else clears it, so a
        // node whose state is unknown keeps receiving CA-signed bundles —
        // the safe direction: each one is a countersigned rollover (proposal
        // 58 A1/A2), which a node on the old or the new key accepts.
        if adoption == Adoption::Adopted {
            let marker = ca.signing_adopted_path(node);
            if let Some(parent) = marker.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            // The marker records WHICH key was adopted, so an operator
            // reading the PKI dir can tell a stale marker from a current
            // one without guessing.
            let _ = std::fs::write(&marker, format!("{}\n", signing_pub_fingerprint(&pubkey)));
        } else {
            let _ = std::fs::remove_file(ca.signing_adopted_path(node));
        }

        if !g.json && adoption == Adoption::NoReport {
            println!("{}", ui::sub(&ui::status_line(Glyph::Bullet,
                "collected, but this node has never reported an apply for anything — its CLI \
                 predates the report lane, so adoption is UNKNOWN rather than failed; it stays \
                 on the CA-signed lane and is NOT a straggler")));
        }

        // One rule decides what blocks, and it lives on the enum so the
        // report, the exit code and the C4 gate cannot drift apart.
        if adoption.blocks_the_gate() {
            failed.push(node.clone());
        } else if adoption == Adoption::NoReport {
            no_report.push(node.clone());
        }
    }

    let adopted: Vec<&str> = nodes.iter().map(String::as_str)
        .filter(|n| !failed.iter().any(|f| f == n))
        .filter(|n| !no_report.iter().any(|u| u == n))
        .collect();
    // STRAGGLERS are what hold the CA-signed lane open, and they are only
    // the nodes that can report and did not adopt. A node that cannot
    // report is unresolved, not failing — counting it would make every Mac
    // on noo-cli <= 0.5.27 a permanent blocker of the C4 gate.
    let rolled = failed.is_empty();
    let complete = rolled && no_report.is_empty();

    if g.json {
        println!("{}", serde_json::json!({
            // `ok` is the GATE's answer: no stragglers. A node that cannot
            // report is not a straggler, so it does not hold this false —
            // read `no_report` to decide whether to wait for it.
            "ok": rolled,
            // …and `complete` is the stricter one: every node PROVED it.
            "complete": complete,
            "signing_pub": ca.signing_pub_path().to_string_lossy(),
            "fingerprint": signing_pub_fingerprint(&pubkey),
            "adopted": adopted,
            // Four lists, not two. "never got there", "got there and this
            // node's build cannot tell us", and "this node can tell us and
            // said no" are three different problems with three different
            // owners; an operator shown them merged goes hunting for a
            // delivery fault that is not there, and a GATE shown them
            // merged never opens.
            "no_report": no_report,
            "failed": failed,
            // Key material for a node the registry does not know. Reported,
            // never deleted, and never counted as a straggler.
            "orphaned_material": targets.orphaned,
            "registered_without_certs": targets.no_material,
        }));
    } else if complete {
        ui::close_done(&format!(
            "{} node(s) verify bundles against the fleet signing key (sha256:{})",
            adopted.len(), &signing_pub_fingerprint(&pubkey)[..16]));
        ui::guide(&[
            ("noo security pki status", "shows the signing key alongside every certificate"),
            ("noo security pki push-nodes", "the next push is signed by the new key, not the CA"),
        ]);
    } else if rolled {
        // No stragglers — the gate is not blocked. Say so plainly, because
        // the difference between "unresolved" and "failing" is the whole
        // point and an operator reading a red close will treat it as work.
        ui::close_done(&format!(
            "{} node(s) proved adoption; no stragglers",
            adopted.len()));
        println!("  {}", ui::warn(&format!(
            "{} node(s) collected the key but cannot report an apply: {}",
            no_report.len(), no_report.join(", "))));
        println!("    {}", ui::muted(
            "their CLI predates the report lane (fixed for macOS in 53e1495e), so this is a \
             REPORTING gap, not a delivery one — they are NOT stragglers and do not hold the \
             CA-signed lane open"));
        ui::guide(&[
            ("noo cluster logs <node>", "what the fetcher did with the bundle"),
            ("ls -l /etc/noo/pki/signing.pub", "on the node: confirm the key landed, by hand"),
            ("noo cluster provision <node>", "ships a current CLI so the next rollover can report"),
        ]);
    } else {
        let mut why: Vec<String> = Vec::new();
        why.push(format!(
            "{} straggler(s) — reported, not adopted, or never collected the bundle: {}. \
             Re-run when they are reachable",
            failed.len(), failed.join(", ")));
        if !no_report.is_empty() {
            why.push(format!(
                "separately, {} node(s) collected it but cannot report an apply ({}) — a \
                 reporting gap, not a straggler; confirm by hand with `ls -l \
                 /etc/noo/pki/signing.pub` on the node",
                no_report.len(), no_report.join(", ")));
        }
        ui::close_failed(
            &format!("{}. Stragglers keep their old key; a CA-signed rollover countersigned \
                      by it still reaches them, so re-run when they are back.", why.join("; ")),
            Some("noo security pki rotate-signing-key"));
    }
    // Only a straggler is a failure. A node that cannot report leaves the
    // command green with a warning, or the C4 gate can never open.
    Ok(i32::from(!rolled))
}

/// sha256 over the SPKI PEM bytes — the same string the node logs when it
/// verifies, so `noo security pki status` and a node's journal can be
/// compared by eye.
pub(crate) fn signing_pub_fingerprint(pem: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(pem);
    hex::encode(h.finalize())
}

/// `--reload` is the default; `--no-reload` turns it off (it wins if both
/// are given). `--no-deliver` is the explicit opt-out for sandboxes and
/// air-gapped controllers.
pub(crate) fn parse_rotate_all_with(a: &mut Args) -> Result<(i64, i64, bool, bool, bool), ArgError> {
    let warn_days = a.number::<i64>(&["--warn-days"])?.unwrap_or(30);
    let new_days = positive_days(a, &["--new-days"], 90)?;
    let skip_confirm = a.flag(&["--yes", "--force", "-y"]);
    let _ = a.flag(&["--reload"]);
    let no_reload = a.flag(&["--no-reload"]);
    let no_deliver = a.flag(&["--no-deliver"]);
    a.finish()?;
    Ok((warn_days, new_days, skip_confirm, !no_reload, !no_deliver))
}

/// The certificates inside the window that `rotate-all` leaves alone, on one
/// line, an add-on's leaf with what renews it; `None` when there are none.
fn not_rotated_line(skipped: &[CertInfo]) -> Option<String> {
    use crate::addons::resources::LEAF_RENEW_DAYS;
    let named: Vec<String> = skipped
        .iter()
        .map(|c| {
            let by = crate::pki::addon_leaf_renewal(&c.name)
                .map(|cmd| format!("; with {LEAF_RENEW_DAYS} or fewer left, `{cmd}` renews it"))
                .unwrap_or_default();
            format!("{} ({} days left{by})", c.name, c.days_left)
        })
        .collect();
    (!named.is_empty()).then(|| format!("not rotated by this command: {}", named.join(", ")))
}

/// JSON `renewed_by`: the command that renews a `not_rotated` certificate,
/// by its name. Only an add-on's leaf has one.
fn renewed_by(skipped: &[CertInfo]) -> std::collections::BTreeMap<&str, String> {
    skipped.iter().filter_map(|c| Some((c.name.as_str(), crate::pki::addon_leaf_renewal(&c.name)?))).collect()
}

/// Keep the PKI's copy of this controller's own node's birth certificate
/// (`node`; `None` = this box names none) the host's, `host_crt`. Says what it
/// changed, a removed key included. A failure is said and does not fail the
/// rotation: `noo cluster provision` runs the same sync.
fn restore_birth_copy(ca: &ClusterCa, node: Option<&str>, host_crt: &Path, json: bool) -> Result<BirthSync, String> {
    let Some(me) = node else { return Ok(BirthSync::default()) };
    let done = restore_self_birth_cert(&ca.dir, me, host_crt);
    let host = host_crt.display();
    match &done {
        Ok(s) => {
            if s.changed && !json {
                ui::done(&format!("nodes/{me}/birth.crt set to this node's birth certificate ({host})"));
            }
            match s.key_line(me) {
                // Under --quiet a removed key is still said, on stderr.
                Some(line) if !s.key_removed || (ui::quiet() && !json) => eprintln!("{line}"),
                Some(line) if !json => ui::done(&line),
                _ => {}
            }
        }
        Err(e) => eprintln!("nodes/{me}/birth.crt could not be set to {host}: {e}; run `noo cluster provision {me}`"),
    }
    done
}

/// What [`restore_birth_copy`] did, in the JSON summary. `birth_cert_error`
/// is there only when it could not be done, so "not needed" reads apart.
fn with_birth(mut summary: serde_json::Value, birth: &Result<BirthSync, String>) -> serde_json::Value {
    summary["birth_cert_restored"] = serde_json::json!(birth.as_ref().is_ok_and(|b| b.changed));
    summary["birth_key_removed"] = serde_json::json!(birth.as_ref().is_ok_and(|b| b.key_removed));
    if let Err(e) = birth {
        summary["birth_cert_error"] = serde_json::json!(e);
    }
    summary
}

/// Re-issues expiring CERTIFICATES only. The Grafana SSO pair under
/// `pki/sso/` is not a certificate and is never rotated here — by
/// construction (`list_certs` collects `*.crt`) and on purpose: a new SSO
/// key logs every open Grafana tab out. It changes only through
/// `noo security pki issue-sso-key --force`.
pub fn pki_rotate_all(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (warn_days, new_days, skip_confirm, reload, deliver) = parse_rotate_all_with(&mut Args::new(args))?;

    let ca = ClusterCa::new(pki_dir());
    // JSON `expiring` is everything inside the window; `not_rotated` names
    // the part of it this command leaves alone, `renewed_by` what renews
    // the add-on leaves among those.
    let window = ca.expiring_certs(warn_days);
    let in_window: Vec<String> = window.iter().map(|c| c.name.clone()).collect();
    let (expiring, skipped) = crate::pki::split_rotatable(window);
    let not_rotated: Vec<&str> = skipped.iter().map(|c| c.name.as_str()).collect();
    if expiring.is_empty() {
        if !g.json {
            let none = if skipped.is_empty() { "no certificates expiring" } else { "no certificates to rotate" };
            println!("{}", ui::status_line(Glyph::Ok, &format!("{none} within {warn_days} days")));
            if let Some(line) = not_rotated_line(&skipped) {
                println!("  {}", ui::muted(&line));
            }
        }
        let birth = restore_birth_copy(&ca, self_node_name().as_deref(), Path::new(SELF_BIRTH_CRT), g.json);
        if g.json {
            let summary = serde_json::json!({
                "expiring": in_window, "not_rotated": not_rotated, "renewed_by": renewed_by(&skipped),
                "results": [], "reloaded": [],
            });
            println!("{}", with_birth(summary, &birth));
        }
        return Ok(0);
    }

    if !g.json {
        println!("{}", ui::phase("expiring"));
        println!("  {}", ui::muted(&format!("{} certificate(s) expiring within {warn_days} days", expiring.len())));
        for c in &expiring {
            println!("  {}  {}  {}", ui::glyph(Glyph::Warn), c.name, ui::muted(&format!("{} days left", c.days_left)));
        }
        if let Some(line) = not_rotated_line(&skipped) {
            println!("  {}", ui::muted(&line));
        }
    }

    super::confirm_destructive(
        g,
        skip_confirm,
        "rotate",
        &format!("{} expiring certificate(s)", expiring.len()),
    );

    // Preflight (reload mode): a Docker that cannot be asked is found out
    // BEFORE anything changes, not after the certificates are already
    // rotated and delivered. `--no-reload` needs no Docker answer.
    if reload && docker_running_names().is_none() {
        fail(
            g.json,
            ExitCode::Generic,
            "docker_did_not_answer",
            "`docker ps` did not answer within 15 s, so the consumers to restart cannot be found \
             (running sandbox/worker replicas cannot be named without Docker): nothing was changed",
            Some("aborting before rotation — nothing was changed; start Docker and re-run, or use --no-reload to rotate and restart by hand"),
        );
    }

    // Backup every expiring cert+key so a failed reload can revert.
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_dir = ca.dir.join(format!(".rotate-backup-{now_ts}"));
    for c in &expiring {
        for src in [c.path.clone(), c.path.with_extension("key")] {
            if src.exists() {
                if let Ok(rel) = src.strip_prefix(&ca.dir) {
                    let dst = backup_dir.join(rel);
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if let Err(e) = std::fs::copy(&src, &dst) {
                        fail(
                            g.json,
                            ExitCode::Generic,
                            "backup_failed",
                            &format!("could not back up {}: {e}", src.display()),
                            Some("aborting before rotation — nothing was changed"),
                        );
                    }
                }
            }
        }
    }

    let results = ca.rotate_all_expiring(warn_days, new_days, crate::pki::NodeRole::of);

    if !g.json {
        println!("{}", ui::phase("reissue"));
        let rows: Vec<Vec<String>> = results
            .iter()
            .map(|r| {
                let glyph = if r.status == "rotated" { Glyph::Ok } else { Glyph::Err };
                vec![ui::glyph_cell(glyph), r.name.clone(), r.role.to_string(), if r.status == "rotated" { ui::ok("rotated") } else { ui::err(r.status) }, r.error.clone()]
            })
            .collect();
        print!("{}", ui::table(&[Col::left(""), Col::left("certificate"), Col::left("role"), Col::left("status"), Col::left("detail")], &rows));
    }
    let birth = restore_birth_copy(&ca, self_node_name().as_deref(), Path::new(SELF_BIRTH_CRT), g.json);

    let rotated: Vec<&RotateResult> = results.iter().filter(|r| r.status == "rotated").collect();

    // ── fu72 #2: DELIVER re-issued remote node certs ──
    // The old command stopped here: a remote node's cert was re-issued on
    // this disk, the table said "rotated", the expiry alert cleared, and the
    // node kept serving its old cert until it expired. Rotated without
    // delivered is a lie with a countdown on it.
    let hostname = local_hostname();
    let mut deliveries: Vec<(String, CertDelivery)> = Vec::new();
    let mut skipped_delivery: Vec<String> = Vec::new();
    let remote_rotated = rotated.iter().any(|r| {
        r.role == "node" && cert_node_name(&r.name).is_some_and(|n| !n.eq_ignore_ascii_case(&hostname))
    });
    if !g.json && deliver && remote_rotated {
        println!("{}", ui::phase("deliver"));
    }
    // One delivery per node: its cert bundle carries node.crt AND every
    // backend door leaf, so a node whose cert and leaves all rotated is
    // staged once, not once per file (a second staging would find the first
    // still pending and be skipped).
    let mut seen_nodes: Vec<String> = Vec::new();
    for r in &rotated {
        if r.role != "node" {
            continue;
        }
        let Some(node) = cert_node_name(&r.name) else { continue };
        if node.eq_ignore_ascii_case(&hostname) {
            continue; // the local agent reloads below, not over a rail
        }
        if seen_nodes.iter().any(|n| n.eq_ignore_ascii_case(node)) {
            continue;
        }
        seen_nodes.push(node.to_string());
        if !deliver {
            skipped_delivery.push(node.to_string());
            continue;
        }
        if !g.json {
            println!("{}", ui::item(node));
            println!("{}", ui::sub(&ui::status_line(Glyph::Step, "delivering the re-issued cert (pull-first, gate fallback)")));
        }
        let outcome = deliver_node_certs(g, &ca, node);
        if !g.json {
            let glyph = if outcome.ok() { Glyph::Ok } else { Glyph::Err };
            println!("{}", ui::sub(&ui::status_line(glyph, &outcome.label())));
        }
        deliveries.push((node.to_string(), outcome));
    }
    let undelivered = deliveries.iter().filter(|(_, d)| !d.ok()).count();
    if !skipped_delivery.is_empty() && !g.json {
        ui::close_warned(&format!("--no-deliver: re-issued certs for {} were not delivered: those nodes \
                  still run their old certs", skipped_delivery.join(", ")));
        ui::guide(&[
            ("noo security pki rotate-all", "re-runs with delivery"),
            ("noo security pki push-nodes", "delivers the already re-issued certs without rotating again"),
        ]);
    }

    let json_summary = |reloaded: &[String], healthy: Option<bool>, reverted: bool| {
        with_birth(serde_json::json!({
            "expiring": in_window,
            "not_rotated": not_rotated,
            "renewed_by": renewed_by(&skipped),
            "results": results.iter().map(|r| serde_json::json!({
                "name": r.name, "role": r.role, "status": r.status,
                "error": if r.error.is_empty() { serde_json::Value::Null }
                         else { serde_json::Value::String(r.error.clone()) },
            })).collect::<Vec<_>>(),
            "reloaded": reloaded,
            "healthy": healthy,
            "reverted": reverted,
            "deliveries": deliveries.iter().map(|(n, d)| serde_json::json!({
                "node": n, "delivered": d.ok(), "detail": d.label(),
            })).collect::<Vec<_>>(),
            "backup": backup_dir.to_string_lossy(),
        }), &birth)
    };
    // A rotation whose deliveries failed is NOT a success exit — the node
    // is still counting down on its old cert and someone must act.
    let exit_for_deliveries = |base: i32| -> i32 {
        if undelivered > 0 { 1 } else { base }
    };

    if rotated.is_empty() {
        if g.json {
            println!("{}", json_summary(&[], None, false));
        }
        return Ok(exit_for_deliveries(0));
    }

    // The containers this rotation needs restarted: computed once, used by
    // the reload path to restart them and by --no-reload to name them.
    let running = docker_running_names();
    let rotated_certs: Vec<(&str, &str)> = rotated.iter().map(|r| (r.name.as_str(), r.role)).collect();
    let to_restart = restart_list(&rotated_certs, &hostname, running.as_deref(), crate::envfile::instanced);
    let docker_answered = running.is_some();
    // Door sidecars are reloaded in place; everything else restarts.
    let plan = rotation_plan(&to_restart, &crate::envfile::container_prefix());
    let reload_names: Vec<String> = plan.reload.iter().map(|d| d.sidecar.clone()).collect();
    let local_node_rotated = rotated.iter().any(|r| {
        r.role == "node"
            && cert_node_name(&r.name).is_some_and(|n| n.eq_ignore_ascii_case(&hostname))
    });
    let local_agent_unit = local_node_rotated && systemd_unit_known("noo-node-agent");
    let report = no_reload_report(&NoReloadInputs {
        restart: &plan.restart,
        reload: &reload_names,
        docker_answered,
        prefix: &crate::envfile::container_prefix(),
        instance: &crate::envfile::instance(),
        local_agent_unit,
        am_root: unsafe { libc::geteuid() } == 0,
        other_nodes_rotated: remote_rotated,
    });

    if !reload {
        if g.json {
            println!("{}", with_would_reload(with_would_restart(json_summary(&[], None, false), &plan.restart, docker_answered), &reload_names));
            return Ok(exit_for_deliveries(0));
        } else {
            if let Some(w) = &report.warning {
                ui::warned(w);
            }
            if !report.reload_commands.is_empty() {
                ui::close_warned("the rotated certificates reach these door sidecars on a reload (their backend containers keep running and are not restarted):");
                for c in &report.reload_commands {
                    println!("  {c}");
                }
            }
            if !report.commands.is_empty() {
                ui::close_warned("the rotated certificates take effect only once these restart on this machine, in this order:");
                for c in &report.commands {
                    println!("  {c}");
                }
            }
            for n in &report.notes {
                println!("{}", ui::muted(n));
            }
            println!("{}", ui::note(&format!("backup kept at {}", backup_dir.display())));
        }
        return Ok(exit_for_deliveries(0));
    }

    // Docker must answer before anything restarts: an unknown running set is
    // not an empty one (that read as "no running consumers", a silent no-op
    // over a rotation whose consumers still hold the old certificates).
    if !docker_answered {
        if g.json {
            println!("{}", with_restarted(json_summary(&[], None, false), &[]));
        }
        fail(
            g.json,
            ExitCode::Generic,
            "docker_did_not_answer",
            &format!(
                "Docker stopped answering during the run: the certificates were rotated, but \
                 `docker ps` did not answer within 15 s, so no consumer was restarted and none can be judged \
                 (running sandbox/worker replicas cannot be named without Docker: restart any replica containers \
                 of the services above too). Once Docker answers, run on this machine: {} (backup at {})",
                report.reload_commands.iter().chain(&report.commands).cloned().collect::<Vec<_>>().join("; "),
                backup_dir.display()
            ),
            None,
        );
    }

    // ── Reload consumers: services first, gateway last ──
    // fu72 #2, systemd-first: on a cut-over controller the node-agent is a
    // HOST UNIT — `docker restart` cannot reach it, and the old code printed
    // "No running consumers to reload." as a success over a silent no-op.
    if !g.json {
        println!("{}", ui::phase("reload"));
    }
    let mut reloaded_units: Vec<String> = Vec::new();
    if local_node_rotated && systemd_unit_known("noo-node-agent") {
        let _ = sync_self_agent_trust_plane(&ca, &hostname, g.json);
        if systemd_restart_unit("noo-node-agent") {
            if !g.json {
                ui::done("noo-node-agent (systemd) restarted on the new cert");
            }
            reloaded_units.push("noo-node-agent (systemd)".to_string());
        } else if !g.json {
            ui::warned("noo-node-agent (systemd) did NOT come back active");
            ui::guide(&[("systemctl status noo-node-agent", "shows why the agent did not come back")]);
        }
    }
    if to_restart.is_empty() {
        if g.json {
            println!("{}", with_restarted(json_summary(&reloaded_units, None, false), &to_restart));
        } else if reloaded_units.is_empty() {
            println!("{}", ui::muted("no running consumers to reload"));
        }
        return Ok(exit_for_deliveries(0));
    }

    if !g.json {
        ui::step(&format!(
            "reloading consumers: {}",
            plan.restart.iter().chain(&reload_names).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let applied = apply_to_stack(&plan, g.json);

    let gate = probe_health_gate(&to_restart, 150);
    let action = gate_action(&gate);
    if let (GateAction::Accept, GateOutcome::Healthy(detail)) = (action, &gate) {
        let mut all_reloaded = reloaded_units.clone();
        all_reloaded.extend(applied.reloaded.iter().chain(&applied.restarted).cloned());
        if g.json {
            println!("{}", with_applied(json_summary(&all_reloaded, Some(true), false), &applied));
        } else {
            ui::close_done(&format!("rotation applied: {detail}"));
            if undelivered > 0 {
                ui::warned(&format!("{undelivered} remote deliver{} failed (above): those nodes still run their old certs",
                    if undelivered == 1 { "y" } else { "ies" }));
            }
            println!("{}", ui::note(&format!("backup kept at {} (safe to delete)", backup_dir.display())));
            ui::guide(&[("noo security pki status", "confirms every certificate is on its new expiry")]);
        }
        return Ok(exit_for_deliveries(0));
    }

    // ── Blind gate: keep the rotation, change nothing more ──
    // Docker does not condemn the restarted consumers and nothing confirmed
    // them either. That is no evidence against the new certificates, and a
    // revert on it would undo a good rotation (and restart everything again).
    // Node certificates already delivered stay new: they chain to the same CA.
    if let (GateAction::KeepUnconfirmed, GateOutcome::Blind(detail)) = (action, &gate) {
        let restore = copy_back_command(
            &backup_dir.display().to_string(),
            &ca.dir.display().to_string(),
            &sidecar_first(&to_restart, &crate::envfile::container_prefix()),
            &crate::envfile::instance(),
        );
        if g.json {
            let mut all_reloaded = reloaded_units.clone();
            all_reloaded.extend(applied.reloaded.iter().chain(&applied.restarted).cloned());
            println!("{}", with_applied(json_summary(&all_reloaded, None, false), &applied));
        }
        fail(
            g.json,
            ExitCode::Generic,
            "rotation_unconfirmed",
            &format!(
                "The certificates were rotated and the consumers restarted; {detail}. \
                 Nothing was reverted, and node certificates already delivered stay new \
                 (same CA). Confirm with `noo cluster verify --wait`. The backup is at {}; \
                 to go back, run: {restore} (`fix-modes` re-syncs `pki/public/` to the \
                 restored certificates)",
                backup_dir.display()
            ),
            None,
        );
    }

    // ── Revert: restore backed-up certs, restart again ──
    if let GateOutcome::Unhealthy(detail) | GateOutcome::Healthy(detail) = &gate {
        ui::close_failed(&format!("consumers unhealthy after rotation ({detail}): reverting"), None);
    }
    if let Err(e) = copy_tree(&backup_dir, &ca.dir) {
        fail(
            g.json,
            ExitCode::Generic,
            "revert_failed",
            &format!(
                "restore from backup failed part-way: the restore is PARTIAL, so some certificates \
                 are the new ones and some the old ({e}); the complete original certificates are at {}",
                backup_dir.display()
            ),
            Some(&format!(
                "copy them back: {}",
                copy_back_command(
                    &backup_dir.display().to_string(),
                    &ca.dir.display().to_string(),
                    &sidecar_first(&to_restart, &crate::envfile::container_prefix()),
                    &crate::envfile::instance(),
                )
            )),
        );
    }
    // `pki/public/` (the gateway's certificate-only view) mirrors the live
    // certificates; issuing re-syncs it, restoring files does not.
    let view = ca.sync_public_view();
    if !g.json {
        for e in &view.errors {
            ui::warned(&format!("pki/public/ was not re-synced to the restored certificates: {e}"));
        }
    }
    let applied2 = apply_to_stack(&plan, g.json);
    let gate2 = probe_health_gate(&to_restart, 150);
    if g.json {
        // The same summary object as the other paths; a re-sync error is in
        // it, not dropped.
        let mut all_reloaded = reloaded_units.clone();
        all_reloaded.extend(applied2.reloaded.iter().chain(&applied2.restarted).cloned());
        let healthy2 = match &gate2 {
            GateOutcome::Healthy(_) => Some(true),
            GateOutcome::Unhealthy(_) => Some(false),
            GateOutcome::Blind(_) => None,
        };
        let mut summary = with_applied(json_summary(&all_reloaded, healthy2, true), &applied2);
        summary["public_view_errors"] = serde_json::json!(view.errors);
        println!("{summary}");
    }
    match &gate2 {
        GateOutcome::Healthy(_) => fail(
            g.json,
            ExitCode::Generic,
            "rotation_reverted",
            &format!(
                "Reverted to previous certificates — investigate before retrying \
                 (old certs still expire soon; backup at {})",
                backup_dir.display()
            ),
            None,
        ),
        // The restored certificates are in place; only the probe could not
        // answer. That is not a failed revert, and not a recovery either.
        GateOutcome::Blind(detail2) => fail(
            g.json,
            ExitCode::Generic,
            "revert_unverified",
            &format!(
                "Reverted to previous certificates, but the gateway could not be verified \
                 afterwards ({detail2}); check it by hand (`noo cluster verify`) — backup at {}",
                backup_dir.display()
            ),
            None,
        ),
        GateOutcome::Unhealthy(detail2) => fail(
            g.json,
            ExitCode::Generic,
            "revert_unhealthy",
            &format!(
                "REVERT DID NOT RECOVER ({detail2}) — manual intervention needed; \
                 original certs are at {}",
                backup_dir.display()
            ),
            None,
        ),
    }
}

// ─────────────────────────────────────────────────────────────────────────
// noo security trust-ca / untrust-ca  (port of onboard/ca_trust.py)
// ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Plat {
    Wsl2,
    Macos,
    Linux,
}

fn detect_plat() -> Plat {
    if cfg!(target_os = "macos") {
        Plat::Macos
    } else if is_wsl2() {
        Plat::Wsl2
    } else {
        Plat::Linux
    }
}

/// Running inside WSL2? (`/proc/version` contains "microsoft" —
/// ca_trust._is_wsl2 parity).
fn is_wsl2() -> bool {
    std::fs::read_to_string("/proc/version")
        .map(|v| v.to_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

/// Desktop session available? (DISPLAY or WAYLAND_DISPLAY set.)
fn has_desktop_session() -> bool {
    std::env::var("DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
        || std::env::var("WAYLAND_DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
}

/// POSIX single-quote escaping (shlex.quote-style) for the macOS
/// `do shell script` payload.
fn shquote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Build the FULL argv that runs `command` with native OS elevation on
/// `plat` — the pure core of ca_trust.py's `_run_elevated`, extracted so
/// tests can assert command construction without executing anything.
/// Returns None when no elevation method is available (Linux with neither
/// pkexec-with-desktop nor sudo — Python's `return -1` path).
pub(crate) fn elevated_argv(
    plat: Plat,
    command: &[&str],
    desktop: bool,
    have_pkexec: bool,
    have_sudo: bool,
) -> Option<Vec<String>> {
    match plat {
        Plat::Wsl2 => {
            // PowerShell Start-Process -Verb RunAs (Windows UAC). Same
            // quoting as Python: each arg after the program wrapped in
            // double quotes, space-joined.
            let args_str = if command.len() > 1 {
                command[1..]
                    .iter()
                    .map(|a| format!("\"{a}\""))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                String::new()
            };
            let ps_cmd = format!(
                "Start-Process -FilePath '{}' -ArgumentList '{args_str}' -Verb RunAs -Wait",
                command[0]
            );
            Some(vec![
                "powershell.exe".into(),
                "-NoProfile".into(),
                "-Command".into(),
                ps_cmd,
            ])
        }
        Plat::Macos => {
            // osascript native security dialog. (Python's version calls the
            // nonexistent `shutil.quote` and crashes; this is what it meant.)
            let shell_cmd = command.iter().map(|a| shquote(a)).collect::<Vec<_>>().join(" ");
            Some(vec![
                "osascript".into(),
                "-e".into(),
                format!("do shell script \"{shell_cmd}\" with administrator privileges"),
            ])
        }
        Plat::Linux => {
            let prefix = if desktop && have_pkexec {
                "pkexec"
            } else if have_sudo {
                "sudo"
            } else {
                return None;
            };
            let mut argv: Vec<String> = vec![prefix.into()];
            argv.extend(command.iter().map(|s| s.to_string()));
            Some(argv)
        }
    }
}

/// Run `command` elevated; returns the exit code, or -1 if elevation was
/// unavailable or spawning failed (ca_trust `_run_elevated` parity).
fn run_elevated(plat: Plat, command: &[&str]) -> i32 {
    let argv = match elevated_argv(
        plat,
        command,
        has_desktop_session(),
        which("pkexec").is_some(),
        which("sudo").is_some(),
    ) {
        Some(a) => a,
        None => return -1,
    };
    // pkexec/sudo may prompt on the controlling terminal — inherit stdio for
    // the prompt; Python captured output but nothing ever read it.
    match Command::new(&argv[0]).args(&argv[1..]).status() {
        Ok(s) => s.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

/// Message sink — collects (level, message) so `--json` can report what
/// happened while human mode prints as it goes (ca_trust `Emit` parity;
/// levels: info | success | warning).
struct Emitter {
    json: bool,
    messages: Vec<(String, String)>,
}

impl Emitter {
    fn new(json: bool) -> Self {
        Emitter { json, messages: Vec::new() }
    }
    fn emit(&mut self, level: &str, msg: &str) {
        if !self.json {
            // security_cli's _emit prints every level two-space indented;
            // narration → stdout (guide rev 2); the json summary carries
            // the messages in --json mode.
            for line in msg.lines() {
                println!("  {line}");
            }
        }
        self.messages.push((level.to_string(), msg.to_string()));
    }
}

const LINUX_CA_DIR: &str = "/usr/local/share/ca-certificates";
const LINUX_CA_DEST: &str = "/usr/local/share/ca-certificates/mesh-cluster-ca.crt";
const CA_CN: &str = "Mesh Cluster CA";

/// Is a cert with CN "Mesh Cluster CA" in the Windows Root store?
/// certutil -verifystore returns 0 iff found; a probe failure returns true
/// ("can't check — assume it might be there", Python parity).
fn wsl2_cert_in_store(certutil: &Path) -> bool {
    match Command::new(certutil)
        .args(["-verifystore", "Root", CA_CN])
        .output()
    {
        Ok(o) => o.status.success(),
        Err(_) => true,
    }
}

/// Install `ca_file` into the OS trust store. Returns true on success —
/// port of `ca_trust.install_ca_trust`, platform branch for branch.
fn install_ca_trust(plat: Plat, ca_file: &Path, em: &mut Emitter) -> bool {
    if !ca_file.exists() {
        em.emit("warning", &format!("CA cert not found: {}", ca_file.display()));
        return false;
    }
    match plat {
        // WSL2 installs into the LINUX store, same as native Linux. The old
        // behavior (Windows Root store via certutil) served browser trust,
        // which the MagicDNS access model made obsolete — the browser now
        // sees a public ts.net cert from `tailscale serve`. What the proxy
        // itself verifies the gateway against is the Linux system store of
        // the WSL2 distro tailscaled runs in; installing only into Windows
        // left a stale CA there and 502'd the tailnet dashboard (2026-08-06).
        Plat::Wsl2 => install_ca_linux_store(ca_file, em),
        Plat::Macos => {
            let ca = ca_file.to_string_lossy();
            let cmd = [
                "security",
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                "/Library/Keychains/System.keychain",
                &ca,
            ];
            if run_elevated(plat, &cmd) == 0 {
                em.emit("success", "Cluster CA installed into macOS System Keychain");
                return true;
            }
            let fallback = std::iter::once("sudo")
                .chain(cmd)
                .map(shquote)
                .collect::<Vec<_>>()
                .join(" ");
            em.emit("warning", &format!("Could not install CA. Run manually:\n  {fallback}"));
            false
        }
        Plat::Linux => install_ca_linux_store(ca_file, em),
    }
}

/// Linux-store install shared by the Linux and WSL2 branches. Elevation is
/// always the Linux flavor (sudo/pkexec) — the WSL2 PowerShell/UAC path
/// must never be used for files inside the distro. A pre-existing file with
/// DIFFERENT bytes (a stale CA from a previous install) is REPLACED, never
/// kept — skip-if-present is what left a July CA in the store while
/// tailscaled failed to verify the new one.
fn install_ca_linux_store(ca_file: &Path, em: &mut Emitter) -> bool {
    if !Path::new(LINUX_CA_DIR).exists() {
        em.emit("warning", "Linux CA directory not found — cannot install CA trust");
        return false;
    }
    let dest = Path::new(LINUX_CA_DEST);
    // Already installed and up-to-date?
    if let (Ok(a), Ok(b)) = (std::fs::read(dest), std::fs::read(ca_file)) {
        if a == b {
            em.emit("success", "Cluster CA already installed in Linux trust store");
            return true;
        }
    }
    let ca = ca_file.to_string_lossy();
    if run_elevated(Plat::Linux, &["cp", &ca, LINUX_CA_DEST]) == 0
        && run_elevated(Plat::Linux, &["update-ca-certificates"]) == 0
    {
        em.emit("success", "Cluster CA installed into Linux trust store");
        // tailscaled reads the trust store at start — a CA replaced under a
        // running daemon is not seen until restart, and serve 502s until then.
        if which("tailscale").is_some() {
            em.emit(
                "info",
                "If tailscaled is running, restart it to pick up the new CA:\n  sudo systemctl restart tailscaled",
            );
        }
        return true;
    }
    em.emit(
        "warning",
        &format!(
            "Could not install CA. Run manually:\n  sudo cp {} {}\n  sudo update-ca-certificates",
            ca_file.display(),
            dest.display()
        ),
    );
    false
}

/// Remove the cluster CA from the OS trust store. Removal is keyed on the
/// certificate CN (or the known Linux filename), so it works even after the
/// CA PEM has been deleted — port of `ca_trust.remove_ca_trust`.
fn remove_ca_trust(plat: Plat, em: &mut Emitter) -> bool {
    match plat {
        // WSL2 removes from BOTH stores: the Linux store (where installs go
        // now) and the Windows Root store (where pre-flip installs put it —
        // legacy cleanup, best-effort).
        Plat::Wsl2 => {
            let linux_ok = remove_ca_linux_store(em);
            if let Some(certutil) = which("certutil.exe") {
                if wsl2_cert_in_store(&certutil) {
                    run_elevated(plat, &["certutil.exe", "-delstore", "Root", CA_CN]);
                    if !wsl2_cert_in_store(&certutil) {
                        em.emit("success", "Cluster CA removed from Windows trust store (legacy)");
                    } else {
                        em.emit(
                            "warning",
                            "Legacy Windows-store CA still present. Run from an elevated \
                             Command Prompt:\n  certutil.exe -delstore Root \"Mesh Cluster CA\"",
                        );
                    }
                }
            }
            linux_ok
        }
        Plat::Macos => {
            let cmd = [
                "security",
                "delete-certificate",
                "-c",
                CA_CN,
                "/Library/Keychains/System.keychain",
            ];
            if run_elevated(plat, &cmd) == 0 {
                em.emit("success", "Cluster CA removed from macOS System Keychain");
                return true;
            }
            let fallback = std::iter::once("sudo")
                .chain(cmd)
                .map(shquote)
                .collect::<Vec<_>>()
                .join(" ");
            em.emit("warning", &format!("Could not remove CA. Run manually:\n  {fallback}"));
            false
        }
        Plat::Linux => remove_ca_linux_store(em),
    }
}

/// Linux-store removal shared by the Linux and WSL2 branches (Linux-flavor
/// elevation in both cases).
fn remove_ca_linux_store(em: &mut Emitter) -> bool {
    let dest = Path::new(LINUX_CA_DEST);
    if !dest.exists() {
        em.emit("info", "Cluster CA not found in Linux trust store (already removed)");
        return true;
    }
    if run_elevated(Plat::Linux, &["rm", "-f", LINUX_CA_DEST]) == 0
        && run_elevated(Plat::Linux, &["update-ca-certificates", "--fresh"]) == 0
    {
        em.emit("success", "Cluster CA removed from Linux trust store");
        return true;
    }
    em.emit(
        "warning",
        &format!(
            "Could not remove CA. Run manually:\n  sudo rm -f {}\n  sudo update-ca-certificates --fresh",
            dest.display()
        ),
    );
    false
}

/// `noo security trust-ca [CA_PATH]` — install the cluster CA into the
/// OS/browser trust store (defaults to `$NOO_PKI_DIR/ca.crt`). Missing CA
/// file → exit 1 with the pki-init hint; an install that could not complete
/// still exits 0 after printing the manual fallback (Python parity).
/// `[CA_PATH]` → the path, if given. No flags.
pub(crate) fn parse_trust_ca(args: &[String]) -> Result<Option<String>, Unhandled> {
    crate::args::refuse_lone_dash(args)?;
    Ok(parse_trust_ca_with(&mut Args::new(args))?)
}

pub(crate) fn parse_trust_ca_with(a: &mut Args) -> Result<Option<String>, ArgError> {
    a.maybe_one("<ca_path>")
}

pub fn security_trust_ca(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let ca_path = parse_trust_ca(args)?;
    let ca_file = ca_path
        .map(PathBuf::from)
        .unwrap_or_else(|| pki_dir().join("ca.crt"));

    if !ca_file.exists() {
        fail(
            g.json,
            ExitCode::Generic,
            "ca_not_found",
            &format!("CA cert not found: {}", ca_file.display()),
            Some("Run 'noo security pki init' or 'noo onboard' first."),
        );
    }

    if !g.json {
        eprint!("{}", ui::kv(&[("  CA cert", ca_file.display().to_string())]));
    }
    let mut em = Emitter::new(g.json);
    let installed = install_ca_trust(detect_plat(), &ca_file, &mut em);

    if g.json {
        println!(
            "{}",
            serde_json::json!({
                "installed": installed,
                "ca": ca_file.to_string_lossy(),
                "messages": em.messages.iter().map(|(l, m)| {
                    serde_json::json!({ "level": l, "message": m })
                }).collect::<Vec<_>>(),
            })
        );
    } else if installed {
        ui::done("CA trusted by the operating system (curl, noo, system tools)");
        // Chrome/Chromium on Linux and Firefox keep their own stores, and WSL2
        // installs into the Linux distro, not Windows: say so rather than promise.
        println!("{}", ui::note("Chrome/Chromium on Linux and Firefox read their own stores, and a Windows browser does not read WSL2's: see docs/getting-started/trust-the-cluster-ca.md"));
        ui::guide(&[
            ("noo health", "the gateway over https, now without a certificate warning"),
            ("noo security untrust-ca", "removes the CA from the OS trust store again"),
        ]);
    } else {
        ui::warned(&format!("not installed automatically: to trust manually, install {} into your OS certificate store", ca_file.display()));
    }
    Ok(0)
}

/// `noo security untrust-ca [-y/--yes]` — remove the cluster CA from the OS
/// trust store. Destructive → agent-first confirm contract. Removal is keyed
/// on the certificate CN, not a file (it works after the PEM is deleted), so
/// there is no CA path to give: passing one is refused rather than ignored.
/// Why `noo security untrust-ca` refused its arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UntrustRefused {
    /// An unknown flag: the usage error (exit 2).
    Unhandled,
    /// A CA path, which the verb does not take: its own message (exit 2).
    Path(String),
}

/// `[-y|--yes]` → yes. The FIRST token left after `--yes` decides the
/// refusal, as the loop did: a flag (a lone `-` included) is the usage error,
/// anything else is a CA path.
pub(crate) fn parse_untrust_ca(args: &[String]) -> Result<bool, UntrustRefused> {
    let mut a = Args::new(args);
    let yes = parse_untrust_ca_with(&mut a);
    match args.iter().find(|t| !matches!(t.as_str(), "--yes" | "-y")) {
        None => Ok(yes),
        Some(t) if t.starts_with('-') => Err(UntrustRefused::Unhandled),
        Some(t) => Err(UntrustRefused::Path(t.to_string())),
    }
}

pub(crate) fn parse_untrust_ca_with(a: &mut Args) -> bool {
    a.flag(&["--yes", "-y"])
}

pub fn security_untrust_ca(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let yes = match parse_untrust_ca(args) {
        Ok(yes) => yes,
        Err(UntrustRefused::Unhandled) => return Err(Unhandled),
        Err(UntrustRefused::Path(t)) => fail(
            g.json,
            ExitCode::Usage,
            "unexpected_argument",
            &format!("untrust-ca takes no CA path ('{t}'): it removes the cluster CA by name, whatever file it came from"),
            Some("noo security untrust-ca [--yes]"),
        ),
    };

    super::confirm_destructive(g, yes, "untrust", "cluster CA from OS trust store");

    let mut em = Emitter::new(g.json);
    let removed = remove_ca_trust(detect_plat(), &mut em);

    if g.json {
        println!(
            "{}",
            serde_json::json!({
                "removed": removed,
                "messages": em.messages.iter().map(|(l, m)| {
                    serde_json::json!({ "level": l, "message": m })
                }).collect::<Vec<_>>(),
            })
        );
    } else if removed {
        ui::done("CA removed from OS trust store");
        ui::guide(&[("noo security trust-ca", "re-trusts the CA if you still use the dashboard from this machine")]);
    } else {
        ui::warned("could not auto-remove: see the instructions above for manual removal");
    }
    Ok(0)
}

// ─────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    // ── what happens to a plaintext secret file beside the store ──
    #[test]
    fn residue_rule_shreds_only_what_the_store_already_holds() {
        use super::{residue_decision, Residue};
        // Dead copy: the store has the same value.
        assert_eq!(residue_decision("abc\n", Some("abc"), false), Residue::Shred);
        // Only copy: the store has nothing (or a blank) for the key.
        assert_eq!(residue_decision("abc", None, false), Residue::Absorb);
        assert_eq!(residue_decision("abc", Some("  "), false), Residue::Absorb);
        // Disagreement is a human's call, never a silent shred.
        assert_eq!(residue_decision("abc", Some("xyz"), false), Residue::Conflict);
        // An empty file holds nothing worth keeping.
        assert_eq!(residue_decision("  \n", None, false), Residue::Shred);
        // The admin bcrypt hash is disposable exactly when the password it
        // hashes is stored; it can never be absorbed as if it were one.
        assert_eq!(residue_decision("$2b$12$hash", Some("pw"), true), Residue::Shred);
        assert_eq!(residue_decision("$2b$12$hash", None, true), Residue::Conflict);
    }

    // ── who a signing-key rollout is for (live finding, host8 2026-09-12) ──
    //
    // The rollout enumerated `<pki>/nodes/*`. `host8` had been removed from
    // the registry by `noo cluster forget` and its key material left on
    // disk, so the rollout called it a node, could not deliver to it, and
    // reported it as a STRAGGLER — telling the operator the fleet was not
    // rolled, naming a node that does not exist, fixable only by deleting a
    // directory by hand.

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    // ── a first-time pull node: enrolled, not registered (i545 finding 102) ──
    //
    // A pull node registers only when its agent runs, and its agent arrives
    // in the first bundle, which needs the signing key. Admitting it BY NAME
    // on a live enrollment breaks the loop; anything weaker hands the fleet
    // signing key to a name nobody enrolled.

    fn tok(node: &str, used_at: Option<&str>, cert: &str, revoked: bool) -> serde_json::Value {
        serde_json::json!({
            "node_name": node,
            "used_at": used_at,
            "used_by_ip": if used_at.is_some() { "100.64.0.9" } else { "" },
            "birth_cert": cert,
            "revoked": revoked,
        })
    }

    #[test]
    fn a_named_first_time_pull_node_with_a_live_enrollment_is_a_rollout_target() {
        let toks = vec![tok("ctrl", Some("2026-11-07T10:00:00Z"), "PEM", false)];
        let names = super::rollout_names(v(&["controller"]), Some("ctrl"), &toks);
        assert_eq!(names, v(&["controller", "ctrl"]));
        // provision issued its certs first on 0.6.17 (finding 99): that
        // directory is the node's own material now, not a forgotten node's.
        let t = super::split_rollout_targets(&names, &v(&["ctrl"]), "controller", Some("ctrl"));
        assert_eq!(t.nodes, v(&["ctrl"]));
        assert!(t.orphaned.is_empty(), "an enrolled node's PKI dir was called orphaned: {:?}", t.orphaned);
    }

    #[test]
    fn a_whole_fleet_rollout_never_sweeps_in_an_enrollment() {
        let toks = vec![tok("ctrl", Some("2026-11-07T10:00:00Z"), "PEM", false)];
        assert_eq!(super::rollout_names(v(&["host3"]), None, &toks), v(&["host3"]));
    }

    #[test]
    fn only_a_live_enrollment_for_that_exact_node_admits_it() {
        let used = Some("2026-11-07T10:00:00Z");
        let cases: Vec<(&str, Vec<serde_json::Value>)> = vec![
            ("no record at all", vec![]),
            ("a token minted but never redeemed", vec![tok("ctrl", None, "", false)]),
            ("a forgotten (revoked) enrollment", vec![tok("ctrl", used, "PEM", true)]),
            ("a redeemed record with no birth cert", vec![tok("ctrl", used, "", false)]),
            ("another node's live record", vec![tok("ctrl-1", used, "PEM", false)]),
            ("a name that differs only in case", vec![tok("Ctrl", used, "PEM", false)]),
            (
                "an older live record superseded by a newer revoked one",
                vec![
                    tok("ctrl", Some("2026-11-06T09:00:00Z"), "PEM", false),
                    tok("ctrl", Some("2026-11-07T10:00:00Z"), "PEM", true),
                ],
            ),
        ];
        for (what, toks) in cases {
            assert!(!super::admit_enrolled_target(&toks, "ctrl"), "admitted on {what}");
            assert_eq!(
                super::rollout_names(v(&["controller"]), Some("ctrl"), &toks),
                v(&["controller"]),
                "{what} made ctrl a rollout target"
            );
        }
    }

    #[test]
    fn a_newer_live_enrollment_after_a_forget_admits_the_node_again() {
        // `noo cluster forget`, then a fresh `noo enroll`: the newest record
        // is live, so the re-joined node is admitted.
        let toks = vec![
            tok("ctrl", Some("2026-11-06T09:00:00Z"), "PEM", true),
            tok("ctrl", Some("2026-11-07T10:00:00Z"), "PEM2", false),
        ];
        assert!(super::admit_enrolled_target(&toks, "ctrl"));
    }

    #[test]
    fn a_forgotten_nodes_leftover_pki_dir_is_orphaned_material_not_a_straggler() {
        let t = super::split_rollout_targets(
            &v(&["host3", "host9"]),                    // the registry
            &v(&["host3", "host9", "host8"]),           // what is on disk
            "controller",
            None,
        );
        assert_eq!(t.nodes, v(&["host3", "host9"]), "host8 must not be a rollout target");
        assert_eq!(t.orphaned, v(&["host8"]), "host8 must be reported as orphaned material");
        assert!(t.no_material.is_empty());
    }

    #[test]
    fn the_registry_is_the_authority_even_when_no_cert_was_issued_here() {
        // A node registered with this controller but provisioned elsewhere
        // still needs the signing key: it is not a certificate, so a missing
        // node.crt is irrelevant to whether the key can be delivered. The
        // directory-walk version skipped these silently.
        let t = super::split_rollout_targets(&v(&["host3", "host6"]), &v(&["host3"]), "controller", None);
        assert_eq!(t.nodes, v(&["host3", "host6"]));
        assert_eq!(t.no_material, v(&["host6"]), "surfaced, but not as a failure");
        assert!(t.orphaned.is_empty());
    }

    #[test]
    fn the_controllers_own_node_is_a_rollout_target_when_it_is_registered() {
        // This test used to assert the opposite, on the reasoning that the
        // controller's certs are local files and there is no bundle to
        // deliver to itself. That stopped being true when the controller
        // became a node: its agent polls and applies bundles like any other,
        // so it needs the fleet signing key like any other. Excluded, it
        // verified every bundle on the CA-signed compatibility lane — the one
        // removed next release — and `rotate-signing-key host8` answered
        // "not registered" while `cluster status` listed it Online.
        let t = super::split_rollout_targets(
            &v(&["HOST8", "host3"]),
            &v(&["host8", "host3"]),
            "host8",
            None,
        );
        assert_eq!(t.nodes, v(&["HOST8", "host3"]), "the self node is rolled too");
        assert!(t.orphaned.is_empty(), "{:?}", t.orphaned);
    }

    #[test]
    fn a_controller_that_is_not_a_node_is_still_never_a_target_or_an_orphan() {
        // The other half, and the reason the registry is the authority: a
        // plain controller does not appear in the registry, so it cannot
        // become a target — and its own key material must not read as a
        // forgotten node's leftovers either.
        let t = super::split_rollout_targets(
            &v(&["host3", "host9"]),
            &v(&["host8", "host3", "host9"]),
            "host8",
            None,
        );
        assert_eq!(t.nodes, v(&["host3", "host9"]));
        assert!(t.orphaned.is_empty(), "{:?}", t.orphaned);
    }

    #[test]
    fn naming_one_node_narrows_the_rollout_but_not_the_orphan_report() {
        // The orphan list is a property of the controller's disk, not of the
        // node being rolled — an operator rolling one node should still be
        // told there is material with nobody behind it.
        let t = super::split_rollout_targets(
            &v(&["host3", "host9"]),
            &v(&["host3", "host9", "host8"]),
            "controller",
            Some("host3"),
        );
        assert_eq!(t.nodes, v(&["host3"]));
        assert_eq!(t.orphaned, v(&["host8"]));
    }

    #[test]
    fn an_empty_registry_yields_no_targets_and_every_dir_is_orphaned() {
        // The shape the caller MUST NOT act on: `fleet_nodes_from_registry`
        // returns empty on any transport trouble, and "no nodes" would read
        // as "the whole fleet is rolled". The split is honest about it; the
        // verb guards the gateway separately, and
        // `rotate_signing_key_refuses_to_report_against_an_unreadable_registry`
        // in tests/security_local.rs pins that.
        let t = super::split_rollout_targets(&[], &v(&["host3"]), "controller", None);
        assert!(t.nodes.is_empty());
        assert_eq!(t.orphaned, v(&["host3"]));
    }

    // ── what counts as proof, and what counts as a STRAGGLER ──────────────
    //
    // Two axes, not one: did the bundle arrive, and can this node speak?
    // Conflating them either marks a node adopted on no evidence (host6,
    // 2026-09-12) or makes every un-upgraded Mac a permanent straggler
    // that holds the C4 gate shut forever.

    #[test]
    fn only_a_positive_apply_report_proves_adoption() {
        use super::{adoption_of, Adoption, CertDelivery};
        for reports in [true, false] {
            assert_eq!(adoption_of(&CertDelivery::Applied, reports), Adoption::Adopted);
            assert_eq!(adoption_of(&CertDelivery::Verified, reports), Adoption::Adopted);
        }
    }

    #[test]
    fn a_node_that_cannot_report_is_no_report_and_never_a_straggler() {
        // THE host6 CASE, and the C4 gate case. Every Mac on noo-cli
        // <= 0.5.27 POSTs nothing to /bootstrap/bundle/<node>/applied — on
        // success OR failure — so `Collected` is the best it can ever reach.
        //
        // Marking it adopted would have the controller sign later bundles
        // with a key host6 may not hold, and a node that cannot verify a
        // bundle refuses ALL of them. Marking it a straggler would block the
        // gate that closes the CA-signed lane on nodes that are probably
        // fine. It is neither.
        use super::{adoption_of, Adoption, CertDelivery};
        assert!(CertDelivery::Collected.ok(), "premise: this IS a delivery success");

        let a = adoption_of(&CertDelivery::Collected, false);
        assert_eq!(a, Adoption::NoReport);
        assert_ne!(a, Adoption::Adopted, "a delivery success is not an adoption proof");
        assert!(!a.blocks_the_gate(), "an un-upgraded Mac must not hold the C4 gate shut");
    }

    #[test]
    fn a_node_that_can_report_and_stayed_silent_is_a_straggler() {
        // The other side of the same coin, and the reason the rule needs
        // the second input at all: identical delivery outcome, opposite
        // verdict, because THIS node's build can talk and chose not to.
        use super::{adoption_of, Adoption, CertDelivery};
        let a = adoption_of(&CertDelivery::Collected, true);
        assert_eq!(a, Adoption::NotAdopted);
        assert!(a.blocks_the_gate());
        assert_ne!(
            a, adoption_of(&CertDelivery::Collected, false),
            "the same outcome must classify differently by whether the node can report"
        );
    }

    #[test]
    fn a_bundle_that_was_never_collected_is_a_straggler_even_on_a_silent_node() {
        // Deliberately NOT excused by the report gap. `fetched_at` is
        // written by the GATEWAY when the fetcher pulls the blob, so an
        // un-collected bundle is observable whether or not the node can
        // report — it is a real delivery failure, not an absence of
        // evidence, and excusing it would hide a dead fetch timer behind
        // "old CLI".
        use super::{adoption_of, Adoption, CertDelivery};
        for reports in [true, false] {
            for d in [
                CertDelivery::Staged,
                CertDelivery::FetchedUnconfirmed,
                CertDelivery::SkippedPending,
                CertDelivery::Failed("gateway unreachable".into()),
            ] {
                let a = adoption_of(&d, reports);
                assert_eq!(a, Adoption::NotAdopted, "{d:?} reports={reports}");
                assert!(a.blocks_the_gate(), "{d:?} reports={reports}");
            }
        }
    }

    #[test]
    fn exactly_one_class_blocks_the_gate() {
        // Pinned as a property rather than left implicit: the gate reads
        // this, and a fourth class added later must make a deliberate
        // choice here rather than inheriting one.
        use super::Adoption;
        assert!(!Adoption::Adopted.blocks_the_gate());
        assert!(!Adoption::NoReport.blocks_the_gate());
        assert!(Adoption::NotAdopted.blocks_the_gate());
    }

    // ── the scan's exit code IS the verdict ────────────────
    //
    // `security_scan` used to return Ok(0) on every path, including the one
    // that printed "N critical issue(s) found". A CI gate or a pre-commit
    // hook written against it passed silently on a critical finding — the
    // repo's own silent-success pattern, in the tool whose job is to find
    // that pattern elsewhere.

    fn f(sev: &'static str) -> super::Finding {
        (sev, "check", String::from("detail"))
    }

    #[test]
    fn a_clean_scan_exits_zero_in_both_modes() {
        assert_eq!(super::scan_exit(&[], false), 0);
        assert_eq!(super::scan_exit(&[], true), 0);
    }

    #[test]
    fn a_critical_finding_fails_the_command() {
        assert_eq!(super::scan_exit(&[f("CRITICAL")], false), 1);
        assert_eq!(super::scan_exit(&[f("LOW"), f("CRITICAL")], false), 1);
    }

    #[test]
    fn sub_critical_findings_do_not_fail_the_default_mode() {
        // A dev box with no TLS configured must not fail every script that
        // happens to run the scan; that is what --strict is for.
        let issues = [f("HIGH"), f("MEDIUM"), f("LOW")];
        assert_eq!(super::scan_exit(&issues, false), 0);
    }

    #[test]
    fn strict_fails_on_anything_at_all() {
        for sev in ["HIGH", "MEDIUM", "LOW"] {
            assert_eq!(super::scan_exit(&[f(sev)], true), 1, "--strict ignored a {sev} finding");
        }
    }

    #[test]
    fn the_json_and_human_paths_cannot_disagree_about_ok() {
        // Both call the same function; this pins that they still do, because
        // two copies of the rule is how they drift.
        let src = include_str!("security_local.rs");
        let calls = src.matches("scan_exit(&issues, strict)").count();
        assert!(calls >= 3, "scan_exit is called {calls} times; the json path, the \
                             findings path and the ok flag must all use it");
    }

    #[test]
    fn dismantle_hint_branches_on_the_reported_os() {
        let mac = super::dismantle_hint("host6", Some("darwin"));
        assert!(mac.iter().any(|(c, _)| c.contains("launchctl bootout system/net.noomesh.node-agent")));
        assert!(mac.iter().any(|(c, _)| c == "noo cluster forget host6"));
        assert!(mac.iter().all(|(c, _)| !c.contains("noo-deenroll")), "a Mac has no noo-deenroll");
        for os in [Some("linux"), None] {
            let lin = super::dismantle_hint("host3", os);
            assert_eq!(lin.len(), 1);
            assert_eq!(lin[0].0, "sudo noo-deenroll");
        }
    }

    use super::CertDelivery;

    /// The defect this file has now hit twice: rotation reporting a delivery
    /// it cannot demonstrate. fu72 #6 fixed the version that printed
    /// "rotated" and delivered nothing; this pins the subtler one, where a
    /// 150s wait that produced no proof fell through to `Collected` and
    /// `ok()` counted it as delivered.
    ///
    /// Staged means the bytes are at the gateway and nothing has confirmed
    /// the node installed them. That is not delivery, and under
    /// cert-derived identity it is the difference between a rotated node
    /// and a locked-out one.
    #[test]
    fn staged_is_not_delivered() {
        assert!(!CertDelivery::Staged.ok());
        assert!(!CertDelivery::FetchedUnconfirmed.ok(), "a fetch is not a delivery (#83)");
        assert!(!CertDelivery::SkippedPending.ok());
        assert!(!CertDelivery::Failed("boom".into()).ok());
    }

    /// Positive proofs, in the order the code prefers them: the node is
    /// PRESENTING the new cert, or it RAN the apply and reported exit 0.
    /// Both are observations of the node, not of the controller's disk.
    #[test]
    fn only_node_side_proof_counts_as_delivered() {
        assert!(CertDelivery::Verified.ok());
        assert!(CertDelivery::Applied.ok());
    }

    /// host3, v0.2.93 roll: the report arrived after the first poll (and a
    /// minute past the old 180 s window). The wait must outlast the idle
    /// fetch cadence and see it, with no real sleeping.
    #[test]
    fn a_report_arriving_after_the_first_poll_is_seen() {
        let staged = serde_json::json!({ "sha256": "abc", "staged_at": "t", "fetched_at": null });
        let applied = serde_json::json!({ "sha256": "abc", "staged_at": "t", "fetched_at": null,
                                          "applied_sha": "abc", "apply_rc": 0 });
        assert!(!fetch_seen(&staged));
        assert!(fetch_seen(&applied), "an apply report for the staged sha proves the fetch");
        let stale = serde_json::json!({ "sha256": "new", "applied_sha": "old", "apply_rc": 0 });
        assert!(!fetch_seen(&stale), "a report for an EARLIER bundle is not this fetch");

        let (mut slept, mut probes) = (Duration::ZERO, 0);
        let got = poll_until(FETCH_WAIT, POLL_STEP, &mut |d| slept += d, &mut || {
            probes += 1;
            fetch_seen(if probes >= 8 { &applied } else { &staged }).then_some(())
        });
        assert!(got.is_some());
        assert_eq!(slept, POLL_STEP * 7, "slept only until the report arrived");
        assert!(FETCH_WAIT >= Duration::from_secs(2 * 3 * 70), "two idle cadences at ~70 s/tick");
    }

    /// Guards `POLL_STEP`/`FETCH_WAIT`/`CERT_PROOF_WAIT_SECS`: the delivery
    /// waits keep their windows (7 min to fetch, 150 s to prove) and ask at
    /// the short poll; a report arriving mid-wait is seen within one poll.
    #[test]
    fn delivery_waits_keep_their_windows_and_see_a_report_within_one_poll() {
        assert_eq!(FETCH_WAIT, Duration::from_secs(420));
        assert_eq!(CERT_PROOF_WAIT_SECS, 150);
        assert_eq!(POLL_STEP, crate::commands::provision::STATUS_POLL);
        assert!(POLL_STEP <= Duration::from_secs(3));
        let slept = std::cell::Cell::new(Duration::ZERO);
        let appears = Duration::from_secs(100);
        let got = poll_until(FETCH_WAIT, POLL_STEP, &mut |d| slept.set(slept.get() + d),
            &mut || (slept.get() >= appears).then_some(()));
        assert!(got.is_some());
        let slept = slept.get();
        assert!(slept >= appears && slept < appears + POLL_STEP, "{slept:?}");
    }

    #[test]
    fn a_wait_that_truly_times_out_spends_the_whole_window_and_says_not_confirmed() {
        let mut slept = Duration::ZERO;
        let got: Option<()> = poll_until(FETCH_WAIT, POLL_STEP, &mut |d| slept += d, &mut || None);
        assert!(got.is_none());
        assert_eq!(slept, FETCH_WAIT);
        assert!(CertDelivery::Staged.label().contains("420 s"));
    }

    /// Every outcome says which evidence it rests on, because "delivered"
    /// alone is what let the self-soothing loop run: the expiry alert
    /// cleared while the node kept serving its old cert.
    #[test]
    fn labels_name_their_evidence() {
        assert!(CertDelivery::Applied.label().contains("exit 0"));
        assert!(CertDelivery::Verified.label().contains("presents"));
        let st = CertDelivery::Staged.label();
        assert!(st.contains("not confirmed within") && st.contains("~70 s") && st.contains("re-run to check"), "{st}");
        assert!(!st.contains("has not fetched"), "a timeout must not claim the node never fetched: {st}");
        // The incident: a bundle the node DID collect was labelled "has not
        // fetched it yet". The two labels must not be interchangeable.
        let f = CertDelivery::FetchedUnconfirmed.label();
        assert!(f.contains("fetched, apply NOT confirmed") && f.contains("noo cluster verify"), "{f}");
        assert!(!f.contains("has not fetched"), "{f}");
    }

    use super::*;

    // ── secret formats ──────────────────────────────────────────────────

    #[test]
    fn token_urlsafe_shape() {
        let t = token_urlsafe(32);
        assert_eq!(t.len(), 43, "token_urlsafe(32) is 43 chars like Python");
        assert!(t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(token_urlsafe(32), token_urlsafe(32));
        // Other entropy sizes: ceil(4n/3) chars, no padding.
        assert_eq!(token_urlsafe(16).len(), 22);
        assert_eq!(token_urlsafe(64).len(), 86);
    }

    #[test]
    fn fernet_key_shape() {
        // Fernet.generate_key() = urlsafe_b64encode(urandom(32)) — 44 chars,
        // padded (32 bytes → 43 data chars + one '=').
        let k = fernet_key();
        assert_eq!(k.len(), 44);
        assert!(k.ends_with('='));
        assert!(k[..43]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn b64url_known_vectors() {
        // RFC 4648 vectors, urlsafe alphabet.
        assert_eq!(b64url(b"", false), "");
        assert_eq!(b64url(b"f", false), "Zg");
        assert_eq!(b64url(b"f", true), "Zg==");
        assert_eq!(b64url(b"fo", true), "Zm8=");
        assert_eq!(b64url(b"foo", true), "Zm9v");
        assert_eq!(b64url(b"foob", true), "Zm9vYg==");
        assert_eq!(b64url(&[0xfb, 0xff], true), "-_8=");
        assert_eq!(b64url(&[0xfb, 0xff], false), "-_8");
    }

    // ── scan checks ─────────────────────────────────────────────────────

    fn clean_inputs() -> ScanInputs {
        ScanInputs {
            jwt_secret: "s3cret".into(),
            cluster_secret: "c".into(),
            redis_password: "r".into(),
            node_agent_token: "t".into(),
            env_mode: Some(0o100600),
            env_on_ntfs: false,
            tls_cert: "/x/cert.pem".into(),
            pki_ca_exists: true,
            gateway_url: "https://controller.example:8080".into(),
            gateway_trust: Ok(crate::http::Trust::Platform),
            grafana_password: "9f2a-a-real-generated-value".into(),
            lingering_passphrase_files: Vec::new(),
            pki_exposed_keys: Vec::new(),
            pki_unknown_reader_keys: Vec::new(),
            pg_identity_gaps: Vec::new(),
            store_unreadable: None,
            docker_inline_auth_registries: Vec::new(),
            retired_nats_names: Vec::new(),
            runtime_residue: Vec::new(),
            retired_store_keys: Vec::new(),
            env_plaintext_secrets: None,
            open_ports: None,
            posture: PostureInputs::default(),
        }
    }

    /// 2026-09-28: over a non-interactive ssh, `sops` (in ~/.local/bin) was
    /// off PATH, the loader fell through silently, and the scan reported
    /// "JWT secret unset" CRITICAL for every key the store holds. The
    /// reader's failure is ONE finding at HIGH; it must never wear the
    /// "unset" findings' clothes.
    #[test]
    fn scan_reports_an_unreadable_store_once_and_never_as_unset() {
        let mut i = clean_inputs();
        i.jwt_secret.clear();
        i.cluster_secret.clear();
        i.redis_password.clear();
        i.node_agent_token.clear();
        i.grafana_password.clear();
        i.store_unreadable = Some("sops not found (searched PATH, /home/u/.local/bin)".into());
        let f = scan_findings(&i);
        let checks: Vec<&str> = f.iter().map(|(_, c, _)| *c).collect();
        assert_eq!(checks, vec!["Secret Store"], "one finding, not six: {f:?}");
        let (sev, _, detail) = &f[0];
        assert_eq!(*sev, "HIGH", "unknown posture is not a CRITICAL verdict");
        assert!(detail.contains("sops not found"), "must carry the classified cause: {detail}");
        assert!(detail.contains("nothing in this scan is evidence"), "{detail}");
        assert!(!detail.to_ascii_lowercase().contains("unset —"), "{detail}");
        // Default exit: a scan that could not decide does not fail a gate
        // the way a real CRITICAL does; --strict still does.
        assert_eq!(scan_exit(&f, false), 0);
        assert_eq!(scan_exit(&f, true), 1);
        // And a READABLE store with the same empty values still fires them
        // all — the gate suppresses the false alarm, not the real one.
        i.store_unreadable = None;
        let f = scan_findings(&i);
        assert!(f.iter().any(|(_, c, _)| *c == "JWT Secret"), "{f:?}");
        assert!(!f.iter().any(|(_, c, _)| *c == "Secret Store"), "{f:?}");
    }

    /// The shared NATS pair is RETIRED. A stored value is a
    /// LOW finding naming `noo security secrets tidy` (nothing deletes it
    /// automatically) — never the value, and never the
    /// old "set NATS_PASSWORD" advice for its absence.
    #[test]
    fn scan_flags_a_retired_nats_credential_and_never_asks_for_one() {
        let mut i = clean_inputs();
        i.retired_nats_names = vec!["NATS_USER".into(), "NATS_PASSWORD".into()];
        let f = scan_findings(&i);
        let hit = f.iter().find(|(_, c, _)| *c == "Retired NATS Credential")
            .unwrap_or_else(|| panic!("a stored retired pair must be flagged: {f:?}"));
        assert_eq!(hit.0, "LOW");
        for needle in ["NATS_USER, NATS_PASSWORD", "RETIRED", "noo security secrets tidy",
                       "/etc/noo-node-agent.env", "noo cluster provision <node>"] {
            assert!(hit.2.contains(needle), "missing {needle:?} in: {}", hit.2);
        }
        // Absent: nothing — the scan no longer asks anyone to SET it.
        let f = scan_findings(&clean_inputs());
        assert!(!f.iter().any(|(_, c, _)| *c == "Retired NATS Credential" || *c == "NATS Password"), "{f:?}");
        // An unreadable store says so once; it is not evidence either way.
        let mut i = clean_inputs();
        i.retired_nats_names = vec!["NATS_PASSWORD".into()];
        i.store_unreadable = Some("sops not found".into());
        assert!(!scan_findings(&i).iter().any(|(_, c, _)| *c == "Retired NATS Credential"));
        assert_eq!(RETIRED_NATS_NAMES, ["NATS_USER", "NATS_PASSWORD", "NOO_NATS_LEGACY_SHARED_CREDS"]);
    }

    /// The three blobs found on the controller and the dev box, as the
    /// shape `docker login` writes. Registries are named, values never
    /// appear, and a credential helper covering a registry clears it.
    #[test]
    fn docker_inline_auths_are_named_and_never_valued() {
        const BLOB: &str = "dXNlcjpnaHBfc2VjcmV0dG9rZW4=";
        let cfg = format!(r#"{{"auths":{{
            "ghcr.io":{{"auth":"{BLOB}"}},
            "https://index.docker.io/v1/":{{"auth":"{BLOB}"}},
            "dhi.io":{{"auth":"{BLOB}"}},
            "empty.example":{{"auth":""}},
            "helper.example":{{}}
        }}}}"#);
        let regs = docker_inline_auth_registries(&cfg);
        assert_eq!(regs, vec!["dhi.io", "ghcr.io", "https://index.docker.io/v1/"], "{regs:?}");

        // A helper for one registry clears that one; a global store clears all.
        let with_helper = cfg.replacen("{\"auths\"", "{\"credHelpers\":{\"ghcr.io\":\"pass\"},\"auths\"", 1);
        assert_eq!(docker_inline_auth_registries(&with_helper), vec!["dhi.io", "https://index.docker.io/v1/"]);
        let with_store = cfg.replacen("{\"auths\"", "{\"credsStore\":\"secretservice\",\"auths\"", 1);
        assert!(docker_inline_auth_registries(&with_store).is_empty());
        assert!(docker_inline_auth_registries("not json").is_empty());
        assert!(docker_inline_auth_registries("{}").is_empty());

        let mut i = clean_inputs();
        i.docker_inline_auth_registries = regs;
        let f = scan_findings(&i);
        let hit = f.iter().find(|(_, c, _)| *c == "Registry Credentials").expect("finding");
        assert_eq!(hit.0, "MEDIUM");
        assert!(!hit.2.contains(BLOB), "the blob must never be printed: {}", hit.2);
        for needle in ["ghcr.io", "dhi.io", "credential helper", "docker logout", "launcher needs"] {
            assert!(hit.2.contains(needle), "missing {needle:?}: {}", hit.2);
        }
        // ghcr.io is what the launcher pulls with; it is named as needed,
        // the other two as spare.
        assert!(hit.2.contains("nothing in the stack pulls from dhi.io, https://index.docker.io/v1/"), "{}", hit.2);
        // Only spare registries: no "keep ghcr" advice.
        let mut i = clean_inputs();
        i.docker_inline_auth_registries = vec!["dhi.io".into()];
        let f = scan_findings(&i);
        let hit = f.iter().find(|(_, c, _)| *c == "Registry Credentials").expect("finding");
        assert!(!hit.2.contains("launcher needs"), "{}", hit.2);
        assert!(hit.2.contains("docker logout"), "{}", hit.2);
    }

    /// The retired operator MCP token left in the store is reported as
    /// retired, with the command that removes it, and fails no gate.
    #[test]
    fn a_retired_credential_is_reported_with_its_removal_command() {
        let mut i = clean_inputs();
        assert!(!scan_findings(&i).iter().any(|(_, c, _)| *c == "Retired Credential"));
        i.retired_store_keys = vec!["NOO_MCP_TOKEN".into()];
        let f = scan_findings(&i);
        let hit = f.iter().find(|(_, c, _)| *c == "Retired Credential").expect("finding");
        assert_eq!(hit.0, "LOW");
        assert!(hit.2.contains("NOO_MCP_TOKEN") && hit.2.contains("noo security secrets tidy"), "{}", hit.2);
        assert!(hit.2.contains("mcp:operator"), "{}", hit.2);
        assert_eq!(scan_exit(&f, false), 0, "a retired leftover is not a CRITICAL");
    }

    /// A Google SA key sat 0644 under secrets/.runtime for five days after
    /// the launcher stopped materialising files there. Any file under that
    /// directory is residue; an empty directory is not.
    #[test]
    fn runtime_residue_is_every_file_under_secrets_runtime() {
        let root = std::env::temp_dir().join(format!("noo-scan-runtime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("secrets/.runtime")).unwrap();
        std::fs::write(root.join("secrets/env.sops"), "ENC[...]\n").unwrap();
        assert!(runtime_residue_files(&root).is_empty(), "an empty dir is not residue");
        assert!(runtime_residue_files(&root.join("nowhere")).is_empty());
        std::fs::write(root.join("secrets/.runtime/google-chat-sa-key.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("secrets/.runtime/nested")).unwrap();
        std::fs::write(root.join("secrets/.runtime/nested/x.pem"), "k").unwrap();
        let files = runtime_residue_files(&root);
        assert_eq!(files, vec![
            "secrets/.runtime/google-chat-sa-key.json".to_string(),
            "secrets/.runtime/nested/x.pem".to_string(),
        ]);
        let _ = std::fs::remove_dir_all(&root);

        let mut i = clean_inputs();
        i.runtime_residue = files;
        let f = scan_findings(&i);
        let hits: Vec<_> = f.iter().filter(|(_, c, _)| *c == "Runtime Residue Plaintext").collect();
        assert_eq!(hits.len(), 2, "{f:?}");
        assert_eq!(hits[0].0, "CRITICAL");
        assert!(hits[0].2.contains("shred -u secrets/.runtime/google-chat-sa-key.json"), "{}", hits[0].2);
        assert!(hits[0].2.contains("nothing writes or reads"), "{}", hits[0].2);
    }


    /// PLANTED: a 0644 private key under the PKI dir is CRITICAL and the
    /// finding names the file and the verb; a leaf with no reader row is a
    /// MEDIUM that names the table. Neither fires on a clean tree.
    #[test]
    fn scan_flags_an_exposed_private_key_as_critical() {
        let mut i = clean_inputs();
        i.pki_exposed_keys = vec!["nodes/host3/node.key 0644 (the CLI only)".into()];
        let f = scan_findings(&i);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].0, f[0].1), ("CRITICAL", "PKI Key Modes"));
        assert!(f[0].2.contains("nodes/host3/node.key 0644") && f[0].2.contains("pki fix-modes"), "{}", f[0].2);
        let mut i = clean_inputs();
        i.pki_unknown_reader_keys = vec!["services/mystery/service.key".into()];
        let f = scan_findings(&i);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].0, f[0].1), ("MEDIUM", "PKI Key Reader"));
        assert!(f[0].2.contains("pki fix-modes") && f[0].2.contains("services/mystery/service.key"), "{}", f[0].2);
        assert!(!f[0].2.contains("SERVICE_KEY_READERS") && !f[0].2.contains("noo-cli/src"), "an operator remedy, not a source edit: {}", f[0].2);

    }

    /// A rotated Postgres role leaf restarts the container that PRESENTS it
    /// (its directory is `pg`, which names no container), including the
    /// worker's compose replicas; without this a rotation would leave the
    /// old certificate loaded until the next restart.
    #[test]
    fn a_rotated_postgres_role_leaf_restarts_its_owner_not_a_container_named_pg() {
        assert_eq!(cert_consumers("gateway/pg/noo_app.crt", "gateway", "host1"), vec!["noo-gateway".to_string()]);
        assert_eq!(cert_consumers("services/worker/pg/noo_app.crt", "service", "host1"), vec!["noo-worker".to_string()]);
        assert_eq!(cert_consumers("services/trellion-intel/pg/noo_trellion.crt", "service", "host1"), vec!["noo-trellion-intel".to_string()]);
        // Not a role leaf: unchanged behaviour for the service's own leaf.
        assert_eq!(
            cert_consumers("services/worker/service.crt", "service", "host1"),
            vec!["noo-worker".to_string(), "noo-stunnel-worker".to_string()]
        );
        let running: Vec<String> = ["noo-worker", "pai-assistant-worker-extra-1", "noo-trellion"].iter().map(|s| s.to_string()).collect();
        assert_eq!(replica_consumers("services/worker/pg/noo_app.crt", &running), vec!["pai-assistant-worker-extra-1".to_string()]);
        assert!(replica_consumers("services/trellion/pg/noo_app.crt", &running).is_empty());
    }

    /// PLANTED: a Postgres role still on a shared leaf (no role leaf yet, or a
    /// pg_hba.conf that does not hold it to its own certificate) is a MEDIUM
    /// naming the role and the verb; a clean install has none.
    #[test]
    fn scan_flags_a_postgres_role_still_on_a_shared_leaf() {
        let mut i = clean_inputs();
        i.pg_identity_gaps = vec![
            "noo_app (worker): services/worker/pg/noo_app.crt does not exist".into(),
            "noo: pg_hba.conf has no `hostssl … noo … scram-sha-256 clientcert=verify-full` line, so any cluster-CA leaf reaches its password check".into(),
        ];
        let f = scan_findings(&i);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].0, f[0].1), ("MEDIUM", "Postgres Role Identity"));
        assert!(f[0].2.contains("2 role(s)") && f[0].2.contains("noo_app (worker)") && f[0].2.contains("noo upgrade --stack"), "{}", f[0].2);
        assert!(scan_findings(&clean_inputs()).is_empty());
    }

    #[test]
    fn scan_clean_config_has_no_findings() {
        assert!(scan_findings(&clean_inputs()).is_empty());
    }

    /// i515a: a cluster-plane port on every interface fails the scan
    /// (CRITICAL) unless NOO_BIND_MODE=all is recorded, when it is named at
    /// LOW; confined ports and an unread docker say nothing.
    #[test]
    fn scan_fails_an_undecided_open_port_and_names_a_decided_one() {
        let with = |open: &[&str], mode: &str| {
            let mut i = clean_inputs();
            i.open_ports = Some((open.iter().map(|s| s.to_string()).collect(), mode.to_string()));
            scan_findings(&i)
        };
        let f = with(&["noo-gateway 8080"], "tailnet");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].0, f[0].1), ("CRITICAL", "Port Exposure"));
        assert!(f[0].2.contains("noo-gateway 8080") && f[0].2.contains("NOO_BIND_MODE=tailnet"), "{}", f[0].2);
        assert_eq!(scan_exit(&f, false), 1, "an undecided open port must fail the scan");

        let f = with(&["noo-gateway 8080"], "all");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].0, f[0].1), ("LOW", "Port Exposure"));
        assert!(f[0].2.contains("recorded decision NOO_BIND_MODE=all"), "{}", f[0].2);
        assert_eq!(scan_exit(&f, false), 0, "a recorded `all` must not fail the scan");

        assert!(with(&[], "tailnet").is_empty());
        assert!(scan_findings(&clean_inputs()).is_empty(), "docker not read: nothing claimed");
    }

    #[test]
    fn scan_flags_default_jwt_as_critical() {
        let mut i = clean_inputs();
        i.jwt_secret = "dev-secret-change-in-production".into();
        let f = scan_findings(&i);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].0, "CRITICAL");
        assert_eq!(f[0].1, "JWT Secret");
        i.jwt_secret = String::new();
        assert_eq!(scan_findings(&i).len(), 1);
    }

    #[test]
    fn scan_world_readable_env_flagged_unless_ntfs() {
        let mut i = clean_inputs();
        i.env_mode = Some(0o100644);
        let f = scan_findings(&i);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].1, ".env Permissions");
        assert!(f[0].2.contains("0o100644"), "detail carries Python's oct(mode): {}", f[0].2);
        // NTFS/drvfs mount: chmod is a no-op there — no finding.
        i.env_on_ntfs = true;
        assert!(scan_findings(&i).is_empty());
        // Missing .env: no finding either.
        i.env_on_ntfs = false;
        i.env_mode = None;
        assert!(scan_findings(&i).is_empty());
    }

    /// A gateway the CLI cannot verify is CRITICAL, not a note —
    /// the CLI posts a bearer credential to it. Both shapes must fire:
    /// plain http to somewhere else, and https with no usable anchor.
    #[test]
    fn scan_flags_an_unverifiable_gateway_as_critical() {
        for (url, trust) in [
            (
                "http://gateway.internal:8080",
                Err("refusing to talk to http://gateway.internal:8080 over plain http:// — TLS is required".to_string()),
            ),
            (
                "https://gw.example:8080",
                Err("$NOO_TLS_CA points at /nope/ca.crt but it cannot be read".to_string()),
            ),
        ] {
            let mut i = clean_inputs();
            i.gateway_url = url.into();
            i.gateway_trust = trust;
            let f = scan_findings(&i);
            assert_eq!(f.len(), 1, "exactly one finding for {url}: {f:?}");
            assert_eq!(f[0].0, "CRITICAL", "{url} must be CRITICAL");
            assert_eq!(f[0].1, "Gateway Transport");
            assert!(f[0].2.contains(url), "the finding must name the URL: {}", f[0].2);
        }
    }

    /// There is no local-development carve-out any more (1242 finding 7): an
    /// http gateway on this machine is refused like any other, so the scan
    /// reports it CRITICAL, from the same resolve_trust the requests use.
    #[test]
    fn scan_reports_loopback_http_as_critical() {
        let mut i = clean_inputs();
        i.gateway_url = "http://localhost:8080".into();
        i.gateway_trust = crate::http::resolve_trust(&i.gateway_url);
        let f = scan_findings(&i);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].0, "CRITICAL");
        assert_eq!(f[0].1, "Gateway Transport");
    }

    /// A verified gateway produces nothing — the check must not fire on the
    /// healthy case, or it is noise and gets ignored.
    #[test]
    fn scan_is_silent_about_a_verified_gateway() {
        let mut i = clean_inputs();
        for t in [
            crate::http::Trust::Enrolled,
            crate::http::Trust::Platform,
            crate::http::Trust::ClusterCa("/etc/noo/pki/ca.crt".into()),
            crate::http::Trust::EnvCa("/x/ca.crt".into()),
        ] {
            i.gateway_trust = Ok(t.clone());
            assert!(scan_findings(&i).is_empty(), "{t:?} must not produce a finding");
        }
    }

    /// A secret in plaintext .env is CRITICAL (the scan exits 1), names the
    /// keys and never a value, and carries the remedy; none is no finding.
    #[test]
    fn a_secret_in_plaintext_env_is_critical_with_the_sops_remedy() {
        let env = vec![
            ("NOO_SECRETS_BACKEND".to_string(), "env".to_string()),
            ("NOO_JWT_SECRET".to_string(), "SENTINEL-plain-value".to_string()),
        ];
        let st = crate::commands::plaintext_env::AtRest {
            env_present: true,
            backend: "env".into(),
            store_present: false,
            store_path: Default::default(),
            plaintext: crate::commands::plaintext_env::plaintext_secret_keys(&env),
            store_split: None,
        };
        let mut i = clean_inputs();
        i.env_plaintext_secrets = st.plaintext_problem();
        let f = scan_findings(&i);
        let mine: Vec<_> = f.iter().filter(|(_, c, _)| *c == "Secrets At Rest").collect();
        assert_eq!(mine.len(), 1, "{f:?}");
        assert_eq!(mine[0].0, "CRITICAL");
        assert!(mine[0].2.contains("NOO_JWT_SECRET"), "{}", mine[0].2);
        assert!(!mine[0].2.contains("SENTINEL"), "{}", mine[0].2);
        assert!(mine[0].2.contains("--secrets-backend sops") && mine[0].2.contains("secrets tidy"), "{}", mine[0].2);
        assert_eq!(scan_exit(&f, false), 1);
        assert!(scan_findings(&clean_inputs()).iter().all(|(_, c, _)| *c != "Secrets At Rest"));
    }

    fn posture_with(f: impl FnOnce(&mut PostureInputs)) -> Vec<Finding> {
        let mut i = clean_inputs();
        f(&mut i.posture);
        scan_findings(&i)
    }

    fn has(f: &[Finding], sev: &str, check: &str) -> bool {
        f.iter().any(|(s, c, _)| *s == sev && *c == check)
    }

    /// A clean fixture stays clean: the new checks fire only on a cause.
    #[test]
    fn the_posture_checks_are_quiet_on_a_good_install() {
        assert!(scan_findings(&clean_inputs()).is_empty());
        let f = posture_with(|p| {
            p.controller_secret = Some("a-real-generated-secret".into());
            p.admin_password = Some("correct-horse-battery-staple".into());
            p.exec_approval_running = Some("strict".into());
            p.exec_approval_desired = Some("approval".into());
            p.csp_raw = Some("1".into());
            p.sandbox_isolation = Some("bwrap".into());
            p.node_agent_privileged = Some(false);
        });
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn a_missing_audit_key_is_critical() {
        let f = posture_with(|p| p.audit_key_missing = true);
        assert!(has(&f, "CRITICAL", "Audit Key"), "{f:?}");
        let (_, _, detail) = f.iter().find(|(_, c, _)| *c == "Audit Key").unwrap();
        assert!(detail.contains("noo upgrade --stack"), "{detail}");
    }

    #[test]
    fn published_placeholders_are_caught_for_every_secret() {
        let mut i = clean_inputs();
        i.jwt_secret = "Changeme".into();
        i.cluster_secret = "secret".into();
        i.posture.controller_secret = Some("password".into());
        i.posture.admin_password = Some("admin".into());
        let f = scan_findings(&i);
        for c in ["JWT Secret", "Cluster Secret", "Controller Secret", "Admin Password"] {
            assert!(has(&f, "CRITICAL", c), "{c}: {f:?}");
        }
        // An empty controller secret is HIGH (the gateway refuses to boot), and
        // a short admin password is HIGH without echoing the value.
        let f = posture_with(|p| {
            p.controller_secret = Some(String::new());
            p.admin_password = Some("short1".into());
        });
        assert!(has(&f, "HIGH", "Controller Secret") && has(&f, "HIGH", "Admin Password"), "{f:?}");
        assert!(f.iter().all(|(_, _, d)| !d.contains("short1")));
    }

    /// The mTLS verdict is the EFFECTIVE value, mirroring the gateway's own
    /// rule, so the default flipping to on changes nothing here.
    #[test]
    fn mtls_is_judged_on_its_effective_value_not_the_literal() {
        for off in ["false", "0", "No", "OFF", "\"false\""] {
            assert!(mtls_off_reason(Some(off), true).is_some(), "{off}");
        }
        for on in [None, Some(""), Some("true"), Some("1"), Some("maybe")] {
            assert!(mtls_off_reason(on, true).is_none(), "{on:?}");
        }
        // Unset with no CA: nothing to verify against, so NOT enforcing.
        assert!(mtls_off_reason(None, false).unwrap().contains("no cluster CA"));
        assert!(mtls_off_reason(Some("true"), false).is_none());
        let f = posture_with(|p| p.mtls_off = mtls_off_reason(Some("false"), true));
        assert!(has(&f, "HIGH", "mTLS Enforcement"), "{f:?}");
    }

    #[test]
    fn csp_is_flagged_only_when_explicitly_off() {
        for off in ["0", "off", "false"] {
            assert!(has(&posture_with(|p| p.csp_raw = Some(off.into())), "MEDIUM", "CSP"), "{off}");
        }
        for fine in [None, Some("1"), Some("default-src 'self'")] {
            let f = posture_with(|p| p.csp_raw = fine.map(String::from));
            assert!(!has(&f, "MEDIUM", "CSP"), "{fine:?}");
        }
    }

    #[test]
    fn env_only_hatches_are_high_and_name_the_remedy() {
        let f = posture_with(|p| p.env_hatches = ENV_HATCHES.iter().map(|(n, _, _)| n.to_string()).collect());
        assert_eq!(f.iter().filter(|(s, c, _)| *s == "HIGH" && *c == "Escape Hatch").count(), 2, "{f:?}");
        for (n, _, fix) in ENV_HATCHES {
            assert!(f.iter().any(|(_, _, d)| d.contains(n) && d.contains(fix)), "{n}");
        }
        assert!(flag_is_on(" TRUE ") && flag_is_on("1") && flag_is_on("\"yes\"") && !flag_is_on("0") && !flag_is_on(""));
    }

    #[test]
    fn exec_approval_other_than_strict_or_approval_is_high_and_pending_is_medium() {
        let f = posture_with(|p| p.exec_approval_running = Some("auto".into()));
        assert!(has(&f, "HIGH", "Exec Approval"), "{f:?}");
        let f = posture_with(|p| {
            p.exec_approval_running = Some("strict".into());
            p.exec_approval_desired = Some("auto".into());
        });
        assert!(has(&f, "MEDIUM", "Exec Approval") && !has(&f, "HIGH", "Exec Approval"), "{f:?}");
        // unset running = the code default (strict): nothing to report
        assert!(posture_with(|p| p.exec_approval_running = None).is_empty());
    }

    #[test]
    fn process_isolation_and_a_privileged_node_agent_are_findings() {
        let f = posture_with(|p| {
            p.sandbox_isolation = Some("process".into());
            p.node_agent_privileged = Some(true);
        });
        assert!(has(&f, "MEDIUM", "Sandbox Isolation") && has(&f, "HIGH", "Node Agent Privileged"), "{f:?}");
        // Not seen (None) is NOT a pass and NOT a finding: the caller lists it.
        assert!(posture_with(|p| p.node_agent_privileged = None).is_empty());
    }

    #[test]
    fn posture_view_reads_the_running_and_desired_rows() {
        let body = serde_json::json!({"posture": [
            {"key": "NOO_EXEC_APPROVAL_MODE", "running": "strict", "db_value": "approval"},
            {"key": "NOO_SELF_CALL_SHARED_SECRET", "running": "1", "db_value": "1"},
        ]});
        // A leftover row for the deleted bridge is inert: it is not read.
        assert_eq!(posture_view(&body), (Some("strict".into()), Some("approval".into())));
        assert_eq!(posture_view(&serde_json::json!({})), (None, None));
    }

    /// Which root, how it was chosen, and whether it is a node — the first
    /// line of every scan.
    #[test]
    fn the_scan_names_its_root_and_its_mode() {
        assert_eq!(scan_mode(true, false), ScanMode::Install);
        assert_eq!(scan_mode(true, true), ScanMode::Install, "a controller is enrolled with itself");
        assert_eq!(scan_mode(false, true), ScanMode::Node);
        assert_eq!(scan_mode(false, false), ScanMode::Nothing);
        let line = scanned_line(Path::new("/home/u/.noo"), crate::envfile::RootSource::Derived, ScanMode::Install);
        assert!(line.starts_with("scanning /home/u/.noo (chosen by ") && line.contains("derived"), "{line}");
        let line = scanned_line(Path::new("/home/u/.noo"), crate::envfile::RootSource::Derived, ScanMode::Node);
        assert!(line.contains("enrolled node") && line.contains("no install at /home/u/.noo"), "{line}");
        assert_eq!(scanned_json(Path::new("/x"), crate::envfile::RootSource::Declared, ScanMode::Node)["mode"], "node");
    }

    #[test]
    fn scan_full_check_list_and_severity_sort() {
        // Everything unset/missing → all 8 checks fire; sorted stably by
        // severity, HIGHs keep insertion order (Cluster before Node Agent).
        let i = ScanInputs {
            jwt_secret: String::new(),
            cluster_secret: String::new(),
            redis_password: String::new(),
            node_agent_token: String::new(),
            env_mode: Some(0o100664),
            env_on_ntfs: false,
            tls_cert: String::new(),
            pki_ca_exists: false,
            gateway_url: "https://controller.example:8080".into(),
            gateway_trust: Ok(crate::http::Trust::Platform),
            grafana_password: String::new(),
            pki_exposed_keys: Vec::new(),
            pki_unknown_reader_keys: Vec::new(),
            pg_identity_gaps: Vec::new(),
            lingering_passphrase_files: Vec::new(),
            store_unreadable: None,
            docker_inline_auth_registries: Vec::new(),
            retired_nats_names: Vec::new(),
            runtime_residue: Vec::new(),
            retired_store_keys: Vec::new(),
            env_plaintext_secrets: None,
            open_ports: None,
            posture: PostureInputs::default(),
        };
        let mut f = scan_findings(&i);
        f.sort_by_key(|(sev, _, _)| severity_rank(sev));
        let order: Vec<&str> = f.iter().map(|(_, c, _)| *c).collect();
        assert_eq!(
            order,
            vec![
                "JWT Secret",
                "Cluster Secret",
                "Node Agent Token",
                "Redis Password",
                ".env Permissions",
                "TLS",
                "Grafana Password",
                "Cluster PKI",
            ]
        );
    }

    // The backup-passphrase change: onboard used to leave the age-backup passphrase in the clear
    // under secrets/. A scan that did not look for it is how it survived on
    // every controller.
    #[test]
    fn scan_flags_a_lingering_plaintext_passphrase_as_critical() {
        let mut i = clean_inputs();
        i.lingering_passphrase_files = vec!["secrets/age_backup_passphrase.txt".into()];
        let f = scan_findings(&i);
        let hit = f
            .iter()
            .find(|(_, c, _)| *c == "Backup Passphrase Plaintext")
            .expect("no finding — the lingering-plaintext check is not running");
        assert_eq!(hit.0, "CRITICAL");
        assert!(hit.2.contains("secrets/age_backup_passphrase.txt"), "{}", hit.2);
        // The finding has to say what to DO, or it is a nag.
        assert!(hit.2.contains("noo security secrets reveal"), "{}", hit.2);
        assert!(hit.2.contains("NOO_AGE_BACKUP_PASSPHRASE"), "{}", hit.2);
    }

    #[test]
    fn scan_names_the_right_variable_for_each_plaintext_file() {
        let mut i = clean_inputs();
        i.lingering_passphrase_files = vec!["secrets/backup_passphrase.txt".into()];
        let f = scan_findings(&i);
        let hit = f.iter().find(|(_, c, _)| *c == "Backup Passphrase Plaintext").unwrap();
        assert!(hit.2.contains("reveal NOO_BACKUP_PASSPHRASE"), "{}", hit.2);
    }

    // a value published in this repo is not a secret. The old scan
    // saw `changeme` and reported a clean posture, which is the whole reason
    // the placeholder survived in .env.example for as long as it did.
    #[test]
    fn scan_flags_published_grafana_placeholders_as_critical() {
        for bad in ["changeme", "CHANGEME", " admin ", "admin", "password"] {
            let mut i = clean_inputs();
            i.grafana_password = bad.into();
            let f = scan_findings(&i);
            let hit = f.iter().find(|(_, c, _)| *c == "Grafana Password");
            let Some((sev, _, detail)) = hit else {
                panic!("{bad:?}: no Grafana finding — the placeholder check is not running");
            };
            assert_eq!(*sev, "CRITICAL", "{bad:?}");
            assert!(detail.contains("published placeholder"), "{bad:?}: {detail}");
        }
    }

    // The complement: a generated secret must NOT fire, or operators learn
    // to ignore the finding and the check is worth less than nothing.
    #[test]
    fn scan_accepts_a_generated_grafana_password() {
        let mut i = clean_inputs();
        i.grafana_password = token_urlsafe(24);
        assert!(
            !scan_findings(&i).iter().any(|(_, c, _)| *c == "Grafana Password"),
            "a generated password must not be flagged"
        );
        // ...and the guard really can fail: prove it with a known-bad value
        // through the same path, so a check that silently stopped running
        // cannot pass this test.
        i.grafana_password = "changeme".into();
        assert!(scan_findings(&i).iter().any(|(_, c, _)| *c == "Grafana Password"));
    }

    #[test]
    fn ntfs_mount_detection_longest_prefix_wins() {
        let mounts = "\
rootfs / ext4 rw 0 0
C:\\ /mnt/c drvfs rw 0 0
none /mnt/c/deeper tmpfs rw 0 0
";
        assert!(is_ntfs_fs(mounts, "/mnt/c/Users/x/.env"));
        // Longer, non-NTFS mount shadows the drvfs one.
        assert!(!is_ntfs_fs(mounts, "/mnt/c/deeper/.env"));
        assert!(!is_ntfs_fs(mounts, "/home/x/.env"));
        assert!(!is_ntfs_fs("", "/anything"));
    }

    // ── rotate-all pieces ──────────────────────────────────────────────

    #[test]
    fn transition_anchor_puts_the_new_ca_first() {
        // noo-apply (and every verifier) reads the FIRST cert in the anchor:
        // post-transition bundles are new-key-signed, so NEW must lead. The
        // transition bundle itself is old-key-signed and verified against
        // the node's PRE-transition anchor, so OLD trailing is only for the
        // TLS trust pool.
        let new_pem = "-----BEGIN CERTIFICATE-----\nNEW\n-----END CERTIFICATE-----\n";
        let old_pem = "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n";
        let anchor = format!("{}\n{}", new_pem.trim_end(), old_pem.trim_start());
        assert!(anchor.starts_with("-----BEGIN CERTIFICATE-----\nNEW"));
        assert!(anchor.contains("OLD"));
        assert_eq!(first_pem_block(&anchor).unwrap().trim(),
                   new_pem.trim(), "retire must recover exactly the new CA");
    }

    #[test]
    fn cert_node_name_extracts_only_node_paths() {
        assert_eq!(cert_node_name("nodes/host5/node.crt"), Some("host5"));
        assert_eq!(cert_node_name("gateway/gateway.crt"), None);
        assert_eq!(cert_node_name("services/nats/service.crt"), None);
        assert_eq!(cert_node_name("nodes/host5/services/vllm/service.crt"), Some("host5"));
    }

    /// `rotate-ca` re-issues this host's leaves: not another node's, not the
    /// CA, not an add-on's, and not the node's birth certificate.
    #[test]
    fn rotate_ca_re_issues_this_hosts_leaves_only() {
        let ca = crate::pki::test_birth::controller_pki("rotate-ca");
        let names: Vec<String> = local_leaves(&ca, "CTRL").into_iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["nodes/ctrl/node.crt", "services/nats/service.crt"]);
    }

    /// `--retire-old` waits for the leaves of the cluster CA; a self-signed
    /// birth certificate is not one, whatever the chain check answers.
    #[test]
    fn retire_old_waits_for_leaves_only() {
        let ca = crate::pki::test_birth::controller_pki("retire");
        assert_eq!(
            retire_stragglers(&ca, |_| false),
            vec!["nodes/ctrl/node.crt", "nodes/node_a/node.crt", "services/nats/service.crt"]
        );
        assert_eq!(retire_stragglers(&ca, |p| !p.ends_with("nats/service.crt")), vec!["services/nats/service.crt"]);
        assert!(retire_stragglers(&ca, |p| !p.ends_with("birth.crt")).is_empty());
        assert!(addon_stragglers(&ca, |p| !p.ends_with("birth.crt")).is_empty());
    }

    const RETIRE_CHILD_ENV: &str = "NOO_TEST_RETIRE_OLD_CHILD";
    const RETIRE_CHILD: &str = "commands::security_local::tests::retire_old_child";

    /// The child half: runs only when a test below re-execs this binary with
    /// RETIRE_CHILD_ENV set to `<human|json>:<pki dir>`, because a refusal
    /// ends the process.
    #[test]
    fn retire_old_child() {
        let Ok(arg) = std::env::var(RETIRE_CHILD_ENV) else { return };
        let (mode, dir) = arg.split_once(':').expect("<mode>:<dir>");
        let g = Globals { json: mode == "json", verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: false };
        assert!(matches!(rotate_ca_retire(&g, &ClusterCa::new(PathBuf::from(dir)), true), Ok(0)));
    }

    /// `(exit code, stdout, stderr)` of `--retire-old --yes` on `ca`.
    fn retire_old(ca: &ClusterCa, mode: &str) -> (Option<i32>, String, String) {
        retire_old_with(ca, mode, &[])
    }

    /// [`retire_old`] with more environment for the child.
    fn retire_old_with(ca: &ClusterCa, mode: &str, env: &[(&str, &Path)]) -> (Option<i32>, String, String) {
        let out = Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", RETIRE_CHILD, "--nocapture", "--test-threads", "1"])
            .env(RETIRE_CHILD_ENV, format!("{mode}:{}", ca.dir.display()))
            .envs(env.iter().copied())
            .output()
            .expect("re-exec the test binary");
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    /// The JSON object a refusal prints on stderr.
    fn refusal_json(stderr: &str) -> serde_json::Value {
        let line = stderr.lines().find(|l| l.starts_with('{')).unwrap_or_else(|| panic!("no JSON on stderr: {stderr}"));
        serde_json::from_str(line).expect("one JSON object")
    }

    /// A PKI after `rotate-ca`, holding one add-on leaf of the previous CA
    /// and the controller's birth certificate.
    fn rotated_pki_with_an_addon_leaf(tag: &str) -> ClusterCa {
        let ca = crate::pki::test_rotation::fresh(tag, "t");
        crate::pki::test_rotation::issue(&ca);
        crate::pki::test_rotation::promote_next(&ca);
        let birth = crate::pki::test_birth::birth(&ca);
        std::fs::create_dir_all(birth.parent().unwrap()).unwrap();
        std::fs::write(birth, crate::pki::test_birth::pair("ctrl", 3650).0).unwrap();
        ca
    }

    #[test]
    fn retire_old_waits_for_an_addons_leaf_too() {
        let ca = rotated_pki_with_an_addon_leaf("retire-addon");
        let anchor = std::fs::read(ca.ca_cert_path()).unwrap();
        let (code, _, err) = retire_old(&ca, "human");
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("addons/rhaddon/db-client.crt (noo stack restart rhaddon --force)"), "{err}");
        assert!(!err.contains("birth.crt") && !err.contains("rotate-all"), "{err}");
        let mut rest = err.as_str();
        for step in [
            "each is re-issued when its add-on starts".to_string(),
            "for an add-on that was only provisioned, run `noo addons enable <addon> --provision-only`".to_string(),
            format!(
                "for an add-on that is off and was not only provisioned, or a certificate its bundle no longer declares, \
                 remove that .crt and its .key under {}/addons/<addon>/: an add-on that needs one gets a new one at its start",
                ca.dir.display()
            ),
            RESTART_EVERY_ADDON.to_string(),
        ] {
            let (_, after) = rest.split_once(&step).unwrap_or_else(|| panic!("in this order: {step}\n{err}"));
            rest = after;
        }
        assert!(ca.dir.join("ca-old.crt").is_file(), "the old CA is still on record");
        assert_eq!(std::fs::read(ca.ca_cert_path()).unwrap(), anchor, "and still trusted");

        let (code, _, err) = retire_old(&ca, "json");
        assert_eq!(code, Some(1), "{err}");
        let said = refusal_json(&err);
        assert_eq!(said["code"], "stragglers");
        assert!(said["error"].as_str().unwrap().contains("1 add-on leaf cert(s) do not chain to the new CA alone"), "{said}");
        assert_eq!(said["leaves"], serde_json::json!([]));
        assert_eq!(
            said["addon_leaves"],
            serde_json::json!([{"leaf": "addons/rhaddon/db-client.crt", "addon": "rhaddon", "command": "noo stack restart rhaddon --force"}])
        );
        let _ = std::fs::remove_dir_all(&ca.dir);
    }

    #[test]
    fn retire_old_waits_for_a_mesh_leaf_too() {
        let ca = rotated_pki_with_an_addon_leaf("retire-mesh");
        // The fixture's one leaf of the previous CA, moved to a mesh service's
        // place: the path is what makes it a mesh leaf.
        let mesh = ca.dir.join("services/nats/service.crt");
        std::fs::create_dir_all(mesh.parent().unwrap()).unwrap();
        std::fs::rename(ca.dir.join("addons/rhaddon/db-client.crt"), &mesh).unwrap();
        let anchor = std::fs::read(ca.ca_cert_path()).unwrap();
        let (code, _, err) = retire_old(&ca, "json");
        assert_eq!(code, Some(1), "{err}");
        let said = refusal_json(&err);
        assert_eq!(said["code"], "stragglers");
        assert_eq!(said["leaves"], serde_json::json!(["services/nats/service.crt"]));
        assert_eq!(said["addon_leaves"], serde_json::json!([]));
        assert!(ca.dir.join("ca-old.crt").is_file(), "the old CA is still on record");
        assert_eq!(std::fs::read(ca.ca_cert_path()).unwrap(), anchor, "and still trusted");
        let _ = std::fs::remove_dir_all(&ca.dir);
    }

    #[test]
    fn retire_old_counts_a_leaf_it_cannot_verify_as_waiting() {
        // A source check: the case needs openssl to stop being runnable between two calls.
        let code = crate::test_src::own_code(include_str!("security_local.rs"));
        let body = crate::test_src::fn_body(&code, "fn rotate_ca_retire(");
        assert!(body.contains("chains_to(&new_only_path, cert).unwrap_or(false)"), "{body}");
    }

    #[test]
    fn retire_old_proceeds_once_the_addons_leaf_is_of_the_new_ca() {
        let ca = rotated_pki_with_an_addon_leaf("retire-ready");
        let new_only = first_pem_block(&std::fs::read_to_string(ca.ca_cert_path()).unwrap()).unwrap();
        crate::addons::resources::db_client_leaf(&ca, "rhaddon").unwrap();
        let (code, out, err) = retire_old(&ca, "json");
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains(r#"{"status":"retired"}"#), "{out}");
        assert_eq!(std::fs::read_to_string(ca.ca_cert_path()).unwrap(), new_only);
        assert!(!ca.dir.join("ca-old.crt").exists());

        std::fs::write(ca.dir.join("ca-old.crt"), &new_only).unwrap();
        let (code, out, err) = retire_old(&ca, "human");
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("add-ons take the new CA file when they are recreated (`noo stack restart <addon> --force`)"), "{out}");
        let _ = std::fs::remove_dir_all(&ca.dir);
    }

    /// Without openssl nothing is retired, and the message is about openssl,
    /// not about the leaves.
    #[test]
    fn retire_old_says_when_the_leaves_could_not_be_checked() {
        let ca = rotated_pki_with_an_addon_leaf("retire-no-openssl");
        crate::addons::resources::db_client_leaf(&ca, "rhaddon").unwrap();
        let nowhere = ca.dir.join("no-programs");
        let (code, _, err) = retire_old_with(&ca, "json", &[("PATH", nowhere.as_path())]);
        assert_eq!(code, Some(1), "{err}");
        let said = refusal_json(&err);
        assert_eq!(said["code"], "ca_check");
        assert!(said["error"].as_str().unwrap().contains("openssl could not be run"), "{said}");
        assert!(ca.dir.join("ca-old.crt").is_file(), "the old CA is still on record");
        let _ = std::fs::remove_dir_all(&ca.dir);
    }

    /// A leaf whose path names no plain add-on is waited for all the same,
    /// and nothing from its path is put into a command.
    #[test]
    fn a_leaf_without_a_plain_addon_name_is_waited_for_without_a_command() {
        let ca = rotated_pki_with_an_addon_leaf("retire-odd");
        let odd = ca.dir.join("addons/a;b");
        std::fs::rename(ca.dir.join("addons/rhaddon"), &odd).unwrap();
        let (code, _, err) = retire_old(&ca, "json");
        assert_eq!(code, Some(1), "{err}");
        let said = refusal_json(&err);
        assert_eq!(said["addon_leaves"], serde_json::json!([{"leaf": "addons/a;b/db-client.crt", "addon": null, "command": null}]));
        assert!(!said["error"].as_str().unwrap().contains("noo stack restart"), "{said}");
        for name in ["addons/../db-client.crt", "addons/a/b/db-client.crt"] {
            let leaf = AddonLeaf::new(name.to_string());
            assert_eq!(leaf.command(), None, "{name}");
            let (why, _) = retire_refusal(&ca.dir, &[], &[leaf]).expect("it is waited for");
            assert!(why.contains(name) && !why.contains("noo stack restart"), "{why}");
        }
        let _ = std::fs::remove_dir_all(&ca.dir);
    }

    #[test]
    fn a_refusal_names_the_mesh_leaves_and_the_addon_leaves_each_with_its_own_step() {
        let pki = Path::new("/pki");
        assert!(retire_refusal(pki, &[], &[]).is_none());
        let mesh = vec!["services/nats/service.crt".to_string()];
        let (why, extra) = retire_refusal(pki, &mesh, &[]).unwrap();
        assert_eq!(
            why,
            "1 leaf cert(s) do not chain to the new CA alone: services/nats/service.crt — re-run \
             `noo security pki rotate-all --warn-days 36500 --yes` (or rotate-ca) first"
        );
        assert_eq!(serde_json::Value::Object(extra), serde_json::json!({"leaves": ["services/nats/service.crt"], "addon_leaves": []}));
        let (why, _) = retire_refusal(pki, &mesh, &[AddonLeaf::new("addons/rhaddon/db-client.crt".into())]).unwrap();
        assert!(why.contains("rotate-all") && why.contains("noo stack restart rhaddon --force"), "{why}");
    }

    /// `rotate-ca` reads the add-on leaves after the promotion and says them
    /// in both outputs.
    #[test]
    fn rotate_ca_lists_the_addon_leaves_after_the_promotion() {
        let body = crate::test_src::fn_body(include_str!("security_local.rs"), "pub fn pki_rotate_ca(");
        let promoted = body.find("local_leaves(&ca, &hostname)").expect("the local re-issue");
        let listed = body.find("let addon_leaves = addon_stragglers(&ca, |cert| ca.leaf_is_current(cert).unwrap_or(false));").expect("the listing");
        assert!(promoted < listed);
        assert!(body.contains("\"addon_leaves_on_old_ca\": addon_leaves.iter().map(AddonLeaf::json)"));
        assert!(body.contains("addon_leaf_list(&addon_leaves)"));
        assert!(body.contains("println!(\"  {RESTART_EVERY_ADDON}\")"));
        assert!(body.contains("else { ca.check_current_ca().err() };"));
        assert!(body.contains("\"addon_leaves_check_error\": addon_check_err,"));
        assert!(body.contains("if let Some(e) = &addon_check_err {"));
    }

    /// Guards the `by` clause of `not_rotated_line` and the filter in
    /// `renewed_by`: only an add-on's leaf is given a command.
    #[test]
    fn only_an_add_on_leaf_is_named_with_what_renews_it() {
        let cert = |name: &str, days_left: i64| CertInfo {
            name: name.into(),
            path: Path::new("/pki").join(name),
            role: "other",
            expires: String::new(),
            days_left,
        };
        let skipped = [cert("addons/rhaddon/db-client.crt", 25), cert("addons/a b/x.crt", 7), cert("ca.crt", 9)];
        assert_eq!(
            not_rotated_line(&skipped).as_deref(),
            Some(
                "not rotated by this command: addons/rhaddon/db-client.crt (25 days left; with 30 or fewer left, \
                 `noo stack restart rhaddon --force` renews it), addons/a b/x.crt (7 days left), ca.crt (9 days left)"
            )
        );
        assert_eq!(
            serde_json::json!(renewed_by(&skipped)),
            serde_json::json!({"addons/rhaddon/db-client.crt": "noo stack restart rhaddon --force"})
        );
        assert_eq!(not_rotated_line(&[]), None);
    }

    /// Restored, not needed and could-not are three different answers in the
    /// JSON summary, and a removed key is in it.
    #[test]
    fn the_summary_tells_restored_from_not_needed_from_failed() {
        use crate::pki::test_birth::{birth, controller_pki};
        let ca = controller_pki("summary");
        let host = ca.dir.join("host-birth.pem");
        std::fs::copy(birth(&ca), &host).unwrap();
        ca.reissue_in_place(&birth(&ca), 90, &crate::pki::NodeRole::Worker).unwrap();
        let run = |node: Option<&str>| with_birth(serde_json::json!({"results": []}), &restore_birth_copy(&ca, node, &host, true));
        let not_needed = serde_json::json!({"results": [], "birth_cert_restored": false, "birth_key_removed": false});

        assert_eq!(run(None), not_needed, "a box with no node name");
        assert_eq!(
            run(Some("ctrl")),
            serde_json::json!({"results": [], "birth_cert_restored": true, "birth_key_removed": true})
        );
        assert_eq!(std::fs::read(birth(&ca)).unwrap(), std::fs::read(&host).unwrap());
        assert_eq!(run(Some("ctrl")), not_needed);
        std::fs::write(&host, "garbage").unwrap();
        let failed = run(Some("ctrl"));
        assert_eq!(failed["birth_cert_restored"], false);
        assert!(failed["birth_cert_error"].as_str().unwrap().contains("not a PEM certificate"), "{failed}");
    }

    const BIRTH_CHILD_ENV: &str = "NOO_TEST_ROTATE_ALL_BIRTH_CHILD";
    const BIRTH_BEGIN: &str = "<<<rotate-all-birth-begin>>>";
    const BIRTH_END: &str = "<<<rotate-all-birth-end>>>";
    const BIRTH_CHILD: &str = "commands::security_local::tests::rotate_all_birth_child";

    /// The child half: runs only when the test below re-execs this binary
    /// with BIRTH_CHILD_ENV set, so its prints reach a real stdout (libtest
    /// captures them in-process). The `json` mode leaves `ui` as it is, so
    /// the `json` argument alone decides what stdout gets.
    #[test]
    fn rotate_all_birth_child() {
        use crate::pki::test_birth::{birth, controller_pki};
        let Ok(mode) = std::env::var(BIRTH_CHILD_ENV) else { return };
        if mode == "quiet" {
            crate::ui::set_silent(true);
        }
        let ca = controller_pki("rotate-said");
        let host = ca.dir.join("host-birth.pem");
        std::fs::copy(birth(&ca), &host).unwrap();
        ca.reissue_in_place(&birth(&ca), 90, &crate::pki::NodeRole::Worker).unwrap();
        println!("{BIRTH_BEGIN}");
        let done = restore_birth_copy(&ca, Some("ctrl"), &host, mode == "json");
        println!("{BIRTH_END}");
        assert_eq!(done, Ok(BirthSync { changed: true, key_removed: true, key_note: None }));
    }

    fn birth_child(mode: &str) -> (Vec<String>, String) {
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", BIRTH_CHILD, "--nocapture", "--test-threads", "1"])
            .env(BIRTH_CHILD_ENV, mode)
            .output()
            .expect("re-exec the test binary");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(out.status.success(), "child failed: {stdout}\n{stderr}");
        let lines: Vec<String> = stdout.lines()
            // libtest may print `test <name> ... ` ahead of the first line
            .skip_while(|l| !l.ends_with(BIRTH_BEGIN)).skip(1)
            .take_while(|l| !l.starts_with(BIRTH_END))
            .map(str::to_string)
            .collect();
        assert!(stdout.contains(BIRTH_END), "the child never reached its end marker: {stdout}");
        (lines, stderr)
    }

    /// rotate-all says that it removed a key: on stdout, on stderr under
    /// --quiet, and under --json in the summary only.
    #[test]
    fn a_removed_key_is_said_by_rotate_all() {
        let (human, _) = birth_child("human");
        // `ui::done` starts the sentence with a capital.
        assert!(human.iter().any(|l| l.contains("Removed nodes/ctrl/birth.key")), "human stdout: {human:?}");
        let (quiet, err) = birth_child("quiet");
        assert!(!quiet.iter().any(|l| l.contains("nodes/ctrl/birth.key")), "quiet stdout: {quiet:?}");
        assert!(err.contains("removed nodes/ctrl/birth.key"), "quiet stderr: {err}");
        let (json, _) = birth_child("json");
        assert!(json.is_empty(), "stdout is the caller's JSON alone: {json:?}");
    }

    /// rotate-all restores the copy on both of its paths: when there is
    /// nothing to rotate, and after the re-issue. Each summary carries it.
    #[test]
    fn rotate_all_restores_the_birth_copy_on_both_paths() {
        let body = crate::test_src::fn_body(include_str!("security_local.rs"), "pub fn pki_rotate_all(");
        let call = "let birth = restore_birth_copy(&ca, self_node_name().as_deref(), Path::new(SELF_BIRTH_CRT), g.json);";
        let calls: Vec<usize> = body.match_indices(call).map(|(at, _)| at).collect();
        assert_eq!((calls.len(), body.matches("restore_birth_copy(").count()), (2, 2), "one call on each path");
        let branch = body.find("if expiring.is_empty() {").expect("the nothing-to-rotate branch");
        let leave = body[branch..].find("return Ok(0);").expect("it returns") + branch;
        assert!(branch < calls[0] && calls[0] < leave, "before the early return");
        let confirm = body.find("confirm_destructive(").expect("the confirmation");
        let rotate = body.find("rotate_all_expiring(").expect("the re-issue");
        let next = body.find("let rotated: Vec<&RotateResult>").expect("what follows it");
        assert!(confirm < rotate && rotate < calls[1] && calls[1] < next, "right after the re-issue");
        assert_eq!(body.matches("with_birth(").count(), 2, "both summaries carry the answer");
    }

    #[test]
    fn cert_delivery_ok_matches_the_honest_set() {
        assert!(CertDelivery::Verified.ok());
        assert!(CertDelivery::Collected.ok());
        assert!(!CertDelivery::Staged.ok());
        assert!(!CertDelivery::SkippedPending.ok());
        assert!(!CertDelivery::Failed("x".into()).ok());
    }

    #[test]
    fn cert_consumers_mapping() {
        // consumers.py parity.
        assert_eq!(
            cert_consumers("gateway/gateway.crt", "gateway", "host1"),
            vec!["noo-gateway"]
        );
        assert_eq!(
            cert_consumers("services/nats/service.crt", "service", "host1"),
            vec!["noo-nats", "noo-stunnel-nats"]
        );
        // Node cert: only the CONTROLLER-LOCAL node-agent, keyed on hostname.
        assert_eq!(
            cert_consumers("nodes/host1/node.crt", "node", "host1"),
            vec!["noo-node-agent"]
        );
        assert!(cert_consumers("nodes/worker2/node.crt", "node", "host1").is_empty());
        assert!(cert_consumers("nodes/host1/node.crt", "node", "").is_empty());
        assert!(cert_consumers("ca.crt", "ca", "host1").is_empty());
    }

    /// A rotated sandbox leaf restarts the sandbox-extra replicas too: they
    /// mount the same leaf, have no container_name, and would otherwise
    /// keep serving the old one until it expired.
    #[test]
    fn a_sandbox_rotation_restarts_its_replicas() {
        let running: Vec<String> = ["noo-sandbox", "noomesh-sandbox-extra-1", "noomesh-sandbox-extra-2", "noo-gateway", "x-sandbox-extra-", "noomesh-sandbox-extra-1b"]
            .iter().map(|s| s.to_string()).collect();
        assert_eq!(
            cert_consumers("services/sandbox/service.crt", "service", "host1"),
            vec!["noo-sandbox".to_string(), "noo-stunnel-sandbox".to_string()]
        );
        assert_eq!(
            replica_consumers("services/sandbox/service.crt", &running),
            vec!["noomesh-sandbox-extra-1".to_string(), "noomesh-sandbox-extra-2".to_string()]
        );
        assert!(replica_consumers("services/loki/service.crt", &running).is_empty());
        assert!(replica_consumers("nodes/sandbox/node.crt", &running).is_empty());
    }

    /// A rotated voice leaf restarts its own door and nothing else: the
    /// whisper leaf reloads noo-whisper, the piper leaf noo-piper (both
    /// filtered against the running set by rotate-all, so voice off means
    /// nothing to restart), and neither has replicas.
    #[test]
    fn a_voice_rotation_restarts_whisper_and_piper() {
        assert_eq!(
            cert_consumers("services/whisper/service.crt", "service", "host1"),
            vec!["noo-whisper".to_string(), "noo-stunnel-whisper".to_string()]
        );
        assert_eq!(
            cert_consumers("services/piper/service.crt", "service", "host1"),
            vec!["noo-piper".to_string(), "noo-stunnel-piper".to_string()]
        );
        let running: Vec<String> = ["noo-whisper", "noo-piper", "noo-gateway"].iter().map(|s| s.to_string()).collect();
        assert!(replica_consumers("services/whisper/service.crt", &running).is_empty());
        assert!(replica_consumers("services/piper/service.crt", &running).is_empty());
    }

    #[test]
    fn gateway_restarts_last() {
        let mut v: Vec<String> = vec![
            "noo-gateway".into(),
            "noo-nats".into(),
            "noo-stunnel-nats".into(),
        ];
        v.sort_by_key(|c| c == "noo-gateway");
        assert_eq!(v.last().map(String::as_str), Some("noo-gateway"));
        assert_eq!(&v[..2], &["noo-nats".to_string(), "noo-stunnel-nats".to_string()]);
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    fn inputs<'a>(restart: &'a [String], prefix: &'a str, instance: &'a str) -> NoReloadInputs<'a> {
        NoReloadInputs {
            restart,
            reload: &[],
            docker_answered: true,
            prefix,
            instance,
            local_agent_unit: false,
            am_root: false,
            other_nodes_rotated: false,
        }
    }

    /// Every printed `noo ... stack restart` line names at least one service.
    fn assert_no_bare_stack_restart(lines: &[String]) {
        for l in lines.iter().filter(|l| l.contains("stack restart")) {
            let after = l.split("stack restart").nth(1).unwrap_or("").trim();
            assert!(!after.is_empty(), "a whole-stack restart was printed: {l}");
            assert!(!after.starts_with('-'), "a flag, not a service: {l}");
        }
    }

    #[test]
    fn restart_list_puts_the_gateway_last_and_drops_what_is_not_running() {
        // gateway rotated first, then nats; stunnel-nats is not running.
        let rotated = [("gateway/gateway.crt", "gateway"), ("services/nats/service.crt", "service")];
        let running = names(&["noo-gateway", "noo-nats", "noo-loki"]);
        let got = restart_list(&rotated, "host1", Some(&running), str::to_string);
        assert_eq!(got, names(&["noo-nats", "noo-gateway"]));
    }

    #[test]
    fn restart_list_includes_replicas_and_removes_duplicates() {
        let rotated = [
            ("services/sandbox/service.crt", "service"),
            ("services/sandbox/service.crt", "service"),
            ("gateway/gateway.crt", "gateway"),
        ];
        let running = names(&["noo-sandbox", "noo-stunnel-sandbox", "noomesh-sandbox-extra-1", "noo-gateway"]);
        let got = restart_list(&rotated, "host1", Some(&running), str::to_string);
        assert_eq!(got, names(&["noo-sandbox", "noo-stunnel-sandbox", "noomesh-sandbox-extra-1", "noo-gateway"]));
    }

    #[test]
    fn restart_list_remaps_to_the_instance_and_is_empty_when_nothing_runs() {
        let rotated = [("gateway/gateway.crt", "gateway")];
        let remap = |c: &str| c.replacen("noo-", "noo-galaxy-", 1);
        let running = names(&["noo-galaxy-gateway"]);
        assert_eq!(restart_list(&rotated, "host1", Some(&running), remap), names(&["noo-galaxy-gateway"]));
        assert!(restart_list(&rotated, "host1", Some(&names(&["noo-nats"])), str::to_string).is_empty());
        assert!(restart_list(&[("ca.crt", "ca")], "host1", Some(&names(&["noo-gateway"])), str::to_string).is_empty());
    }

    /// Docker not answering is not "nothing is running": every consumer is
    /// named, running or not, gateway last.
    #[test]
    fn restart_list_without_an_answer_names_every_consumer() {
        let rotated = [("gateway/gateway.crt", "gateway"), ("services/nats/service.crt", "service")];
        let got = restart_list(&rotated, "host1", None, str::to_string);
        assert_eq!(got, names(&["noo-nats", "noo-stunnel-nats", "noo-gateway"]));
        // An answered empty list is a different thing: nothing to restart.
        assert!(restart_list(&rotated, "host1", Some(&[]), str::to_string).is_empty());
    }

    #[test]
    fn no_reload_names_exactly_the_services_gateway_last() {
        let restart = names(&["noo-stunnel-nats", "noo-nats", "noo-gateway"]);
        let r = no_reload_report(&inputs(&restart, "noo", ""));
        assert_eq!(r.commands, names(&["noo stack restart stunnel-nats nats", "noo stack restart gateway"]));
        assert_eq!(r.notes, names(&[NOTHING_ELSE_TO_RESTART]));
        assert_eq!(r.warning, None);
        assert_no_bare_stack_restart(&r.commands);
    }

    #[test]
    fn no_reload_maps_instance_names_and_falls_back_to_docker_for_replicas() {
        let restart = names(&["noo-galaxy-sandbox", "noomesh-sandbox-extra-1", "noo-galaxy-gateway"]);
        let r = no_reload_report(&inputs(&restart, "noo-galaxy", "galaxy"));
        assert_eq!(
            r.commands,
            names(&[
                "noo --instance galaxy stack restart sandbox",
                "docker restart noomesh-sandbox-extra-1",
                "noo --instance galaxy stack restart gateway",
            ])
        );
        assert_no_bare_stack_restart(&r.commands);
        // A container outside the prefix has no service name either.
        let other = names(&["other-thing"]);
        assert_eq!(no_reload_report(&inputs(&other, "noo", "")).commands, names(&["docker restart other-thing"]));
    }

    #[test]
    fn no_reload_with_nothing_to_restart_says_so_and_prints_no_command() {
        let r = no_reload_report(&inputs(&[], "noo", ""));
        assert!(r.commands.is_empty());
        assert_eq!(r.notes, names(&[NO_RESTART_NEEDED]));
        assert!(NO_RESTART_NEEDED.contains("no restart is needed") && NO_RESTART_NEEDED.contains("on this machine"));
    }

    /// Docker did not answer: a warning, the full follow-up, never the
    /// "no restart is needed" line (even when the list is empty).
    #[test]
    fn no_reload_when_docker_did_not_answer_never_says_no_restart_is_needed() {
        let restart = names(&["noo-nats", "noo-stunnel-nats", "noo-gateway"]);
        let mut p = inputs(&restart, "noo", "");
        p.docker_answered = false;
        let r = no_reload_report(&p);
        assert_eq!(r.warning.as_deref(), Some(DOCKER_DID_NOT_ANSWER));
        assert_eq!(r.commands, names(&["noo stack restart nats stunnel-nats", "noo stack restart gateway"]));
        assert!(r.notes.iter().all(|n| n != NO_RESTART_NEEDED));
        let empty = no_reload_report(&NoReloadInputs { restart: &[], docker_answered: false, ..p });
        assert!(empty.warning.is_some());
        assert!(empty.notes.iter().all(|n| !n.contains("no restart is needed")), "{:?}", empty.notes);
        assert_eq!(empty.notes, names(&[NO_CONSUMERS]));
    }

    /// The controller's own agent as a HOST unit is part of the follow-up,
    /// first (the reload path restarts it first), as the command the reload
    /// path runs; an empty container list no longer reads "no restart".
    #[test]
    fn no_reload_includes_the_local_agent_unit_and_scopes_to_this_machine() {
        let mut p = inputs(&[], "noo", "");
        p.local_agent_unit = true;
        let r = no_reload_report(&p);
        assert_eq!(r.commands, names(&["sudo systemctl restart noo-node-agent"]));
        assert!(r.notes.iter().all(|n| n != NO_RESTART_NEEDED));
        assert!(r.notes.contains(&AGENT_COPY_NOTE.to_string()));
        p.am_root = true;
        assert_eq!(no_reload_report(&p).commands, names(&["systemctl restart noo-node-agent"]));
        let restart = names(&["noo-nats", "noo-gateway"]);
        let mut q = inputs(&restart, "noo", "");
        q.local_agent_unit = true;
        let r = no_reload_report(&q);
        assert_eq!(r.commands.first().map(String::as_str), Some("sudo systemctl restart noo-node-agent"));
        assert_eq!(r.commands.last().map(String::as_str), Some("noo stack restart gateway"));
        assert!(r.notes.iter().all(|n| n.starts_with("on this machine") || n.starts_with("the agent")));
    }

    #[test]
    fn no_reload_says_how_other_machines_certificates_take_effect() {
        let mut p = inputs(&[], "noo", "");
        assert!(no_reload_report(&p).notes.iter().all(|n| n != OTHER_NODES_NOTE));
        p.other_nodes_rotated = true;
        let r = no_reload_report(&p);
        assert!(r.notes.contains(&OTHER_NODES_NOTE.to_string()));
        assert!(OTHER_NODES_NOTE.contains("pull rail") && OTHER_NODES_NOTE.contains("--no-deliver"));
    }

    #[test]
    fn rotate_all_json_names_what_would_restart_and_what_restarted() {
        let base = serde_json::json!({ "reloaded": [], "healthy": null });
        let list = names(&["noo-nats", "noo-gateway"]);
        let would = with_would_restart(base.clone(), &list, true);
        assert_eq!(would["would_restart"], serde_json::json!(["noo-nats", "noo-gateway"]));
        assert_eq!(would["docker_answered"], serde_json::json!(true));
        assert!(would.get("restarted").is_none());
        assert_eq!(would["healthy"], serde_json::Value::Null); // existing fields kept
        assert_eq!(with_would_restart(base.clone(), &list, false)["docker_answered"], serde_json::json!(false));
        let did = with_restarted(base, &list);
        assert_eq!(did["restarted"], serde_json::json!(["noo-nats", "noo-gateway"]));
        assert!(did.get("would_restart").is_none());
        assert_eq!(with_would_restart(serde_json::json!({}), &[], true)["would_restart"], serde_json::json!([]));
    }

    /// The loops restart exactly the list, in order: no filtering between.
    #[test]
    fn restart_each_visits_exactly_the_list_in_order() {
        let list = names(&["noo-nats", "noo-stunnel-nats", "noo-gateway"]);
        let mut seen: Vec<String> = Vec::new();
        restart_each(&list, |c| seen.push(c.to_string()));
        assert_eq!(seen, list);
        restart_each(&[], |c| panic!("restarted {c} from an empty list"));
    }

    // ── door sidecars: reload in place ──────────────────────────────────

    /// `stunnel-*` service keys of the shipped compose, and the services that
    /// join one's network namespace.
    fn compose_stunnel_services(compose: &str) -> Vec<String> {
        compose
            .lines()
            .filter_map(|l| l.strip_prefix("  stunnel-")?.strip_suffix(':'))
            .map(str::to_string)
            .collect()
    }

    fn compose_namespace_doors(compose: &str) -> Vec<String> {
        compose
            .lines()
            .filter_map(|l| l.trim().strip_prefix("network_mode: \"service:stunnel-")?.strip_suffix('"'))
            .map(str::to_string)
            .collect()
    }

    /// The door list is the compose file's: every `stunnel-*` service there is
    /// a door a backend shares the namespace of, and each is classified.
    #[test]
    fn door_sidecars_are_pinned_to_the_shipped_compose() {
        let compose = include_str!("../../../docker-compose.cluster.yml");
        let mut services = compose_stunnel_services(compose);
        let mut sharing = compose_namespace_doors(compose);
        services.sort();
        sharing.sort();
        sharing.dedup();
        let mut classified: Vec<String> = DOOR_SIDECARS.iter().map(|d| (*d).to_string()).collect();
        classified.sort();
        assert_eq!(services, sharing, "a stunnel-* service in compose has no backend in its namespace (or the reverse): classify it");
        assert_eq!(services, classified, "DOOR_SIDECARS drifted from docker-compose.cluster.yml: a new stunnel-* door must be classified here");
        for door in DOOR_SIDECARS {
            let backend = compose_service_block_of(compose, door).unwrap_or_else(|| panic!("no compose service {door}"));
            assert!(backend.contains(&format!("network_mode: \"service:stunnel-{door}\"")), "{door}");
            assert!(backend.contains("restart: true"), "{door} does not restart with its sidecar");
            let sidecar = compose_service_block_of(compose, &format!("stunnel-{door}")).expect("sidecar");
            assert!(sidecar.contains(&format!("/tls/services/{}:ro", if door == "vllm-secondary" { "vllm" } else { door })), "{door} sidecar mounts its leaf");
        }
    }

    /// A service's block of the compose text (key line to the next key).
    fn compose_service_block_of(compose: &str, name: &str) -> Option<String> {
        let mut out = String::new();
        let mut inside = false;
        for line in compose.lines() {
            if line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') && !line.trim().starts_with('#') {
                if inside {
                    break;
                }
                inside = line.trim() == format!("{name}:");
                continue;
            }
            if inside {
                out.push_str(line);
                out.push('\n');
            }
        }
        inside.then_some(out)
    }

    #[test]
    fn the_plan_reloads_door_sidecars_and_restarts_the_rest() {
        let c = names(&["noo-ollama", "noo-stunnel-ollama", "noo-nats", "noo-stunnel-nats", "noo-gateway"]);
        let plan = rotation_plan(&c, "noo");
        assert_eq!(plan.reload, vec![DoorReload { sidecar: "noo-stunnel-ollama".into(), backend: Some("noo-ollama".into()) }]);
        assert_eq!(plan.restart, names(&["noo-nats", "noo-stunnel-nats", "noo-gateway"]), "the backend is not restarted, nats is");
        // A backend without its sidecar running is restarted as before.
        let lone = rotation_plan(&names(&["noo-ollama", "noo-gateway"]), "noo");
        assert!(lone.reload.is_empty());
        assert_eq!(lone.restart, names(&["noo-ollama", "noo-gateway"]));
        // Instance prefixes classify too; a sidecar without its backend running reloads alone.
        let inst = rotation_plan(&names(&["noo-galaxy-stunnel-vllm-secondary"]), "noo-galaxy");
        assert_eq!(inst.reload, vec![DoorReload { sidecar: "noo-galaxy-stunnel-vllm-secondary".into(), backend: None }]);
        assert!(inst.restart.is_empty());
        // A stunnel that is not a door (an unclassified name) restarts.
        assert_eq!(rotation_plan(&names(&["noo-stunnel-nats"]), "noo").restart, names(&["noo-stunnel-nats"]));
    }

    const LOG_OK: &str = "2026.11.26 10:00:01 LOG5[ui]: Reading configuration from file /tmp/stunnel.conf\n2026.11.26 10:00:01 LOG5[ui]: Configuration successful\n";
    const LOG_FAILED: &str = "2026.11.26 10:00:01 LOG5[ui]: Reading configuration from file /tmp/stunnel.conf\n2026.11.26 10:00:01 LOG3[ui]: SSL_CTX_use_PrivateKey_file: key values mismatch\n2026.11.26 10:00:01 LOG3[ui]: Configuration failed\n2026.11.26 10:00:01 LOG3[ui]: Failed to reload configuration\n";
    const LOG_QUIET: &str = "2026.11.26 10:00:05 LOG6[7]: s_connect: connected 127.0.0.1:8000\n";

    #[test]
    fn the_reload_log_parser_reads_success_failure_and_no_evidence() {
        assert_eq!(parse_reload_log(LOG_OK), ReloadOutcome::Reloaded);
        assert_eq!(parse_reload_log(LOG_FAILED), ReloadOutcome::Failed);
        assert_eq!(parse_reload_log(LOG_QUIET), ReloadOutcome::Unknown);
        assert_eq!(parse_reload_log(""), ReloadOutcome::Unknown);
        // A failure anywhere wins: never report applied beside a failure line.
        assert_eq!(parse_reload_log(&format!("{LOG_OK}{LOG_FAILED}")), ReloadOutcome::Failed);
        assert_eq!(parse_reload_log("LOG3[ui]: FAILED TO RELOAD"), ReloadOutcome::Failed);
        assert_eq!(parse_reload_log("LOG3[ui]: Reloading configuration failed"), ReloadOutcome::Failed);
    }

    /// reload ok: no backend restart. failed or unknown: the backend then the sidecar.
    #[test]
    fn the_decision_table_falls_back_unless_the_reload_is_verified() {
        let door = DoorReload { sidecar: "noo-stunnel-ollama".into(), backend: Some("noo-ollama".into()) };
        assert!(door_fallback(&door, ReloadOutcome::Reloaded).is_empty());
        for bad in [ReloadOutcome::Failed, ReloadOutcome::Unknown] {
            assert_eq!(door_fallback(&door, bad), names(&["noo-stunnel-ollama", "noo-ollama"]), "{bad:?}");
        }
        let alone = DoorReload { sidecar: "noo-stunnel-ollama".into(), backend: None };
        assert_eq!(door_fallback(&alone, ReloadOutcome::Unknown), names(&["noo-stunnel-ollama"]));
    }

    /// For every door, whichever path restarts the pair, the sidecar goes first.
    #[test]
    fn every_door_pair_restarts_sidecar_before_backend() {
        for door in DOOR_SIDECARS {
            let (sidecar, backend) = (format!("noo-stunnel-{door}"), format!("noo-{door}"));
            // fallback and revert fallback
            let d = DoorReload { sidecar: sidecar.clone(), backend: Some(backend.clone()) };
            assert_eq!(door_fallback(&d, ReloadOutcome::Failed), vec![sidecar.clone(), backend.clone()], "{door}");
            // the copy-back list, from the legacy backend-first consumer order
            let legacy = vec![backend.clone(), sidecar.clone(), "noo-gateway".to_string()];
            assert_eq!(sidecar_first(&legacy, "noo"), vec![sidecar.clone(), backend.clone(), "noo-gateway".to_string()], "{door}");
            let cmd = copy_back_command("/b", "/p", &sidecar_first(&legacy, "noo"), "");
            assert!(cmd.ends_with(&format!("docker restart {sidecar} {backend} noo-gateway")), "{cmd}");
        }
        // a backend whose sidecar is not running is untouched; instances work
        assert_eq!(sidecar_first(&names(&["noo-ollama", "noo-nats"]), "noo"), names(&["noo-ollama", "noo-nats"]));
        assert_eq!(
            sidecar_first(&names(&["noo-galaxy-vllm", "noo-galaxy-stunnel-vllm"]), "noo-galaxy"),
            names(&["noo-galaxy-stunnel-vllm", "noo-galaxy-vllm"])
        );
    }

    /// The vllm leaf is mounted by both vllm doors: a vllm rotation reaches the secondary too.
    #[test]
    fn a_vllm_rotation_reaches_the_secondary_door() {
        let c = cert_consumers("services/vllm/service.crt", "service", "host1");
        assert_eq!(c, names(&["noo-vllm", "noo-stunnel-vllm", "noo-stunnel-vllm-secondary", "noo-vllm-secondary"]));
        let plan = rotation_plan(&sidecar_first(&c, "noo"), "noo");
        assert_eq!(plan.reload.len(), 2);
        assert_eq!(plan.reload[1], DoorReload { sidecar: "noo-stunnel-vllm-secondary".into(), backend: Some("noo-vllm-secondary".into()) });
        assert!(plan.restart.is_empty());
        let running = names(&["noo-stunnel-vllm-secondary", "noo-gateway"]);
        assert_eq!(restart_list(&[("services/vllm/service.crt", "service")], "host1", Some(&running), str::to_string), names(&["noo-stunnel-vllm-secondary"]));
    }

    #[test]
    fn the_gate_sees_the_full_list_and_the_log_window_opens_before_the_hup() {
        let src = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(src, "pub fn pki_rotate_all(");
        assert_eq!(body.matches("probe_health_gate(&to_restart, 150)").count(), 2, "both gates judge every consumer, reloaded sidecars and backends included");
        assert!(!body.contains("probe_health_gate(&plan"));
        let r = crate::test_src::fn_body(src, "fn reload_door_sidecar(");
        assert!(r.find("let since").unwrap() < r.find("\"kill\"").unwrap());
    }

    /// `pki_rotate_ca` orders its restart list sidecar-first after the
    /// gateway-last sort and before the restart loop.
    #[test]
    fn rotate_ca_orders_door_pairs_sidecar_first() {
        let body = crate::test_src::fn_body(include_str!("security_local.rs"), "pub fn pki_rotate_ca(");
        let sort = body.find("to_restart.sort_by_key(|c| c.ends_with(\"-gateway\"))").expect("no gateway-last sort");
        let order = body.find("sidecar_first(&to_restart").expect("rotate-ca does not order door pairs");
        let each = body.find("for c in &to_restart {").expect("no restart loop");
        assert!(sort < order && order < each, "sort, then sidecar_first, then restart");
    }

    #[test]
    fn apply_consumers_never_restarts_a_reloaded_doors_backend() {
        let plan = rotation_plan(&names(&["noo-ollama", "noo-stunnel-ollama", "noo-vllm", "noo-stunnel-vllm", "noo-nats", "noo-gateway"]), "noo");
        let mut hup: Vec<String> = Vec::new();
        let mut restarted: Vec<String> = Vec::new();
        let done = apply_consumers(
            &plan,
            |c| {
                hup.push(c.to_string());
                if c == "noo-stunnel-vllm" { ReloadOutcome::Unknown } else { ReloadOutcome::Reloaded }
            },
            |c| restarted.push(c.to_string()),
        );
        assert_eq!(hup, names(&["noo-stunnel-ollama", "noo-stunnel-vllm"]));
        // ollama reloaded: its backend stayed. vllm unverified: sidecar, backend, then the rest, gateway last.
        assert_eq!(restarted, names(&["noo-stunnel-vllm", "noo-vllm", "noo-nats", "noo-gateway"]));
        assert!(!restarted.contains(&"noo-ollama".to_string()) && !restarted.contains(&"noo-stunnel-ollama".to_string()));
        assert_eq!(done.reloaded, names(&["noo-stunnel-ollama"]));
        assert_eq!(done.restarted, restarted);
        assert_eq!(done.fell_back, vec![("noo-stunnel-vllm".to_string(), ReloadOutcome::Unknown)]);
        let failed = apply_consumers(&plan, |_| ReloadOutcome::Failed, |_| {});
        assert!(failed.reloaded.is_empty(), "a failed reload is never reported as reloaded");
        assert_eq!(failed.fell_back.len(), 2);
    }

    #[test]
    fn the_outcome_lines_say_what_happened() {
        assert!(reload_outcome_line("s", ReloadOutcome::Reloaded).contains("not restarted"));
        assert!(reload_outcome_line("s", ReloadOutcome::Failed).contains("did NOT reload"));
        let u = reload_outcome_line("s", ReloadOutcome::Unknown);
        assert!(u.contains("unconfirmed") && u.contains("restarted it, then its backend"), "{u}");
    }

    #[test]
    fn no_reload_names_the_hup_and_the_check_and_json_lists_would_reload() {
        let reload = names(&["noo-stunnel-ollama"]);
        let restart = names(&["noo-nats", "noo-gateway"]);
        let mut p = inputs(&restart, "noo", "");
        p.reload = &reload;
        let r = no_reload_report(&p);
        assert_eq!(r.reload_commands, names(&["docker kill -s HUP noo-stunnel-ollama", "docker logs --since 1m noo-stunnel-ollama"]));
        assert_eq!(r.commands, names(&["noo stack restart nats", "noo stack restart gateway"]));
        assert!(r.notes.contains(&RELOAD_CHECK_NOTE.to_string()));
        assert!(RELOAD_CHECK_NOTE.contains("backend does not need restarting"));
        // Only door sidecars: nothing else to restart, and it says so truthfully.
        let only = no_reload_report(&NoReloadInputs { restart: &[], ..p });
        assert!(only.commands.is_empty());
        assert_eq!(only.notes, names(&[RELOAD_ONLY_NOTE, RELOAD_CHECK_NOTE]));
        let j = with_would_reload(with_would_restart(serde_json::json!({}), &restart, true), &reload);
        assert_eq!(j["would_reload"], serde_json::json!(["noo-stunnel-ollama"]));
        assert_eq!(j["would_restart"], serde_json::json!(["noo-nats", "noo-gateway"]));
        let done = Applied { reloaded: reload.clone(), restarted: restart.clone(), fell_back: vec![("noo-stunnel-vllm".into(), ReloadOutcome::Failed)] };
        let j = with_applied(serde_json::json!({}), &done);
        assert_eq!(j["reloaded_in_place"], serde_json::json!(["noo-stunnel-ollama"]));
        assert_eq!(j["restarted"], serde_json::json!(["noo-nats", "noo-gateway"]));
        assert_eq!(j["reload_fallbacks"], serde_json::json!([{ "container": "noo-stunnel-vllm", "outcome": "failed" }]));
    }

    /// Both docker calls of a reload are bounded, the signal goes before the
    /// log read, and no unbounded `Command` is used.
    #[test]
    fn the_reload_sends_hup_then_reads_the_log_through_the_bounded_helper() {
        let src = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(src, "fn reload_door_sidecar(");
        assert_eq!(body.matches("crate::bounded::docker(").count(), 2);
        let kill = body.find("&[\"kill\", \"-s\", \"HUP\", container]").expect("no HUP");
        let logs = body.find("&[\"logs\", \"--since\", &since, container]").expect("no log read");
        assert!(kill < logs, "the log is read after the signal");
        assert!(body.find("let since").unwrap() < kill, "the log window starts before the signal");
        assert!(!body.contains("Command::new"), "docker only through the bounded helper");
        assert!(body.contains("parse_reload_log(") && body.contains("RELOAD_WAIT"));
        assert!(body.contains("return ReloadOutcome::Failed") && body.trim_end().contains("ReloadOutcome::Unknown"));
    }

    /// The HUP goes out only after the service's files are written (the
    /// rotation, then on a revert the restore and the public-view re-sync),
    /// and a door's backend is never passed to a restart on the success path.
    #[test]
    fn the_hup_follows_the_files_and_the_backend_is_never_restarted_on_success() {
        let src = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(src, "pub fn pki_rotate_all(");
        let first = body.find("apply_to_stack(&plan,").expect("no apply");
        assert!(body.find("rotate_all_expiring(").unwrap() < first, "rotate, then reload");
        let second = body[first + 1..].find("apply_to_stack(&plan,").expect("no revert apply") + first + 1;
        let restore = body.find("copy_tree(&backup_dir").unwrap();
        let resync = body.find("sync_public_view()").unwrap();
        assert!(restore < resync && resync < second, "restore, re-sync, then reload on a revert");
        assert!(first < restore, "the first reload is the forward one");
        let apply = crate::test_src::fn_body(src, "fn apply_consumers(");
        assert!(!apply.contains(".backend"), "only door_fallback names a backend");
        assert_eq!(apply.matches("restart_each(").count(), 2);
        assert!(apply.contains("restart_each(&plan.restart, &mut restart)"));
        assert!(apply.contains("door_fallback(door, outcome)"));
        let fallback = crate::test_src::fn_body(src, "fn door_fallback(");
        assert!(fallback.find("Reloaded").unwrap() < fallback.find("backend").unwrap(), "a verified reload returns before any backend is named");
        let apply_stack = crate::test_src::fn_body(src, "fn apply_to_stack(");
        assert!(apply_stack.contains("reload_door_sidecar(c)") && apply_stack.contains("docker_restart"));
    }

    #[test]
    fn rotate_all_computes_the_list_once_and_never_says_bare_stack_restart() {
        let body = crate::test_src::fn_body(include_str!("security_local.rs"), "pub fn pki_rotate_all(");
        assert_eq!(body.matches("restart_list(").count(), 1, "one list for both paths");
        let list_at = body.find("restart_list(").unwrap();
        let branch_at = body.find("if !reload {").expect("no --no-reload branch");
        assert!(list_at < branch_at, "the list is computed before the --no-reload branch");
        assert!(body.contains("no_reload_report("), "the no-reload branch names the services");
        assert!(body.contains("with_would_restart("));
        assert!(!body.contains("\"noo stack restart\""), "the bare whole-stack restart is gone");
        // Both restart loops (reload, revert) walk to_restart itself, and
        // nothing narrows it after it is made.
        // (the plan splits it once into reload and restart; both loops apply the plan).
        assert_eq!(body.matches("apply_to_stack(&plan,").count(), 2);
        assert_eq!(body.matches("rotation_plan(&to_restart,").count(), 1);
        assert!(!body.contains("restart_each("), "rotate-all restarts only through apply_to_stack");
        for narrowing in ["to_restart.retain", "to_restart.truncate", "to_restart.pop", "to_restart.remove", "to_restart.clear", "plan.restart.retain", "plan.restart.remove"] {
            assert!(!body.contains(narrowing), "{narrowing}");
        }
        // Docker must answer before the first restart (the unit or a container).
        let ask = body.find("if !docker_answered").expect("no could-not-ask refusal");
        assert!(ask < body.find("systemd_restart_unit(").unwrap());
        assert!(ask < body.find("apply_to_stack(").unwrap());
        // `restarted` is emitted on success, blind, revert and the late refusal.
        let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
        let success = at("with_applied(json_summary(&all_reloaded, Some(true)");
        let blind = at("with_applied(json_summary(&all_reloaded, None");
        let revert = at("with_applied(json_summary(&all_reloaded, healthy2, true)");
        let late = at("with_restarted(json_summary(&[], None, false), &[])");
        let late_fail = body[late..].find("\"docker_did_not_answer\"").expect("late refusal has no id") + late;
        assert!(ask < late && late_fail < at("systemd_restart_unit("), "the late refusal precedes every restart");
        assert!(success > ask && blind > success && revert > blind, "success, blind, revert follow the refusal in order");
    }

    /// The preflight asks Docker before any backup or rotation, and both
    /// refusals leave through `fail` (non-zero), never a quiet return.
    #[test]
    fn rotate_all_asks_docker_before_changing_anything() {
        let body = crate::test_src::fn_body(include_str!("security_local.rs"), "pub fn pki_rotate_all(");
        let pre = body.find("reload && docker_running_names().is_none()").expect("no preflight");
        assert!(pre > body.find("confirm_destructive(").unwrap(), "after the confirmation");
        assert!(pre < body.find("backup_dir").unwrap(), "before the backup directory exists");
        assert!(pre < body.find("create_dir_all").unwrap());
        assert!(pre < body.find("rotate_all_expiring(").unwrap(), "before the rotation");
        assert!(pre < body.find("deliver_node_certs(").unwrap(), "before any delivery");
        // The preflight's failure path is a `fail(` with the id, in its own block.
        let fail_at = body[pre..].find("fail(").expect("preflight does not fail") + pre;
        let id_at = body[pre..].find("\"docker_did_not_answer\"").unwrap() + pre;
        assert!(fail_at < id_at && id_at < body.find("backup_dir").unwrap());
        assert!(body[pre..id_at].matches("fail(").count() == 1);
        // The late refusal is `fail(` too, and says so truthfully.
        let late = body.find("if !docker_answered").expect("no late refusal");
        let late_fail = body[late..].find("fail(").expect("late refusal does not fail") + late;
        assert!(body[late..late_fail].find("return").is_none(), "no quiet return before fail");
        assert!(body[late_fail..].contains("the certificates were rotated"));
        // docker_answered is the real answer at the call site, never a literal.
        assert!(body.contains("let docker_answered = running.is_some();"));
        assert!(!body.contains("docker_answered = true") && !body.contains("docker_answered: true"));
        assert!(body.contains("with_would_restart(json_summary(&[], None, false), &plan.restart, docker_answered)"));
    }

    #[test]
    fn both_could_not_ask_messages_say_what_docker_could_not_answer() {
        assert_eq!(DOCKER_PS_SECS, 15);
        let m = DOCKER_DID_NOT_ANSWER;
        assert!(m.contains("`docker ps` did not answer within 15 s"), "{m}");
        assert!(m.contains("replica containers"), "{m}");
        let src = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(src, "pub fn pki_rotate_all(");
        assert_eq!(body.matches("did not answer within 15 s").count(), 2, "preflight and late refusal");
        assert_eq!(body.matches("replicas cannot be named without Docker").count(), 2);
        assert!(body.contains("nothing was changed"));
    }

    // ── trust-ca command construction ───────────────────────────────────

    #[test]
    fn elevated_argv_wsl2_uses_powershell_runas() {
        let argv = elevated_argv(
            Plat::Wsl2,
            &["certutil.exe", "-addstore", "-f", "Root", "C:\\ca.crt"],
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(argv[0], "powershell.exe");
        assert_eq!(argv[1], "-NoProfile");
        assert_eq!(argv[2], "-Command");
        // Python's exact Start-Process construction: program in -FilePath,
        // remaining args double-quoted and space-joined in -ArgumentList.
        assert_eq!(
            argv[3],
            "Start-Process -FilePath 'certutil.exe' \
             -ArgumentList '\"-addstore\" \"-f\" \"Root\" \"C:\\ca.crt\"' -Verb RunAs -Wait"
        );
    }

    #[test]
    fn elevated_argv_macos_uses_osascript_admin() {
        let argv = elevated_argv(
            Plat::Macos,
            &[
                "security",
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                "/Library/Keychains/System.keychain",
                "/tmp/ca file.crt",
            ],
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(argv[0], "osascript");
        assert_eq!(argv[1], "-e");
        assert_eq!(
            argv[2],
            "do shell script \"security add-trusted-cert -d -r trustRoot \
             -k /Library/Keychains/System.keychain '/tmp/ca file.crt'\" \
             with administrator privileges"
        );
    }

    #[test]
    fn elevated_argv_linux_prefers_pkexec_with_desktop() {
        // Desktop + pkexec → pkexec.
        assert_eq!(
            elevated_argv(Plat::Linux, &["update-ca-certificates"], true, true, true).unwrap(),
            vec!["pkexec".to_string(), "update-ca-certificates".to_string()]
        );
        // No desktop → sudo even when pkexec exists.
        assert_eq!(
            elevated_argv(Plat::Linux, &["rm", "-f", "/x"], false, true, true).unwrap(),
            vec!["sudo".to_string(), "rm".to_string(), "-f".to_string(), "/x".to_string()]
        );
        // Desktop but no pkexec → sudo.
        assert_eq!(
            elevated_argv(Plat::Linux, &["cp", "a", "b"], true, false, true).unwrap()[0],
            "sudo"
        );
        // Nothing available → None (Python's -1 path).
        assert!(elevated_argv(Plat::Linux, &["cp", "a", "b"], true, false, false).is_none());
    }

    #[test]
    fn shquote_matches_shlex_quote() {
        assert_eq!(shquote("simple-arg_1.2/ok"), "simple-arg_1.2/ok");
        assert_eq!(shquote("has space"), "'has space'");
        assert_eq!(shquote("it's"), "'it'\\''s'");
        assert_eq!(shquote(""), "''");
    }

}

#[cfg(test)]
mod node_leaf_bundle_tests {
    use super::*;
    use crate::commands::node_leaves::{ensure_node_leaves, NODE_DOOR_LEAVES};

    fn sha(bytes: &[u8]) -> String {
        use sha2::{Digest as _, Sha256};
        hex::encode(Sha256::digest(bytes))
    }

    fn built(name: &str, with_leaves: bool) -> (ClusterCa, PathBuf) {
        let dir = std::env::temp_dir().join(format!("noo-leafbundle-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ca = ClusterCa::new(dir.join("pki"));
        ca.generate_ca("noo-test-ca", 3650).unwrap();
        ca.issue_node_cert("host3", "10.0.0.2", 90, &[], &[], &crate::pki::NodeRole::Worker).unwrap();
        ensure_node_leaves(&ca, "host3", 90).unwrap();
        // A node that has not adopted gets no CA-signed bundle
        // but the key itself, so the fixture node has adopted.
        ca.ensure_signing_key().unwrap();
        let marker = ca.signing_adopted_path("host3");
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, "x\n").unwrap();
        let work = dir.join("work");
        std::fs::create_dir_all(&work).unwrap();
        build_signed_cert_bundle(&ca, "host3", &work, with_leaves).expect("bundle");
        (ca, work)
    }

    /// The cert bundle carries every door leaf, each hashed in the manifest,
    /// and the signature over that manifest verifies — so the leaves are
    /// covered by the same signature noo-apply checks, and a swapped key
    /// file fails the node's sha check.
    #[test]
    fn the_cert_bundle_carries_each_leaf_under_the_signature() {
        let (ca, work) = built("carry", true);
        let manifest = std::fs::read_to_string(work.join("manifest")).unwrap();
        for l in NODE_DOOR_LEAVES {
            for kind in [l.crt_kind, l.key_kind] {
                let body = std::fs::read(work.join("files").join(kind))
                    .unwrap_or_else(|_| panic!("bundle lacks {kind}"));
                assert!(manifest.contains(&format!("{}  {kind}\n", sha(&body))), "{kind} not hashed in the manifest");
            }
            let key = std::fs::read(ca.node_service_dir("host3", l.service).join("service.key")).unwrap();
            assert_eq!(std::fs::read(work.join("files").join(l.key_kind)).unwrap(), key);
        }
        // Signature: the node has adopted, so the fleet signing key signs
        let pubkey = ca.signing_pub_path();
        let verifies = |m: &Path| Command::new("openssl").args(["dgst", "-sha256", "-verify"]).arg(&pubkey)
            .arg("-signature").arg(work.join("manifest.sig")).arg(m)
            .status().map(|s| s.success()).unwrap_or(false);
        assert!(verifies(&work.join("manifest")), "the signature does not verify");
        // Dropping one leaf line from the manifest breaks it: the leaves are
        // inside what was signed, not beside it.
        let cut: String = manifest.lines().filter(|l| !l.ends_with("svc-vllm.key"))
            .map(|l| format!("{l}\n")).collect();
        let cut_path = work.join("manifest.cut");
        std::fs::write(&cut_path, cut).unwrap();
        assert!(!verifies(&cut_path), "a manifest without the leaf still verifies — the leaf is not signed");
        let _ = std::fs::remove_dir_all(ca.dir.parent().unwrap());
    }

    /// A Mac whose applier predates the kinds gets the certs alone.
    #[test]
    fn without_leaves_the_bundle_names_no_svc_kind() {
        let (ca, work) = built("bare", false);
        let manifest = std::fs::read_to_string(work.join("manifest")).unwrap();
        assert!(!manifest.contains("svc-"), "{manifest}");
        assert!(manifest.contains("  node.key\n"));
        let _ = std::fs::remove_dir_all(ca.dir.parent().unwrap());
    }
}

#[cfg(test)]
mod apply_refusal_tests {
    use super::apply_refusal;
    use serde_json::json;

    #[test]
    fn exit_76_names_the_fix_and_stale_or_ok_reports_are_silent() {
        let st = |applied: &str, rc: i64| json!({"sha256": "aa", "applied_sha": applied, "apply_rc": rc, "apply_msg": "boom"});
        let w = apply_refusal(&st("aa", 76), "host2").expect("76 is a refusal");
        assert!(w.contains("noo cluster upgrade-applier host2") && w.contains("too old"), "{w}");
        assert!(apply_refusal(&st("aa", 65), "n").unwrap().contains("exit 65): boom"));
        assert!(apply_refusal(&st("aa", 0), "n").is_none());
        assert!(apply_refusal(&st("bb", 76), "n").is_none(), "a report for an earlier bundle is not this one's verdict");
        assert!(apply_refusal(&json!({"sha256": "aa"}), "n").is_none());
    }
}

#[cfg(test)]
mod clifix_security_tests {
    use super::*;

    #[test]
    fn generate_secret_refuses_a_type_it_does_not_know_and_a_length_for_fernet() {
        assert_eq!(secret_args_problem("fernat", None).unwrap().0, "unknown_secret_type");
        assert_eq!(secret_args_problem("fernet", Some(64)).unwrap().0, "length_not_applicable");
        for ok in ["general", "jwt", "cluster"] {
            assert!(secret_args_problem(ok, Some(64)).is_none(), "{ok}");
        }
        assert!(secret_args_problem("fernet", None).is_none());
    }

    fn body_of<'a>(src: &'a str, sig: &str) -> &'a str {
        crate::test_src::fn_body(src, sig)
    }

    #[test]
    fn absorb_files_confirms_before_it_runs_the_script() {
        let body = body_of(include_str!("security_local.rs"), "pub fn secrets_absorb_files(");
        let c = body.find("confirm_prompt(").expect("absorb-files never confirms");
        let r = body.find("Command::new").expect("no script run");
        assert!(c < r);
        // The flags live in the parser the handler calls first (i191 D2 pass
        // 4); its table pins that both spellings are accepted.
        let p = body.find("parse_absorb_files(args)").expect("the handler parses through parse_absorb_files");
        assert!(p < c, "the arguments are parsed before anything is asked or run");
        let parse = body_of(include_str!("security_local.rs"), "pub(crate) fn parse_absorb_files_with(");
        assert!(parse.contains("\"--yes\"") && parse.contains("\"-y\""));
    }

    #[test]
    fn untrust_ca_refuses_a_path_instead_of_ignoring_it() {
        let body = body_of(include_str!("security_local.rs"), "pub fn security_untrust_ca(");
        assert!(!body.contains("let _ = ca_path"), "the argument must not be swallowed");
        assert!(body.contains("takes no CA path"));
    }
}

/// What each local security parser accepts and refuses, pinned before the
/// hand-rolled loops move to `args::Args` (i191 D2 pass 4): the conversion
/// must leave every row as it is. `None` is a refusal: `Err(Unhandled)`, which
/// the dispatcher turns into the verb's usage line and exit 2.
#[cfg(test)]
mod parse_pin_tests {
    use super::*;

    type Row<T> = (&'static [&'static str], Option<T>);

    fn check<T: PartialEq + std::fmt::Debug>(verb: &str, parse: fn(&[String]) -> Result<T, Unhandled>, rows: &[Row<T>]) {
        assert!(rows.len() >= 4, "{verb}: too few rows to pin anything");
        assert!(rows.iter().any(|r| r.1.is_some()) && rows.iter().any(|r| r.1.is_none()), "{verb}: pin both an accepted and a refused form");
        for (args, want) in rows {
            let argv: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            let got = parse(&argv).ok();
            assert_eq!(got.as_ref(), want.as_ref(), "{verb} {args:?}");
        }
    }

    fn td(node: Option<&str>, all: bool, yes: bool, purge_data: bool, purge_ts: bool) -> Option<TeardownArgs> {
        Some(TeardownArgs { node: node.map(str::to_string), all, yes, purge_data, purge_ts, keep_record: false })
    }

    #[test]
    fn old_parse_scan_table() {
        check("security scan", parse_scan, &[
            (&[], Some(false)),
            (&["--strict"], Some(true)),
            (&["--strict", "--strict"], Some(true)),
            (&["--bogus"], None),
            (&["root"], None),
            (&["-"], None),
        ]);
    }

    #[test]
    fn old_parse_teardown_node_table() {
        check("cluster teardown-node", parse_teardown_node, &[
            (&[], td(None, false, false, false, false)),
            (&["n1"], td(Some("n1"), false, false, false, false)),
            (&["--all", "-y"], td(None, true, true, false, false)),
            (&["n1", "--purge-data"], td(Some("n1"), false, false, true, false)),
            (&["--purge-tailscale", "n1", "--yes"], td(Some("n1"), false, true, false, true)),
            (&["n1", "--factory"], td(Some("n1"), false, false, true, true)),
            (&["--all", "n1"], None),
            (&["n1", "--all"], None),
            (&["n1", "n2"], None),
            (&["n1", "--bogus"], None),
            (&["-"], None),
        ]);
    }

    #[test]
    fn old_parse_absorb_files_table() {
        check("secrets absorb-files", parse_absorb_files, &[
            (&[], Some(false)),
            (&["-y"], Some(true)),
            (&["--yes"], Some(true)),
            (&["--force"], None),
            (&["file"], None),
            (&["-"], None),
        ]);
    }

    #[test]
    fn old_parse_rotate_signing_key_table() {
        let n1 = || Some("n1".to_string());
        check("pki rotate-signing-key", parse_rotate_signing_key, &[
            (&[], Some((None, false, false))),
            (&["n1"], Some((n1(), false, false))),
            (&["--force"], Some((None, true, false))),
            (&["-y", "--deliver-only", "n1"], Some((n1(), true, true))),
            (&["--yes", "--deliver-only"], Some((None, true, true))),
            (&["n1", "n2"], None),
            (&["--bogus"], None),
            (&["-"], None),
        ]);
    }

    #[test]
    fn old_parse_trust_ca_table() {
        check("security trust-ca", parse_trust_ca, &[
            (&[], Some(None)),
            (&["/x/ca.crt"], Some(Some("/x/ca.crt".to_string()))),
            (&["a.crt", "b.crt"], None),
            (&["--path"], None),
            (&["-"], None),
        ]);
    }

    /// untrust-ca refuses two ways: an unknown flag is the usage error, a CA
    /// path is its own `unexpected_argument` message. Both exit 2.
    #[test]
    fn old_parse_untrust_ca_table() {
        let path = |p: &str| -> Result<bool, UntrustRefused> { Err(UntrustRefused::Path(p.to_string())) };
        let rows: &[(&[&str], Result<bool, UntrustRefused>)] = &[
            (&[], Ok(false)),
            (&["-y"], Ok(true)),
            (&["--yes", "-y"], Ok(true)),
            (&["--bogus"], Err(UntrustRefused::Unhandled)),
            (&["-"], Err(UntrustRefused::Unhandled)),
            (&["/x/ca.crt"], path("/x/ca.crt")),
            (&["-y", "/x/ca.crt"], path("/x/ca.crt")),
            (&["/x/ca.crt", "--bogus"], path("/x/ca.crt")),
        ];
        for (args, want) in rows {
            let argv: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(&parse_untrust_ca(&argv), want, "untrust-ca {args:?}");
        }
        assert_eq!(ExitCode::Usage as i32, 2, "the path refusal exits 2, like the usage error");
    }
}

#[cfg(test)]
mod tailnet_record_tests {
    use super::*;

    /// Teardown is a full cleanup (operator, 2026-11-12): a confirmed
    /// dismantle deletes the record with no question asked; only the flag,
    /// this box's own device, or an uncollected teardown keeps it.
    #[test]
    fn a_confirmed_teardown_deletes_the_record_unless_asked_to_keep_it() {
        assert_eq!(tailnet_record_action(true, false, false), TailnetRecord::Delete);
        assert_eq!(tailnet_record_action(true, false, true), TailnetRecord::KeepRequested);
        assert_eq!(tailnet_record_action(false, false, false), TailnetRecord::KeepNotDismantled);
        assert_eq!(tailnet_record_action(true, true, false), TailnetRecord::KeepSelf);
        assert!(tailnet_kept_note("gpu-2", TailnetRecord::KeepRequested).contains("gpu-2-1"));
    }

    /// No prompt is left in teardown: attended or not, the answer is the
    /// same; and the decision is the tested one.
    #[test]
    fn teardown_asks_nothing_and_uses_the_tested_decision() {
        let own = crate::test_src::own_code(include_str!("security_local.rs"));
        assert!(!own.contains("fn ask_yn("), "the tailnet prompt is back");
        let one = crate::test_src::fn_body(&own, "fn teardown_one(");
        assert!(one.contains("match tailnet_record_action(dismantled, self_node, keep_record) {"), "{one}");
    }

    #[test]
    fn the_keep_flag_parses() {
        let a: Vec<String> = ["n1", "--keep-tailnet-record", "-y"].iter().map(|s| s.to_string()).collect();
        let t = parse_teardown_node(&a).unwrap_or_else(|_| panic!("parse"));
        assert!(t.keep_record && t.yes && t.node.as_deref() == Some("n1"));
        let b: Vec<String> = ["n1"].iter().map(|s| s.to_string()).collect();
        assert!(!parse_teardown_node(&b).unwrap_or_else(|_| panic!("parse")).keep_record, "the default deletes it");
    }
}

#[cfg(test)]
mod address_claim_tests {
    use super::*;
    use serde_json::json;

    fn claims() -> Vec<(String, Vec<String>)> {
        let fleet = vec![
            json!({"id": "node-a", "ip": "192.0.2.10", "agent_url": "https://192.0.2.10:8081"}),
            json!({"id": "node-c", "ip": "192.0.2.30", "agent_url": "https://198.51.100.7:8081"}),
        ];
        node_address_claims(&fleet, &|id: &str| if id == "node-c" { vec!["203.0.113.5".to_string(), "127.0.0.1".to_string()] } else { vec![] })
    }

    #[test]
    fn another_node_s_registered_dialed_or_leaf_address_is_claimed() {
        let c = claims();
        assert_eq!(address_claimed_by_other("node-b", "192.0.2.30", &c).as_deref(), Some("node-c"), "registered");
        assert_eq!(address_claimed_by_other("node-b", "198.51.100.7", &c).as_deref(), Some("node-c"), "dialed (agent_url)");
        assert_eq!(address_claimed_by_other("node-b", "203.0.113.5", &c).as_deref(), Some("node-c"), "a SAN in its leaf");
    }

    #[test]
    fn its_own_address_loopback_or_a_free_one_is_not() {
        let c = claims();
        assert_eq!(address_claimed_by_other("node-c", "192.0.2.30", &c), None, "a node's own address");
        assert_eq!(address_claimed_by_other("node-b", "127.0.0.1", &c), None, "loopback is in every leaf");
        assert_eq!(address_claimed_by_other("node-b", "192.0.2.99", &c), None);
        assert!(!c.iter().any(|(_, a)| a.iter().any(|x| x == "127.0.0.1")), "loopback is not a claim");
    }

    #[test]
    fn prove_dials_the_agent_url_host_and_port_and_never_loopback() {
        let reg = vec![
            serde_json::json!({"id": "node-a", "agent_url": "https://192.0.2.30:8081"}),
            serde_json::json!({"id": "node-b", "agent_url": "https://[fd00::5]:9081"}),
            serde_json::json!({"id": "node-c", "agent_url": "https://127.0.0.1:8081"}),
            serde_json::json!({"id": "node-d"}),
            serde_json::json!({"id": "node-e", "agent_url": "https://node-e.example"}),
        ];
        assert_eq!(prove_target("node-a", &reg), Ok(("192.0.2.30".to_string(), 8081)));
        assert_eq!(prove_target("NODE-A", &reg), Ok(("192.0.2.30".to_string(), 8081)), "ids match as registered, case-insensitively");
        assert_eq!(prove_target("node-b", &reg), Ok(("fd00::5".to_string(), 9081)));
        assert!(prove_target("node-c", &reg).unwrap_err().contains("loopback"));
        assert!(prove_target("node-d", &reg).unwrap_err().contains("no agent_url"));
        let e = prove_target("node-e", &reg).unwrap_err();
        assert!(e.contains("names a host name") && e.contains("push-nodes node-e"), "a name is refused before any dial: {e}");
        let localhost = vec![serde_json::json!({"id": "node-f", "agent_url": "https://localhost:8081"})];
        assert!(prove_target("node-f", &localhost).unwrap_err().contains("names a host name"), "even one that resolves to 127.0.0.1");
        let default_port = vec![serde_json::json!({"id": "node-g", "agent_url": "https://192.0.2.7"})];
        assert_eq!(prove_target("node-g", &default_port), Ok(("192.0.2.7".to_string(), 443)));
        assert!(prove_target("node-x", &reg).unwrap_err().contains("not registered"));
    }

    /// The order IS the guard: refuse a claimed address, prove, re-check the
    /// claim, THEN mint. A refactor that mints before the proof, or drops
    /// the re-check, must fail here.
    #[test]
    fn prove_refuses_a_claim_then_proves_then_rechecks_before_it_mints() {
        let code = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(code, "fn pki_push_node_prove(");
        let first = body.find("address_claimed_by_other(").expect("the first claim check");
        let prove = body.find("node_prove::prove_node_at(").expect("the dial-back");
        let recheck = body[prove..].find("address_claimed_by_other(").map(|i| i + prove).expect("the re-check after the proof");
        let mint = body.find("issue_node_cert(").expect("the mint");
        let deliver = body.find("deliver_node_certs(").expect("the delivery");
        assert!(first < prove && prove < recheck && recheck < mint && mint < deliver, "order: claim, prove, re-check, mint, deliver");
        assert!(body[mint..].contains("&host"), "the mint names the dialled address");
    }

    /// i1310: a leaf that already covers the address is dialled back too.
    /// "Nothing to re-issue" comes only AFTER the proof (a refactor that
    /// returns before it makes `--prove` succeed unproven), says it proved
    /// (`proven: true`), and the confirm is asked only before a mint.
    #[test]
    fn a_covered_address_is_proven_before_nothing_to_reissue() {
        let code = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(code, "fn pki_push_node_prove(");
        let prove = body.find("node_prove::prove_node_at(").expect("the dial-back");
        // The covered answer's own branch (a block, not an inline condition).
        let covered = body.find("if covered {\n").expect("the covered branch");
        let confirm = body.find("confirm_destructive(").expect("the confirm");
        let mint = body.find("issue_node_cert(").expect("the mint");
        assert!(prove < covered, "the covered answer comes after the dial-back");
        assert!(covered < confirm && confirm < mint, "the confirm comes after the covered answer and before the mint");
        let branch = &body[covered..confirm];
        assert!(branch.contains("\"proven\": true") && branch.contains("\"changed\": false"), "{branch}");
        assert!(branch.contains("nothing to re-issue") && branch.contains("return Ok(0)"), "{branch}");
        assert!(!body[..prove].contains("return Ok(0)"), "nothing returns success before the dial-back");
        assert!(!body[prove..covered].contains("covered"), "a failed proof fails whether or not the leaf covers the address");
    }

    /// The seam with node-pin (#1518), agreed in both PR bodies: `--prove`
    /// dispatches to pki_push_node_prove and RETURNS before the plain
    /// per-node loop, so node-pin's vetted-address check (inside that loop)
    /// never runs on the proven host, and the proof path never falls back
    /// into the plain mint.
    #[test]
    fn prove_dispatches_and_returns_before_the_plain_loop() {
        let code = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(code, "pub fn pki_push_nodes(");
        let dispatch = body.find("return pki_push_node_prove(g, node, days, yes);").expect("--prove dispatches and returns");
        let plain = body.find("fleet_nodes_from_registry(g)").expect("the plain loop's node list");
        assert!(dispatch < plain, "the --prove dispatch comes before the plain loop");
        assert_eq!(body.matches("pki_push_node_prove(").count(), 1, "one dispatch; no fallback call into the proof path");
    }

    #[test]
    fn prove_parses_and_stands_alone() {
        let a: Vec<String> = ["node-b", "--prove"].iter().map(|s| s.to_string()).collect();
        let PushNodesArgs { only, allow, prove, .. } = parse_push_nodes_with(&mut Args::new(&a)).unwrap();
        assert_eq!((only.as_deref(), allow.is_empty(), prove), (Some("node-b"), true, true));
        let code = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(code, "pub fn pki_push_nodes(");
        assert!(body.contains("--prove takes exactly one node") && body.contains("do not go together"), "--prove needs one node and refuses --allow-shared-address");
    }

    #[test]
    fn push_nodes_takes_the_shared_address_flag() {
        let args: Vec<String> = ["node-b", "--allow-shared-address", "192.0.2.30"].iter().map(|s| s.to_string()).collect();
        let PushNodesArgs { only, allow, .. } = parse_push_nodes_with(&mut Args::new(&args)).expect("parses");
        assert_eq!(only.as_deref(), Some("node-b"));
        assert_eq!(allow, vec!["192.0.2.30".to_string()]);
    }

    /// push-nodes asks before it issues, and only the EXACT address the
    /// operator names lets a claimed one through.
    #[test]
    fn push_nodes_refuses_a_claimed_address_before_it_issues() {
        let src = include_str!("security_local.rs");
        let code = &src[..src.find("mod address_claim_tests").expect("tests")];
        let body = &code[code.find("pub fn pki_push_nodes(").expect("fn")..];
        let check = body.find("address_claimed_by_other(name, host, &claims)").expect("the check");
        let issue = body.find("ca.issue_node_cert(name, host").expect("the issue");
        assert!(check < issue, "the check runs before the certificate is issued");
        assert!(body.contains("if !allow.iter().any(|a| a.trim() == host.trim()) {"), "only the named address is allowed");
    }
}

#[cfg(test)]
mod push_vetting_tests {
    //! i1174: push-nodes mints only vetted addresses.
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn push_nodes_mints_only_vetted_addresses() {
        let ts = v(&["100.64.0.21"]);
        let leaf = v(&["192.0.2.21", "127.0.0.1"]);
        assert!(vetted_push_address("node-b", "192.0.2.50", Some("192.0.2.50"), &ts, &leaf).is_ok(), "the enrollment address");
        assert!(vetted_push_address("node-b", "100.64.0.21", None, &ts, &leaf).is_ok(), "the tailnet address");
        assert!(vetted_push_address("node-b", "192.0.2.21", None, &ts, &leaf).is_ok(), "an address the current leaf carries");
        assert!(vetted_push_address("node-b", "node-b", None, &[], &[]).is_ok(), "its own name");
        let why = vetted_push_address("node-b", "192.0.2.99", Some("192.0.2.50"), &ts, &leaf).unwrap_err();
        assert_eq!(
            why,
            "192.0.2.99 is not node-b's enrollment, tailnet or current-leaf address; if node-b moved there, prove it: `noo security pki push-nodes node-b --prove`"
        );
    }

    /// `--prove` (#1457) is a separate path: it never enters push-nodes'
    /// plain loop and never consults the vetted-address rule, which the
    /// proof replaces. #1457 is on dev, so a missing function is a failure,
    /// never a skip.
    #[test]
    fn the_proof_path_never_consults_the_vetted_address_rule() {
        let own = include_str!("security_local.rs");
        let own = &own[..own.find("mod push_vetting_tests").expect("tests")];
        // #1457's proof path, pki_push_node_prove: fn_body fails if it is gone.
        let body = crate::test_src::fn_body(own, "\nfn pki_push_node_prove(");
        assert!(!body.contains("vetted_push_address("), "{body}");
        assert!(!body.contains("pki_push_nodes("), "the proof path does not enter the plain loop: {body}");
    }

    #[test]
    fn the_vetting_runs_before_anything_is_minted() {
        let own = include_str!("security_local.rs");
        let body = crate::test_src::fn_body(own, "pub fn pki_push_nodes(");
        let vet = body.find("vetted_push_address(name, host, enrolled.as_deref(), &ts_ip, &local_leaf_ips(name))").expect("the vetting");
        let mint = body.find("ca.issue_node_cert(name, host,").expect("the mint");
        assert!(vet < mint);
    }
}

/// The health gate behind `pki rotate-all` and the CA rotation: where it
/// probes, what decides a revert, and what it says when it cannot tell.
#[cfg(test)]
mod rotate_gate_tests {
    use super::{
        bind_target, decide_gate, docker_summary, gate_action, health_probe_url, host_is_this_machine,
        launcher_env_value, parse_docker_state, BindTarget, DockerState, GateAction, GateOutcome, GwHealth,
        copy_back_command, docker_state_of, gw_from_probe, mask_userinfo, ProbeError,
    };
    use crate::envfile::GatewaySource;

    fn url_of(configured: &str, source: &GatewaySource, t: &BindTarget, offset: u32) -> String {
        health_probe_url(configured, source, t, offset, None).unwrap().0
    }

    /// A controller onboarded on a tailnet binds its gateway to the tailnet
    /// IP only; loopback refuses there. The probe goes to the address the
    /// gateway listens on, on the instance's port.
    #[test]
    fn the_probe_url_is_the_bound_address_not_localhost() {
        let t = bind_target("", "tailnet", Some("100.64.0.7"));
        assert_eq!(t, BindTarget::Address("100.64.0.7".into()));
        assert_eq!(
            health_probe_url("https://localhost:8080", &GatewaySource::Default, &t, 0, None).unwrap(),
            ("https://100.64.0.7:8080/health".to_string(), true)
        );
        // An instance port offset moves the port with it.
        assert_eq!(
            url_of("https://localhost:9080", &GatewaySource::Default, &t, 1000),
            "https://100.64.0.7:9080/health"
        );
        // An explicit NOO_BIND_ADDR wins over the mode (the launcher's order).
        let pinned = bind_target("100.64.0.9", "local", None);
        assert_eq!(url_of("", &GatewaySource::Default, &pinned, 0), "https://100.64.0.9:8080/health");
        // An IPv6 address is bracketed.
        let v6 = bind_target("fd7a::1", "", None);
        assert_eq!(url_of("", &GatewaySource::Default, &v6, 0), "https://[fd7a::1]:8080/health");
    }

    /// `local` / `all` probe the host the launcher binds for local mode,
    /// 127.0.0.1 (the gateway certificate carries it as a SAN).
    #[test]
    fn local_probes_the_loopback_the_launcher_binds() {
        for (addr, mode) in [
            ("", "local"),
            ("", "loopback"),
            ("", "all"),
            ("", "0.0.0.0"),
            ("", "127.0.0.1"),
            ("0.0.0.0", ""),
            ("127.0.0.1", "tailnet"),
        ] {
            let t = bind_target(addr, mode, Some("100.64.0.7"));
            assert_eq!(t, BindTarget::Local, "{addr:?} {mode:?}");
            assert_eq!(
                health_probe_url("https://100.64.0.7:8080", &GatewaySource::Default, &t, 0, None).unwrap(),
                ("https://127.0.0.1:8080/health".to_string(), true)
            );
        }
    }

    /// The launcher compares modes exactly, in lower case; a value that is
    /// not plausibly an address is unknown, never something to dial.
    #[test]
    fn a_value_that_is_not_an_address_is_unknown() {
        for (addr, mode) in [
            ("", "Tailnet"),
            ("", "node-a.example.ts.net"),
            ("node-a.example.ts.net", ""),
            ("", "'100.64.0.7'"),
            ("", "tailnet # on"),
            ("", "100.64.0.7 extra"),
            ("'100.64.0.7'", ""),
            ("100.64.0.7;rm", ""),
        ] {
            assert!(matches!(bind_target(addr, mode, Some("100.64.0.7")), BindTarget::Unknown(_)), "{addr:?} {mode:?}");
        }
        // A literal address in NOO_BIND_MODE is an address (the launcher's `*` arm).
        assert_eq!(bind_target("", "100.64.0.7", None), BindTarget::Address("100.64.0.7".into()));
    }

    /// `.env` is read as the launcher's `_bind_env_value` reads it: spaces
    /// and double quotes deleted, spaces around `=` allowed, the last line
    /// wins; `export ` and inline comments are NOT understood (so they
    /// never become an address).
    #[test]
    fn the_env_file_is_read_as_the_launcher_reads_it() {
        let env = "NOO_BIND_MODE=local\n  NOO_BIND_MODE = \"tailnet\" \r\nNOO_BIND_ADDR=\"100.64.0.7\"\nNOO_BIND_ADDRESS=1.2.3.4\n";
        assert_eq!(launcher_env_value(env, "NOO_BIND_MODE"), "tailnet");
        assert_eq!(launcher_env_value(env, "NOO_BIND_ADDR"), "100.64.0.7");
        assert_eq!(launcher_env_value(env, "NOO_BIND_PORT"), "");
        assert_eq!(launcher_env_value("export NOO_BIND_MODE=tailnet\n", "NOO_BIND_MODE"), "");
        let commented = launcher_env_value("NOO_BIND_MODE=tailnet # note\n", "NOO_BIND_MODE");
        assert!(matches!(bind_target("", &commented, Some("100.64.0.7")), BindTarget::Unknown(_)), "{commented}");
        let quoted = launcher_env_value("NOO_BIND_MODE=\"tailnet\"\n", "NOO_BIND_MODE");
        assert_eq!(bind_target("", &quoted, Some("100.64.0.7")), BindTarget::Address("100.64.0.7".into()));
    }

    /// No bind known: the configured URL is the fallback and counts only
    /// when its host is this machine; with none, there is no address.
    #[test]
    fn an_unknown_bind_uses_the_configured_url_only_as_a_fallback() {
        let none = bind_target("", "", None);
        assert!(matches!(none, BindTarget::Unknown(_)));
        assert_eq!(
            health_probe_url("https://ctrl.example.ts.net/", &GatewaySource::Env("NOO_GATEWAY_URL"), &none, 0, Some("100.64.0.7"))
                .unwrap(),
            ("https://ctrl.example.ts.net/health".to_string(), false),
            "another host, or a serve front: its answer is not this gateway's"
        );
        assert_eq!(
            health_probe_url("https://100.64.0.7:8080", &GatewaySource::Env("CONTROLLER_URL"), &none, 0, Some("100.64.0.7"))
                .unwrap(),
            ("https://100.64.0.7:8080/health".to_string(), true)
        );
        let err = health_probe_url("https://localhost:8080", &GatewaySource::Default, &none, 0, None).unwrap_err();
        assert!(err.contains("NOO_BIND_MODE") && err.contains("no gateway URL"), "{err}");
        assert!(matches!(bind_target("", "tailnet", None), BindTarget::Unknown(_)));
        assert!(matches!(bind_target("", "tailnet", Some("  ")), BindTarget::Unknown(_)));
    }

    #[test]
    fn this_machine_is_loopback_or_its_tailnet_address() {
        let ts = Some("100.64.0.7");
        for u in ["https://localhost:8080", "https://LOCALHOST", "https://127.0.0.1:8080/x", "https://127.0.0.2", "https://[::1]:8080", "https://100.64.0.7"] {
            assert!(host_is_this_machine(u, ts), "{u}");
        }
        for u in ["https://ctrl.example.ts.net", "https://100.64.0.8:8080", "https://user@other:8080/", "https://100.64.0.7.evil.example",
            "https://127.0.0.1.example.com", "https://127.example.com", "https://localhost.example.com", "https://127.0.0.1.nip.io:8080"] {
            assert!(!host_is_this_machine(u, ts), "{u}");
        }
        assert!(!host_is_this_machine("https://100.64.0.7", None));
    }

    #[test]
    fn docker_output_parses_whole_words() {
        assert_eq!(parse_docker_state("true healthy"), DockerState::Healthy);
        assert_eq!(parse_docker_state("true unhealthy"), DockerState::Unhealthy);
        assert_eq!(parse_docker_state("true starting"), DockerState::Starting);
        assert_eq!(parse_docker_state("true"), DockerState::NoCheck);
        assert_eq!(parse_docker_state("true "), DockerState::NoCheck);
        assert_eq!(parse_docker_state("false healthy"), DockerState::NotRunning);
        // A failed or empty inspect says nothing: never "not running".
        assert_eq!(parse_docker_state(""), DockerState::Unknown);
        assert_eq!(parse_docker_state("Error: No such object"), DockerState::Unknown);
        assert_eq!(parse_docker_state("false"), DockerState::NotRunning);
        assert_eq!(parse_docker_state("true mystery"), DockerState::Starting);
    }

    const URL: &str = "https://100.64.0.7:8080/health";
    use DockerState::{
        Healthy as H, NoCheck as N, NotRunning as NR, Starting as S, Unhealthy as U, Unknown as K,
    };

    fn run(states: &[DockerState], gw: GwHealth, own: bool, deadline: bool) -> Option<GateOutcome> {
        let d: Vec<(String, DockerState)> =
            states.iter().enumerate().map(|(i, s)| (format!("noo-c{i}"), *s)).collect();
        decide_gate(150, &d, &gw, own, URL, deadline)
    }
    fn kind(o: Option<GateOutcome>) -> &'static str {
        match o {
            None => "poll",
            Some(GateOutcome::Healthy(_)) => "healthy",
            Some(GateOutcome::Unhealthy(_)) => "unhealthy",
            Some(GateOutcome::Blind(_)) => "blind",
        }
    }

    /// Healthy: every container running with `healthy` (or no healthcheck),
    /// or a 200 from this machine's own address with nothing condemned.
    #[test]
    fn healthy_by_docker_or_by_a_200() {
        let nope = || GwHealth::NothingAnswered("refused".into());
        assert_eq!(kind(run(&[H, N], nope(), true, false)), "healthy", "docker alone, probe blind");
        assert_eq!(kind(run(&[H], GwHealth::NotApplicable, false, false)), "healthy");
        assert_eq!(kind(run(&[S], GwHealth::Ok, true, false)), "healthy", "200 while starting");
        assert_eq!(kind(run(&[H], GwHealth::BadAnswer("name mismatch".into()), true, false)), "healthy");
        // `starting` is not healthy, and a 200 from another host does not make it so.
        assert_eq!(kind(run(&[S], nope(), true, false)), "poll");
        assert_eq!(kind(run(&[S], GwHealth::Ok, false, false)), "poll");
        // A 200 never outvotes a container docker condemns.
        assert_eq!(kind(run(&[U, H], GwHealth::Ok, true, false)), "poll");
    }

    /// Revert only for: a container not running, a container docker calls
    /// unhealthy, or a verified non-200 from this machine's own address.
    #[test]
    fn only_dockers_word_or_a_verified_non_200_reverts() {
        let nope = || GwHealth::NothingAnswered("refused".into());
        assert_eq!(kind(run(&[NR], GwHealth::Ok, true, true)), "unhealthy");
        assert_eq!(kind(run(&[H, U], GwHealth::Ok, true, true)), "unhealthy");
        assert_eq!(kind(run(&[NR], nope(), false, true)), "unhealthy");
        assert_eq!(kind(run(&[H], GwHealth::Answered(503), true, true)), "unhealthy");
        assert_eq!(kind(run(&[S], GwHealth::Answered(503), true, true)), "unhealthy");
        // ... but it waits for the deadline: a container may still come up.
        assert_eq!(kind(run(&[NR], nope(), true, false)), "poll");
        assert_eq!(kind(run(&[H], GwHealth::Answered(503), true, false)), "poll");
        // A non-200 from an address that is not this machine's is not evidence.
        assert_eq!(kind(run(&[H], GwHealth::Answered(503), false, true)), "healthy");
        assert_eq!(kind(run(&[S], GwHealth::Answered(503), false, true)), "blind");
    }

    /// Everything the CLI's own side can get wrong is Blind at the deadline,
    /// never a revert: a cert issued on another address then a tailnet bind
    /// (name mismatch), a stale anchor (unknown issuer), no anchor, no
    /// address, nothing answering, a container still `starting`.
    #[test]
    fn a_client_side_failure_is_blind_never_a_revert() {
        for gw in [
            GwHealth::BadAnswer("invalid peer certificate: NotValidForName".into()),
            GwHealth::BadAnswer("invalid peer certificate: UnknownIssuer".into()),
            GwHealth::BadAnswer("protocol".into()),
            GwHealth::NoTrust("no anchor".into()),
            GwHealth::NoAddress("no bind".into()),
            GwHealth::NothingAnswered("connection failed: refused".into()),
            GwHealth::NothingAnswered("timed out".into()),
        ] {
            for own in [true, false] {
                let o = run(&[S], gw.clone(), own, true);
                assert_eq!(kind(o), "blind", "{gw:?} own={own}");
            }
            // A NoAddress gate keeps polling docker: it can still turn healthy by docker alone.
            assert_eq!(kind(run(&[S], gw.clone(), true, false)), "poll", "{gw:?}");
            assert_eq!(kind(run(&[H], gw.clone(), true, false)), "healthy", "{gw:?}");
        }
        // Gateway-less restart set, one container still starting at the deadline.
        assert_eq!(kind(run(&[S], GwHealth::NotApplicable, false, true)), "blind");
    }

    /// The decision, state to action: only Unhealthy reverts; a blind gate
    /// never does.
    #[test]
    fn blind_never_reverts() {
        assert_eq!(gate_action(&GateOutcome::Healthy(String::new())), GateAction::Accept);
        assert_eq!(gate_action(&GateOutcome::Unhealthy(String::new())), GateAction::Revert);
        assert_eq!(gate_action(&GateOutcome::Blind(String::new())), GateAction::KeepUnconfirmed);
        for gw in [
            GwHealth::NothingAnswered("refused".into()),
            GwHealth::BadAnswer("name mismatch".into()),
            GwHealth::NoTrust("x".into()),
            GwHealth::NoAddress("x".into()),
        ] {
            let o = run(&[S, H, N], gw.clone(), true, true).unwrap();
            assert_ne!(gate_action(&o), GateAction::Revert, "{gw:?} -> {o:?}");
        }
    }

    /// The text says what docker reported, truthfully (`starting` is not
    /// "healthy"), and names the URL probed and the error.
    #[test]
    fn the_gate_text_is_truthful_and_names_the_url() {
        match run(&[S, H], GwHealth::NothingAnswered("connection failed: refused".into()), true, true) {
            Some(GateOutcome::Blind(t)) => {
                assert!(t.contains("noo-c0: running; health: starting"), "{t}");
                assert!(t.contains("noo-c1: running; health: healthy"), "{t}");
                assert!(t.contains(URL) && t.contains("could not reach /health"), "{t}");
                assert!(t.contains("connection failed: refused"), "{t}");
            }
            other => panic!("{other:?}"),
        }
        match run(&[S], GwHealth::NoAddress("no bind".into()), true, true) {
            Some(GateOutcome::Blind(t)) => assert!(t.contains("no address to probe") && t.contains("no bind"), "{t}"),
            other => panic!("{other:?}"),
        }
        match run(&[U], GwHealth::NothingAnswered("x".into()), true, true) {
            Some(GateOutcome::Unhealthy(t)) => assert!(t.contains("noo-c0 (running; health: unhealthy)") && t.contains(URL), "{t}"),
            other => panic!("{other:?}"),
        }
        match run(&[H], GwHealth::Answered(503), true, true) {
            Some(GateOutcome::Unhealthy(t)) => assert!(t.contains(URL) && t.contains("503"), "{t}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            docker_summary(&[("a".to_string(), NR), ("b".to_string(), N)]),
            "a: not running, b: running; health: none"
        );
    }

    /// A failed `docker inspect` (docker missing, a daemon hiccup, an unknown
    /// name) is Unknown: neither healthy nor bad. Alone it ends Blind; it
    /// never reverts, and it does not hide a container docker condemns.
    #[test]
    fn a_failed_inspect_is_blind_and_never_a_revert() {
        let nope = || GwHealth::NothingAnswered("refused".into());
        assert_eq!(kind(run(&[K], nope(), true, true)), "blind");
        assert_eq!(kind(run(&[K, H], nope(), true, true)), "blind");
        assert_eq!(kind(run(&[K], GwHealth::NotApplicable, false, true)), "blind");
        assert_eq!(kind(run(&[K], nope(), true, false)), "poll");
        // One inspect failed, another explicitly unhealthy: docker's word stands.
        assert_eq!(kind(run(&[K, U], nope(), true, true)), "unhealthy");
        assert_eq!(kind(run(&[K, NR], nope(), true, true)), "unhealthy");
        // The text says docker could not be asked.
        match run(&[K], nope(), true, true) {
            Some(GateOutcome::Blind(t)) => assert!(t.contains("docker inspect gave no answer"), "{t}"),
            other => panic!("{other:?}"),
        }
    }

    /// The probe's result, as a pure function over error kinds: a status is
    /// Ok (200) or Answered (anything else, a 3xx included, never followed);
    /// a failure is NothingAnswered or BadAnswer, never Answered.
    #[test]
    fn the_probe_classification() {
        let e = |nothing_answered: bool| ProbeError { nothing_answered, text: "boom".into() };
        assert_eq!(gw_from_probe(Ok(200)), GwHealth::Ok);
        assert_eq!(gw_from_probe(Ok(503)), GwHealth::Answered(503));
        assert_eq!(gw_from_probe(Ok(302)), GwHealth::Answered(302));
        assert_eq!(gw_from_probe(Err(e(true))), GwHealth::NothingAnswered("boom".into()));
        assert_eq!(gw_from_probe(Err(e(false))), GwHealth::BadAnswer("boom".into()));
    }

    #[test]
    fn userinfo_is_masked_before_a_url_is_printed() {
        assert_eq!(mask_userinfo("https://user:secret@host:8080/health"), "https://***@host:8080/health");
        assert_eq!(mask_userinfo("https://host:8080/a@b"), "https://host:8080/a@b");
        assert_eq!(mask_userinfo("https://host/health"), "https://host/health");
        match run(&[S], GwHealth::NothingAnswered("x".into()), true, true) {
            Some(GateOutcome::Blind(t)) => assert!(!t.contains("secret"), "{t}"),
            other => panic!("{other:?}"),
        }
        let d = vec![("noo-c0".to_string(), S)];
        let t = decide_gate(150, &d, &GwHealth::NothingAnswered("x".into()), false, "https://u:secret@h/health", true);
        match t {
            Some(GateOutcome::Blind(t)) => assert!(t.contains("https://***@h/health") && !t.contains("secret"), "{t}"),
            other => panic!("{other:?}"),
        }
    }

    /// The printed copy-back quotes its paths, re-syncs `pki/public/`
    /// (`fix-modes`) before the restart, and carries the instance in use.
    #[test]
    fn the_copy_back_is_quoted_ordered_and_names_the_instance() {
        let c = vec!["noo-gateway".to_string(), "noo-loki".to_string()];
        let default = copy_back_command("/home/u/.noo/pki/.rotate-backup-1", "/home/u/.noo/pki", &c, "");
        assert_eq!(
            default,
            "cp -a /home/u/.noo/pki/.rotate-backup-1/. /home/u/.noo/pki/ && noo security pki fix-modes && docker restart noo-gateway noo-loki"
        );
        let spaced = copy_back_command("/a b/backup", "/a b/pki", &c, "galaxy");
        assert!(spaced.starts_with("cp -a '/a b/backup'/. '/a b/pki'/ && noo --instance galaxy security pki fix-modes"), "{spaced}");
        assert!(spaced.find("fix-modes").unwrap() < spaced.find("docker restart").unwrap());
    }

    /// The mapping from a `docker inspect` run to a state, the code the gate
    /// loop calls: a spawn error, a non-zero exit, empty or unparseable
    /// output is Unknown (never a revert); only an explicit `false` is
    /// not running.
    #[test]
    fn an_inspect_run_maps_to_a_state() {
        assert_eq!(docker_state_of(None), DockerState::Unknown, "spawn error");
        assert_eq!(docker_state_of(Some((false, "true healthy"))), DockerState::Unknown, "non-zero exit");
        assert_eq!(docker_state_of(Some((false, ""))), DockerState::Unknown);
        assert_eq!(docker_state_of(Some((true, ""))), DockerState::Unknown, "empty stdout");
        assert_eq!(docker_state_of(Some((true, "  \n"))), DockerState::Unknown);
        assert_eq!(docker_state_of(Some((true, "Error: No such object"))), DockerState::Unknown, "unparseable");
        assert_eq!(docker_state_of(Some((true, "false"))), DockerState::NotRunning);
        assert_eq!(docker_state_of(Some((true, "false unhealthy\n"))), DockerState::NotRunning);
        assert_eq!(docker_state_of(Some((true, "true healthy\n"))), DockerState::Healthy);
        assert_eq!(docker_state_of(Some((true, "true starting"))), DockerState::Starting);
        assert_eq!(docker_state_of(Some((true, "true unhealthy"))), DockerState::Unhealthy);
        assert_eq!(docker_state_of(Some((true, "true "))), DockerState::NoCheck);
        assert_eq!(docker_state_of(Some((true, "true"))), DockerState::NoCheck);
    }
}
