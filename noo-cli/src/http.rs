// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Gateway HTTP client: TLS trust resolution, HMAC bearer, and uniform
//! error → exit-code mapping.
//!
//! **There is no unverified TLS lane here, and there must never be one.**
//! Until 2026-09-11 this file answered "no CA file / an unparseable one" with
//! `disable_verification(true)` — a silent downgrade, justified in a comment
//! as "parity with the Python CLI". It applied to every `https://` base URL
//! that was not the enrolled controller, and the CLI attached the stored
//! bearer JWT to the request anyway: anyone who could steer the CLI's
//! gateway URL (see `envfile::ensure_repo_env`, which used to read `.env`
//! out of whatever checkout the cwd was inside) collected a live operator
//! credential and got a green exit code. Encryption without verification is
//! not encryption against anybody who matters.

use crate::output::{fail, ExitCode};
use crate::Globals;
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::Agent;

/// Which anchor verified this request's TLS — resolved per base URL by
/// [`resolve_trust`], reported by `noo auth status` and `noo security scan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// The base URL IS the enrolled controller (`/etc/noo/controller-url`)
    /// and this box holds the anchor enrollment wrote — verify against THAT
    /// FILE. See [`Trust::Enrolled`] for why the file and not the machine.
    EnrolledCa(PathBuf),
    /// The base URL IS the enrolled controller, and the anchor enrollment
    /// wrote cannot be read from here — fall back to the platform verifier,
    /// which works because prep-host also installs the mesh CA into the
    /// system store.
    ///
    /// This is the FALLBACK now, not the rule. Reaching for the machine-wide
    /// store meant every process on the box trusted anything the cluster CA
    /// signed, to solve a problem that only the CLI had; and it made the CLI
    /// depend on a file it does not own, which is how one stale copy at 0640
    /// root:root took the platform store away from every non-root process on
    /// host3 and crash-looped the harness ~1900 times.
    /// Enrollment writes its own anchor at a path it controls. That file is
    /// the declaration; the system store is a copy of it.
    Enrolled,
    /// `$NOO_TLS_CA`, read and parsed.
    EnvCa(PathBuf),
    /// The cluster CA this box already holds — `$NOO_PKI_DIR/ca.crt` (default
    /// `~/.config/mesh/pki/ca.crt`, the same path `noo security pki` uses,
    /// see [`crate::pki::pki_dir`]) or `/etc/noo/pki/ca.crt` on a node.
    ClusterCa(PathBuf),
    /// WebPKI — a gateway behind a public cert (tailscale serve, a real CA).
    Platform,
}

impl Trust {
    /// A phrase completing "TLS verified against …", for display.
    pub fn describe(&self) -> String {
        match self {
            Self::EnrolledCa(p) => format!(
                "the enrolled cluster CA at {} (named by {})",
                p.display(),
                crate::envfile::ENROLLED_CONTROLLER_URL
            ),
            Self::Enrolled => format!(
                "the system trust store (this box is enrolled through {}, and its own copy of the \
                 cluster CA could not be read from here)",
                crate::envfile::ENROLLED_CONTROLLER_URL
            ),
            Self::EnvCa(p) => format!("$NOO_TLS_CA ({})", p.display()),
            Self::ClusterCa(p) => format!("the cluster CA at {}", p.display()),
            Self::Platform => "the platform verifier (WebPKI)".into(),
        }
    }
    /// Machine-readable tag for `--json`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::EnrolledCa(_) => "enrolled_ca",
            Self::Enrolled => "enrolled",
            Self::EnvCa(_) => "env_ca",
            Self::ClusterCa(_) => "cluster_ca",
            Self::Platform => "platform",
        }
    }
}

/// The host part of an `http(s)://host[:port]/…` URL, IPv6 brackets kept.
fn url_host(url: &str) -> &str {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Strip userinfo, then the port — but a bare `[::1]:8080` must keep its
    // brackets' contents, so split the port off AFTER the closing bracket.
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    if let Some(end) = rest.find(']') {
        return &rest[..=end];
    }
    rest.split(':').next().unwrap_or(rest)
}

/// Is this host the machine itself? Only these get the plaintext carve-out.
fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h == "::1" || h == "0:0:0:0:0:0:0:1" {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Is the gateway at `url` this machine? `auth::credential_usable_for`
/// asks the same question about a stored credential's issuer: the
/// controller answers to `localhost` on its own box and to its tailnet
/// name from everywhere else, and that is the same gateway.
pub(crate) fn is_loopback(url: &str) -> bool {
    is_loopback_host(url_host(url))
}

/// Candidate cluster-CA locations, most specific first. `$NOO_PKI_DIR` (or
/// `~/.config/mesh/pki`) is where `noo security pki` keeps `ca.crt` on a
/// controller; `/etc/noo/pki/ca.crt` is where prep-host lands it on a node.
fn cluster_ca_candidates() -> Vec<PathBuf> {
    cluster_ca_candidates_in(&crate::pki::pki_dir())
}

/// [`cluster_ca_candidates`] for a given PKI dir, so a test can check the
/// list without reading the process-global `$NOO_PKI_DIR`.
fn cluster_ca_candidates_in(pki_dir: &Path) -> Vec<PathBuf> {
    let mut v = vec![pki_dir.join("ca.crt")];
    let node = PathBuf::from("/etc/noo/pki/ca.crt");
    if !v.contains(&node) {
        v.push(node);
    }
    v
}

/// The anchor for the enrolled controller: the first candidate this process
/// can READ, or the platform verifier when it can read none.
///
/// Pure over `candidates` so it can be tested without depending on whether
/// the machine running the tests happens to be an enrolled node — it is, on
/// host3, and a test that asserted the fallback would have passed in CI and
/// failed on the one box where this code matters most.
fn enrolled_anchor(
    candidates: impl IntoIterator<Item = PathBuf>,
    base: &str,
) -> Result<Trust, String> {
    for cand in candidates {
        // Unreadable is not an error: on a node `/etc/noo/pki` may be
        // tightened to root:noo-agent, and an ordinary user running `noo
        // cluster status` must still work — that is what the system-store
        // copy is for.
        let Ok(pem) = std::fs::read(&cand) else { continue };
        // Readable but not a certificate IS an error, same as rung 4. That
        // is corruption of this box's own declared anchor, and quietly
        // verifying against something else would hide it.
        Certificate::from_pem(&pem).map_err(|e| {
            format!(
                "the enrolled cluster CA at {} is not a PEM certificate: {e}. Re-run enrollment \
                 or replace the file — this CLI will not silently verify {base} against a \
                 different anchor",
                cand.display()
            )
        })?;
        return Ok(Trust::EnrolledCa(cand));
    }
    Ok(Trust::Enrolled)
}

/// The ONE reader of `$NOO_TLS_CA`: the trimmed path, `None` when unset or
/// blank. The source-scan test `config_readers_have_one_owner` in
/// `src/config_readers.rs` fails on any other file that reads it.
pub fn tls_ca_env() -> Option<PathBuf> {
    #[cfg(test)]
    {
        if let Some(p) = TEST_CA.with(|c| c.borrow().clone()) {
            return Some(p);
        }
    }
    let v = std::env::var("NOO_TLS_CA").unwrap_or_default();
    let v = v.trim();
    if v.is_empty() { None } else { Some(PathBuf::from(v)) }
}

// A unit test's own CA for a mock gateway on this thread: `$NOO_TLS_CA`
// without touching the process environment that parallel tests share.
#[cfg(test)]
thread_local! {
    static TEST_CA: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Trust `ca` (a PEM file) for this test thread's requests, until the guard
/// drops. The in-crate counterpart of the integration suites' `NOO_TLS_CA`.
#[cfg(test)]
pub(crate) fn trust_test_ca(ca: &std::path::Path) -> impl Drop {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_CA.with(|c| *c.borrow_mut() = None);
        }
    }
    TEST_CA.with(|c| *c.borrow_mut() = Some(ca.to_path_buf()));
    Reset
}

/// Resolve the trust anchor for `base_url`, or say why there is none.
///
/// Order — the first rung that answers wins:
///   1. `http://` → an error, loopback included: the gateway serves https
///      only, a cleartext gateway has no integrity at all, and the CLI would
///      post a bearer token into it. (Until 0.6.17 a loopback `http://` was a
///      carve-out for the integration tests' mock gateways; they serve TLS
///      now, 1242 finding 7.)
///   2. the ENROLLED controller URL → the CA ENROLLMENT ITSELF WROTE, and
///      only the platform verifier when that file cannot be read. This
///      outranks `$NOO_TLS_CA` on purpose: a dev clone's `.env` on an HOST3
///      worker still named the RETIRED controller's CA (2026-09-01) and
///      every request died UnknownIssuer while the node-agent, verifying
///      against /etc/noo/pki, was perfectly happy. Enrollment is the
///      declaration — and the thing enrollment declares is that FILE, which
///      is the very file the node-agent was happy with. Taking the whole
///      machine's trust store instead was a wider answer than the question:
///      it made every process on the box trust anything the cluster CA
///      signed to fix a problem only the CLI had, and it put the CLI at the
///      mercy of a file it does not own. One stale copy of that file, at
///      0640 root:root, took the platform store away from every non-root
///      process.
///
///   3. `$NOO_TLS_CA` when set — and when it is set, it must WORK: an
///      unreadable or unparseable path is a hard error naming the file, not
///      a shrug.
///   4. the cluster CA this box already holds (see [`cluster_ca_candidates`]).
///      Unreadable candidates are skipped (on a node `/etc/noo/pki` is
///      0750 root:noo-agent and an ordinary user cannot read it); a readable
///      file that is not a certificate IS an error — that is corruption, and
///      falling through would silently verify against WebPKI instead.
///   5. the platform verifier.
pub fn resolve_trust(base_url: &str) -> Result<Trust, String> {
    let enrolled = crate::envfile::controller_url_from_file(std::path::Path::new(
        crate::envfile::ENROLLED_CONTROLLER_URL,
    ));
    resolve_trust_with(base_url, enrolled, &cluster_ca_candidates())
}

/// [`resolve_trust`] with the enrollment record and the cluster-CA
/// candidates passed in.
///
/// The record lives at one absolute path, `/etc/noo/controller-url`, which
/// a test cannot create — so the ladder's most important rung used to be
/// the one rung nothing exercised. Taking it as an argument makes the whole
/// precedence testable, including on a machine that IS enrolled. The same
/// for the candidates: [`cluster_ca_candidates`] always ends at the literal
/// `/etc/noo/pki/ca.crt`, so a test that asserted the platform verifier
/// failed on every enrolled box (followup 186c), node-a included.
fn resolve_trust_with(base_url: &str, enrolled: Option<String>, candidates: &[PathBuf]) -> Result<Trust, String> {
    let base = base_url.trim_end_matches('/');

    // NOO_TLS_INSECURE existed for one afternoon (PR #99) as an explicit
    // operator opt-out, warned about on stderr. It is refused now, and the
    // refusal is deliberate rather than a silent no-op: an operator who set
    // it believes verification is off, and letting that belief stand while
    // the CLI quietly verifies is its own kind of lie. There is no escape
    // hatch here because an escape hatch is what the finding WAS — the old
    // code took one on the CLI's own initiative. Anything the variable was
    // reached for (a gateway behind a cert this box cannot chain) is a
    // missing anchor, and the fix is to give the CLI the anchor.
    if let Ok(v) = std::env::var("NOO_TLS_INSECURE") {
        if !v.trim().is_empty() && v != "0" {
            return Err(format!(
                "NOO_TLS_INSECURE is set ({v}), and this CLI has no unverified-TLS lane to \
                 switch on. Unset it. If {base} cannot be verified today, give the CLI the \
                 anchor instead: point $NOO_TLS_CA at the cluster's ca.crt, or run \
                 `noo security trust-ca` so the system store carries it"
            ));
        }
    }

    if base.starts_with("http://") {
        return Err(format!(
            "refusing to talk to {base} over plain http:// — TLS is required for every \
             gateway, this machine's included (the gateway serves https only). This CLI \
             sends a bearer credential on almost every request and cleartext gives it \
             away to anyone on the path. Use https://"
        ));
    }
    if !base.starts_with("https://") {
        return Err(format!(
            "gateway URL {base} has no scheme this CLI can use — it must be https://"
        ));
    }

    if enrolled.as_deref() == Some(base) {
        // The anchor enrollment wrote, when this process can read it.
        // Unreadable is NOT an error here: on a node /etc/noo/pki may be
        // tightened to root:noo-agent, and an ordinary user running `noo
        // cluster status` must still work — that is what the system-store
        // copy is for. A readable file that is not a certificate IS an
        // error, same as rung 4: that is corruption of this box's own
        // declared anchor, and quietly verifying against something else
        // would hide it.
        return enrolled_anchor(candidates.to_vec(), base);
    }

    if let Some(p) = tls_ca_env() {
        let pem = std::fs::read(&p).map_err(|e| {
            format!(
                "$NOO_TLS_CA points at {} but it cannot be read: {e}. Fix the path or unset \
                 NOO_TLS_CA — this CLI will not fall back to an unverified connection",
                p.display()
            )
        })?;
        Certificate::from_pem(&pem).map_err(|e| {
            format!(
                "$NOO_TLS_CA ({}) is not a PEM certificate: {e}. Point it at the cluster CA \
                 (`noo security pki status` prints where ca.crt lives) or unset it",
                p.display()
            )
        })?;
        return Ok(Trust::EnvCa(p));
    }

    for cand in candidates {
        let Ok(pem) = std::fs::read(cand) else { continue };
        Certificate::from_pem(&pem).map_err(|e| {
            format!(
                "the cluster CA at {} is not a PEM certificate: {e}. Re-issue it \
                 (`noo security pki init`) or point $NOO_TLS_CA at a good copy",
                cand.display()
            )
        })?;
        return Ok(Trust::ClusterCa(cand.clone()));
    }

    Ok(Trust::Platform)
}

/// [`resolve_trust`] turned into a `TlsConfig`. Infallible only because the
/// caller has already handled the `Err` arm.
fn tls_for(trust: &Trust) -> ureq::tls::TlsConfig {
    tls_for_with(trust, None)
}

/// [`tls_for`] presenting a client certificate (the operator's). Same trust rules; the certificate changes who we ARE, never whom
/// we believe.
fn tls_for_with(trust: &Trust, client: Option<ureq::tls::ClientCert>) -> ureq::tls::TlsConfig {
    let b = TlsConfig::builder().client_cert(client);
    match trust {
        Trust::Enrolled | Trust::Platform => {
            b.root_certs(RootCerts::PlatformVerifier).build()
        }
        Trust::EnvCa(p) | Trust::ClusterCa(p) | Trust::EnrolledCa(p) => {
            // Both paths were read AND parsed by resolve_trust; a failure
            // here means the file changed underneath us between the two
            // reads, which is not something to paper over.
            match std::fs::read(p).ok().and_then(|pem| Certificate::from_pem(&pem).ok()) {
                Some(cert) => b.root_certs(RootCerts::new_with_certs(&[cert])).build(),
                None => b.root_certs(RootCerts::PlatformVerifier).build(),
            }
        }
    }
}

/// A verifying agent for a one-off fetch outside the `Globals` world
/// (health probes, the release mirror). Same resolution as [`agent`], but it
/// returns the error instead of exiting, because these callers have their own
/// reporting. There is deliberately no "and if that fails, don't verify" arm.
pub fn agent_for(base_url: &str, timeout_secs: u64) -> Result<Agent, String> {
    let trust = resolve_trust(base_url)?;
    Ok(build_agent(&trust, timeout_secs, false))
}

/// [`agent_for`] for read-only (GET) callers, as a [`Pooled`]: requests that
/// resolve to the same trust and timeout share one agent, so one connection
/// pool and one TLS session for the life of the process. See [`SharedAgents`].
pub(crate) fn pooled_for(base_url: &str, timeout_secs: u64) -> Result<Pooled<'static>, String> {
    let trust = resolve_trust(base_url)?;
    let shared = shared_agents().get(&trust, timeout_secs, false);
    let base = base_url.to_string();
    let fallback = shared.clone();
    Ok(Pooled { shared, fresh: Box::new(move || agent_for(&base, timeout_secs).unwrap_or_else(|_| fallback.clone())) })
}

/// Resolve the trust anchor or exit (code 3, `tls_untrusted`).
fn trust_or_fail(g: &Globals, base_url: &str) -> Trust {
    match resolve_trust(base_url) {
        Ok(t) => t,
        Err(msg) => fail(
            g.json,
            ExitCode::GatewayUnreachable,
            "tls_untrusted",
            &msg,
            Some(
                "`noo auth status` prints the gateway URL, where it came from, and which \
                 trust anchor the CLI resolved",
            ),
        ),
    }
}

/// The one place an agent is built from a resolved trust. `bound_connect`
/// adds the connect-phase bound [`agent`] has always carried.
fn build_agent(trust: &Trust, timeout: u64, bound_connect: bool) -> Agent {
    let b = Agent::config_builder()
        .tls_config(tls_for(trust))
        .timeout_global(Some(Duration::from_secs(timeout)));
    let b = if bound_connect { b.timeout_connect(Some(Duration::from_secs(timeout.min(15)))) } else { b };
    b.http_status_as_error(false).build().into()
}

/// Build the request agent. `pub(crate)` because `auth::refresh_locked`
/// needs the same TLS treatment for its `POST /api/auth/refresh` round-trip.
///
/// Exits (code 3, `tls_untrusted`) rather than downgrading when no anchor
/// can be resolved — see the module header.
///
/// Always a fresh agent (its own pool): writes use this one, because ureq 3
/// does not replay a request whose pooled connection the server closed in
/// the instant between its liveness probe and the send.
pub(crate) fn agent(g: &Globals, base_url: &str, default_timeout: u64) -> Agent {
    let trust = trust_or_fail(g, base_url);
    build_agent(&trust, g.timeout_secs.unwrap_or(default_timeout), true)
}

/// [`agent`] for read-only (GET) requests, as a [`Pooled`]: the agent is
/// shared by every call with the same trust anchor (path AND content of its
/// CA file), timeout and proxy environment, so repeated requests reuse one
/// pooled TLS connection.
pub(crate) fn pooled<'a>(g: &'a Globals, base_url: &'a str, default_timeout: u64) -> Pooled<'a> {
    let trust = trust_or_fail(g, base_url);
    let timeout = g.timeout_secs.unwrap_or(default_timeout);
    let shared = shared_agents().get(&trust, timeout, true);
    Pooled { shared, fresh: Box::new(move || agent(g, base_url, default_timeout)) }
}

/// A shared agent plus the way to build a fresh one. Every GET sent on a
/// shared agent goes through [`Pooled::send`], so no call site can forget the
/// stale-connection retry.
pub(crate) struct Pooled<'a> {
    shared: Agent,
    fresh: Box<dyn Fn() -> Agent + 'a>,
}

static POOL_RETRIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Pooled<'_> {
    /// Send on the shared agent; when that fails the way a connection the
    /// server closed while it sat in the pool fails, send the same GET once
    /// more on a freshly built agent and return THAT result. ureq 3 does not
    /// replay a request itself. Each call to `attempt` is one wire request,
    /// so the auth refresh in [`send_with_retry`] (which calls this once per
    /// bearer) is not doubled.
    pub(crate) fn send(&self, attempt: impl FnMut(&Agent) -> Sent) -> Sent {
        send_pooled(&self.shared, &*self.fresh, attempt, &POOL_RETRIES)
    }
}

/// The transport errors that mean "the pooled connection was dead", and only
/// those: the peer closed or reset it (`ConnectionReset`, `ConnectionAborted`,
/// `BrokenPipe`) or ended the stream before a response (`UnexpectedEof`, which
/// ureq raises for "peer disconnected"). Not retried: every `Timeout` (the
/// server may be slow, and a second wait doubles the budget), TLS and
/// certificate errors (`Io(InvalidData)` wrapping rustls, `Rustls`, `Tls`,
/// `Pem`), `HostNotFound` and `ConnectionFailed` (a fresh connect fails the
/// same way), `Protocol`, and any HTTP status (an answer is not a stale
/// connection; `http_status_as_error` is off, so a status is `Ok`).
pub(crate) fn is_stale_pool_error(e: &ureq::Error) -> bool {
    use std::io::ErrorKind as K;
    match e {
        ureq::Error::Io(io) => {
            matches!(io.kind(), K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof)
        }
        _ => false,
    }
}

fn send_pooled(
    shared: &Agent,
    fresh: &dyn Fn() -> Agent,
    mut attempt: impl FnMut(&Agent) -> Sent,
    retries: &std::sync::atomic::AtomicUsize,
) -> Sent {
    match attempt(shared) {
        Err(e) if is_stale_pool_error(&e) => {
            retries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            attempt(&fresh())
        }
        other => other,
    }
}

/// Everything that changes how a built agent behaves. The CA file's BYTES are
/// part of the key (not only its path), so a command that replaces the CA
/// mid-process (enroll, `security pki` rotation) gets a new agent with the
/// new anchor on its next request: [`resolve_trust`] runs on every call and
/// the file is re-read here (cheap; the handshake is what costs).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AgentKey {
    trust: String,
    ca_pem: Option<Vec<u8>>,
    global_secs: u64,
    connect_bound: bool,
    proxy_env: Vec<Option<String>>,
}

const PROXY_VARS: [&str; 8] =
    ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"];

fn agent_key(trust: &Trust, global_secs: u64, connect_bound: bool) -> AgentKey {
    let ca_pem = match trust {
        Trust::EnvCa(p) | Trust::ClusterCa(p) | Trust::EnrolledCa(p) => std::fs::read(p).ok(),
        Trust::Enrolled | Trust::Platform => None,
    };
    AgentKey {
        trust: format!("{trust:?}"),
        ca_pem,
        global_secs,
        connect_bound,
        proxy_env: PROXY_VARS.iter().map(|k| std::env::var(k).ok()).collect(),
    }
}

/// Process-wide agents by [`AgentKey`]. The lock covers only the map lookup
/// and, on a miss, building the agent (no network I/O); it is never held
/// across a request, so threads (`par_map`) share agents without queueing.
#[derive(Default)]
struct SharedAgents {
    map: std::sync::Mutex<std::collections::HashMap<AgentKey, Agent>>,
    builds: std::sync::atomic::AtomicUsize,
}

impl SharedAgents {
    fn get_or_build(&self, key: AgentKey, build: impl FnOnce() -> Agent) -> Agent {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        m.entry(key)
            .or_insert_with(|| {
                self.builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                build()
            })
            .clone()
    }

    fn get(&self, trust: &Trust, timeout: u64, bound_connect: bool) -> Agent {
        self.get_or_build(agent_key(trust, timeout, bound_connect), || build_agent(trust, timeout, bound_connect))
    }
}

fn shared_agents() -> &'static SharedAgents {
    static SHARED: std::sync::OnceLock<SharedAgents> = std::sync::OnceLock::new();
    SHARED.get_or_init(SharedAgents::default)
}

/// Which phase a failed round trip died in. A connect, DNS
/// or TLS failure means nothing answered ("cannot reach"); a timeout after
/// the connection was made means the gateway is up and the answer was slow.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum SendFailure {
    Unreachable,
    SlowAnswer,
}

/// Classify by ureq's typed error, never by message text. `Resolve` and
/// `Connect` timeouts are the only timeouts that precede a connection;
/// `Global`/`PerCall` fire after it because [`agent`] also bounds the
/// connect phase on its own (`timeout_connect`), so they cannot be a hung
/// connect.
pub(crate) fn classify_send_error(e: &ureq::Error) -> SendFailure {
    match e {
        ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => {
            SendFailure::Unreachable
        }
        ureq::Error::Timeout(_) => SendFailure::SlowAnswer,
        _ => SendFailure::Unreachable,
    }
}

/// The request budget in force: `--timeout` if given, else the call's default.
pub(crate) fn effective_timeout(g: &Globals, default_timeout: u64) -> u64 {
    g.timeout_secs.unwrap_or(default_timeout)
}

fn slow_answer_message(secs: u64) -> String {
    format!(
        "the gateway is up but this answer took longer than {secs}s (the box may be slow, or the work behind it) — retry with --timeout {}",
        secs.saturating_mul(2)
    )
}

/// One-line description of a failed round trip, for callers that return
/// `Result<_, String>`.
pub(crate) fn describe_send_error(base: &str, e: &ureq::Error, secs: u64) -> String {
    match classify_send_error(e) {
        SendFailure::SlowAnswer => slow_answer_message(secs),
        SendFailure::Unreachable => format!("cannot reach gateway at {base}: {e}"),
    }
}

/// Exit for a failed round trip: unreachable stays code 3; a slow answer
/// exits 5 (`gateway_slow`) so scripts do not chase a phantom outage.
pub(crate) fn fail_send(g: &Globals, base: &str, e: &ureq::Error, default_timeout: u64) -> ! {
    match classify_send_error(e) {
        SendFailure::SlowAnswer => fail(
            g.json,
            ExitCode::RemoteError,
            "gateway_slow",
            &slow_answer_message(effective_timeout(g, default_timeout)),
            None,
        ),
        SendFailure::Unreachable => fail(
            g.json,
            ExitCode::GatewayUnreachable,
            "gateway_unreachable",
            &format!("cannot reach gateway at {base}: {e}"),
            Some(unreachable_hint()),
        ),
    }
}

/// The `code` of the gateway's one 401 (gateway `auth::unauthenticated`):
/// no credential class accepted the request. It never says which class was
/// tried or whether the account exists, so neither can the CLI.
pub(crate) const UNAUTHENTICATED_CODE: &str = "unauthenticated";

/// The next step printed with that 401.
pub(crate) const SIGN_IN_STEP: &str = "noo auth login";

/// The gateway's sentence when `status`/`text` is its one 401, else `None`.
pub(crate) fn unauthenticated_sentence(status: u16, text: &str) -> Option<String> {
    if status != 401 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    if v["code"].as_str() != Some(UNAUTHENTICATED_CODE) {
        return None;
    }
    v["error"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

/// The line a caller that returns `Err(String)` prints for the one 401: the
/// gateway's sentence and the next step, never a raw `HTTP 401:` prefix.
pub(crate) fn unauthenticated_line(status: u16, text: &str) -> Option<String> {
    unauthenticated_sentence(status, text).map(|s| format!("{s} (next: {SIGN_IN_STEP})"))
}

/// Uniform 401/403 exit (code 4), naming the credential the CLI actually
/// sent and what to do about it. The CLI resolves --token → $NOO_TOKEN →
/// the stored credential → nothing, and a rejection that doesn't say WHICH
/// one was used is unactionable.
///
/// When an automatic refresh was attempted and failed, its reason is appended:
/// "revoked", "expired 3 days ago" and "your account was disabled" are three
/// different problems with three different fixes, and a bare 401 is none of
/// them.
///
/// When the body is the gateway's one 401 (`code: "unauthenticated"`), its
/// sentence leads the line instead of a status number.
fn auth_failed(g: &Globals, status: u16, path: &str, body: Option<&str>) -> ! {
    let src = crate::auth::source(g);
    let mut msg = match body.and_then(|b| unauthenticated_sentence(status, b)) {
        // A dash, not parentheses: `describe()` carries its own.
        Some(sentence) => format!("{sentence} — {path}; sent {}", src.describe()),
        None => format!("gateway rejected credentials ({status}) for {path} — sent {}", src.describe()),
    };
    if let Some(why) = crate::auth::refresh_failure() {
        msg.push_str(&format!("; the automatic refresh also failed: {why}"));
    }
    fail(g.json, ExitCode::AuthFailed, "auth_failed", &msg, Some(src.fix_hint()))
}

/// What a single gateway round trip returns before status handling.
type Sent = Result<ureq::http::Response<ureq::Body>, ureq::Error>;

/// Send a request, and if the gateway answers **401** while a refreshable
/// stored credential is in play, refresh once and send it again — exactly
/// once.
///
/// `send` is the whole request (it is called with the bearer to attach,
/// because `ureq` requests are single-use and cannot be cloned).
///
/// Two rules this encodes, both deliberate:
///
/// - **401 only.** A 403 means the gateway authenticated the caller and then
///   refused the action — a scope answer. Refreshing re-mints the *same*
///   identity with the *same* scopes, so retrying would just burn a
///   single-use refresh token and produce the same 403.
/// - **One retry, never a loop.** [`crate::auth::refresh_after_unauthorized`]
///   is a one-shot per process, so even a gateway that 401s everything can
///   only ever cost one extra round trip.
fn send_with_retry<F>(g: &Globals, with_auth: bool, mut send: F) -> Sent
where
    F: FnMut(Option<&str>) -> Sent,
{
    let bearer = if with_auth { crate::auth::bearer(g) } else { None };
    let first = send(bearer.as_deref());
    if !with_auth || !matches!(&first, Ok(r) if r.status().as_u16() == 401) {
        return first;
    }
    match crate::auth::refresh_after_unauthorized(g) {
        Some(fresh) => {
            if g.verbose {
                eprintln!("401 → refreshed the stored credential, retrying once");
            }
            send(Some(&fresh))
        }
        None => first,
    }
}

/// GET `path` from the gateway; returns the parsed JSON body.
/// Hint for an unreachable gateway. "check docker ps" is wrong advice on a
/// box with no install (fresh/offboarded — finding #97) or an INCOMPLETE
/// one (offboard residue, secrets gone — finding #99's sibling): nothing
/// there could ever start. Detect both shapes and name the real fix.
/// (NB #97's original commit lost this file to concurrent-session
/// interference in the shared tree — the ledger row shipped, the code
/// never did. Re-landed here with the residue refinement.)
fn unreachable_hint() -> &'static str {
    let repo_env = crate::envfile::repo_root().join(".env");
    let standalone = crate::onboard::standalone::default_home();
    if !repo_env.exists() && !standalone.exists() {
        return "no Noomesh install on this machine (fresh box, or offboarded) — set one up: noo onboard";
    }
    let home = if standalone.join(".noo-standalone").is_file() {
        standalone
    } else {
        crate::envfile::repo_root()
    };
    let env_text = std::fs::read_to_string(home.join(".env")).unwrap_or_default();
    let sops_ok = env_text.lines()
        .any(|l| l.trim().strip_prefix("NOO_SECRETS_BACKEND=").is_some_and(|v| v.trim() == "sops"))
        && home.join("secrets/env.sops").is_file();
    let plain_ok = env_text.lines()
        .any(|l| l.trim().strip_prefix("POSTGRES_PASSWORD=").is_some_and(|v| !v.trim().is_empty()));
    if !env_text.is_empty() && !sops_ok && !plain_ok {
        return "this install is INCOMPLETE (offboard residue — no core secrets): \
                noo onboard for a fresh setup, noo migrate import <archive> to restore, \
                noo offboard --check to audit";
    }
    "is the gateway running? check `docker ps` / NOO_GATEWAY_URL"
}

pub fn get_json(g: &Globals, path: &str, with_auth: bool, default_timeout: u64) -> serde_json::Value {
    request(g, "GET", path, None, with_auth, default_timeout)
}

/// POST for posture writes ([`post_posture_try`]), exiting on failure with
/// the operator-specific hint instead of "log in again".
pub fn post_json_operator(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    default_timeout: u64,
) -> serde_json::Value {
    match post_posture_try(g, path, body, default_timeout) {
        Ok(v) => v,
        Err(e) => {
            let (code, kind) = match e.status {
                None if e.unreachable => (ExitCode::GatewayUnreachable, "gateway_unreachable"),
                None | Some(401) | Some(403) => (ExitCode::AuthFailed, "auth_failed"),
                Some(_) => (ExitCode::RemoteError, "remote_error"),
            };
            fail(g.json, code, kind, &e.msg, e.hint.as_deref())
        }
    }
}

/// Tolerant GET: returns `None` on any transport/status/parse failure
/// instead of exiting — for composite commands whose secondary fetches are
/// best-effort (parity with the Python CLI's try/except-pass around them).
pub fn get_json_opt(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Option<serde_json::Value> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("GET {url} (best-effort)");
    }
    let agent = pooled(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        agent.send(|a| {
            let mut req = a.get(&url);
            if let Some(b) = b {
                req = req.header("Authorization", b);
            }
            req.call()
        })
    })
    .ok()?;
    if !(200..=299).contains(&resp.status().as_u16()) {
        return None;
    }
    let text = resp.body_mut().read_to_string().ok()?;
    serde_json::from_str(&text).ok()
}

/// Tolerant GET that keeps the status: `Some((status, body))` for ANY HTTP
/// answer, `None` only when nothing answered. For a verify row that reads a
/// text body (`/metrics`) or that wants to see a refusal (a probe expecting
/// 401/403 must not exit 4 on it, which `request_status` does).
pub fn get_raw_opt(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Option<(u16, String)> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("GET {url} (best-effort, {})", if with_auth { "credential" } else { "anonymous" });
    }
    let agent = pooled(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        agent.send(|a| {
            let mut req = a.get(&url);
            if let Some(b) = b {
                req = req.header("Authorization", b);
            }
            req.call()
        })
    })
    .ok()?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    Some((status, text))
}

/// How long a caller that needs the gateway right after `noo stack start`
/// waits for it to answer at all, and how often it asks.
pub(crate) const GATEWAY_ANSWER_BUDGET_SECS: u64 = 60;
pub(crate) const GATEWAY_ANSWER_POLL_SECS: u64 = 2;

/// Ask `probe` until it says yes, sleeping `interval` between asks, giving up
/// once `now()` (time since the wait began) reaches `budget`. The probe, the
/// clock and the sleep are injected so a test never sleeps for real.
pub(crate) fn poll_until(
    budget: Duration,
    interval: Duration,
    mut probe: impl FnMut() -> bool,
    mut now: impl FnMut() -> Duration,
    mut sleep: impl FnMut(Duration),
) -> bool {
    loop {
        if probe() {
            return true;
        }
        if now() >= budget {
            return false;
        }
        sleep(interval);
    }
}

/// Wait, bounded, for the gateway to ANSWER `/health`. Any HTTP response
/// counts (a 503 means it is up and says so; the caller's own check reads the
/// detail); a refused connection or a failed send means "not up yet", the
/// state right after `noo stack start`. `Err(secs waited)` on timeout.
pub(crate) fn wait_for_gateway_answer(g: &Globals) -> Result<(), u64> {
    let start = std::time::Instant::now();
    let mut told = false;
    let up = poll_until(
        Duration::from_secs(GATEWAY_ANSWER_BUDGET_SECS),
        Duration::from_secs(GATEWAY_ANSWER_POLL_SECS),
        || {
            let answered = get_raw_opt(g, "/health", false, 3).is_some();
            if !answered && !told && !g.json {
                told = true;
                println!("{}", crate::ui::note(&format!(
                    "the gateway is not answering yet — waiting up to {GATEWAY_ANSWER_BUDGET_SECS}s"
                )));
            }
            answered
        },
        || start.elapsed(),
        std::thread::sleep,
    );
    if up { Ok(()) } else { Err(start.elapsed().as_secs()) }
}

/// Poll-tolerant GET (`jobs run` / `jobs status --wait`): transport failures
/// exit 3 like `get_json` (parity with Python `_poll_job`, which `http_fail`s
/// on connection errors); non-2xx statuses return `None` so the poll loop
/// retries (Python swallows `HTTPStatusError`); a 2xx non-JSON body exits 1
/// `bad_response`.
pub fn get_json_poll(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Option<serde_json::Value> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("GET {url} (poll)");
    }
    let agent = pooled(g, &base, default_timeout);
    let sent = send_with_retry(g, with_auth, |b| {
        agent.send(|a| {
            let mut req = a.get(&url);
            if let Some(b) = b {
                req = req.header("Authorization", b);
            }
            req.call()
        })
    });
    let mut resp = match sent {
        Ok(r) => r,
        Err(e) => fail_send(g, &base, &e, default_timeout),
    };
    if !(200..=299).contains(&resp.status().as_u16()) {
        return None;
    }
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    match serde_json::from_str(&text) {
        Ok(v) => Some(v),
        Err(_) => fail(
            g.json,
            ExitCode::Generic,
            "bad_response",
            &format!("gateway returned non-JSON body from {path}"),
            None,
        ),
    }
}

/// Tolerant GET returning `Err(detail)` on transport/status/parse failures
/// instead of exiting (parity with `post_json_try`) — for per-item loops that
/// must warn-and-continue AND surface the failure reason, unlike
/// `get_json_opt` which drops it. Used by `cluster seed --export`, where a
/// node whose desired-config fetch fails is skipped with a warning that
/// carries the error (Python parity).
pub fn get_json_try(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, String> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("GET {url} (tolerant)");
    }
    let agent = pooled(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        agent.send(|a| {
            let mut req = a.get(&url);
            if let Some(b) = b {
                req = req.header("Authorization", b);
            }
            req.call()
        })
    })
    .map_err(|e| describe_send_error(&base, &e, effective_timeout(g, default_timeout)))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if (200..=299).contains(&status) {
        return serde_json::from_str(&text)
            .map_err(|_| format!("gateway returned non-JSON body from {path}"));
    }
    let detail = unauthenticated_line(status, &text)
        .or_else(|| {
            serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v["detail"].as_str().map(str::to_string))
        })
        .unwrap_or_else(|| format!("HTTP {status}: {text}"));
    Err(detail)
}

/// Why a probing GET failed: nothing answered, or something did and the
/// answer was no use. The split `noo upgrade`'s pre-roll key check needs: a
/// stack that is DOWN cannot be asked (fall back to the store check), while
/// a gateway that answers 401/5xx/garbage has told us something (refuse).
///
/// "Answered" means an HTTP status line came back. A crash-looping gateway
/// accepts and then resets, or holds the socket and never writes; neither
/// is an answer, and calling it one made `noo upgrade` (the command that
/// fixes the crash loop) refuse to run.
#[derive(Debug, PartialEq, Eq)]
pub enum ProbeFail {
    /// No HTTP response at all: refused, DNS failure, no route, reset or
    /// closed before the status line (TLS handshake included), or a timeout
    /// before the response headers. Classified from `ureq::Error`, never
    /// from text.
    Down(String),
    /// Something answered: any HTTP status (non-2xx), an unparseable body,
    /// a listener whose TLS certificate this CLI rejects, a peer that spoke
    /// something other than HTTP.
    Unreadable(String),
}

/// True when `e`, returned by a request's `call()` (which returns once the
/// response headers are in), proves that no HTTP response came back.
///
/// Kept strict (NOT nothing-answered): a TLS certificate/protocol failure
/// (`Io(InvalidData)` wrapping a rustls error, `Rustls`, `Tls`) and a
/// non-HTTP reply (`Protocol`). A listener completed enough of a handshake
/// to present something this CLI refused; reading that as "the gateway is
/// down" would wave an upgrade past an impostor or a mis-anchored box.
pub(crate) fn nothing_answered(e: &ureq::Error) -> bool {
    use std::io::ErrorKind as K;
    match e {
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => true,
        // Every phase `call()` can time out in precedes the status line;
        // `RecvBody` is the one that follows it.
        ureq::Error::Timeout(t) => !matches!(t, ureq::Timeout::RecvBody),
        ureq::Error::Io(io) => matches!(
            io.kind(),
            K::ConnectionRefused
                | K::ConnectionReset
                | K::ConnectionAborted
                | K::BrokenPipe
                | K::UnexpectedEof
                | K::TimedOut
                | K::NetworkUnreachable
                | K::HostUnreachable
                | K::AddrNotAvailable
                | K::NotFound
        ),
        _ => false,
    }
}

/// GET `path` and return the parsed 2xx JSON body, or say WHICH kind of
/// failure it was ([`ProbeFail`]). Same auth/trust/timeouts as
/// [`get_json_try`].
pub fn get_json_probe(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, ProbeFail> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    let agent = pooled(g, &base, default_timeout);
    // A second send only happens after the first one got an HTTP 401, so
    // a transport failure on the retry still follows an answer.
    let mut sends = 0u32;
    let mut resp = send_with_retry(g, with_auth, |b| {
        sends += 1;
        agent.send(|a| {
            let mut req = a.get(&url);
            if let Some(b) = b {
                req = req.header("Authorization", b);
            }
            req.call()
        })
    })
    .map_err(|e| {
        let line = describe_send_error(&base, &e, effective_timeout(g, default_timeout));
        if sends == 1 && nothing_answered(&e) { ProbeFail::Down(line) } else { ProbeFail::Unreadable(line) }
    })?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if (200..=299).contains(&status) {
        return serde_json::from_str(&text)
            .map_err(|_| ProbeFail::Unreadable(format!("gateway returned non-JSON body from {path}")));
    }
    Err(ProbeFail::Unreadable(format!("gateway answered HTTP {status} for {path}")))
}

/// POST `body` as JSON to `path`; returns the parsed JSON response.
pub fn post_json(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> serde_json::Value {
    request(g, "POST", path, Some(body), with_auth, default_timeout)
}

/// Tolerant POST for posture WRITES (`/api/security/posture*`) from the
/// operator's own commands (`noo upgrade`'s retired-gate migration, the
/// onboard wizard): [`post_posture_try`], and `Err(detail)` instead of
/// `fail()`/`exit`.
///
/// `post_json_try` is the wrong tool for these routes: it sends the stored
/// per-user JWT, which the posture handlers reject BY DESIGN (an app admin
/// must not be able to weaken posture).
pub fn post_json_operator_try(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    default_timeout: u64,
) -> Result<serde_json::Value, String> {
    post_posture_try(g, path, body, default_timeout).map_err(PostureError::into_line)
}

/// Tolerant POST for multi-step orchestration (`cluster bootstrap-token create`): returns
/// `Err(detail)` on transport/status/parse failures instead of exiting, so
/// callers can warn-and-continue per step exactly like the Python CLI's
/// per-replica try/except. The error string carries the gateway's `detail`
/// field when present (parity with Python's HTTPStatusError handling).
pub fn post_json_try(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, String> {
    post_json_status_try(g, path, body, with_auth, default_timeout).map_err(|f| f.line)
}

/// A tolerant request that did not return a 2xx JSON body.
///
/// `status` is the gateway's HTTP status when it answered with a non-2xx;
/// `None` when nothing answered (transport, TLS, timeout) or a 2xx body was
/// not JSON. `line` is the sentence [`post_json_try`] returns; `body` the
/// raw response text (empty without an answer).
///
/// Decide on `status`, never on a substring of `line` or `body`: a body
/// carries random ids, and the 0.6.28-rc.2 install matrix read the 404 ref
/// "ref-2b0d6401ee" as a 401.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryFail {
    pub status: Option<u16>,
    pub line: String,
    pub body: String,
}

impl TryFail {
    /// A failure with no HTTP status (no answer, or a local refusal).
    pub fn local(line: impl Into<String>) -> Self {
        TryFail { status: None, line: line.into(), body: String::new() }
    }

    /// The failure from a non-2xx answer: the `detail` sentence when the
    /// body carries one, else `HTTP <status>: <body>` (the line
    /// `post_json_try` has always returned).
    pub fn from_status(status: u16, text: &str) -> Self {
        let line = unauthenticated_line(status, text)
            .or_else(|| {
                serde_json::from_str::<serde_json::Value>(text)
                    .ok()
                    .and_then(|v| v["detail"].as_str().map(str::to_string))
            })
            .unwrap_or_else(|| format!("HTTP {status}: {text}"));
        TryFail { status: Some(status), line, body: text.to_string() }
    }
}

/// [`post_json_try`] with the status typed: `Err(TryFail)` carries the HTTP
/// status as a number, for callers whose retry or refusal turns on it.
pub fn post_json_status_try(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, TryFail> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("POST {url} (tolerant)");
    }
    let agent = agent(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        let mut req = agent.post(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.send_json(body)
    })
    .map_err(|e| TryFail::local(describe_send_error(&base, &e, effective_timeout(g, default_timeout))))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if (200..=299).contains(&status) {
        return serde_json::from_str(&text)
            .map_err(|_| TryFail::local(format!("gateway returned non-JSON body from {path}")));
    }
    Err(TryFail::from_status(status, &text))
}

/// Tolerant PUT (parity with `post_json_try`): returns `Err(detail)` on
/// transport/status/parse failures instead of exiting. Used by `onboard`'s
/// best-effort LLM placement, where a failure is a warning, not a crash.
pub fn put_json_try(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, String> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("PUT {url} (tolerant)");
    }
    let agent = agent(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        let mut req = agent.put(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.send_json(body)
    })
    .map_err(|e| describe_send_error(&base, &e, effective_timeout(g, default_timeout)))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if (200..=299).contains(&status) {
        return serde_json::from_str(&text)
            .map_err(|_| format!("gateway returned non-JSON body from {path}"));
    }
    let detail = unauthenticated_line(status, &text)
        .or_else(|| {
            serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v["detail"].as_str().map(str::to_string))
        })
        .unwrap_or_else(|| format!("HTTP {status}: {text}"));
    Err(detail)
}

/// POST `body` as JSON and return the raw response for STREAMING bodies
/// (SSE / NDJSON, e.g. `models pull` progress). Transport failures exit 3
/// like `request`; status handling is the caller's job (the error body may
/// itself be part of the stream contract).
pub fn post_json_stream(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> ureq::http::Response<ureq::Body> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("POST {url} (streaming)");
    }
    let agent = agent(g, &base, default_timeout);
    let sent = send_with_retry(g, with_auth, |b| {
        let mut req = agent.post(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.send_json(body)
    });
    match sent {
        Ok(resp) => resp,
        Err(e) => fail_send(g, &base, &e, default_timeout),
    }
}

/// Tolerant streaming POST (parity with `post_json_try`): returns the raw
/// response for SSE/NDJSON bodies, or `Err(msg)` on transport failure instead
/// of exiting — for callers that must survive a failed request mid-session
/// (the `chat` REPL prints the error and keeps the loop alive, Python
/// parity). Status handling is the caller's job.
pub fn post_json_stream_try(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("POST {url} (streaming, tolerant)");
    }
    let agent = agent(g, &base, default_timeout);
    send_with_retry(g, with_auth, |b| {
        let mut req = agent.post(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.send_json(body)
    })
    .map_err(|e| describe_send_error(&base, &e, effective_timeout(g, default_timeout)))
}

/// Tolerant DELETE (parity with `post_json_try`): returns `Err(detail)` on
/// transport/status/parse failures instead of exiting. Used by
/// `cluster clean-node`'s best-effort gateway unregister, where a failure is
/// silently ignored (Python wraps it in try/except-pass).
pub fn delete_json_try(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, String> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("DELETE {url} (tolerant)");
    }
    let agent = agent(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        let mut req = agent.delete(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.call()
    })
    .map_err(|e| describe_send_error(&base, &e, effective_timeout(g, default_timeout)))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if (200..=299).contains(&status) {
        return serde_json::from_str(&text)
            .or_else(|_| Ok(serde_json::json!({"status": "ok"})));
    }
    Err(unauthenticated_line(status, &text).unwrap_or_else(|| format!("HTTP {status}: {text}")))
}

/// DELETE returning the HTTP status itself: `Ok((status, body))` for any
/// answer the gateway gave (2xx or not; a non-JSON body comes back as
/// `{"error": <text>}`), `Err` only when no answer arrived. For a caller
/// whose next step depends on WHICH status came back, never on its wording.
pub fn delete_status(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> Result<(u16, serde_json::Value), String> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("DELETE {url} (status)");
    }
    let agent = agent(g, &base, default_timeout);
    let mut resp = send_with_retry(g, with_auth, |b| {
        let mut req = agent.delete(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.call()
    })
    .map_err(|e| describe_send_error(&base, &e, effective_timeout(g, default_timeout)))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "error": text }));
    Ok((status, body))
}

/// DELETE `path` (no body); returns the parsed JSON response.
pub fn delete_json(
    g: &Globals,
    path: &str,
    with_auth: bool,
    default_timeout: u64,
) -> serde_json::Value {
    request(g, "DELETE", path, None, with_auth, default_timeout)
}

/// PUT `body` as JSON to `path`; returns the parsed JSON response.
pub fn put_json(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> serde_json::Value {
    request(g, "PUT", path, Some(body), with_auth, default_timeout)
}

/// POST a raw pre-encoded body (e.g. multipart/form-data for
/// `voice transcribe`) with an explicit Content-Type; returns the parsed
/// JSON response with the standard error → exit-code mapping.
pub fn post_bytes(
    g: &Globals,
    path: &str,
    content_type: &str,
    body: &[u8],
    with_auth: bool,
    default_timeout: u64,
) -> serde_json::Value {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("POST {url} ({content_type}, {} bytes)", body.len());
    }
    let agent = agent(g, &base, default_timeout);
    let sent = send_with_retry(g, with_auth, |b| {
        let mut req = agent.post(&url).header("Content-Type", content_type);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.send(body)
    });
    let mut resp = match sent {
        Ok(r) => r,
        Err(e) => fail_send(g, &base, &e, default_timeout),
    };
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    match status {
        200..=299 => serde_json::from_str(&text).unwrap_or_else(|_| {
            fail(
                g.json,
                ExitCode::Generic,
                "bad_response",
                &format!("gateway returned non-JSON body from {path}"),
                None,
            )
        }),
        401 | 403 => auth_failed(g, status, path, Some(&text)),
        _ => fail(
            g.json,
            ExitCode::RemoteError,
            "remote_error",
            &remote_error_message(status, path, &text),
            None,
        ),
    }
}

/// A binary (non-JSON) gateway response — audio bytes from
/// POST /api/voice/synthesize plus the headers the CLI renders.
pub struct BinaryResponse {
    pub bytes: Vec<u8>,
    pub content_type: String,
    /// The gateway's `X-TTS-Backend` header ("piper"/"edge"/"unknown").
    pub tts_backend: String,
}

/// POST `body` as JSON and return the RAW response bytes (audio download).
/// Same error → exit-code mapping as `request`; a non-2xx body is read as
/// text for the error message (the gateway sends JSON errors there).
pub fn post_json_binary(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    with_auth: bool,
    default_timeout: u64,
) -> BinaryResponse {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("POST {url} (binary response)");
    }
    let agent = agent(g, &base, default_timeout);
    let sent = send_with_retry(g, with_auth, |b| {
        let mut req = agent.post(&url);
        if let Some(b) = b {
            req = req.header("Authorization", b);
        }
        req.send_json(body)
    });
    let mut resp = match sent {
        Ok(r) => r,
        Err(e) => fail_send(g, &base, &e, default_timeout),
    };
    let status = resp.status().as_u16();
    match status {
        200..=299 => {
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("audio/wav")
                .to_string();
            let tts_backend = resp
                .headers()
                .get("x-tts-backend")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown")
                .to_string();
            let mut bytes = Vec::new();
            use std::io::Read;
            if let Err(e) = resp.body_mut().as_reader().read_to_end(&mut bytes) {
                fail(
                    g.json,
                    ExitCode::Generic,
                    "bad_response",
                    &format!("failed to read response body from {path}: {e}"),
                    None,
                );
            }
            BinaryResponse { bytes, content_type, tts_backend }
        }
        401 | 403 => {
            let text = resp.body_mut().read_to_string().unwrap_or_default();
            auth_failed(g, status, path, Some(&text))
        }
        _ => {
            let text = resp.body_mut().read_to_string().unwrap_or_default();
            fail(
                g.json,
                ExitCode::RemoteError,
                "remote_error",
                &remote_error_message(status, path, &text),
                None,
            )
        }
    }
}

/// Shared request path. Auth/transport failures exit the process with the
/// typed code — handlers only ever see a successful JSON body. Thin wrapper
/// over `request_status` that maps every remaining non-2xx to exit 5.
/// The sentence for a non-2xx answer. A gateway refusal that carries a
/// `detail` (the 503 `redis_reconnecting` shape: `{"error": <code>,
/// "detail": <sentence>, "retry_after_secs": N}`) is shown as that sentence
/// plus the retry hint, never as the raw JSON glued onto the status.
pub(crate) fn remote_error_message(status: u16, path: &str, text: &str) -> String {
    let parsed = serde_json::from_str::<serde_json::Value>(text).ok();
    if let Some(detail) = parsed.as_ref().and_then(|v| v["detail"].as_str()) {
        let retry = parsed
            .as_ref()
            .and_then(|v| v["retry_after_secs"].as_u64())
            .map(|n| format!(" — retry in {n}s"))
            .unwrap_or_default();
        return format!("gateway returned {status} for {path}: {detail}{retry}");
    }
    format!("gateway returned {status} for {path}: {text}")
}

fn request(
    g: &Globals,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    with_auth: bool,
    default_timeout: u64,
) -> serde_json::Value {
    match request_status(g, method, path, body, with_auth, default_timeout) {
        Ok(v) => v,
        Err((status, text)) => fail(
            g.json,
            ExitCode::RemoteError,
            "remote_error",
            &remote_error_message(status, path, &text),
            None,
        ),
    }
}

/// ── WP-L ── Status-aware request: transport failures exit 3 and 401/403
/// exit 4 exactly like `request`, a 2xx JSON body returns `Ok` (2xx +
/// non-JSON still exits 1 `bad_response`) — but any OTHER status returns
/// `Err((status, body_text))` instead of exiting 5, so callers that must
/// distinguish specific statuses (e.g. a 404 meaning "this optional route
/// group is not mounted on this gateway") can render them.
pub fn request_status(
    g: &Globals,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, (u16, String)> {
    request_answer(g, method, path, body, with_auth, default_timeout).map_err(|(status, text)| match status {
        403 => auth_failed(g, status, path, Some(&text)),
        _ => (status, text),
    })
}

/// [`request_status`] for a route whose 403 is about what was sent, not about
/// the sign-in (a wrong current password): the 403 comes back as
/// `Err((403, body_text))` too, and the caller shows the gateway's sentence
/// ([`detail_of`]) under exit 4. A 401 still exits here.
pub(crate) fn request_answer(
    g: &Globals,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    with_auth: bool,
    default_timeout: u64,
) -> Result<serde_json::Value, (u16, String)> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("{method} {url}");
    }
    // A body-less GET shares the process's pool; every other request keeps
    // an agent of its own.
    let pool = (method == "GET" && body.is_none()).then(|| pooled(g, &base, default_timeout));
    let plain = if pool.is_none() { Some(agent(g, &base, default_timeout)) } else { None };

    let result = send_with_retry(g, with_auth, |bearer| match body {
        None => {
            let build = |a: &Agent| {
                let mut req = if method == "DELETE" { a.delete(&url) } else { a.get(&url) };
                if let Some(b) = bearer {
                    req = req.header("Authorization", b);
                }
                req.call()
            };
            match (&pool, &plain) {
                (Some(p), _) => p.send(build),
                (None, Some(a)) => build(a),
                (None, None) => unreachable!("one of the two agents is always built"),
            }
        }
        Some(json_body) => {
            let agent = plain.as_ref().expect("a request with a body takes the plain agent");
            let mut req = if method == "PUT" { agent.put(&url) } else { agent.post(&url) };
            if let Some(b) = bearer {
                req = req.header("Authorization", b);
            }
            req.send_json(json_body)
        }
    });

    let mut resp = match result {
        Ok(r) => r,
        Err(e) => fail_send(g, &base, &e, default_timeout),
    };

    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();

    match status {
        200..=299 => Ok(serde_json::from_str(&text).unwrap_or_else(|_| {
            fail(
                g.json,
                ExitCode::Generic,
                "bad_response",
                &format!("gateway returned non-JSON body from {path}"),
                None,
            )
        })),
        401 => auth_failed(g, status, path, Some(&text)),
        _ => Err((status, text)),
    }
}


/// Tolerant, status-aware request for callers that must survive an
/// unreachable controller (the add-on command cache): never exits.
/// `Ok((status, body_text))` for ANY HTTP status; `Err(why)` only when no
/// response arrived (no TLS anchor, refused, timed out). No 401 handling
/// beyond the one refresh retry every request gets: the caller decides what a
/// refusal means.
pub fn request_try(
    g: &Globals,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    with_auth: bool,
    default_timeout: u64,
) -> Result<(u16, String), String> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("{method} {url} (tolerant)");
    }
    let secs = effective_timeout(g, default_timeout);
    let pool = if body.is_none() { Some(pooled_for(&base, secs)?) } else { None };
    let plain = if pool.is_none() { Some(agent_for(&base, secs)?) } else { None };
    let mut resp = send_with_retry(g, with_auth, |bearer| match (body, &pool) {
        (None, Some(p)) => p.send(|a| {
            let mut req = a.get(&url);
            if let Some(b) = bearer {
                req = req.header("Authorization", b);
            }
            req.call()
        }),
        (None, None) => unreachable!("a body-less request takes the pool"),
        (Some(json_body), _) => {
            let agent = plain.as_ref().expect("a request with a body takes the plain agent");
            let mut req = agent.post(&url);
            if let Some(b) = bearer {
                req = req.header("Authorization", b);
            }
            req.send_json(json_body)
        }
    })
    .map_err(|e| describe_send_error(&base, &e, secs))?;
    let status = resp.status().as_u16();
    Ok((status, resp.body_mut().read_to_string().unwrap_or_default()))
}

/// One answer from [`call_raw`]: the status, the `Retry-After` it carried (in
/// seconds), and the body text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAnswer {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub body: String,
}

/// The largest body [`call_raw`] reads: a batch of 256 items with the largest
/// answers is far below it.
const RAW_BODY_LIMIT: u64 = 256 * 1024 * 1024;

/// One request that keeps what [`request_try`] drops: the answer's status and
/// `Retry-After`, with extra request headers (an `Idempotency-Key`) and a
/// `DELETE`. A body-less `GET` shares the process's pool. The one 401 refresh
/// every request gets applies; `Err` only when no answer arrived (no trust
/// anchor, refused, timed out), as the sentence to print.
pub(crate) fn call_raw(
    g: &Globals,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    headers: &[(&str, &str)],
    default_timeout: u64,
) -> Result<RawAnswer, String> {
    use std::io::Read;
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    if g.verbose {
        eprintln!("{method} {url}");
    }
    let secs = effective_timeout(g, default_timeout);
    let pool = if method == "GET" && body.is_none() { Some(pooled_for(&base, secs)?) } else { None };
    let plain = if pool.is_none() { Some(agent_for(&base, secs)?) } else { None };
    let sent = send_with_retry(g, true, |bearer| match (&pool, &plain, body) {
        (Some(p), _, _) => p.send(|a| {
            let mut req = a.get(&url);
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            if let Some(b) = bearer {
                req = req.header("Authorization", b);
            }
            req.call()
        }),
        (None, Some(a), Some(json_body)) => {
            let mut req = a.post(&url);
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            if let Some(b) = bearer {
                req = req.header("Authorization", b);
            }
            req.send_json(json_body)
        }
        (None, Some(a), None) => {
            let mut req = if method == "DELETE" { a.delete(&url) } else { a.get(&url) };
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            if let Some(b) = bearer {
                req = req.header("Authorization", b);
            }
            req.call()
        }
        (None, None, _) => unreachable!("one of the two agents is always built"),
    });
    let mut resp = sent.map_err(|e| describe_send_error(&base, &e, secs))?;
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let mut text = String::new();
    let _ = resp.body_mut().with_config().limit(RAW_BODY_LIMIT).reader().read_to_string(&mut text);
    Ok(RawAnswer { status, retry_after, body: text })
}

// ── Posture writes ──────────────────────────────────────
//
// `POST /api/security/posture[/profile]` admits an operator client
// certificate on the connection plus an Admin token BOUND to it (minted by
// `POST /api/security/operator-token` over that connection), and nothing
// else — no shared secret, no break-glass (gateway-rust/src/operator_auth.rs).
// This is the CLI half.

/// The credential a posture write will carry. Pure — see [`posture_route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PostureRoute {
    /// The operator's certificate and a token bound to it.
    Operator { account: String, pair: crate::operator_cert::OperatorPair },
    /// Nothing usable: the message and the way out.
    Refuse { msg: String, hint: String },
}

/// Decide the credential for a posture write: the operator's certificate
/// (with a bound token), or a refusal that names how to get one. There is
/// no third answer — the shared secret is never chosen.
pub(crate) fn posture_route(
    account: Option<&str>,
    pair: Option<crate::operator_cert::OperatorPair>,
    cert_dir: &std::path::Path,
) -> PostureRoute {
    if let (Some(account), Some(pair)) = (account, pair) {
        return PostureRoute::Operator { account: account.to_string(), pair };
    }
    let who = account.unwrap_or("<you>");
    let missing = match account {
        Some(a) => format!("no operator client certificate for '{a}' at {}", cert_dir.display()),
        None => "no operator account (no `noo auth login`, no $NOO_OPERATOR)".to_string(),
    };
    PostureRoute::Refuse {
        msg: format!(
            "{missing}. Posture writes need your operator client certificate and a token bound to it; \
             a login alone is refused by design"
        ),
        hint: if account.is_some() {
            format!("on the controller: noo security pki issue-client {who} --force")
        } else {
            "noo auth login   # then, on the controller: noo security pki issue-client <you>".to_string()
        },
    }
}

/// A failed posture write. `status` is the gateway's answer when there was
/// one; `None` with `unreachable` is a transport failure, `None` without it
/// is a local refusal (no usable credential).
#[derive(Debug)]
pub(crate) struct PostureError {
    pub status: Option<u16>,
    pub unreachable: bool,
    pub msg: String,
    pub hint: Option<String>,
}

impl PostureError {
    fn local(msg: String, hint: Option<String>) -> Self {
        PostureError { status: None, unreachable: false, msg, hint }
    }
    fn into_line(self) -> String {
        match self.hint {
            Some(h) => format!("{} ({h})", self.msg),
            None => self.msg,
        }
    }
}

/// A request agent presenting `pair` as the client certificate. Refuses a
/// plain-http URL: a client certificate needs TLS, and sending the bound
/// token in clear would defeat the point.
pub(crate) fn agent_with_client_cert(
    g: &Globals,
    base_url: &str,
    default_timeout: u64,
    pair: &crate::operator_cert::OperatorPair,
) -> Result<Agent, String> {
    // resolve_trust refuses every http:// URL, so the certificate (and the
    // token bound to it) only ever goes over TLS.
    let trust = resolve_trust(base_url)?;
    let cert = Certificate::from_pem(pair.cert_pem.as_bytes())
        .map_err(|e| format!("operator certificate unreadable: {e}"))?;
    let key = ureq::tls::PrivateKey::from_pem(pair.key_pem.as_bytes())
        .map_err(|e| format!("operator key unreadable: {e}"))?;
    let client = ureq::tls::ClientCert::new_with_certs(&[cert], key);
    let timeout = g.timeout_secs.unwrap_or(default_timeout);
    Ok(Agent::config_builder()
        .tls_config(tls_for_with(&trust, Some(client)))
        .timeout_global(Some(Duration::from_secs(timeout)))
        .timeout_connect(Some(Duration::from_secs(timeout.min(15))))
        .http_status_as_error(false)
        .build()
        .into())
}

/// POST `body` over `agent` with `bearer`; `(status, text)` or a transport error.
pub(crate) fn post_raw(
    agent: &Agent,
    url: &str,
    bearer: Option<&str>,
    body: &serde_json::Value,
) -> Result<(u16, String), ureq::Error> {
    let mut req = agent.post(url);
    if let Some(b) = bearer {
        req = req.header("Authorization", b);
    }
    let mut resp = req.send_json(body)?;
    let status = resp.status().as_u16();
    Ok((status, resp.body_mut().read_to_string().unwrap_or_default()))
}

/// The gateway's `detail` (or the raw text) from an error body.
pub(crate) fn detail_of(status: u16, text: &str) -> String {
    if let Some(line) = unauthenticated_line(status, text) {
        return line;
    }
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v["detail"].as_str().or_else(|| v["error"].as_str()).map(str::to_string))
        .unwrap_or_else(|| format!("HTTP {status}: {text}"))
}

/// The operator's LOGIN, for registering a certificate or minting a bound
/// token.
pub(crate) fn operator_login(g: &Globals) -> Result<String, String> {
    crate::auth::resolve(g).header.ok_or_else(|| {
        "no login — the operator certificate pairs with your own Admin login: run `noo auth login` \
         (lost the password? on the controller: noo security admin-password reset)"
            .into()
    })
}

/// Mint an Admin token bound to the certificate `agent` presents
/// (`POST /api/security/operator-token`). Returns the `Authorization` value.
pub(crate) fn mint_bound_token(g: &Globals, base: &str, agent: &Agent, account: &str) -> Result<String, PostureError> {
    let login = operator_login(g).map_err(|m| PostureError::local(m, None))?;
    let url = format!("{base}/api/security/operator-token");
    let (status, text) = post_raw(agent, &url, Some(&login), &serde_json::json!({})).map_err(|e| PostureError {
        status: None,
        unreachable: true,
        msg: describe_send_error(base, &e, effective_timeout(g, 15)),
        hint: None,
    })?;
    if !(200..=299).contains(&status) {
        let hint = if status == 404 {
            "the gateway predates operator certificates — `noo upgrade --all` first".to_string()
        } else {
            format!("check `noo auth status`; re-register with: noo security pki issue-client {account}")
        };
        return Err(PostureError {
            status: Some(status),
            unreachable: false,
            msg: format!("could not get a token bound to your operator certificate: {}", detail_of(status, &text)),
            hint: Some(hint),
        });
    }
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    v["access_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .map(|t| format!("Bearer {t}"))
        .ok_or_else(|| PostureError::local("the gateway's operator-token answer carried no token".into(), None))
}

/// POST a posture write with the credential [`posture_route`] picks. The
/// one implementation behind `posture set`, `apply-profile`, `noo upgrade`'s
/// retired-gate migration, `pki revoke-client` and the onboard wizard.
pub(crate) fn post_posture_try(
    g: &Globals,
    path: &str,
    body: &serde_json::Value,
    default_timeout: u64,
) -> Result<serde_json::Value, PostureError> {
    let base = crate::envfile::gateway_url(&g.gateway_override);
    let url = format!("{base}{path}");
    let account = crate::operator_cert::current_account();
    let pair = account.as_deref().and_then(crate::operator_cert::load);
    let cert_dir = account
        .as_deref()
        .map(crate::operator_cert::dir_for)
        .unwrap_or_else(crate::operator_cert::operator_root);
    let route = posture_route(account.as_deref(), pair, &cert_dir);
    if g.verbose {
        eprintln!("POST {url} (posture write)");
    }

    let transport = |e: ureq::Error| PostureError {
        status: None,
        unreachable: true,
        msg: describe_send_error(&base, &e, effective_timeout(g, default_timeout)),
        hint: None,
    };
    let (status, text) = match route {
        PostureRoute::Refuse { msg, hint } => return Err(PostureError::local(msg, Some(hint))),
        PostureRoute::Operator { account, pair } => {
            let agent = agent_with_client_cert(g, &base, default_timeout, &pair)
                .map_err(|m| PostureError::local(m, None))?;
            let bound = mint_bound_token(g, &base, &agent, &account)?;
            post_raw(&agent, &url, Some(&bound), body).map_err(transport)?
        }
    };
    if (200..=299).contains(&status) {
        return serde_json::from_str(&text)
            .map_err(|_| PostureError::local(format!("gateway returned non-JSON body from {path}"), None));
    }
    let hint = (status == 401 || status == 403).then(|| {
        "posture writes take your operator certificate (on the controller: noo security pki issue-client <you> --force)"
            .to_string()
    });
    Err(PostureError { status: Some(status), unreachable: false, msg: format!("{path}: {}", detail_of(status, &text)), hint })
}

#[cfg(test)]
mod posture_route_tests {
    use super::*;
    use crate::operator_cert::OperatorPair;

    fn pair() -> OperatorPair {
        OperatorPair { cert_pem: "c".into(), key_pem: "k".into() }
    }
    fn dir() -> std::path::PathBuf {
        std::path::PathBuf::from("/home/op/.config/mesh/operator/alice")
    }

    #[test]
    fn a_held_certificate_is_the_choice() {
        let r = posture_route(Some("alice"), Some(pair()), &dir());
        assert!(matches!(r, PostureRoute::Operator { ref account, .. } if account == "alice"), "{r:?}");
    }

    /// No certificate: refused before anything is sent, naming the way to
    /// get one — and never offering a shared secret
    /// (no break-glass, no onboard bootstrap). `posture_route`
    /// takes no secret and reads none.
    #[test]
    fn without_a_certificate_the_write_is_refused_and_names_issue_client() {
        match posture_route(Some("alice"), None, &dir()) {
            PostureRoute::Refuse { msg, hint } => {
                assert!(msg.contains("no operator client certificate for 'alice'"), "{msg}");
                assert!(hint.contains("noo security pki issue-client alice"), "{hint}");
                assert!(!hint.contains("break-glass") && !msg.contains("break-glass"), "{msg} / {hint}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        match posture_route(None, None, &dir()) {
            PostureRoute::Refuse { hint, .. } => assert!(hint.contains("noo auth login"), "{hint}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod trust_tests {
    /// This box's cluster-CA candidates minus the literal node path: the
    /// per-test `$NOO_PKI_DIR` (set by `clean_env`) only. Through these,
    /// "nothing on disk" is true on an enrolled box too (followup 186c).
    fn test_candidates() -> Vec<PathBuf> {
        vec![crate::pki::pki_dir().join("ca.crt")]
    }

    /// `resolve_trust` with no enrollment record and [`test_candidates`].
    fn rt(base_url: &str) -> Result<Trust, String> {
        super::resolve_trust_with(base_url, None, &test_candidates())
    }

    /// The shipped resolver looks where a node keeps its CA: the node lane
    /// is the literal `/etc/noo/pki/ca.crt`, after this box's own PKI dir.
    #[test]
    fn the_node_ca_stays_a_candidate_of_the_shipped_resolver() {
        // The list over a fixed dir: no read of $NOO_PKI_DIR, which the other
        // trust cases set (it read it unlocked, twice, and flaked when a
        // concurrent case moved it in between: 2026-11-05). The lock is held
        // anyway, as every case here that names the env-reading calls does.
        let _g = env_lock();
        let c = super::cluster_ca_candidates_in(Path::new("/x/pki"));
        assert_eq!(c, vec![PathBuf::from("/x/pki/ca.crt"), PathBuf::from("/etc/noo/pki/ca.crt")]);
        let node = super::cluster_ca_candidates_in(Path::new("/etc/noo/pki"));
        assert_eq!(node, vec![PathBuf::from("/etc/noo/pki/ca.crt")], "the node's own dir is not listed twice");
        let src = crate::test_src::own_code(include_str!("http.rs"));
        let outer = crate::test_src::fn_body(&src, "pub fn resolve_trust(");
        assert!(outer.contains("resolve_trust_with(base_url, enrolled, &cluster_ca_candidates())"),
            "resolve_trust passes the real candidates: {outer}");
        let shipped = crate::test_src::fn_body(&src, "fn cluster_ca_candidates(");
        assert!(shipped.contains("cluster_ca_candidates_in(&crate::pki::pki_dir())"), "the shipped list is the tested one: {shipped}");
    }

    /// A CA planted in a later candidate (where a node's sits) resolves as
    /// the cluster CA; an unreadable earlier one is skipped.
    #[test]
    fn a_ca_in_a_later_candidate_is_the_cluster_ca() {
        let _g = env_lock();
        let d = clean_env("later-candidate");
        let node = d.join("node-pki");
        std::fs::create_dir_all(&node).unwrap();
        let ca = node.join("ca.crt");
        std::fs::write(&ca, a_real_ca_pem()).unwrap();
        let got = super::resolve_trust_with("https://gw.example:8080", None, &[d.join("ca.crt"), ca.clone()]).unwrap();
        assert_eq!(got, Trust::ClusterCa(ca));
        assert_eq!(super::resolve_trust_with("https://gw.example:8080", None, &[d.join("ca.crt")]).unwrap(), Trust::Platform);
    }
    use super::*;
    use std::sync::MutexGuard;

    /// $NOO_TLS_CA / $NOO_PKI_DIR are process-global; these cases set them.
    /// The crate's one env lock, so a case in another module that sets
    /// $NOO_PKI_DIR (onboard's walk) cannot move it under these.
    fn env_lock() -> MutexGuard<'static, ()> {
        crate::test_support::env_lock()
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir()
            .join(format!("noo-trust-{}-{tag}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A syntactically valid self-signed PEM, so `Certificate::from_pem`
    /// has something real to accept. rcgen is already a dependency.
    fn a_real_ca_pem() -> String {
        let kp = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["test-ca".to_string()]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.self_signed(&kp).unwrap().pem()
    }

    /// Isolate from the host: no NOO_TLS_CA, and a PKI dir with no ca.crt.
    fn clean_env(tag: &str) -> PathBuf {
        std::env::remove_var("NOO_TLS_CA");
        std::env::remove_var("NOO_TLS_INSECURE");
        let d = tmpdir(tag);
        std::env::set_var("NOO_PKI_DIR", &d);
        d
    }

    /// An enrolled box verifies against the anchor ENROLLMENT WROTE, not
    /// against everything the machine happens to trust. Before this, the
    /// enrolled lane used the platform verifier, so `noo` on a node could
    /// not talk to its own controller unless the cluster CA had been
    /// installed machine-wide — which meant every process on the box
    /// trusted anything that CA signed, to solve a problem only the CLI
    /// had.
    #[test]
    fn an_enrolled_box_verifies_against_the_file_enrollment_wrote() {
        let _g = env_lock();
        let d = clean_env("enrolled-file");
        let ca = d.join("ca.crt");
        std::fs::write(&ca, a_real_ca_pem()).unwrap();

        let got = enrolled_anchor(vec![ca.clone()], "https://controller:8080").unwrap();
        assert_eq!(got, Trust::EnrolledCa(ca), "the enrolled anchor must be the file");
        assert_eq!(got.label(), "enrolled_ca");
    }

    /// THE WIRING, not just the helper. An enrolled box's request must
    /// resolve to the anchor file — this is the test that fails if the
    /// enrolled rung goes back to handing everything to the platform
    /// verifier.
    #[test]
    fn the_enrolled_rung_resolves_to_the_anchor_file() {
        let _g = env_lock();
        let d = clean_env("enrolled-wiring");
        let ca = d.join("ca.crt");
        std::fs::write(&ca, a_real_ca_pem()).unwrap();
        let url = "https://controller.example:8080";

        let got = resolve_trust_with(url, Some(url.to_string()), &test_candidates()).unwrap();
        assert_eq!(got, Trust::EnrolledCa(ca), "enrolled must verify against its own CA file");
    }

    /// Enrollment still outranks `$NOO_TLS_CA` — the property the old
    /// platform-verifier rung existed to protect. A stale CA path in a dev
    /// clone's `.env` must not decide how an enrolled box verifies its own
    /// controller (HOST3, 2026-09-01).
    #[test]
    fn a_stale_env_ca_cannot_outrank_enrollment() {
        let _g = env_lock();
        let d = clean_env("enrolled-outranks");
        let good = d.join("ca.crt");
        std::fs::write(&good, a_real_ca_pem()).unwrap();
        let stale = d.join("retired-controller.crt");
        std::fs::write(&stale, a_real_ca_pem()).unwrap();
        std::env::set_var("NOO_TLS_CA", &stale);
        let url = "https://controller.example:8080";

        let got = resolve_trust_with(url, Some(url.to_string()), &test_candidates());
        std::env::remove_var("NOO_TLS_CA");
        assert_eq!(
            got.unwrap(),
            Trust::EnrolledCa(good),
            "the enrolled anchor must win over a stale $NOO_TLS_CA"
        );
    }

    /// A box that is NOT enrolled, or is pointed at a different gateway,
    /// takes the ordinary ladder — enrollment answers for its own
    /// controller and nothing else.
    #[test]
    fn a_different_gateway_does_not_borrow_the_enrolled_anchor() {
        let _g = env_lock();
        let d = clean_env("enrolled-other");
        let ca = d.join("ca.crt");
        std::fs::write(&ca, a_real_ca_pem()).unwrap();

        let got = resolve_trust_with("https://somewhere.else:8080", Some("https://controller.example:8080".into()), &test_candidates())
            .unwrap();
        assert_eq!(got, Trust::ClusterCa(ca), "a non-enrolled URL uses rung 4, not the enrolled rung");
    }

    /// The fallback that keeps an ordinary user working: on a node
    /// `/etc/noo/pki` may be root-only, and `noo cluster status` must still
    /// run. Unreadable is not an error — the machine store answers instead.
    #[test]
    fn an_unreadable_anchor_falls_back_rather_than_failing() {
        let _g = env_lock();
        let d = clean_env("enrolled-unreadable");
        let missing = d.join("not-there.crt");

        let got = enrolled_anchor(vec![missing], "https://controller:8080").unwrap();
        assert_eq!(got, Trust::Enrolled, "an unreadable anchor must fall back, not fail");
    }

    /// Corruption of the box's OWN declared anchor is named, not stepped
    /// around. Falling through would verify the controller against WebPKI
    /// while the operator believed the cluster CA was in use.
    #[test]
    fn a_corrupt_anchor_is_an_error_naming_the_file() {
        let _g = env_lock();
        let d = clean_env("enrolled-corrupt");
        let ca = d.join("ca.crt");
        std::fs::write(&ca, b"-----BEGIN CERTIFICATE-----\nnot base64\n").unwrap();

        let err = enrolled_anchor(vec![ca.clone()], "https://controller:8080").unwrap_err();
        assert!(err.contains(&ca.display().to_string()), "must name the file: {err}");
        assert!(err.contains("not a PEM certificate"), "must say what is wrong: {err}");
    }

    /// First readable candidate wins, in order — `$NOO_PKI_DIR` before the
    /// node path, so a box with both uses the one it was pointed at.
    #[test]
    fn the_first_readable_candidate_wins() {
        let _g = env_lock();
        let d = clean_env("enrolled-order");
        let first = d.join("first.crt");
        let second = d.join("second.crt");
        std::fs::write(&second, a_real_ca_pem()).unwrap();
        // `first` does not exist, so `second` answers …
        assert_eq!(
            enrolled_anchor(vec![first.clone(), second.clone()], "https://c:8080").unwrap(),
            Trust::EnrolledCa(second.clone())
        );
        // … and once it does, it wins.
        std::fs::write(&first, a_real_ca_pem()).unwrap();
        assert_eq!(
            enrolled_anchor(vec![first.clone(), second], "https://c:8080").unwrap(),
            Trust::EnrolledCa(first)
        );
    }

    /// 1242 finding 7: there is no plaintext lane, loopback included. The
    /// integration suites' mock gateways serve TLS (tests/common/test_tls.rs).
    #[test]
    fn loopback_http_is_refused_too() {
        let _g = env_lock();
        clean_env("loopback");
        for bad in [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://127.0.0.53:9090/",
            "http://[::1]:8080",
        ] {
            let err = rt(bad).expect_err("{bad} must be refused");
            assert!(err.contains("TLS is required") && err.contains("this machine's included"), "{bad}: {err}");
        }
    }

    /// THE guard: a cleartext gateway anywhere but this machine is refused.
    /// On the pre-2026-09-11 code this returned an agent and posted the
    /// stored JWT to it.
    #[test]
    fn non_loopback_http_is_refused() {
        let _g = env_lock();
        clean_env("plainhttp");
        for bad in [
            "http://host8.example.ts.net:8080",
            "http://10.0.0.4:8080",
            "http://gateway.internal/",
            // Not loopback however friendly it looks.
            "http://localhost.evil.example.com:8080",
        ] {
            let err = rt(bad).expect_err("{bad} must be refused");
            assert!(err.contains("TLS is required"), "unhelpful error for {bad}: {err}");
        }
    }

    /// A CA file that is SET must work. Before this change an unreadable or
    /// unparseable NOO_TLS_CA silently became `disable_verification(true)`.
    #[test]
    fn set_but_unusable_ca_is_a_hard_error_naming_the_path() {
        let _g = env_lock();
        let d = clean_env("badca");

        let missing = d.join("nope.crt");
        std::env::set_var("NOO_TLS_CA", &missing);
        let err = rt("https://gw.example:8080").expect_err("missing CA must fail");
        assert!(err.contains(&missing.display().to_string()), "error must name the path: {err}");
        assert!(err.contains("will not fall back"), "error must say it is fail-closed: {err}");

        let garbage = d.join("garbage.crt");
        std::fs::write(&garbage, b"this is not a certificate\n").unwrap();
        std::env::set_var("NOO_TLS_CA", &garbage);
        let err = rt("https://gw.example:8080").expect_err("garbage CA must fail");
        assert!(err.contains(&garbage.display().to_string()), "error must name the path: {err}");
        assert!(err.contains("not a PEM certificate"), "error must say why: {err}");

        std::env::remove_var("NOO_TLS_CA");
    }

    #[test]
    fn a_good_env_ca_wins_over_the_pki_dir() {
        let _g = env_lock();
        let d = clean_env("envca");
        let pem = a_real_ca_pem();
        let env_ca = d.join("env-ca.crt");
        std::fs::write(&env_ca, &pem).unwrap();
        std::fs::write(d.join("ca.crt"), &pem).unwrap();
        std::env::set_var("NOO_TLS_CA", &env_ca);
        assert_eq!(rt("https://gw.example:8080").unwrap(), Trust::EnvCa(env_ca));
        std::env::remove_var("NOO_TLS_CA");
    }

    /// No NOO_TLS_CA → the cluster CA the box already holds, at the SAME
    /// path `noo security pki` uses ($NOO_PKI_DIR, else ~/.config/mesh/pki).
    #[test]
    fn falls_back_to_the_cluster_ca_in_the_pki_dir() {
        let _g = env_lock();
        let d = clean_env("pkica");
        let ca = d.join("ca.crt");
        std::fs::write(&ca, a_real_ca_pem()).unwrap();
        assert_eq!(rt("https://gw.example:8080").unwrap(), Trust::ClusterCa(ca));
    }

    /// A readable ca.crt that is not a certificate is corruption, not a
    /// reason to quietly verify against WebPKI instead.
    #[test]
    fn a_corrupt_cluster_ca_is_an_error_not_a_fallthrough() {
        let _g = env_lock();
        let d = clean_env("corruptca");
        std::fs::write(d.join("ca.crt"), b"-----BEGIN CERTIFICATE-----\nnope\n").unwrap();
        let err = rt("https://gw.example:8080").expect_err("corrupt CA must fail");
        assert!(err.contains("ca.crt"), "error must name the file: {err}");
    }

    /// Nothing configured, nothing on disk → WebPKI. Never "no verification".
    #[test]
    fn last_resort_is_the_platform_verifier() {
        let _g = env_lock();
        clean_env("platform");
        assert_eq!(rt("https://gw.example:8080").unwrap(), Trust::Platform);
    }

    #[test]
    fn url_host_handles_ports_ipv6_and_paths() {
        assert_eq!(url_host("https://a.b:8080/x/y"), "a.b");
        assert_eq!(url_host("http://[::1]:8080/health"), "[::1]");
        assert_eq!(url_host("https://host"), "host");
    }

    /// `is_loopback` is the URL-level predicate `auth::credential_usable_for`
    /// leans on to decide "same box, other name". A hostname that merely
    /// STARTS with a loopback name is a different machine, and treating it
    /// as loopback would hand the stored credential to it.
    #[test]
    fn is_loopback_reads_the_host_not_the_prefix() {
        for yes in [
            "https://localhost:8080",
            "http://127.0.0.1:8080",
            "https://[::1]:8080",
            "https://LOCALHOST:8080/x",
        ] {
            assert!(is_loopback(yes), "{yes} is this machine");
        }
        for no in [
            "https://localhost.evil.example:8080",
            "https://noo.example.ts.net:8080",
            "https://127.0.0.1.evil.example:8080",
        ] {
            assert!(!is_loopback(no), "{no} is NOT this machine");
        }
    }

    /// PINNED. PR #99 shipped `NOO_TLS_INSECURE=1` as an explicit operator
    /// opt-out of verification. The operator's call was "the point is no
    /// escape", so the variable is refused rather than honoured — and
    /// refused LOUDLY rather than ignored, because an operator who sets it
    /// believes verification is off and must be told it is not.
    #[test]
    fn there_is_no_insecure_escape_hatch() {
        let _g = env_lock();
        clean_env("no-escape");
        // Baseline: without the variable this URL resolves fine.
        assert_eq!(rt("https://gw.example:8080").unwrap(), Trust::Platform);
        for v in ["1", "true", "yes"] {
            std::env::set_var("NOO_TLS_INSECURE", v);
            let err = rt("https://gw.example:8080")
                .expect_err("NOO_TLS_INSECURE must be refused, not honoured");
            assert!(err.contains("no unverified-TLS lane"), "{v}: {err}");
            assert!(err.contains("NOO_TLS_CA"), "the error must say how to fix it: {err}");
        }
        // It must not become a booby trap for anyone who explicitly turned
        // it OFF, nor for an empty value.
        for v in ["0", "", "  "] {
            std::env::set_var("NOO_TLS_INSECURE", v);
            assert!(
                rt("https://gw.example:8080").is_ok(),
                "NOO_TLS_INSECURE={v:?} means 'not asking for it' and must not refuse"
            );
        }
        std::env::remove_var("NOO_TLS_INSECURE");
    }

    /// The branches PR #99's `the_client_never_silently_downgrades` pinned,
    /// restated against `resolve_trust`. Two of its cases now resolve
    /// STRICTER than they did there: a remote `http://` URL was `Plain`
    /// (allowed) and is refused here, and an `https://` loopback gateway
    /// with no CA was `InsecureLoopback` (verification off) and now finds
    /// the cluster CA — the gateway cert carries `localhost` and
    /// `127.0.0.1` among its SANs, so there was never anything to gain.
    #[test]
    fn the_client_never_silently_downgrades() {
        let _g = env_lock();
        let dir = clean_env("no-downgrade");
        let remote = "https://noo-controller.example.ts.net:8080";

        // No CA anywhere: WebPKI, never "verify nothing".
        assert_eq!(rt(remote).unwrap(), Trust::Platform);

        // A pinned CA outranks the platform verifier.
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, a_real_ca_pem()).unwrap();
        assert_eq!(rt(remote).unwrap(), Trust::ClusterCa(ca.clone()));

        // A CA that does not parse is refused rather than ignored — and it
        // is refused with the opt-in set, too, which is #99's own case.
        let bad = tmpdir("no-downgrade-bad").join("ca.crt");
        std::fs::write(&bad, "not a certificate").unwrap();
        std::env::set_var("NOO_TLS_CA", &bad);
        assert!(rt(remote).is_err(), "an unparseable $NOO_TLS_CA is refused");
        std::env::set_var("NOO_TLS_INSECURE", "1");
        assert!(rt(remote).is_err(), "and the refusal survives the retired opt-in");
        std::env::remove_var("NOO_TLS_INSECURE");
        std::env::remove_var("NOO_TLS_CA");

        // An https loopback gateway with no CA does NOT disable verification.
        let empty = clean_env("no-downgrade-loopback");
        let _ = empty;
        assert_eq!(rt("https://localhost:8080").unwrap(), Trust::Platform);
        assert_eq!(rt("https://127.0.0.1:9080").unwrap(), Trust::Platform);
        assert_eq!(rt("https://[::1]:8080").unwrap(), Trust::Platform);

        // A remote cleartext gateway is refused; #99 allowed it as `Plain`.
        assert!(rt("http://noo-controller.example.ts.net:8080").is_err());
    }
}

#[cfg(test)]
mod shared_agent_tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;

    fn builds(s: &SharedAgents) -> usize {
        s.builds.load(SeqCst)
    }

    /// A CA file on disk with `extra` appended after the certificate.
    fn ca_file(tag: &str, extra: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noo-agents-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("ca.crt");
        let kp = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["test-ca".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let pem = params.self_signed(&kp).unwrap().pem();
        std::fs::write(&p, format!("{pem}{extra}")).unwrap();
        p
    }

    #[test]
    fn the_same_key_returns_the_one_agent() {
        let s = SharedAgents::default();
        let t = Trust::Platform;
        let _a = s.get(&t, 15, true);
        let _b = s.get(&t, 15, true);
        let _c = s.get(&Trust::Platform, 15, true);
        assert_eq!(builds(&s), 1, "equal keys share one agent");
    }

    #[test]
    fn different_timeouts_or_modes_get_different_agents() {
        let s = SharedAgents::default();
        let t = Trust::Platform;
        s.get(&t, 15, true);
        s.get(&t, 30, true);
        s.get(&t, 15, false);
        assert_eq!(builds(&s), 3);
        s.get(&t, 30, true);
        assert_eq!(builds(&s), 3, "a repeat of an earlier key builds nothing");
    }

    #[test]
    fn a_different_trust_gets_a_different_agent() {
        let s = SharedAgents::default();
        s.get(&Trust::Platform, 15, true);
        s.get(&Trust::Enrolled, 15, true);
        assert_eq!(builds(&s), 2);
    }

    #[test]
    fn a_replaced_ca_file_gets_a_new_agent_and_an_unchanged_one_does_not() {
        let s = SharedAgents::default();
        let p = ca_file("replace", "");
        let t = Trust::ClusterCa(p.clone());
        s.get(&t, 15, true);
        s.get(&t, 15, true);
        assert_eq!(builds(&s), 1);
        // Same path, new content: the cluster CA was rotated under us.
        ca_file("replace", "\n# rotated\n");
        s.get(&t, 15, true);
        assert_eq!(builds(&s), 2, "new CA bytes at the same path must not reuse the old trust");
        s.get(&t, 15, true);
        assert_eq!(builds(&s), 2);
    }

    #[test]
    fn a_proxy_setting_is_part_of_the_key() {
        let _l = crate::test_support::env_lock();
        let s = SharedAgents::default();
        let t = Trust::Platform;
        std::env::remove_var("HTTPS_PROXY");
        s.get(&t, 15, true);
        std::env::set_var("HTTPS_PROXY", "http://100.64.0.9:3128");
        s.get(&t, 15, true);
        std::env::remove_var("HTTPS_PROXY");
        assert_eq!(builds(&s), 2);
    }

    #[test]
    fn concurrent_first_use_builds_once() {
        let s = std::sync::Arc::new(SharedAgents::default());
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    s.get(&Trust::Platform, 7, true);
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(builds(&s), 1);
    }


    fn plain_agent(ms: u64) -> Agent {
        Agent::config_builder()
            .timeout_global(Some(Duration::from_millis(ms)))
            .http_status_as_error(false)
            .build()
            .into()
    }

    /// Read one request head off `c`.
    fn read_head(c: &mut std::net::TcpStream) {
        use std::io::Read;
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            if c.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            got.push(b[0]);
        }
    }

    const OK_KEEP_ALIVE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";

    /// A pooled connection the server closes on the next request is replaced
    /// by one fresh-agent attempt, and that attempt's answer is returned.
    #[test]
    fn a_connection_the_server_closed_is_retried_once_on_a_fresh_agent() {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/x", l.local_addr().unwrap().port());
        let server = std::thread::spawn(move || {
            let (mut c1, _) = l.accept().unwrap();
            read_head(&mut c1);
            c1.write_all(OK_KEEP_ALIVE).unwrap();
            read_head(&mut c1); // the second request arrives on the same connection...
            drop(c1); // ...and is answered with a close
            let (mut c2, _) = l.accept().unwrap();
            read_head(&mut c2);
            c2.write_all(OK_KEEP_ALIVE).unwrap();
            std::thread::sleep(Duration::from_millis(300));
        });
        let shared = plain_agent(5000);
        let builds = std::sync::atomic::AtomicUsize::new(0);
        let retries = std::sync::atomic::AtomicUsize::new(0);
        let fresh = || {
            builds.fetch_add(1, SeqCst);
            plain_agent(5000)
        };
        for _ in 0..2 {
            let mut r = send_pooled(&shared, &fresh, |a| a.get(&url).call(), &retries).expect("the GET succeeds");
            assert_eq!(r.body_mut().read_to_string().unwrap(), "ok");
        }
        assert_eq!(retries.load(SeqCst), 1, "one retry");
        assert_eq!(builds.load(SeqCst), 1, "on one fresh agent");
        server.join().unwrap();
    }

    /// A timeout is not a dead connection, and an HTTP 500 is an answer.
    #[test]
    fn a_timeout_or_a_500_is_not_retried() {
        use std::io::Write;
        let retries = std::sync::atomic::AtomicUsize::new(0);
        let fresh = || -> Agent { panic!("no fresh agent for this failure") };

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/x", l.local_addr().unwrap().port());
        let server = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_head(&mut c);
            std::thread::sleep(Duration::from_millis(1200));
        });
        let e = send_pooled(&plain_agent(300), &fresh, |a| a.get(&url).call(), &retries).expect_err("it times out");
        assert!(matches!(e, ureq::Error::Timeout(_)), "{e:?}");
        assert!(!is_stale_pool_error(&e));
        server.join().unwrap();

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/x", l.local_addr().unwrap().port());
        let server = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_head(&mut c);
            c.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let r = send_pooled(&plain_agent(5000), &fresh, |a| a.get(&url).call(), &retries).expect("a 500 is an answer");
        assert_eq!(r.status().as_u16(), 500);
        server.join().unwrap();
        assert_eq!(retries.load(SeqCst), 0);
    }

    #[test]
    fn only_a_closed_or_reset_connection_counts_as_stale() {
        use std::io::{Error as E, ErrorKind as K};
        for k in [K::ConnectionReset, K::ConnectionAborted, K::BrokenPipe, K::UnexpectedEof] {
            assert!(is_stale_pool_error(&ureq::Error::Io(E::new(k, "x"))), "{k:?}");
        }
        for k in [K::TimedOut, K::InvalidData, K::ConnectionRefused] {
            assert!(!is_stale_pool_error(&ureq::Error::Io(E::new(k, "x"))), "{k:?}");
        }
        assert!(!is_stale_pool_error(&ureq::Error::Timeout(ureq::Timeout::Global)));
        assert!(!is_stale_pool_error(&ureq::Error::HostNotFound));
        assert!(!is_stale_pool_error(&ureq::Error::ConnectionFailed));
    }

    /// Writes keep their own pool: only the GET callers take the shared agent.
    #[test]
    fn only_read_callers_use_the_shared_agent() {
        let src = include_str!("http.rs");
        for f in ["pub fn post_json_try(", "pub fn put_json_try(", "pub fn delete_json_try(", "pub fn post_bytes("] {
            let body = crate::test_src::fn_body(src, f);
            assert!(!body.contains("pooled(") && !body.contains("pooled_for("), "{f} must not share a pool: {body}");
        }
    }
}

#[cfg(test)]
mod send_classify_tests {
    use super::*;

    #[test]
    fn timeouts_after_connect_are_slow_answers() {
        for t in [
            ureq::Timeout::Global,
            ureq::Timeout::PerCall,
            ureq::Timeout::SendRequest,
            ureq::Timeout::SendBody,
            ureq::Timeout::RecvResponse,
            ureq::Timeout::RecvBody,
        ] {
            assert_eq!(classify_send_error(&ureq::Error::Timeout(t)), SendFailure::SlowAnswer, "{t:?}");
        }
    }

    #[test]
    fn connect_phase_failures_stay_unreachable() {
        for e in [
            ureq::Error::Timeout(ureq::Timeout::Connect),
            ureq::Error::Timeout(ureq::Timeout::Resolve),
            ureq::Error::ConnectionFailed,
            ureq::Error::HostNotFound,
            ureq::Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        ] {
            assert_eq!(classify_send_error(&e), SendFailure::Unreachable, "{e}");
        }
    }

    #[test]
    fn slow_message_names_budget_and_doubles_it() {
        let m = describe_send_error("https://x", &ureq::Error::Timeout(ureq::Timeout::Global), 60);
        assert!(m.contains("longer than 60s") && m.contains("--timeout 120"), "{m}");
        assert!(!m.contains("cannot reach"), "{m}");
        let m = describe_send_error("https://x", &ureq::Error::HostNotFound, 60);
        assert!(m.starts_with("cannot reach gateway at https://x"), "{m}");
    }
}

#[cfg(test)]
mod nothing_answered_tests {
    use super::*;
    use std::io::{ErrorKind as K, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    fn io(k: K) -> ureq::Error {
        ureq::Error::Io(std::io::Error::new(k, "test"))
    }

    /// What `call()` returns against a peer that does `serve` with each connection.
    fn call_against(scheme: &str, serve: fn(std::net::TcpStream)) -> Result<u16, ureq::Error> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("{scheme}://{}/api/security/service-keys", l.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((c, _)) = l.accept() {
                serve(c);
            }
        });
        test_agent().get(&url).call().map(|r| r.status().as_u16())
    }

    /// The production agent's TLS and status settings, with a 1s budget.
    fn test_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .tls_config(tls_for(&Trust::Platform))
            .timeout_global(Some(Duration::from_secs(1)))
            .http_status_as_error(false)
            .build()
            .into()
    }

    /// Leave the request unread and close: the kernel answers with RST.
    fn reset(c: std::net::TcpStream) {
        std::thread::sleep(Duration::from_millis(200));
        drop(c);
    }

    #[test]
    fn refused_is_nothing_answered() {
        let port = { let l = TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
        let e = test_agent().get(&format!("http://127.0.0.1:{port}/")).call().unwrap_err();
        assert!(nothing_answered(&e), "{e:?}");
        assert!(nothing_answered(&io(K::ConnectionRefused)));
    }

    /// The 0.6.9 rehearsal B5.keycheck case: a crash-looping gateway
    /// accepts and resets. That is not an answer.
    #[test]
    fn reset_before_the_status_line_is_nothing_answered() {
        let e = call_against("http", reset).unwrap_err();
        assert!(nothing_answered(&e), "{e:?}");
        let e = call_against("http", drop::<std::net::TcpStream>).unwrap_err();
        assert!(nothing_answered(&e), "closed with no bytes: {e:?}");
        for k in [K::ConnectionReset, K::ConnectionAborted, K::BrokenPipe, K::UnexpectedEof] {
            assert!(nothing_answered(&io(k)), "{k:?}");
        }
    }

    #[test]
    fn timeout_before_the_headers_is_nothing_answered() {
        let e = call_against("http", |mut c| {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
            std::thread::sleep(Duration::from_secs(3));
        })
        .unwrap_err();
        assert!(matches!(e, ureq::Error::Timeout(_)), "{e:?}");
        assert!(nothing_answered(&e), "{e:?}");
        for t in [
            ureq::Timeout::Resolve,
            ureq::Timeout::Connect,
            ureq::Timeout::SendRequest,
            ureq::Timeout::SendBody,
            ureq::Timeout::RecvResponse,
            ureq::Timeout::Global,
            ureq::Timeout::PerCall,
        ] {
            assert!(nothing_answered(&ureq::Error::Timeout(t)), "{t:?}");
        }
        assert!(!nothing_answered(&ureq::Error::Timeout(ureq::Timeout::RecvBody)), "the body phase follows an answer");
    }

    #[test]
    fn tls_handshake_reset_is_nothing_answered() {
        let e = call_against("https", reset).unwrap_err();
        assert!(nothing_answered(&e), "{e:?}");
        let e = call_against("https", |mut c| {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
        })
        .unwrap_err();
        assert!(nothing_answered(&e), "closed mid-handshake: {e:?}");
    }

    /// Kept strict: a certificate this CLI refuses, or a peer that is not
    /// speaking HTTP, came from a listener; that is not a down gateway.
    #[test]
    fn a_refused_certificate_or_garbage_still_counts_as_answered() {
        let cert = std::io::Error::new(K::InvalidData, rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
        assert!(!nothing_answered(&ureq::Error::Io(cert)));
        assert!(!nothing_answered(&ureq::Error::Tls("bad")));
        assert!(!nothing_answered(&ureq::Error::Rustls(rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))));
        let e = call_against("http", |mut c| {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"SSH-2.0-OpenSSH_9.6\r\n\r\n");
        })
        .unwrap_err();
        assert!(!nothing_answered(&e), "a non-HTTP reply: {e:?}");
    }

    #[test]
    fn a_5xx_response_is_an_answer() {
        let status = call_against("http", |mut c| {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.1 503 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })
        .expect("a status line is an answer, not a transport error");
        assert_eq!(status, 503);
    }
}

#[cfg(test)]
mod gateway_answer_wait_tests {
    use super::poll_until;
    use std::cell::Cell;
    use std::time::Duration;

    /// A fake clock: each sleep advances it, so nothing sleeps for real.
    fn run(fail_first: u32, budget_secs: u64) -> (bool, u32) {
        let asked = Cell::new(0u32);
        let clock = Cell::new(Duration::ZERO);
        let up = poll_until(
            Duration::from_secs(budget_secs),
            Duration::from_secs(2),
            || {
                asked.set(asked.get() + 1);
                asked.get() > fail_first
            },
            || clock.get(),
            |d| clock.set(clock.get() + d),
        );
        (up, asked.get())
    }

    #[test]
    fn a_gateway_that_comes_up_after_refusing_a_few_times_is_waited_for() {
        // Refused five times (10 s of the 60 s budget), then it answers.
        assert_eq!(run(5, 60), (true, 6));
    }

    #[test]
    fn a_gateway_that_answers_at_once_costs_one_ask() {
        assert_eq!(run(0, 60), (true, 1));
    }

    #[test]
    fn a_gateway_that_never_answers_times_out_after_the_budget() {
        // 60 s budget at 2 s per poll: asks at t=0,2,...,60.
        assert_eq!(run(u32::MAX, 60), (false, 31));
    }
}

/// The gateway's one 401 (`code: "unauthenticated"`) is printed as its
/// sentence plus the next step, never as `HTTP 401: <body>`.
#[cfg(test)]
mod unauthenticated_tests {
    use super::*;

    const SENTENCE: &str = "not signed in, or the credential was not accepted: sign in with `noo auth login`; a key or token may have expired or been revoked";

    fn body() -> String {
        serde_json::json!({"error": SENTENCE, "code": "unauthenticated"}).to_string()
    }

    #[test]
    fn every_err_string_path_prints_the_sentence_and_the_next_step() {
        let b = body();
        for (name, line) in [
            ("unauthenticated_line", unauthenticated_line(401, &b).expect("recognised")),
            ("detail_of", detail_of(401, &b)),
            ("TryFail::from_status", TryFail::from_status(401, &b).line),
        ] {
            assert!(line.contains(SENTENCE), "{name}: {line}");
            assert!(line.contains("next: noo auth login"), "{name}: {line}");
            assert!(!line.contains("HTTP 401"), "{name}: {line}");
        }
    }

    #[test]
    fn only_the_gateways_one_401_is_recognised() {
        assert_eq!(unauthenticated_sentence(401, &body()).as_deref(), Some(SENTENCE));
        // Another status, another code, an empty sentence or no JSON: not it.
        assert_eq!(unauthenticated_sentence(403, &body()), None);
        assert_eq!(unauthenticated_sentence(401, r#"{"error":"x","code":"cluster_token_v1_refused"}"#), None);
        assert_eq!(unauthenticated_sentence(401, r#"{"error":"  ","code":"unauthenticated"}"#), None);
        assert_eq!(unauthenticated_sentence(401, ""), None);
        // An old gateway's empty 401 keeps the old line.
        assert_eq!(detail_of(401, ""), "HTTP 401: ");
    }
}
