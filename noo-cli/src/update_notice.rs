// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The unprompted "a newer release is available" line.
//!
//! `noo upgrade --check` answers the question when asked; this answers it
//! when a person is simply using the CLI. The rules, each with a test:
//!
//! * The line comes from a CACHE (`update_check.json`, next to `cli.json`)
//!   and is printed after the command's output is complete. The cache is
//!   refreshed at most once a day, after the line: that one request can hold
//!   the shell prompt for up to 2 s ([`BOUND`], connect + read together), once
//!   a day. Any error is silent. The attempt is stamped BEFORE the request, so
//!   a failure, or a cache that cannot be written, waits a day instead of
//!   retrying on every command; a `.checking` file makes shells that start
//!   together send ONE request.
//! * The line is printed only when the write that records it succeeded: a
//!   cache that can be read but not written (a root-owned file, a read-only
//!   home, a symlink) never nags on every command.
//! * Only when a person is looking: stderr, only when stderr and stdout are
//!   both terminals, never with `--json` or `--quiet`, never inside
//!   `noo upgrade`, never for a hidden/internal command, once per 24 h per
//!   release. A failed write of the line never changes the exit code.
//! * Only a CONTROLLER's CLI and a STANDALONE CLI (a laptop: a login or a
//!   configured controller URL, and no controller, node or seat marker; its
//!   own `noo upgrade` fetches from the release host) ask the release source;
//!   it says `noo upgrade`, a controller `noo upgrade --all`. A node or a seat
//!   never does, even with a login, and a binary with no configuration at all
//!   stays silent. "Controller" means the install's own marker (`~/.noo` or
//!   `$NOO_HOME` carrying `.noo-standalone` and `docker-compose.cluster.yml`,
//!   the same fact `noo upgrade --stack` requires), never the current
//!   directory. Node and seat markers: [`node_or_seat_at`]. No normal
//!   command's response carries the controller's version, so a node says
//!   nothing.
//! * The request is an unauthenticated HEAD of github.com's `releases/latest`
//!   page, the redirect `noo upgrade --check` reads, with the generic
//!   User-Agent `noo` (no version) and, as with any request, the caller's IP
//!   address. Nothing about the install or the user is sent.
//! * Off switch: `noo config set cli '{"update_check":false}'`.
//! * A final never advertises a pre-release; an rc advertises a newer final
//!   ([`crate::commands::upgrade::cmp_cli_semver`] orders them); no downgrade
//!   notices; a corrupt or future-dated cache is ignored.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// `cli.json` key. Absent or anything but `false` means on.
pub(crate) const PREF_KEY: &str = "update_check";
const CACHE_FILE: &str = "update_check.json";
const DAY: u64 = 86_400;
/// Connect + read, together, for the one refresh request.
pub(crate) const BOUND: Duration = Duration::from_secs(2);

#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct Cache {
    /// Unix seconds of the last refresh ATTEMPT (success or not).
    checked_at: u64,
    /// The newest final release seen, bare ("0.6.32"); empty before the first answer.
    #[serde(default)]
    latest: String,
    /// The release the notice last named, and when.
    #[serde(default)]
    notified: String,
    #[serde(default)]
    notified_at: u64,
}

/// Everything the decision reads, so a test supplies each one.
#[derive(Clone, Copy)]
pub(crate) struct Ctx<'a> {
    pub current: &'a str,
    pub now: u64,
    pub json: bool,
    pub quiet: bool,
    pub stderr_tty: bool,
    pub stdout_tty: bool,
    /// `noo upgrade`, a hidden/internal command.
    pub excluded_command: bool,
    /// The `update_check` preference (true unless set to false).
    pub enabled: bool,
    /// Which kind of machine this is; only a controller and a standalone CLI
    /// ask the release source.
    pub role: Role,
    pub cache_path: &'a Path,
}

pub(crate) fn cache_path() -> PathBuf {
    crate::ui::prefs_path().with_file_name(CACHE_FILE)
}

pub(crate) fn enabled_from(prefs: &serde_json::Value) -> bool {
    prefs.get(PREF_KEY).and_then(|v| v.as_bool()) != Some(false)
}

fn eligible(c: &Ctx) -> bool {
    c.enabled && c.role != Role::Other && !c.json && !c.quiet && c.stderr_tty && c.stdout_tty && !c.excluded_command
}

/// Corrupt, or stamped in the future (clock moved, file copied): no cache.
fn read_cache(path: &Path, now: u64) -> Option<Cache> {
    let c: Cache = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    (c.checked_at <= now && c.notified_at <= now).then_some(c)
}

/// Atomic and private: a 0600 temp file in the same directory, renamed over
/// the cache. A symlink at the final path is never followed or replaced.
fn write_cache(path: &Path, c: &Cache) -> bool {
    if std::fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return false;
    }
    let Some(dir) = path.parent() else { return false };
    let _ = std::fs::create_dir_all(dir);
    let tmp = dir.join(format!(".update_check.{}.tmp", std::process::id()));
    let ok = serde_json::to_string(c).ok().is_some_and(|s| write_private(&tmp, s.as_bytes()).is_ok() && std::fs::rename(&tmp, path).is_ok());
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}

fn write_private(tmp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::remove_file(tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(tmp)?;
    f.write_all(bytes)
}

/// `<cache>.checking`, created exclusively for the life of one refresh. One
/// held for a minute or more is a dead shell's and is replaced.
struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn take_lock(cache: &Path) -> Option<Lock> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let p = cache.with_extension("checking");
    for _ in 0..2 {
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p) {
            Ok(_) => return Some(Lock(p)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let held_for = std::fs::metadata(&p).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
                if held_for.is_some_and(|d| d < Duration::from_secs(60)) {
                    return None;
                }
                let _ = std::fs::remove_file(&p);
            }
            Err(_) => return None,
        }
    }
    None
}

fn stale(c: &Cache, now: u64) -> bool {
    c.checked_at == 0 || now >= c.checked_at + DAY
}

/// A controller install: the marker pair `noo upgrade --stack` requires, in
/// the state home. Never the current directory.
pub(crate) fn controller_at(home: &Path) -> bool {
    home.join(".noo-standalone").exists() && home.join("docker-compose.cluster.yml").exists()
}

/// What kind of machine this is, for this feature only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// A controller install: asks the release source, `noo upgrade --all`.
    Controller,
    /// A standalone CLI (a laptop): positively a CLI that talks to a
    /// controller, with no controller, node or seat marker. Asks the release
    /// source, which is where its own `noo upgrade` fetches from; `noo upgrade`.
    Standalone,
    /// A node, a seat (their CLI comes from the controller's bundle), or a
    /// binary with no configuration at all (a container, a CI job): never asks.
    Other,
}

/// Where each fact is read, so a test points them at fixtures.
pub(crate) struct Probe<'a> {
    /// `$NOO_HOME` / `~/.noo`.
    pub state_home: &'a Path,
    /// `/etc`.
    pub etc: &'a Path,
    /// `$HOME` (a Mac node keeps its enrolment in `~/noomesh`).
    pub home: &'a Path,
    /// A stored login (`~/.config/mesh/credentials.json` parses).
    pub has_login: bool,
    /// `CONTROLLER_URL` / `NOO_GATEWAY_URL` is set in the process.
    pub url_configured: bool,
}

/// A node or a seat, by the markers their installs write: the node's name,
/// prepared-host and enrolled-controller records and its agent env under
/// `/etc`, the seat's `/etc/noo-seat`, a Mac node's enrolment under
/// `~/noomesh`.
fn node_or_seat_at(etc: &Path, home: &Path) -> bool {
    ["noo/node-name", "noo/host-prepped", "noo/controller-url", "noo-node-agent.env", "noo-seat"].iter().any(|f| etc.join(f).exists())
        || ["noomesh/birth.key", "noomesh/node-name"].iter().any(|f| home.join(f).exists())
}

/// Controller first (a controller's own node is still a controller), then
/// node/seat (never), then a standalone CLI only on a POSITIVE fact: a login
/// or a configured controller URL. Nothing configured stays silent.
pub(crate) fn role_at(p: &Probe) -> Role {
    if controller_at(p.state_home) {
        Role::Controller
    } else if node_or_seat_at(p.etc, p.home) {
        Role::Other
    } else if p.has_login || p.url_configured {
        Role::Standalone
    } else {
        Role::Other
    }
}

/// The notice for `latest`, or None: not newer (equal, older: no downgrade
/// notice, unparsable) or a pre-release offered to a final.
fn notice_line(current: &str, latest: &str, role: Role) -> Option<String> {
    use std::cmp::Ordering;
    if latest.is_empty() || (latest.contains('-') && !current.contains('-')) {
        return None;
    }
    (crate::commands::upgrade::cmp_cli_semver(current, latest) == Some(Ordering::Less))
        .then(|| match role {
            Role::Standalone => format!("noo {latest} is available (this is {current}): noo upgrade"),
            _ => format!("noo {latest} is available (this is {current}): noo upgrade --all"),
        })
}

/// Print the cached notice (once per 24 h per release), then refresh a stale
/// cache. `emit` gets the line; `fetch` is the one bounded request.
pub(crate) fn run(c: &Ctx, fetch: &dyn Fn(Duration) -> Option<String>, emit: &mut dyn FnMut(&str)) {
    if !eligible(c) {
        return;
    }
    let mut cache = read_cache(c.cache_path, c.now).unwrap_or_default();
    if let Some(line) = notice_line(c.current, &cache.latest, c.role) {
        if cache.notified != cache.latest || c.now >= cache.notified_at + DAY {
            let mut told = cache.clone();
            told.notified = told.latest.clone();
            told.notified_at = c.now;
            // Say it only once it is on record that it was said.
            if !write_cache(c.cache_path, &told) {
                return;
            }
            cache = told;
            emit(&line);
        }
    }
    if !stale(&cache, c.now) {
        return;
    }
    let Some(_lock) = take_lock(c.cache_path) else { return };
    // Another shell may have refreshed while this one waited for the lock.
    let mut cache = read_cache(c.cache_path, c.now).unwrap_or(cache);
    if !stale(&cache, c.now) {
        return;
    }
    // Stamp the attempt first: if this cannot be written, do not ask at all.
    cache.checked_at = c.now;
    if !write_cache(c.cache_path, &cache) {
        return;
    }
    if let Some(v) = fetch(BOUND) {
        cache.latest = v;
        let _ = write_cache(c.cache_path, &cache);
    }
}

/// Write the line to `w`; a closed or failing terminal is ignored, so the
/// notice can never change a command's exit code.
fn say(w: &mut dyn std::io::Write, line: &str) {
    let _ = writeln!(w, "{}", crate::ui::muted(line));
}

/// Called by `main` after a command succeeded and its output is flushed.
pub(crate) fn after_command(g: &crate::Globals, prefix: &[&str]) {
    use std::io::IsTerminal;
    let path = cache_path();
    let ctx = Ctx {
        current: env!("CARGO_PKG_VERSION"),
        now: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        json: g.json,
        quiet: g.quiet,
        stderr_tty: std::io::stderr().is_terminal(),
        stdout_tty: std::io::stdout().is_terminal(),
        excluded_command: prefix.first() == Some(&"upgrade") || crate::is_hidden_native(prefix),
        enabled: enabled_from(&crate::ui::read_prefs()),
        role: role_at(&Probe {
            state_home: &crate::envfile::state_home_dir(),
            etc: Path::new("/etc"),
            home: Path::new(&std::env::var("HOME").unwrap_or_default()),
            has_login: crate::credentials::load().is_some(),
            url_configured: crate::envfile::gateway_url_from_env().is_some(),
        }),
        cache_path: &path,
    };
    run(&ctx, &crate::commands::upgrade::latest_final_within, &mut |l| say(&mut std::io::stderr(), l));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const NOW: u64 = 1_800_000_000;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noo-update-notice-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ctx<'a>(path: &'a Path, current: &'a str) -> Ctx<'a> {
        Ctx {
            current,
            now: NOW,
            json: false,
            quiet: false,
            stderr_tty: true,
            stdout_tty: true,
            excluded_command: false,
            enabled: true,
            role: Role::Controller,
            cache_path: path,
        }
    }

    /// Run once; returns (lines printed, requests made).
    fn go(c: &Ctx, answer: Option<&str>) -> (Vec<String>, usize) {
        let calls = Cell::new(0);
        let mut out = Vec::new();
        run(c, &|_| { calls.set(calls.get() + 1); answer.map(str::to_string) }, &mut |l| out.push(l.to_string()));
        (out, calls.get())
    }

    fn seed(path: &Path, c: &Cache) {
        std::fs::write(path, serde_json::to_string(c).unwrap()).unwrap();
    }

    fn fresh(latest: &str) -> Cache {
        Cache { checked_at: NOW - 60, latest: latest.into(), ..Cache::default() }
    }

    #[test]
    fn shown_once_then_suppressed_for_a_day_then_again() {
        let d = dir("once");
        let p = d.join("c.json");
        seed(&p, &fresh("0.6.32"));
        let (out, calls) = go(&ctx(&p, "0.6.31"), None);
        assert_eq!(out, vec!["noo 0.6.32 is available (this is 0.6.31): noo upgrade --all"]);
        assert_eq!(calls, 0, "a fresh cache is not refreshed");
        assert!(go(&ctx(&p, "0.6.31"), None).0.is_empty(), "suppressed straight after");
        let mut later = ctx(&p, "0.6.31");
        later.now = NOW + DAY - 1;
        assert!(go(&later, None).0.is_empty(), "still inside the day");
        later.now = NOW + DAY + 1;
        assert_eq!(go(&later, None).0.len(), 1, "a day on, it names the release again");
    }

    #[test]
    fn a_newer_release_than_the_one_named_is_shown_at_once() {
        let d = dir("newer");
        let p = d.join("c.json");
        seed(&p, &Cache { notified: "0.6.32".into(), notified_at: NOW - 10, ..fresh("0.6.33") });
        assert_eq!(go(&ctx(&p, "0.6.31"), None).0.len(), 1);
    }

    #[test]
    fn silent_with_json_quiet_pipes_upgrade_and_hidden_commands() {
        let d = dir("gates");
        let p = d.join("c.json");
        for name in ["json", "quiet", "stderr", "stdout", "excluded"] {
            seed(&p, &Cache { checked_at: 1, latest: "0.6.32".into(), ..Cache::default() });
            let mut c = ctx(&p, "0.6.31");
            match name {
                "json" => c.json = true,
                "quiet" => c.quiet = true,
                "stderr" => c.stderr_tty = false,
                "stdout" => c.stdout_tty = false,
                _ => c.excluded_command = true,
            }
            let (out, calls) = go(&c, Some("0.6.40"));
            assert!(out.is_empty(), "{name}: no line");
            assert_eq!(calls, 0, "{name}: no request");
        }
    }

    #[test]
    fn a_node_or_seat_or_laptop_never_asks_the_release_host() {
        let d = dir("node");
        let p = d.join("c.json");
        let mut c = ctx(&p, "0.6.31");
        c.role = Role::Other;
        let (out, calls) = go(&c, Some("0.6.32"));
        assert!(out.is_empty());
        assert_eq!(calls, 0);
        assert!(!p.exists(), "and writes nothing");
    }

    #[test]
    fn config_off_means_no_request_and_no_notice() {
        let d = dir("off");
        let p = d.join("c.json");
        seed(&p, &Cache { checked_at: 1, latest: "0.6.32".into(), ..Cache::default() });
        let mut c = ctx(&p, "0.6.31");
        c.enabled = enabled_from(&serde_json::json!({"update_check": false}));
        assert!(!c.enabled);
        let (out, calls) = go(&c, Some("0.6.40"));
        assert!(out.is_empty());
        assert_eq!(calls, 0);
        assert!(enabled_from(&serde_json::json!({})), "on by default");
        assert!(enabled_from(&serde_json::json!({"update_check": true})));
    }

    #[test]
    fn the_refresh_is_once_a_day_and_a_failure_waits_a_day() {
        let d = dir("refresh");
        let p = d.join("c.json");
        let (out, calls) = go(&ctx(&p, "0.6.31"), None);
        assert!(out.is_empty(), "nothing cached yet: nothing to say");
        assert_eq!(calls, 1);
        assert_eq!(go(&ctx(&p, "0.6.31"), Some("0.6.32")).1, 0, "a failed attempt is not retried inside a day");
        let mut later = ctx(&p, "0.6.31");
        later.now = NOW + DAY;
        let (_, calls) = go(&later, Some("0.6.32"));
        assert_eq!(calls, 1);
        later.now = NOW + DAY + 5;
        let (out, calls) = go(&later, None);
        assert_eq!(calls, 0);
        assert_eq!(out.len(), 1, "the answer the refresh cached is what the next command shows");
    }

    #[test]
    fn an_unwritable_cache_asks_nothing() {
        let d = dir("ro");
        let blocker = d.join("file");
        std::fs::write(&blocker, "x").unwrap();
        let p = blocker.join("c.json"); // a directory component that is a file
        let (out, calls) = go(&ctx(&p, "0.6.31"), Some("0.6.32"));
        assert!(out.is_empty());
        assert_eq!(calls, 0, "no stamp, no request: no retry on every command");
    }

    #[test]
    fn corrupt_or_future_cache_is_ignored_silently() {
        let d = dir("bad");
        let p = d.join("c.json");
        std::fs::write(&p, "{not json").unwrap();
        let (out, calls) = go(&ctx(&p, "0.6.31"), Some("0.6.32"));
        assert!(out.is_empty());
        assert_eq!(calls, 1, "treated as empty: one refresh");
        seed(&p, &Cache { checked_at: NOW + 99_999, latest: "0.6.32".into(), ..Cache::default() });
        let (out, _) = go(&ctx(&p, "0.6.31"), Some("0.6.30"));
        assert!(out.is_empty(), "a cache from the future is not believed");
    }

    #[test]
    fn rc_final_and_downgrade_rules() {
        assert!(notice_line("0.6.31", "0.6.32-rc.1", Role::Controller).is_none(), "a final never advertises an rc");
        assert!(notice_line("0.6.32-rc.1", "0.6.32", Role::Controller).is_some(), "an rc is told about its final");
        assert!(notice_line("0.6.31-rc.2", "0.6.32", Role::Controller).is_some());
        assert!(notice_line("0.6.31", "0.6.31", Role::Controller).is_none());
        assert!(notice_line("0.6.32", "0.6.31", Role::Controller).is_none(), "no downgrade notice");
        assert!(notice_line("0.6.32-rc.1", "0.6.31", Role::Controller).is_none());
        assert!(notice_line("0.6.31", "garbage", Role::Controller).is_none());
        assert!(notice_line("0.6.31", "", Role::Controller).is_none());
    }

    #[test]
    fn a_hanging_server_costs_at_most_the_bound_and_is_silent() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/releases/latest", l.local_addr().unwrap());
        // Accept and never answer; detached, the test does not wait for it.
        std::thread::spawn(move || {
            let held = l.accept();
            std::thread::sleep(Duration::from_secs(10));
            drop(held);
        });
        let start = std::time::Instant::now();
        let got = crate::commands::upgrade::latest_final_at(&url, BOUND);
        assert!(got.is_none());
        assert!(start.elapsed() < Duration::from_secs(5), "bounded: {:?}", start.elapsed());
    }

    #[test]
    fn main_runs_it_after_the_pager_and_only_on_success() {
        let own = crate::test_src::own_code(include_str!("main.rs"));
        let body = crate::test_src::fn_body(&own, "fn main()");
        let after = body.find("update_notice::after_command(").expect("the call");
        let pager = body[..after].rfind("ui::pager_finish();").expect("the pager is flushed first");
        assert!(body[pager..after].contains("code == 0"), "success only: {body}");
    }

    #[test]
    fn a_readable_but_unwritable_cache_neither_prints_nor_asks() {
        // A symlink at the final path reads fine and is never written: the
        // shape of a root-owned file or a read-only home, without needing
        // to be unprivileged.
        let d = dir("link");
        let target = d.join("real.json");
        seed(&target, &Cache { checked_at: 1, latest: "0.6.32".into(), ..Cache::default() });
        let p = d.join("c.json");
        std::os::unix::fs::symlink(&target, &p).unwrap();
        for _ in 0..3 {
            let (out, calls) = go(&ctx(&p, "0.6.31"), Some("0.6.40"));
            assert!(out.is_empty(), "never nags when it cannot record the notice");
            assert_eq!(calls, 0);
        }
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_symlink(), "the link is left alone");
        assert!(std::fs::read_to_string(&target).unwrap().contains("\"checked_at\":1"), "and so is its target");
    }

    #[test]
    fn the_cache_is_private_and_written_atomically() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("mode");
        let p = d.join("c.json");
        go(&ctx(&p, "0.6.31"), Some("0.6.32"));
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let strays: Vec<_> = std::fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(strays, vec!["c.json".to_string()], "no temp or lock file left behind: {strays:?}");
    }

    #[test]
    fn shells_starting_together_make_one_request() {
        let d = dir("lock");
        let p = d.join("c.json");
        let held = p.with_extension("checking");
        std::fs::write(&held, "").unwrap();
        assert_eq!(go(&ctx(&p, "0.6.31"), Some("0.6.32")).1, 0, "another shell is checking");
        let old = std::time::SystemTime::now() - Duration::from_secs(120);
        std::fs::File::options().write(true).open(&held).unwrap().set_modified(old).unwrap();
        assert_eq!(go(&ctx(&p, "0.6.31"), Some("0.6.32")).1, 1, "a dead shell's lock is replaced");
        assert!(!held.exists(), "and released");
    }

    #[test]
    fn a_failing_stderr_cannot_change_the_exit_path() {
        struct Gone;
        impl std::io::Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(5))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::from_raw_os_error(5))
            }
        }
        say(&mut Gone, "noo 0.6.32 is available");
        let mut ok = Vec::new();
        say(&mut ok, "noo 0.6.32 is available");
        assert!(String::from_utf8(ok).unwrap().contains("noo 0.6.32 is available"));
    }

    #[test]
    fn the_line_goes_to_stderr_never_stdout_and_never_panics() {
        let own = crate::test_src::own_code(include_str!("update_notice.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn after_command(");
        assert!(body.contains("std::io::stderr()"), "{body}");
        for bad in ["println!", "eprintln!", "say(&mut std::io::stdout()"] {
            assert!(!body.contains(bad), "{bad}: {body}");
        }
        assert!(crate::test_src::fn_body(&own, "fn say(").contains("let _ = writeln!"));
    }

    /// The role decision, on real directories: only the install's own marker
    /// pair makes a controller, wherever the process stands.
    #[test]
    fn only_a_real_controller_install_counts() {
        let d = dir("role");
        let ctl = d.join("controller");
        std::fs::create_dir_all(&ctl).unwrap();
        std::fs::write(ctl.join(".noo-standalone"), "standalone\n").unwrap();
        std::fs::write(ctl.join("docker-compose.cluster.yml"), "services: {}\n").unwrap();
        assert!(controller_at(&ctl), "a controller install");
        // A node (agent state only), a seat, a laptop: no marker in the state home.
        for (name, files) in [("node", vec!["agent.env"]), ("seat", vec!["seat.env"]), ("laptop", vec![])] {
            let h = d.join(name);
            std::fs::create_dir_all(&h).unwrap();
            for f in files {
                std::fs::write(h.join(f), "x\n").unwrap();
            }
            assert!(!controller_at(&h), "{name}");
        }
        // A laptop standing in a checkout (.env + noomesh.yaml): not a controller.
        let co = d.join("checkout");
        std::fs::create_dir_all(&co).unwrap();
        std::fs::write(co.join(".env"), "A=1\n").unwrap();
        std::fs::write(co.join("noomesh.yaml"), "x: 1\n").unwrap();
        assert!(!controller_at(&co), "a checkout is source, not an install");
        // A half-written marker is not an install either.
        let half = d.join("half");
        std::fs::create_dir_all(&half).unwrap();
        std::fs::write(half.join(".noo-standalone"), "").unwrap();
        assert!(!controller_at(&half));
    }

    #[test]
    fn the_role_is_never_read_from_the_working_directory() {
        let own = crate::test_src::own_code(include_str!("update_notice.rs"));
        for bad in ["role::detect", "repo_root", "current_dir", "NOO_REPO_ROOT"] {
            assert!(!own.contains(bad), "{bad}");
        }
        let body = crate::test_src::fn_body(&own, "pub(crate) fn after_command(");
        assert!(body.contains("role_at(&Probe"), "{body}");
        assert!(body.contains("state_home: &crate::envfile::state_home_dir()"), "{body}");
    }

    /// One machine on disk: a state home, an `/etc`, a `$HOME`.
    struct Box_ {
        state: PathBuf,
        etc: PathBuf,
        home: PathBuf,
    }

    fn machine(d: &Path, name: &str, files: &[(&str, &str)]) -> Box_ {
        let root = d.join(name);
        let m = Box_ { state: root.join("state"), etc: root.join("etc"), home: root.join("home") };
        for dir in [&m.state, &m.etc, &m.home] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for (rel, body) in files {
            let (base, rel) = if let Some(r) = rel.strip_prefix("state/") {
                (&m.state, r)
            } else if let Some(r) = rel.strip_prefix("home/") {
                (&m.home, r)
            } else {
                (&m.etc, rel.strip_prefix("etc/").unwrap_or(rel))
            };
            let path = base.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        m
    }

    fn role(m: &Box_, has_login: bool, url_configured: bool) -> Role {
        role_at(&Probe { state_home: &m.state, etc: &m.etc, home: &m.home, has_login, url_configured })
    }

    const CONTROLLER: [(&str, &str); 2] = [("state/.noo-standalone", "standalone\n"), ("state/docker-compose.cluster.yml", "services: {}\n")];

    #[test]
    fn the_role_per_machine_on_real_directories() {
        let d = dir("roles");
        assert_eq!(role(&machine(&d, "controller", &CONTROLLER), false, false), Role::Controller);
        // A controller that is also a node (its own agent) is still the controller.
        let mut both = CONTROLLER.to_vec();
        both.push(("etc/noo/node-name", "n1\n"));
        assert_eq!(role(&machine(&d, "both", &both), true, true), Role::Controller);
        for (name, files) in [
            ("node", vec![("etc/noo/node-name", "n1\n")]),
            ("prepped-node", vec![("etc/noo/host-prepped", "")]),
            ("enrolled-node", vec![("etc/noo/controller-url", "https://c:8080\n")]),
            ("node-agent", vec![("etc/noo-node-agent.env", "A=1\n")]),
            ("seat", vec![("etc/noo-seat/seat.env", "A=1\n")]),
            ("mac-node", vec![("home/noomesh/birth.key", "k")]),
        ] {
            let m = machine(&d, name, &files);
            assert_eq!(role(&m, false, false), Role::Other, "{name}");
            assert_eq!(role(&m, true, true), Role::Other, "{name} that also has a login stays silent");
        }
        let laptop = machine(&d, "laptop", &[]);
        assert_eq!(role(&laptop, true, false), Role::Standalone, "a login");
        assert_eq!(role(&laptop, false, true), Role::Standalone, "a configured controller URL");
        assert_eq!(role(&laptop, false, false), Role::Other, "nothing configured: a container or CI job");
        // A stray checkout fingerprint is not a controller and not a reason to ask.
        let co = machine(&d, "checkout", &[("state/.env", "A=1\n"), ("state/noomesh.yaml", "x: 1\n")]);
        assert_eq!(role(&co, false, false), Role::Other);
        assert_eq!(role(&co, true, false), Role::Standalone);
    }

    #[test]
    fn the_markers_match_what_the_installs_write() {
        assert_eq!(crate::commands::kiosk_seat::SEAT_DIR, "/etc/noo-seat");
        assert_eq!(crate::envfile::ENROLLED_CONTROLLER_URL, "/etc/noo/controller-url");
    }

    #[test]
    fn a_standalone_cli_asks_and_says_the_cli_only_command() {
        let d = dir("standalone");
        let p = d.join("c.json");
        seed(&p, &Cache { checked_at: NOW - 60, latest: "0.6.33".into(), ..Cache::default() });
        let mut c = ctx(&p, "0.6.32");
        c.role = Role::Standalone;
        let (out, calls) = go(&c, None);
        assert_eq!(out, vec!["noo 0.6.33 is available (this is 0.6.32): noo upgrade"]);
        assert_eq!(calls, 0);
        // And the refresh is the same once-a-day request.
        let p2 = d.join("c2.json");
        let mut c2 = ctx(&p2, "0.6.32");
        c2.role = Role::Standalone;
        assert_eq!(go(&c2, Some("0.6.33")).1, 1);
        assert_eq!(go(&c2, Some("0.6.33")).1, 0);
        // The controller keeps its own wording.
        assert_eq!(notice_line("0.6.32", "0.6.33", Role::Controller).unwrap(), "noo 0.6.33 is available (this is 0.6.32): noo upgrade --all");
        assert_eq!(notice_line("0.6.32", "0.6.33", Role::Standalone).unwrap(), "noo 0.6.33 is available (this is 0.6.32): noo upgrade");
    }

    #[test]
    fn a_node_or_an_unconfigured_binary_makes_no_request() {
        let d = dir("other");
        for name in ["node", "unconfigured"] {
            let p = d.join(format!("{name}.json"));
            let mut c = ctx(&p, "0.6.32");
            c.role = Role::Other;
            let (out, calls) = go(&c, Some("0.6.33"));
            assert!(out.is_empty(), "{name}");
            assert_eq!(calls, 0, "{name}");
            assert!(!p.exists(), "{name}");
        }
    }

    #[test]
    fn the_refresh_request_sends_nothing_that_identifies_the_install() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/releases/latest", l.local_addr().unwrap());
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let loc = "Location: https://example.invalid/releases/tag/noo-cli-v0.6.33\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s.write_all(format!("HTTP/1.1 302 Found\r\n{loc}").as_bytes()).unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let got = crate::commands::upgrade::latest_final_at_as(&url, BOUND, Some(crate::commands::upgrade::NOTICE_USER_AGENT));
        assert_eq!(got.as_deref(), Some("0.6.33"));
        let req = srv.join().unwrap().to_ascii_lowercase();
        let mut lines = req.split("\r\n");
        assert!(lines.next().unwrap().starts_with("head /releases/latest "), "a HEAD of the public page: {req}");
        for h in lines.filter(|l| !l.is_empty()) {
            let name = h.split(':').next().unwrap();
            assert!(["host", "user-agent", "accept"].contains(&name), "header {name} must not be sent: {req}");
        }
        assert!(req.contains("user-agent: noo\r\n"), "{req}");
        assert_eq!(crate::commands::upgrade::NOTICE_USER_AGENT, "noo", "no version, no install id");
        let own = include_str!("commands/upgrade.rs");
        let body = crate::test_src::fn_body(own, "pub(crate) fn latest_final_within(");
        assert!(body.contains("Some(NOTICE_USER_AGENT)"), "{body}");
    }
}
