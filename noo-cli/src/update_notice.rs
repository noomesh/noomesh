// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The unprompted "a newer release is available" line.
//!
//! `noo upgrade --check` answers the question when asked; this answers it
//! when a person is simply using the CLI. The rules, each with a test:
//!
//! * It never slows or fails a command. The line comes from a CACHED answer
//!   (`update_check.json`, next to `cli.json`). The cache is refreshed at
//!   most once per 24 h, AFTER the command's own work and after the line is
//!   printed, by one request bounded to [`BOUND`] (connect + read). Any
//!   error is silent. The attempt is stamped BEFORE the request, so a failure
//!   (or a cache that cannot be written) waits a day instead of retrying on
//!   every command.
//! * Only when a person is looking: stderr, only when stderr and stdout are
//!   both terminals, never with `--json` or `--quiet`, never inside
//!   `noo upgrade`, never for a hidden/internal command, once per 24 h per
//!   release.
//! * Only a CONTROLLER's CLI asks the release source. Nodes and seats get
//!   their CLI from the controller's bundle and never contact the vendor
//!   host; a laptop's CLI says nothing. No normal command's response carries
//!   the controller's version, so a node says nothing either.
//! * The request is the one `noo upgrade --check` makes (github.com's
//!   `releases/latest` redirect): nothing about the user or install is sent.
//! * Off switch: `noo config set cli '{"update_check":false}'`.
//! * A final never advertises a pre-release; an rc advertises a newer final
//!   ([`crate::commands::upgrade::cmp_cli_semver`] orders them); no downgrade
//!   notices; a corrupt, future-dated or unwritable cache is ignored.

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
    /// This box is a controller (the only role that asks the release source).
    pub controller: bool,
    pub cache_path: &'a Path,
}

pub(crate) fn cache_path() -> PathBuf {
    crate::ui::prefs_path().with_file_name(CACHE_FILE)
}

pub(crate) fn enabled_from(prefs: &serde_json::Value) -> bool {
    prefs.get(PREF_KEY).and_then(|v| v.as_bool()) != Some(false)
}

fn eligible(c: &Ctx) -> bool {
    c.enabled && c.controller && !c.json && !c.quiet && c.stderr_tty && c.stdout_tty && !c.excluded_command
}

/// Corrupt, or stamped in the future (clock moved, file copied): no cache.
fn read_cache(path: &Path, now: u64) -> Option<Cache> {
    let c: Cache = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    (c.checked_at <= now && c.notified_at <= now).then_some(c)
}

fn write_cache(path: &Path, c: &Cache) -> bool {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    serde_json::to_string(c).ok().is_some_and(|s| std::fs::write(path, s).is_ok())
}

/// The notice for `latest`, or None: not newer (equal, older: no downgrade
/// notice, unparsable) or a pre-release offered to a final.
fn notice_line(current: &str, latest: &str) -> Option<String> {
    use std::cmp::Ordering;
    if latest.is_empty() || (latest.contains('-') && !current.contains('-')) {
        return None;
    }
    (crate::commands::upgrade::cmp_cli_semver(current, latest) == Some(Ordering::Less))
        .then(|| format!("noo {latest} is available (this is {current}): noo upgrade --all"))
}

/// Print the cached notice (once per 24 h per release), then refresh a stale
/// cache. `emit` gets the line; `fetch` is the one bounded request.
pub(crate) fn run(c: &Ctx, fetch: &dyn Fn(Duration) -> Option<String>, emit: &mut dyn FnMut(&str)) {
    if !eligible(c) {
        return;
    }
    let mut cache = read_cache(c.cache_path, c.now).unwrap_or_default();
    if let Some(line) = notice_line(c.current, &cache.latest) {
        if cache.notified != cache.latest || c.now >= cache.notified_at + DAY {
            emit(&line);
            cache.notified = cache.latest.clone();
            cache.notified_at = c.now;
            let _ = write_cache(c.cache_path, &cache);
        }
    }
    if c.now < cache.checked_at + DAY && cache.checked_at != 0 {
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

/// Called by `main` after a command succeeded and its output is flushed.
pub(crate) fn after_command(g: &crate::Globals, prefix: &[&str]) {
    use std::io::IsTerminal;
    let path = cache_path();
    let mut ctx = Ctx {
        current: env!("CARGO_PKG_VERSION"),
        now: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        json: g.json,
        quiet: g.quiet,
        stderr_tty: std::io::stderr().is_terminal(),
        stdout_tty: std::io::stdout().is_terminal(),
        excluded_command: prefix.first() == Some(&"upgrade") || crate::is_hidden_native(prefix),
        enabled: enabled_from(&crate::ui::read_prefs()),
        controller: false,
        cache_path: &path,
    };
    // The role probe stats files: only when every other gate already passed.
    if !eligible(&Ctx { controller: true, ..ctx }) {
        return;
    }
    ctx.controller = crate::role::detect().controller.is_some();
    run(&ctx, &crate::commands::upgrade::latest_final_within, &mut |l| eprintln!("{}", crate::ui::muted(l)));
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
            controller: true,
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
        c.controller = false;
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
        assert!(notice_line("0.6.31", "0.6.32-rc.1").is_none(), "a final never advertises an rc");
        assert!(notice_line("0.6.32-rc.1", "0.6.32").is_some(), "an rc is told about its final");
        assert!(notice_line("0.6.31-rc.2", "0.6.32").is_some());
        assert!(notice_line("0.6.31", "0.6.31").is_none());
        assert!(notice_line("0.6.32", "0.6.31").is_none(), "no downgrade notice");
        assert!(notice_line("0.6.32-rc.1", "0.6.31").is_none());
        assert!(notice_line("0.6.31", "garbage").is_none());
        assert!(notice_line("0.6.31", "").is_none());
    }

    #[test]
    fn a_hanging_server_costs_at_most_the_bound_and_is_silent() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/releases/latest", l.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            // Accept and never answer.
            let held = l.accept();
            std::thread::sleep(Duration::from_secs(4));
            drop(held);
        });
        let start = std::time::Instant::now();
        let got = crate::commands::upgrade::latest_final_at(&url, BOUND);
        assert!(got.is_none());
        assert!(start.elapsed() < Duration::from_secs(4), "bounded: {:?}", start.elapsed());
        let _ = t.join();
    }

    #[test]
    fn main_runs_it_after_the_pager_and_only_on_success() {
        let own = crate::test_src::own_code(include_str!("main.rs"));
        let body = crate::test_src::fn_body(&own, "fn main()");
        let after = body.find("update_notice::after_command(").expect("the call");
        let pager = body[..after].rfind("ui::pager_finish();").expect("the pager is flushed first");
        assert!(after - pager < 120, "{body}");
        assert!(body[pager..after].contains("code == 0"), "success only: {body}");
    }

    #[test]
    fn only_a_controller_probe_gates_the_request() {
        let own = crate::test_src::own_code(include_str!("update_notice.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn after_command(");
        assert!(body.contains("crate::role::detect().controller.is_some()"), "{body}");
    }
}
