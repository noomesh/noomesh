// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! A ratchet on the gateway's polling timers.
//!
//! A timer is a place the gateway learns of a change late. Every timer is
//! either pinned here with a class and a reason, or counted per file, so a
//! new one cannot arrive unnoticed. The principle: events wake, state
//! decides, timers resync. A new poll should wake on an event and keep a
//! timer only as the fallback that catches a lost event.
//!
//! Two tiers, the same as `node-agent-go/internal/timerratchet`:
//!
//! 1. `NAMED`: each entry is keyed by (file, CONST_NAME) with a pinned value
//!    in seconds, a class and a reason. A longer value fails, a name that is
//!    gone fails as stale, an empty class or reason fails. A shorter value
//!    passes and the failure output of any other row carries a hint to lower
//!    the pin.
//! 2. `COUNTS`: for every other file, the number of timer sites (`sleep(`,
//!    `interval(`, `interval_at(`) plus the timer-named constants, statics and
//!    one-line literal functions that are not in `NAMED`. A file not listed
//!    may have none; a raised count fails.
//!
//! A timer-named item is a `const` or `static` of a numeric type or
//! `Duration`, or a `fn` whose body is one number, whose name holds one of
//! `KEYWORDS`. Comments and `#[cfg(test)]` items are not read
//! (`crate::test_src::own_code`), and neither are test files.
//!
//! Out of scope: the CLI's polls (`noo-cli`, which has its own readers of the
//! clock) and the node agent (its own ratchet is in Go). A green run here says
//! nothing about either. Timeouts are not timers in this sense and are not
//! counted unless their name holds a keyword.

use std::collections::BTreeMap;
use std::path::Path;

/// (file under `src/`, constant or function name, most seconds it may be,
/// class, reason). Sorted by (file, name). Lower a value when the timer
/// shrinks; never raise one.
type Named = (&'static str, &'static str, f64, &'static str, &'static str);

/// What a pinned timer is for.
const CLASSES: &[&str] = &["Debounce", "Backoff", "Resync", "ExternalPoll", "Protocol"];

/// Name parts that mark an item as a timer.
const KEYWORDS: &[&str] = &[
    "INTERVAL", "TTL", "POLL", "TICK", "EVERY", "DELAY", "PERIOD", "BACKOFF", "GRACE", "DEBOUNCE", "SPACING", "STALE",
    "THRESHOLD", "COALESCE", "RESYNC",
];

/// The calls that make a timer.
const SITE_CALLS: &[&str] = &["sleep(", "interval(", "interval_at("];

/// Number types a timer-named constant may have, besides `Duration`.
const NUMBER_TYPES: &[&str] = &["u64", "u32", "u16", "i64", "i32", "f64", "usize", "isize"];

const NAMED: &[Named] = &[
    ("autonomy_evaluators.rs", "COMPANION_OFFLINE_THRESHOLD_SECS", 900.0, "Protocol", "a companion device heartbeats rarely, so it is called offline only after this long without one"),
    ("autonomy_evaluators.rs", "EDGE_OFFLINE_THRESHOLD_SECS", 300.0, "Protocol", "an edge node heartbeats less often than a worker, so it is called offline only after this long without one"),
    ("autonomy_evaluators.rs", "WORKER_OFFLINE_THRESHOLD_SECS", 120.0, "Protocol", "a worker node is called offline after this long without a heartbeat; the heartbeat period is the contract"),
    ("autonomy_loop.rs", "MASTER_TICK_SECS", 30.0, "Resync", "the autonomy loop looks for a due location this often; per-location intervals are minutes or hours"),
    ("caller_assertion.rs", "TTL_SECS", 60.0, "Protocol", "how long a caller assertion sent to a bridged MCP server stays valid: the bound on a copied token, not a poll"),
    ("config.rs", "default_drives_poll_interval", 300.0, "ExternalPoll", "a drive does not tell us when a file changes, so it is listed on this period"),
    ("config.rs", "default_folders_poll_interval", 60.0, "ExternalPoll", "a watched folder does not tell us when a file changes, so it is listed on this period"),
    ("config.rs", "default_gpu_recovery_interval_secs", 60.0, "Resync", "the controller node's heartbeat wakes the GPU recovery check; this look finds what the host helper reports while no beat arrives. An operator setting (gpu_recovery), default pinned here"),
    ("config.rs", "default_placement_stuck_interval_secs", 300.0, "Resync", "a placement its node reports not running is found on this period; the node going wrong is no event. An operator setting (alerts), default pinned here"),
    ("config.rs", "default_seat_display_debounce_secs", 300.0, "Debounce", "a seat display down this long pages, so a roll or bundle apply that restarts it never does. An operator setting (alerts), default pinned here"),
    ("config.rs", "default_seat_watch_interval_secs", 60.0, "Resync", "a seat's last heartbeat is looked at on this period; a seat going quiet is no event. An operator setting (alerts), default pinned here"),
    ("coordinator/backend.rs", "NON_CHAT_CACHE_TTL", 30.0, "Resync", "the non-chat placement cache is dropped by a change; this expiry catches a change that did not reach this process"),
    ("coordinator/classes.rs", "CACHE_TTL", 30.0, "Resync", "the class and placement cache is dropped by a change; this expiry catches a change that did not reach this process"),
    ("coordinator/classes.rs", "HEARTBEAT_INTERVAL_SECS", 30.0, "Protocol", "the node heartbeat period the routing health rule is measured in; a node agent's default"),
    ("feed.rs", "COALESCE", 0.1, "Debounce", "a burst of change messages for one kind becomes one listener run plus one trailing run"),
    ("feed.rs", "SUBSCRIBE_RETRY_DELAY", 30.0, "Backoff", "the change-feed subscribe is retried this often when it fails or ends; messages are not replayed, so a reconnect resync covers the gap"),
    ("mail_notice.rs", "COUNTS_TTL", 30.0, "Resync", "a mailbox's kept unread counts are dropped by any mail change in this process; this expiry catches a change another gateway process made"),
    ("mail_notice.rs", "NOTICE_SPACING", 60.0, "Debounce", "the least time between two mail notices for one mailbox, so a burst of mail is one notice"),
    ("mail_notice.rs", "SHARED_SPACING", 600.0, "Debounce", "the least time between two mail notices to one key whose calls state no mailbox"),
    ("mcp_files.rs", "JANITOR_INTERVAL_SECS", 300.0, "Resync", "removes returned files past their retention; the passing of time is not an event, and readers already refuse an expired file, so this only frees the bytes"),
    ("mcp_session.rs", "BRIDGED_RESYNC", 300.0, "Resync", "how long one look at an MCP session's bridged tools is trusted; a registry write or a node's tools report wakes the look at once, so this catches only a role or team change and another gateway's write"),
    ("mesh/gossip.rs", "ANNOUNCE_INTERVAL", 30.0, "Resync", "a node's resource announce is a periodic hint, not an event"),
    ("mesh/gossip.rs", "PEER_TTL_SECS", 90.0, "Protocol", "a peer that has not announced for this long is dropped; three announce periods"),
    ("mesh/gossip.rs", "PRUNE_INTERVAL", 60.0, "Resync", "how often silent peers are swept out of the table"),
    ("node_presence.rs", "MARK_TTL_SECS", 600.0, "Protocol", "a disconnect mark is believed this long at most; past it the heartbeat age and the KV expiry decide alone"),
    ("node_presence.rs", "RETRY_DELAY", 5.0, "Debounce", "after a node's tunnel closes and its agent does not answer, it is dialled once more this long later before it is shown disconnected, so a restarting agent or a blip is not"),
    ("node_reachability.rs", "INTERVAL_SECS", 120.0, "ExternalPoll", "dials every node to learn whether it answers; a node cannot tell us it became unreachable"),
    ("node_reachability.rs", "STARTUP_GRACE_SECS", 90.0, "Debounce", "gives the fleet time to come up before anything is judged"),
    ("node_reachability.rs", "TRIGGER_RETRY_DELAY_SECS", 5.0, "Backoff", "a registration-triggered probe waits this long before its one retry"),
    ("node_reachability.rs", "TRIGGER_SPACING_SECS", 10.0, "Debounce", "the least time between two registration-triggered probes of one node"),
    ("scheduler_engine.rs", "DISPATCH_INTERVAL_SECS", 2.0, "Resync", "the dispatch pass runs on a wake; this tick finds a job queued by another process"),
    ("scheduler_engine.rs", "JANITOR_INTERVAL_SECS", 300.0, "Resync", "sweeps finished-job records that no event removes"),
    ("scheduler_engine.rs", "REAP_INTERVAL_SECS", 30.0, "Resync", "finds jobs whose node stopped reporting; the node going quiet is not an event"),
    ("scheduler_engine.rs", "WAKE_COALESCE", 0.1, "Debounce", "a burst of dispatch wakes becomes one pass"),
];

/// (file under `src/`, count): timer sites and timer-named items outside
/// `NAMED`. Sorted by file. Regenerate by running the test: its failure
/// output prints the table the tree has today. Paste it only after lowering
/// counts; a regenerate that raises one is the change this test exists to
/// stop.
const COUNTS: &[(&str, usize)] = &[
    ("addon_access.rs", 1),
    ("addon_delegation.rs", 1),
    ("addon_hmac_refusal.rs", 1),
    ("addon_ui.rs", 3),
    ("addon_ws.rs", 3),
    ("agent_mail_lean.rs", 1),
    ("agent_messages.rs", 4),
    ("agent_roles.rs", 1),
    ("audit_head_export.rs", 1),
    ("audit_spool.rs", 2),
    ("audit_verify.rs", 2),
    ("auth.rs", 4),
    ("autonomy_audit.rs", 2),
    ("autonomy_evaluators.rs", 16),
    ("backend_metrics.rs", 2),
    ("backup_completion.rs", 1),
    ("backup_overdue.rs", 1),
    ("bus_principal.rs", 2),
    ("cache.rs", 4),
    ("channels/telegram.rs", 4),
    ("chat_affinity.rs", 1),
    ("cluster_token_v2.rs", 1),
    ("context_cut.rs", 1),
    ("controller_hmac_refusal.rs", 1),
    ("coordinator/agent_loop.rs", 5),
    ("coordinator/backend.rs", 1),
    ("coordinator/session.rs", 1),
    ("coordinator/summary.rs", 1),
    ("coordinator/turn_cancel.rs", 2),
    ("dependency_watchdog.rs", 3),
    ("dlq_drain.rs", 1),
    ("embed_jobs.rs", 5),
    ("embedding_client.rs", 1),
    ("embedding_spaces.rs", 1),
    ("erasure_archive.rs", 2),
    ("fd_watch.rs", 2),
    ("feed.rs", 2),
    ("google_chat_pubsub.rs", 3),
    ("harness/driver.rs", 2),
    ("harness/egress_selftest.rs", 2),
    ("harness/jail.rs", 1),
    ("harness_main.rs", 3),
    ("heartbeat_actions.rs", 2),
    ("heartbeat_loop.rs", 4),
    ("heartbeat_reconcile.rs", 3),
    ("inference_batch.rs", 6),
    ("integrations/sync.rs", 1),
    ("legacy_lanes.rs", 5),
    ("loop_health.rs", 3),
    ("main.rs", 1),
    ("managed_loop.rs", 2),
    ("mcp_external.rs", 1),
    ("mcp_protocol.rs", 1),
    ("mcp_session.rs", 2),
    ("mcp_user_tasks.rs", 1),
    ("mesh/gossip.rs", 2),
    ("middleware.rs", 1),
    ("node_agent_auth.rs", 3),
    ("node_presence.rs", 1),
    ("node_reachability.rs", 3),
    ("operator_alert.rs", 2),
    ("operator_auth.rs", 1),
    ("ops.rs", 2),
    ("perspective.rs", 1),
    ("placement_stuck.rs", 1),
    ("preflight.rs", 2),
    ("recall_archive_loop.rs", 2),
    ("repo/backend_unplaced.rs", 1),
    ("request_trace.rs", 4),
    ("role_capability.rs", 1),
    ("routes/admin.rs", 2),
    ("routes/cluster.rs", 1),
    ("routes/grafana_ds.rs", 1),
    ("routes/kiosk.rs", 3),
    ("routes/ops.rs", 1),
    ("routes/raw_chat.rs", 4),
    ("routes/reservations.rs", 2),
    ("routes/ui.rs", 1),
    ("scheduler_completions.rs", 1),
    ("scheduler_engine.rs", 5),
    ("seat_watch.rs", 1),
    ("service_keys.rs", 3),
    ("settings.rs", 1),
    ("state.rs", 4),
    ("task_events.rs", 5),
    ("tasks.rs", 2),
    ("tools.rs", 1),
    ("tunnel.rs", 2),
    ("usage.rs", 1),
    ("wait.rs", 1),
    ("websocket.rs", 3),
    ("worker_client.rs", 1),
    ("worker_delegation.rs", 3),
    ("ws_agent.rs", 1),
    ("ws_collab.rs", 1),
];

struct Item {
    name: String,
    secs: Option<f64>,
}

struct FileScan {
    sites: usize,
    items: Vec<Item>,
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Calls to `sleep(`, `interval(` and `interval_at(` that are not the tail of
/// a longer name (`heartbeat_interval(` is not one).
fn count_sites(code: &str) -> usize {
    let bytes = code.as_bytes();
    let mut n = 0;
    for needle in SITE_CALLS {
        let mut from = 0;
        while let Some(off) = code[from..].find(needle) {
            let at = from + off;
            if at == 0 || !is_ident(bytes[at - 1]) {
                n += 1;
            }
            from = at + needle.len();
        }
    }
    n
}

/// `pub`, `pub(crate)` and `pub(super)` are not part of what an item is.
fn strip_pub(t: &str) -> &str {
    match t.strip_prefix("pub") {
        Some(r) if r.starts_with('(') => match r.find(')') {
            Some(k) => r[k + 1..].trim_start(),
            None => r,
        },
        Some(r) => r.trim_start(),
        None => t,
    }
}

/// A number, or a product of numbers (`5 * 60`). Anything else is unread.
fn num(s: &str) -> Option<f64> {
    let s: String = s.trim().chars().filter(|c| *c != '_').collect();
    if let Ok(f) = s.parse::<f64>() {
        return Some(f);
    }
    if s.contains('*') {
        let mut product = 1.0;
        for part in s.split('*') {
            product *= part.trim().parse::<f64>().ok()?;
        }
        return Some(product);
    }
    None
}

/// The seconds a constant's value spells: `Duration::from_secs(30)`,
/// `Duration::from_millis(100)`, or a bare number.
fn value_secs(v: &str) -> Option<f64> {
    for (prefix, per_sec) in [("Duration::from_secs(", 1.0), ("Duration::from_millis(", 1000.0), ("Duration::from_secs_f64(", 1.0)] {
        if let Some(r) = v.strip_prefix(prefix) {
            let end = r.find(')')?;
            return num(&r[..end]).map(|x| x / per_sec);
        }
    }
    num(v)
}

/// One line as a timer-named item: its name and its value in seconds (None
/// when the value is not a plain number).
fn item(line: &str) -> Option<(String, Option<f64>)> {
    let t = strip_pub(line.trim());
    if t.starts_with("const ") || t.starts_with("static ") {
        let rest = t.split_once(' ')?.1.trim();
        let colon = rest.find(':')?;
        let name = rest[..colon].trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
            return None;
        }
        if !KEYWORDS.iter().any(|k| name.contains(k)) {
            return None;
        }
        let eq = rest.find('=')?;
        if eq <= colon {
            return None;
        }
        let ty = rest[colon + 1..eq].trim();
        if !(NUMBER_TYPES.contains(&ty) || ty == "Duration") {
            return None;
        }
        let value = rest[eq + 1..].split(';').next().unwrap_or("").trim();
        return Some((name.to_string(), value_secs(value)));
    }
    if let Some(rest) = t.strip_prefix("fn ") {
        let paren = rest.find('(')?;
        let name = rest[..paren].trim();
        let upper = name.to_uppercase();
        if !KEYWORDS.iter().any(|k| upper.contains(k)) {
            return None;
        }
        let open = t.rfind('{')?;
        let close = t.rfind('}')?;
        if close < open {
            return None;
        }
        let secs = num(&t[open + 1..close])?;
        return Some((name.to_string(), Some(secs)));
    }
    None
}

/// Read one file's source.
fn scan_source(src: &str) -> FileScan {
    let code = crate::test_src::own_code(src);
    let items = code.lines().filter_map(item).map(|(name, secs)| Item { name, secs }).collect();
    FileScan { sites: count_sites(&code), items }
}

/// Test files are not production timers.
fn is_skipped(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    let stem = base.strip_suffix(".rs").unwrap_or(base);
    stem == "tests" || stem.ends_with("_tests") || stem == "test_src" || rel == "timer_ratchet.rs" || format!("/{rel}").contains("/tests/")
}

fn scan_dir(dir: &Path, root: &Path, out: &mut BTreeMap<String, FileScan>, files: &mut usize) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            scan_dir(&path, root, out, files);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if is_skipped(&rel) {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("read source");
            *files += 1;
            out.insert(rel, scan_source(&src));
        }
    }
}

fn is_named(named: &[Named], file: &str, name: &str) -> bool {
    named.iter().any(|n| n.0 == file && n.1 == name)
}

/// What each file holds that `NAMED` does not pin, by file.
fn counted(found: &BTreeMap<String, FileScan>, named: &[Named]) -> BTreeMap<String, usize> {
    let mut have = BTreeMap::new();
    for (file, scan) in found {
        let n = scan.sites + scan.items.iter().filter(|it| !is_named(named, file, &it.name)).count();
        if n > 0 {
            have.insert(file.clone(), n);
        }
    }
    have
}

/// The `COUNTS` rows the tree has today.
fn table(found: &BTreeMap<String, FileScan>, named: &[Named]) -> String {
    counted(found, named).iter().map(|(file, n)| format!("    (\"{file}\", {n}),\n")).collect()
}

/// Compare the tree with the tables. Returns the failures and the hints (a
/// timer that got shorter).
fn check(found: &BTreeMap<String, FileScan>, named: &[Named], counts: &[(&str, usize)]) -> (Vec<String>, Vec<String>) {
    let mut bad = Vec::new();
    let mut hints = Vec::new();
    for (i, n) in named.iter().enumerate() {
        let (file, name, pinned, class, reason) = *n;
        if named[..i].iter().any(|m| m.0 == file && m.1 == name) {
            bad.push(format!("{file} {name}: pinned twice in NAMED"));
        }
        if !CLASSES.contains(&class) {
            bad.push(format!("{file} {name}: no class — say Debounce, Backoff, Resync, ExternalPoll or Protocol"));
        }
        if reason.trim().is_empty() {
            bad.push(format!("{file} {name}: no reason — say why this timer exists and what wakes it instead"));
        }
        let Some(scan) = found.get(file) else {
            bad.push(format!("{file} {name}: stale pin, the file is gone — delete the NAMED entry"));
            continue;
        };
        let values: Vec<Option<f64>> = scan.items.iter().filter(|it| it.name == name).map(|it| it.secs).collect();
        if values.is_empty() {
            bad.push(format!("{file} {name}: stale pin, the constant is gone — delete the NAMED entry"));
            continue;
        }
        if values.iter().any(|v| v.is_none()) {
            bad.push(format!("{file} {name}: the value is not a plain number the ratchet can read — write it as a number or Duration::from_secs"));
            continue;
        }
        let got = values.iter().flatten().fold(0.0_f64, |a, b| a.max(*b));
        if got > pinned + 1e-9 {
            bad.push(format!("{file} {name}: lengthened to {got}s, pinned at {pinned}s — never lengthen a timer; wake on an event instead"));
        } else if got < pinned - 1e-9 {
            hints.push(format!("{file} {name}: now {got}s, pinned at {pinned}s — lower the pin"));
        }
    }
    let have = counted(found, named);
    for (file, n) in &have {
        match counts.iter().find(|c| c.0 == file.as_str()) {
            None => bad.push(format!(
                "{file}: {n} timer site(s) but the file is not counted — add the timer to NAMED with a class and reason, or wake on an event"
            )),
            Some(c) if *n > c.1 => bad.push(format!(
                "{file}: {n} timer site(s), counted at {} — never raise a count; add the timer to NAMED with a class and reason, or wake on an event",
                c.1
            )),
            Some(c) if *n < c.1 => hints.push(format!("{file}: {n} timer site(s), counted at {} — lower the count", c.1)),
            Some(_) => {}
        }
    }
    for c in counts {
        if !have.contains_key(c.0) {
            hints.push(format!("{}: counted at {} but holds none now — delete the row", c.0, c.1));
        }
    }
    (bad, hints)
}

fn one(file: &str, src: &str) -> BTreeMap<String, FileScan> {
    let mut m = BTreeMap::new();
    m.insert(file.to_string(), scan_source(src));
    m
}

#[test]
fn the_walk_found_the_tree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    let mut files = 0;
    scan_dir(&root, &root, &mut found, &mut files);
    assert!(files > 50, "the scan found {files} files: the walk is broken, not the code");
    assert!(!found.contains_key("timer_ratchet.rs"), "the guard reads itself");
    assert!(found.contains_key("scheduler_engine.rs"), "a known timer file is missing from the walk");
}

#[test]
fn the_tree_is_within_the_timer_ratchet() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    let mut files = 0;
    scan_dir(&root, &root, &mut found, &mut files);
    let (bad, hints) = check(&found, NAMED, COUNTS);
    assert!(
        bad.is_empty(),
        "the timer ratchet:\n{}\n\nhints:\n{}\n\nthe COUNTS table as the tree has it today:\n{}",
        bad.join("\n"),
        hints.join("\n"),
        table(&found, NAMED)
    );
}

#[test]
fn the_tables_are_sorted_and_unique() {
    for w in NAMED.windows(2) {
        assert!((w[0].0, w[0].1) < (w[1].0, w[1].1), "NAMED is not sorted and unique at {} {}", w[1].0, w[1].1);
    }
    for w in COUNTS.windows(2) {
        assert!(w[0].0 < w[1].0, "COUNTS is not sorted and unique at {}", w[1].0);
    }
}

#[test]
fn a_new_sleep_in_an_unlisted_file_fails_the_ratchet() {
    let src = "async fn f() { tokio::time::sleep(d).await; let t = tokio::time::interval(d); }\n";
    let (bad, _) = check(&one("brand_new.rs", src), &[], &[]);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(bad[0].contains("brand_new.rs: 2 timer site(s)"), "{bad:?}");
    assert!(bad[0].contains("add the timer to NAMED with a class and reason, or wake on an event"), "{bad:?}");
    // Counted at its size the same file passes; one more site fails.
    let (ok, _) = check(&one("brand_new.rs", src), &[], &[("brand_new.rs", 2)]);
    assert!(ok.is_empty(), "{ok:?}");
    let more = format!("{src}async fn g() {{ sleep(d).await; }}\n");
    let (over, _) = check(&one("brand_new.rs", &more), &[], &[("brand_new.rs", 2)]);
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(over[0].contains("never raise a count"), "{over:?}");
    // A name that only ends in the call is not the call; a comment, a test item are not code.
    let quiet = "// sleep(d)\nfn heartbeat_interval(x: u32) {}\n#[cfg(test)]\nmod t { fn f() { sleep(d); } }\n";
    assert_eq!(scan_source(quiet).sites, 0, "comments, test items and longer names are not timers");
}

#[test]
fn a_lengthened_named_timer_fails_the_ratchet() {
    let named: &[Named] = &[("c.rs", "CACHE_TTL", 30.0, "Resync", "a reason")];
    let at = |v: &str| one("c.rs", &format!("const CACHE_TTL: Duration = Duration::from_secs({v});\n"));
    let (bad, hints) = check(&at("30"), named, &[]);
    assert!(bad.is_empty() && hints.is_empty(), "the pinned value passes quietly: {bad:?} {hints:?}");
    let (bad, _) = check(&at("31"), named, &[]);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(bad[0].contains("lengthened to 31s, pinned at 30s"), "{bad:?}");
    let ms = one("c.rs", "const CACHE_TTL: Duration = Duration::from_millis(30_001);\n");
    let (bad, _) = check(&ms, named, &[]);
    assert!(bad.len() == 1 && bad[0].contains("lengthened"), "units compare in seconds: {bad:?}");
    let (bad, hints) = check(&at("20"), named, &[]);
    assert!(bad.is_empty(), "a shorter timer passes: {bad:?}");
    assert!(hints.len() == 1 && hints[0].contains("lower the pin"), "{hints:?}");
    // A bare number and a function that returns one are timers too.
    let bare = one("c.rs", "const POLL_EVERY_SECS: u64 = 60;\npub fn default_poll_interval() -> u64 { 5 }\n");
    assert_eq!(counted(&bare, &[]).get("c.rs"), Some(&2), "bare and function forms are counted");
}

#[test]
fn a_named_timer_without_a_reason_fails() {
    let src = "const POLL_EVERY: u64 = 5;\n";
    let rows: [Named; 3] = [
        ("p.rs", "POLL_EVERY", 5.0, "Resync", ""),
        ("p.rs", "POLL_EVERY", 5.0, "Resync", "   "),
        ("p.rs", "POLL_EVERY", 5.0, "", "a reason"),
    ];
    for row in rows {
        let (bad, _) = check(&one("p.rs", src), &[row], &[]);
        assert!(bad.len() == 1 && (bad[0].contains("no reason") || bad[0].contains("no class")), "{row:?} -> {bad:?}");
    }
    let (ok, _) = check(&one("p.rs", src), &[("p.rs", "POLL_EVERY", 5.0, "Resync", "a reason")], &[]);
    assert!(ok.is_empty(), "{ok:?}");
}

#[test]
fn a_pin_whose_constant_is_gone_is_stale() {
    let src = "const OTHER: u64 = 5;\n";
    let (bad, _) = check(&one("p.rs", src), &[("p.rs", "POLL_EVERY", 5.0, "Resync", "a reason")], &[]);
    assert!(bad.len() == 1 && bad[0].contains("stale pin, the constant is gone"), "{bad:?}");
    let (bad, _) = check(&one("p.rs", src), &[("gone.rs", "POLL_EVERY", 5.0, "Resync", "a reason")], &[]);
    assert!(bad.len() == 1 && bad[0].contains("stale pin, the file is gone"), "{bad:?}");
}
