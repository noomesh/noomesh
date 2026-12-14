// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo cluster gpu hold|release <node>` — the operator's hand on a shared
//! GPU node (node agent `internal/gpuyield`).
//!
//! The agent yields its GPU backends on its own when foreign work takes the
//! GPU, but whoever starts first holds the GPU: a stack that refuses to start
//! while the GPU is occupied (pai-voice) can never get it from a running
//! vLLM. `hold` drains the node's GPU backends (nothing new is routed or
//! admitted; what runs finishes), pauses them and keeps them paused;
//! `release` hands the node back to the automatic policy, which resumes them
//! once the GPU has stayed free. Operator-only and audited at the gateway.
//!
//! A hold is an owned lease: it carries an operation id and is given the
//! node's next generation; `release` quotes both (compare-and-set) so a
//! stale retry can never end somebody else's hold. A bare `release` is an
//! operator force-release, audited as such.

use serde_json::Value;

use crate::args::{ArgError, Args};
use crate::http::request_status;
use crate::output::{fail, ExitCode};
use crate::ui;
use crate::{Globals, Unhandled};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GpuArgs {
    Hold {
        node: String,
        reason: Option<String>,
        operation: Option<String>,
        immediate: bool,
        timeout: Option<u64>,
        force: bool,
    },
    Release {
        node: String,
        operation: Option<String>,
        generation: Option<u64>,
        force: bool,
        resume_now: bool,
    },
}

pub(crate) fn parse_gpu_hold(args: &[String]) -> Result<GpuArgs, ArgError> {
    parse_gpu_hold_with(&mut Args::new(args))
}

pub(crate) fn parse_gpu_hold_with(a: &mut Args) -> Result<GpuArgs, ArgError> {
    let reason = a.value(&["--reason"])?.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let operation = a.value(&["--operation"])?.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let timeout = a.number::<u64>(&["--timeout"])?;
    let immediate = a.flag(&["--immediate"]);
    let force = a.flag(&["--force"]);
    let node = a.one("<node>")?;
    Ok(GpuArgs::Hold { node, reason, operation, immediate, timeout, force })
}

pub(crate) fn parse_gpu_release(args: &[String]) -> Result<GpuArgs, ArgError> {
    parse_gpu_release_with(&mut Args::new(args))
}

pub(crate) fn parse_gpu_release_with(a: &mut Args) -> Result<GpuArgs, ArgError> {
    let operation = a.value(&["--operation"])?.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let generation = a.number::<u64>(&["--generation"])?;
    let force = a.flag(&["--force"]);
    let resume_now = a.flag(&["--now"]);
    let node = a.one("<node>")?;
    // The ids come as a pair: one without the other releases nothing.
    if operation.is_some() != generation.is_some() {
        return Err(ArgError::new("--operation and --generation come as a pair"));
    }
    Ok(GpuArgs::Release { node, operation, generation, force, resume_now })
}

/// A fresh operation id for a hold the operator did not name: a random
/// UUID (v4 layout) from the OS, so two holds never collide.
pub(crate) fn new_operation_id() -> String {
    use std::io::Read;
    let mut b = [0u8; 16];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        b.copy_from_slice(&t.to_le_bytes());
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// `noo cluster gpu hold <node> [--reason <text>] [--operation <id>] [--timeout <s>] [--immediate] [--force]`
pub fn cluster_gpu_hold(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let GpuArgs::Hold { node, reason, operation, immediate, timeout, force } = parse_gpu_hold(args)? else {
        return Err(Unhandled);
    };
    let operation = operation.unwrap_or_else(new_operation_id);
    let timeout = timeout.unwrap_or(120).clamp(1, 900);
    let body = serde_json::json!({
        "reason": reason.clone().unwrap_or_default(),
        "operation_id": operation,
        "mode": if immediate { "immediate" } else { "drain" },
        "timeout_secs": timeout,
        "force": force,
    });
    if !g.json && !immediate {
        println!("{}", ui::muted(&format!("{node}: draining its GPU backends (nothing new routed there; up to {timeout} s for what runs to finish)")));
    }
    let resp = match request_status(g, "POST", &format!("/api/cluster/nodes/{}/gpu/hold", super::urlencode(&node)), Some(&body), true, timeout + 90) {
        Ok(v) => v,
        Err((status, text)) => hold_refused(g, &node, "hold", status, &text),
    };
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    let gc = &resp["gpu_contention"];
    let paused = paused_list(gc);
    let lease = &gc["lease"];
    let generation = lease["generation"].as_u64().unwrap_or(0);
    let op = lease["operation_id"].as_str().unwrap_or(&operation);
    ui::done(&format!("{node}: GPU held{} — {paused} paused; it stays paused until you release it",
        reason.map(|r| format!(" ({r})")).unwrap_or_default()));
    println!("{}", ui::muted(&format!("lease: operation {op}, generation {generation}{}",
        if immediate { " (immediate: requests in flight were cut)" } else { ", drained first" })));
    let release = format!("noo cluster gpu release {node} --operation {op} --generation {generation}");
    ui::guide(&[
        (release.as_str(), "returns the node to automatic sharing: its GPU backends resume once the GPU is free (add --now to resume at once)"),
        ("noo cluster verify <node>", "the `gpu` row shows the hold and its owner"),
    ]);
    Ok(0)
}

/// `noo cluster gpu release <node> [--operation <id> --generation <n>] [--force] [--now]`
pub fn cluster_gpu_release(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let GpuArgs::Release { node, operation, generation, force, resume_now } = parse_gpu_release(args)? else {
        return Err(Unhandled);
    };
    let mut body = serde_json::json!({"force": force || operation.is_none()});
    if let (Some(op), Some(generation)) = (&operation, generation) {
        body["operation_id"] = Value::String(op.clone());
        body["generation"] = Value::from(generation);
    }
    if resume_now {
        body["resume"] = Value::String("now".into());
    }
    let resp = match request_status(g, "POST", &format!("/api/cluster/nodes/{}/gpu/release", super::urlencode(&node)), Some(&body), true, 90) {
        Ok(v) => v,
        Err((status, text)) => hold_refused(g, &node, "release", status, &text),
    };
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    let how = if operation.is_none() { " (force: whoever held it)" } else { "" };
    match resp["gpu_contention"]["state"].as_str() {
        Some("yielded") => ui::done(&format!(
            "{node}: hold released{how} — {} resume once the GPU has stayed free (NOO_GPU_RESUME_AFTER_S, default 120 s)",
            paused_list(&resp["gpu_contention"]))),
        Some("free") | Some("shared") if resume_now => ui::done(&format!("{node}: hold released{how} — GPU backends resuming now")),
        _ => ui::done(&format!("{node}: hold released{how}; nothing was paused")),
    }
    Ok(0)
}

/// Render the gateway's 409 for a hold or release: whose lease it is, what
/// still runs, or that another transition is in progress.
fn hold_refused(g: &Globals, node: &str, op: &str, status: u16, text: &str) -> ! {
    let msg = serde_json::from_str::<Value>(text).ok()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_else(|| text.trim().to_string());
    if status != 409 {
        fail(g.json, ExitCode::RemoteError, "remote_error", &format!("gateway returned {status} for the GPU {op} on {node}: {msg}"), None);
    }
    let (kind, hint) = refusal_hint(node, op, &msg);
    let msg = format!("{msg}{}", lease_note(text, unix_secs()).map(|n| format!(" — {n}")).unwrap_or_default());
    fail(g.json, ExitCode::RemoteError, kind, &format!("{node}: GPU {op} refused — {msg}"), Some(&hint))
}

pub(crate) fn unix_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Seconds since the epoch for an RFC 3339 time (`2026-12-13T10:00:00Z`,
/// fractions and `+hh:mm` offsets accepted); None for anything else.
pub(crate) fn parse_rfc3339_secs(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |a: usize, z: usize| s.get(a..z)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, sec) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' => {
            let oh = rest.get(1..3)?.parse::<i64>().ok()?;
            let om = rest.get(4..6)?.parse::<i64>().ok()?;
            (oh * 3600 + om * 60) * if rest.starts_with('-') { -1 } else { 1 }
        }
        _ => return None,
    };
    // Days from the civil date (proleptic Gregorian), 1970-01-01 = 0.
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec - offset)
}

/// Since when, and until when, of the lease a 409 names in its `current`:
/// `held for 12 min (since 2026-12-13T10:00:00Z); expires in 1 h 5 min (2026-12-13T11:17:00Z)`,
/// or `; no expiry` for a hold with none. None when the body carries no
/// lease with a readable `since`.
pub(crate) fn lease_note(body: &str, now: i64) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let cur = v.get("current").filter(|c| c.is_object())?;
    let since_text = cur["since"].as_str()?;
    let since = parse_rfc3339_secs(since_text)?;
    let held = ui::fmt_span((now - since).max(0) as u64);
    let until = match cur["expires_at"].as_str().filter(|e| !e.is_empty()) {
        None => "no expiry".to_string(),
        Some(e) => match parse_rfc3339_secs(e) {
            Some(at) if at > now => format!("expires in {} ({e})", ui::fmt_span((at - now) as u64)),
            Some(at) => format!("expiry passed {} ago ({e})", ui::fmt_span((now - at) as u64)),
            None => format!("expires {e}"),
        },
    };
    Some(format!("held for {held} (since {since_text}); {until}"))
}

/// The exit kind and the remedy for a 409's machine-readable code.
pub(crate) fn refusal_hint(node: &str, op: &str, msg: &str) -> (&'static str, String) {
    if msg.starts_with("held_by_other") {
        ("gpu_held_by_other", format!("noo cluster gpu {op} {node} --force   # take it over (audited); or quote the lease's --operation and --generation"))
    } else if msg.starts_with("drain_timeout") {
        ("gpu_drain_timeout", format!("noo cluster gpu hold {node} --timeout 600   # wait longer; --immediate cuts what runs (emergency)"))
    } else if msg.starts_with("transition_in_progress") || msg.contains("already in progress") {
        ("gpu_transition_in_progress", format!("noo cluster verify {node}   # wait for the running hold or release to finish"))
    } else if msg.starts_with("not_held") {
        ("gpu_not_held", format!("noo cluster verify {node}   # the gpu row shows the node's state"))
    } else {
        ("gpu_hold_refused", format!("noo cluster verify {node}"))
    }
}

pub(crate) fn paused_list(gc: &Value) -> String {
    let names: Vec<&str> = gc["paused_backends"].as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if names.is_empty() { "no GPU backend".to_string() } else { names.join(", ") }
}

/// Who holds it, for a status line: the lease's owner, else "operator".
pub(crate) fn lease_holder(gc: &Value) -> String {
    gc["lease"]["owner"].as_str().filter(|o| !o.is_empty()).unwrap_or("operator").to_string()
}

/// Why the automatic policy yielded, as the agent said it (None when it did
/// not say). The foreign figure on the same line is the reading NOW, with our
/// backends stopped, so on its own it can read "foreign 0.0 GB" for a node
/// that yielded on a probe timeout (node-a, 2026-11-07); the reason is the
/// cause.
pub(crate) fn yield_reason(gc: &Value) -> Option<&str> {
    gc["reason"].as_str().map(str::trim).filter(|r| !r.is_empty())
}

/// The `noo cluster status` note for a node whose GPU went to other work, or
/// None when there is nothing to say (free, shared, unreported).
pub(crate) fn gpu_status_note(n: &Value) -> Option<String> {
    let id = n["id"].as_str().unwrap_or("?");
    let gc = n.get("gpu_contention").filter(|v| v.is_object())?;
    let paused = paused_list(gc);
    let since = gc["since"].as_str().map(|s| format!(" since {s}")).unwrap_or_default();
    match gc["state"].as_str()? {
        "yielded" => Some(format!("{id}: GPU in use by other work — {paused} paused{since} (foreign {:.1} GB){}",
            gc["foreign_mb"].as_f64().unwrap_or(0.0) / 1024.0,
            yield_reason(gc).map(|r| format!(" — why: {r}")).unwrap_or_default())),
        "held" => Some(format!("{id}: GPU mode {} — held by {}{}, {paused} paused{since}",
            super::cluster_gpu_mode::lease_mode(gc).label(),
            lease_holder(gc),
            gc["reason"].as_str().filter(|r| !r.is_empty()).map(|r| format!(" ({r})")).unwrap_or_default())),
        "draining" => Some(format!("{id}: GPU mode switching — hold by {} draining, waiting for requests in flight to finish{since}", lease_holder(gc))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const BODY: &str = r#"{"error":"held_by_other","current":{"owner":"alice","operation_id":"op-1","generation":2,
        "since":"2026-12-13T10:00:00Z","expires_at":"2026-12-13T11:05:00.5Z"}}"#;

    /// 2026-12-13T10:00:00Z is 1_797_156_000 (checked against the date command's epoch).
    #[test]
    fn rfc3339_times_read_to_the_second() {
        assert_eq!(parse_rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_secs("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(parse_rfc3339_secs("2000-03-01T01:00:00+01:00"), Some(951_868_800));
        assert_eq!(parse_rfc3339_secs("2000-03-01T00:00:00.123456789Z"), Some(951_868_800));
        assert_eq!(parse_rfc3339_secs("2026-12-13T10:00:00Z"), Some(1_797_156_000));
        for bad in ["", "yesterday", "2026-13-01T00:00:00Z", "2026-12-13T10:00:00", "2026-12-13T10:00:00+0100"] {
            assert_eq!(parse_rfc3339_secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_refused_hold_says_since_when_and_until_when() {
        let now = 1_797_156_000 + 12 * 60;
        assert_eq!(
            lease_note(BODY, now).unwrap(),
            "held for 12 min (since 2026-12-13T10:00:00Z); expires in 53 min (2026-12-13T11:05:00.5Z)"
        );
        // Past its expiry, and with none.
        let late = 1_797_156_000 + 3600 + 600 + 5;
        assert!(lease_note(BODY, late).unwrap().ends_with("expiry passed 5 min 5 s ago (2026-12-13T11:05:00.5Z)"), "{:?}", lease_note(BODY, late));
        let open = r#"{"error":"held_by_other","current":{"since":"2026-12-13T10:00:00Z"}}"#;
        assert_eq!(lease_note(open, now).unwrap(), "held for 12 min (since 2026-12-13T10:00:00Z); no expiry");
        // No lease, or no readable since: nothing to add.
        assert_eq!(lease_note(r#"{"error":"held_by_other"}"#, now), None);
        assert_eq!(lease_note(r#"{"current":{"since":"soon"}}"#, now), None);
        assert_eq!(lease_note("not json", now), None);
    }

    #[test]
    fn parses_hold_and_release() {
        assert_eq!(parse_gpu_hold(&a(&["host3", "--reason", "voice"])),
            Ok(GpuArgs::Hold { node: "host3".into(), reason: Some("voice".into()), operation: None, immediate: false, timeout: None, force: false }));
        assert_eq!(parse_gpu_hold(&a(&["host3", "--operation", "op-1", "--timeout", "300", "--immediate", "--force"])),
            Ok(GpuArgs::Hold { node: "host3".into(), reason: None, operation: Some("op-1".into()), immediate: true, timeout: Some(300), force: true }));
        assert!(parse_gpu_hold(&a(&[])).is_err());
        assert!(parse_gpu_hold(&a(&["host3", "--reason"])).is_err());
        assert!(parse_gpu_hold(&a(&["host3", "--timeout", "soon"])).is_err());
        assert!(parse_gpu_hold(&a(&["host3", "--bogus"])).is_err());
        assert_eq!(parse_gpu_release(&a(&["host3"])),
            Ok(GpuArgs::Release { node: "host3".into(), operation: None, generation: None, force: false, resume_now: false }));
        assert_eq!(parse_gpu_release(&a(&["host3", "--operation", "op-1", "--generation", "4", "--now"])),
            Ok(GpuArgs::Release { node: "host3".into(), operation: Some("op-1".into()), generation: Some(4), force: false, resume_now: true }));
        assert!(parse_gpu_release(&a(&["host3", "--operation", "op-1"])).is_err(), "the ids come as a pair");
        assert!(parse_gpu_release(&a(&["host3", "--generation", "x"])).is_err());
        assert!(parse_gpu_release(&a(&["host3", "x"])).is_err());
        assert!(parse_gpu_release(&a(&["--x"])).is_err());
    }

    #[test]
    fn operation_ids_are_uuids_and_distinct() {
        let (x, y) = (new_operation_id(), new_operation_id());
        assert_ne!(x, y);
        assert_eq!(x.len(), 36);
        assert_eq!(x.as_bytes()[14], b'4', "{x}");
        assert!(x.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
    }

    #[test]
    fn refusals_get_a_kind_and_a_remedy() {
        let (k, h) = refusal_hint("host3", "release", "held_by_other: held by a (operation op-1, generation 2)");
        assert_eq!(k, "gpu_held_by_other");
        assert!(h.starts_with("noo cluster gpu release host3 --force"), "{h}");
        let (k, h) = refusal_hint("host3", "hold", "drain_timeout: still in flight after 2m0s (vllm: 1)");
        assert_eq!(k, "gpu_drain_timeout");
        assert!(h.contains("--timeout 600") && h.contains("--immediate"), "{h}");
        assert_eq!(refusal_hint("host3", "hold", "transition_in_progress: ...").0, "gpu_transition_in_progress");
        assert_eq!(refusal_hint("host3", "hold", "a GPU hold or release on host3 is already in progress").0, "gpu_transition_in_progress");
        assert_eq!(refusal_hint("host3", "release", "not_held: the node's GPU is not held").0, "gpu_not_held");
    }

    #[test]
    fn status_note_says_gpu_in_use_by_other_work() {
        let n = serde_json::json!({"id": "host3", "gpu_contention": {"state": "yielded", "foreign_mb": 11468,
            "since": "2026-10-17T12:00:00Z", "paused_backends": ["vllm"]}});
        assert_eq!(gpu_status_note(&n).unwrap(),
            "host3: GPU in use by other work — vllm paused since 2026-10-17T12:00:00Z (foreign 11.2 GB)");
        // node-a 2026-11-07: the reading after the pause said foreign 0.0 GB;
        // the cause was the probe. The note names it.
        let probe = serde_json::json!({"id": "node-a", "gpu_contention": {"state": "yielded", "foreign_mb": 0,
            "paused_backends": ["vllm"],
            "reason": "GPU probe (nvidia-smi) not answering: a program outside noomesh is likely using the GPU"}});
        assert_eq!(gpu_status_note(&probe).unwrap(),
            "node-a: GPU in use by other work — vllm paused (foreign 0.0 GB) — why: GPU probe (nvidia-smi) not answering: a program outside noomesh is likely using the GPU");
        let held = serde_json::json!({"id": "host3", "gpu_contention": {"state": "held", "reason": "voice", "paused_backends": ["vllm"]}});
        assert_eq!(gpu_status_note(&held).unwrap(), "host3: GPU mode held (manual) — held by operator (voice), vllm paused");
        let owned = serde_json::json!({"id": "host3", "gpu_contention": {"state": "held", "reason": "voice", "paused_backends": ["vllm"],
            "lease": {"owner": "owner", "operation_id": "op-1", "generation": 3}}});
        assert_eq!(gpu_status_note(&owned).unwrap(), "host3: GPU mode held (manual) — held by owner (voice), vllm paused");
        let user = serde_json::json!({"id": "host3", "gpu_contention": {"state": "held", "reason": "user", "paused_backends": ["vllm"],
            "lease": {"owner": "owner", "operation_id": "op-2", "generation": 5, "purpose": "user"}}});
        assert_eq!(gpu_status_note(&user).unwrap(), "host3: GPU mode user — held by owner (user), vllm paused");
        let reserved = serde_json::json!({"id": "host3", "gpu_contention": {"state": "held", "paused_backends": ["vllm"],
            "lease": {"owner": "owner", "operation_id": "res-1", "generation": 6, "workload": "rhaddon/worker"}}});
        assert_eq!(gpu_status_note(&reserved).unwrap(), "host3: GPU mode workload rhaddon/worker — held by owner, vllm paused");
        let draining = serde_json::json!({"id": "host3", "gpu_contention": {"state": "draining", "lease": {"owner": "owner"}}});
        assert_eq!(gpu_status_note(&draining).unwrap(), "host3: GPU mode switching — hold by owner draining, waiting for requests in flight to finish");
        assert!(gpu_status_note(&serde_json::json!({"id": "x", "gpu_contention": {"state": "free"}})).is_none());
        assert!(gpu_status_note(&serde_json::json!({"id": "x"})).is_none());
    }
}
