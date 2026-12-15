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
//!
//! `--gpu <index|UUID>[,..]` (the selectors of `noo cluster place --gpu`)
//! lends or releases single cards: the engines on those cards yield, the
//! rest of the node keeps serving, and `noo cluster gpu status <node>` shows
//! each card with its lane and holder. The card forms go to their own routes
//! (`/gpu/cards/hold`, `/gpu/cards/release`): a gateway that predates them
//! answers 404 and holds nothing, so a card is never widened to the node.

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
        /// `--gpu`: the cards to lend, as the body sends them. None: the node.
        gpu: Option<Vec<Value>>,
    },
    Release {
        node: String,
        operation: Option<String>,
        generation: Option<u64>,
        force: bool,
        resume_now: bool,
        /// `--gpu`: the cards to release. None: the node's own hold (a force
        /// release ends every hold the node has).
        gpu: Option<Vec<Value>>,
    },
    Status {
        node: String,
    },
}

/// `--gpu` values as the body's `gpu` list: the selector grammar of `noo
/// cluster place --gpu`, by the same parser.
fn parse_gpu_flag(a: &mut Args) -> Result<Option<Vec<Value>>, ArgError> {
    let raw = a.values(&["--gpu"])?;
    if raw.is_empty() {
        return Ok(None);
    }
    super::cluster::parse_gpu_selectors(&raw).map(Some).map_err(ArgError::new)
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
    let gpu = parse_gpu_flag(a)?;
    let node = a.one("<node>")?;
    Ok(GpuArgs::Hold { node, reason, operation, immediate, timeout, force, gpu })
}

pub(crate) fn parse_gpu_status(args: &[String]) -> Result<GpuArgs, ArgError> {
    parse_gpu_status_with(&mut Args::new(args))
}

pub(crate) fn parse_gpu_status_with(a: &mut Args) -> Result<GpuArgs, ArgError> {
    Ok(GpuArgs::Status { node: a.one("<node>")? })
}

pub(crate) fn parse_gpu_release(args: &[String]) -> Result<GpuArgs, ArgError> {
    parse_gpu_release_with(&mut Args::new(args))
}

pub(crate) fn parse_gpu_release_with(a: &mut Args) -> Result<GpuArgs, ArgError> {
    let operation = a.value(&["--operation"])?.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let generation = a.number::<u64>(&["--generation"])?;
    let force = a.flag(&["--force"]);
    let resume_now = a.flag(&["--now"]);
    let gpu = parse_gpu_flag(a)?;
    let node = a.one("<node>")?;
    // The ids come as a pair: one without the other releases nothing.
    if operation.is_some() != generation.is_some() {
        return Err(ArgError::new("--operation and --generation come as a pair"));
    }
    Ok(GpuArgs::Release { node, operation, generation, force, resume_now, gpu })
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

/// The hold's request body. A hold with no `gpu` is the node-wide request it
/// has always been. Pure.
pub(crate) fn hold_body(reason: Option<&str>, operation: &str, immediate: bool, timeout: u64, force: bool, gpu: Option<&[Value]>) -> Value {
    let mut body = serde_json::json!({
        "reason": reason.unwrap_or_default(),
        "operation_id": operation,
        "mode": if immediate { "immediate" } else { "drain" },
        "timeout_secs": timeout,
        "force": force,
    });
    if let Some(cards) = gpu {
        body["gpu"] = Value::Array(cards.to_vec());
    }
    body
}

/// The release's request body: its own lease ids, or a force; `gpu` names the
/// cards. Pure.
pub(crate) fn release_body(operation: Option<&str>, generation: Option<u64>, force: bool, resume_now: bool, gpu: Option<&[Value]>) -> Value {
    let mut body = serde_json::json!({"force": force || operation.is_none()});
    if let (Some(op), Some(generation)) = (operation, generation) {
        body["operation_id"] = Value::String(op.to_string());
        body["generation"] = Value::from(generation);
    }
    if resume_now {
        body["resume"] = Value::String("now".into());
    }
    if let Some(cards) = gpu {
        body["gpu"] = Value::Array(cards.to_vec());
    }
    body
}

/// The route of a hold or release: the card forms have their own.
pub(crate) fn gpu_path(node: &str, op: &str, cards: bool) -> String {
    format!("/api/cluster/nodes/{}/gpu/{}{op}", super::urlencode(node), if cards { "cards/" } else { "" })
}

/// `--gpu` as typed back to the operator: `1`, `0,1`, `GPU-…`.
fn gpu_label(gpu: &[Value]) -> String {
    gpu.iter().map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).collect::<Vec<_>>().join(",")
}

/// `noo cluster gpu hold <node> [--gpu <index|UUID>[,..]] [--reason <text>] [--operation <id>] [--timeout <s>] [--immediate] [--force]`
pub fn cluster_gpu_hold(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let GpuArgs::Hold { node, reason, operation, immediate, timeout, force, gpu } = parse_gpu_hold(args)? else {
        return Err(Unhandled);
    };
    let operation = operation.unwrap_or_else(new_operation_id);
    let timeout = timeout.unwrap_or(120).clamp(1, 900);
    let body = hold_body(reason.as_deref(), &operation, immediate, timeout, force, gpu.as_deref());
    let what = gpu.as_deref().map(|c| format!("card {}", gpu_label(c))).unwrap_or_else(|| "its GPU backends".to_string());
    if !g.json && !immediate {
        println!("{}", ui::muted(&format!("{node}: draining {what} (nothing new routed there; up to {timeout} s for what runs to finish)")));
    }
    let resp = match request_status(g, "POST", &gpu_path(&node, "hold", gpu.is_some()), Some(&body), true, timeout + 90) {
        Ok(v) => v,
        Err((status, text)) => hold_refused(g, &node, "hold", status, &text, gpu.as_deref()),
    };
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    let gc = &resp["gpu_contention"];
    if let Some(cards) = gpu.as_deref() {
        let mine = cards_of_operation(gc, &operation);
        let paused: Vec<&str> = mine.iter().flat_map(|c| c["backends"].as_array().into_iter().flatten().filter_map(Value::as_str)).collect();
        let paused = if paused.is_empty() { "no engine was on it".to_string() } else { format!("{} paused", paused.join(", ")) };
        ui::done(&format!("{node}: card {} held{} — {paused}; the other cards keep serving",
            gpu_label(cards), reason.map(|r| format!(" ({r})")).unwrap_or_default()));
        println!("{}", ui::muted(&format!("lease: operation {operation}{}",
            if immediate { " (immediate: requests in flight were cut)" } else { ", drained first" })));
        // Cards held by one operation can carry different generations (a
        // repeat hold that added a card): one release line per generation.
        let lines = release_lines(&node, &operation, &mine, cards);
        let why = "ends the hold on those cards: an engine resumes once none of its cards is held and the GPU has stayed free (add --now to resume at once)";
        let mut guide: Vec<(&str, &str)> = lines.iter().map(|l| (l.as_str(), why)).collect();
        guide.push(("noo cluster gpu status <node>", "each card with its lane, holder and expiry"));
        ui::guide(&guide);
        return Ok(0);
    }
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

/// The agent's held cards that one operation holds (a hold's answer lists
/// every held card). Pure.
fn cards_of_operation<'a>(gc: &'a Value, operation: &str) -> Vec<&'a Value> {
    gc["held_cards"].as_array().map(|a| a.iter().filter(|c| c["operation_id"].as_str() == Some(operation)).collect()).unwrap_or_default()
}

/// The release line for each generation among the cards one operation holds:
/// `--gpu` lists those cards (by index, else UUID) and quotes the operation
/// and that generation. Only the cards the ask named when it matches any of
/// the operation's; else all of the operation's. Pure.
pub(crate) fn release_lines(node: &str, operation: &str, mine: &[&Value], asked: &[Value]) -> Vec<String> {
    let name = |c: &Value| c["index"].as_u64().map(|i| i.to_string()).or_else(|| c["uuid"].as_str().map(str::to_string)).unwrap_or_default();
    let asked_names: Vec<String> = asked.iter().map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).collect();
    let matches_ask = |c: &Value| asked_names.iter().any(|a| *a == name(c) || c["uuid"].as_str() == Some(a.as_str()));
    let pick: Vec<&&Value> = if mine.iter().any(|c| matches_ask(c)) { mine.iter().filter(|c| matches_ask(c)).collect() } else { mine.iter().collect() };
    let mut gens: Vec<u64> = pick.iter().map(|c| c["generation"].as_u64().unwrap_or(0)).collect();
    gens.sort_unstable();
    gens.dedup();
    gens.iter()
        .map(|g| {
            let cards: Vec<String> = pick.iter().filter(|c| c["generation"].as_u64().unwrap_or(0) == *g).map(|c| name(c)).collect();
            format!("noo cluster gpu release {node} --gpu {} --operation {operation} --generation {g}", cards.join(","))
        })
        .collect()
}

/// `noo cluster gpu release <node> [--gpu <index|UUID>[,..]] [--operation <id> --generation <n>] [--force] [--now]`
pub fn cluster_gpu_release(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let GpuArgs::Release { node, operation, generation, force, resume_now, gpu } = parse_gpu_release(args)? else {
        return Err(Unhandled);
    };
    let body = release_body(operation.as_deref(), generation, force, resume_now, gpu.as_deref());
    let resp = match request_status(g, "POST", &gpu_path(&node, "release", gpu.is_some()), Some(&body), true, 90) {
        Ok(v) => v,
        Err((status, text)) => hold_refused(g, &node, "release", status, &text, gpu.as_deref()),
    };
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    let how = if operation.is_none() { " (force: whoever held it)" } else { "" };
    if let Some(cards) = gpu.as_deref() {
        let left = resp["gpu_contention"]["held_cards"].as_array().map(Vec::len).unwrap_or(0);
        let rest = if left == 0 { String::new() } else { format!("; {left} other card(s) are still held") };
        ui::done(&format!("{node}: card {} released{how} — its engines resume {}{rest}", gpu_label(cards),
            if resume_now { "now, unless another card of theirs is held" } else { "once none of their cards is held and the GPU has stayed free (NOO_GPU_RESUME_AFTER_S, default 120 s)" }));
        return Ok(0);
    }
    match resp["gpu_contention"]["state"].as_str() {
        Some("yielded") => ui::done(&format!(
            "{node}: hold released{how} — {} resume once the GPU has stayed free (NOO_GPU_RESUME_AFTER_S, default 120 s)",
            paused_list(&resp["gpu_contention"]))),
        Some("free") | Some("shared") if resume_now => ui::done(&format!("{node}: hold released{how} — GPU backends resuming now")),
        _ => ui::done(&format!("{node}: hold released{how}; nothing was paused")),
    }
    Ok(0)
}

/// One row per card of a node record: index, uuid, name, the lane(s) on it,
/// and held or free with the holder and expiry. A node-wide hold holds every
/// card; a per-card hold only its own. Pure.
pub(crate) fn card_rows(node: &Value) -> Vec<Value> {
    let gc = &node["gpu_contention"];
    let node_wide = matches!(gc["state"].as_str(), Some("held") | Some("draining"));
    let mut rows = Vec::new();
    for card in node["gpus"].as_array().into_iter().flatten() {
        let uuid = card["uuid"].as_str().unwrap_or("");
        let mut lanes: Vec<&str> = gc["backend_cards"].as_object().into_iter().flatten()
            .filter(|(_, u)| u.as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some(uuid))))
            .map(|(k, _)| k.as_str()).collect();
        lanes.sort_unstable();
        let per_card = gc["held_cards"].as_array().and_then(|a| a.iter().find(|h| h["uuid"].as_str() == Some(uuid)));
        // The lease that holds this card: its own, else the node's.
        let (scope, lease) = match (per_card, node_wide) {
            (Some(h), _) => ("card", Some(h)),
            (None, true) => ("node", gc.get("lease").filter(|l| l.is_object())),
            (None, false) => ("", None),
        };
        let held = per_card.is_some() || node_wide;
        let mut row = serde_json::json!({
            "index": card["index"], "uuid": uuid, "name": card["name"], "lanes": lanes, "held": held,
        });
        if card["vram_gb"].is_number() {
            row["vram_gb"] = card["vram_gb"].clone();
        }
        if held {
            row["scope"] = Value::String(scope.to_string());
            let holder = lease.map(|l| l["owner"].as_str().unwrap_or("operator")).unwrap_or("operator");
            row["holder"] = Value::String(holder.to_string());
            for k in ["operation_id", "generation", "since", "expires_at", "purpose", "reason"] {
                if let Some(v) = lease.map(|l| &l[k]).filter(|v| !v.is_null() && v.as_str() != Some("")) {
                    row[k] = v.clone();
                }
            }
        }
        rows.push(row);
    }
    rows
}

/// `GPU-1a2b3c4d-…` -> `GPU-1a2b3c4d`: enough to tell cards apart.
pub(crate) fn short_uuid(u: &str) -> String {
    u.chars().take(12).collect()
}

/// `noo cluster gpu status <node>`: each card with its lane(s) and whether it
/// is held, by whom and until when.
pub fn cluster_gpu_status(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let GpuArgs::Status { node } = parse_gpu_status(args)? else { return Err(Unhandled) };
    let list = match crate::http::get_json_try(g, "/api/cluster/nodes", true, 10) {
        Ok(v) => v,
        Err(e) => fail(g.json, ExitCode::RemoteError, "remote_error", &format!("could not read {node} from the gateway: {e}"), Some("noo cluster status")),
    };
    let Some(rec) = list["nodes"].as_array().and_then(|a| a.iter().find(|n| n["id"].as_str() == Some(node.as_str()))) else {
        fail(g.json, ExitCode::Generic, "node_not_found", &format!("no node named {node} in the cluster"), Some("noo cluster status"))
    };
    let rows = card_rows(rec);
    let gc = &rec["gpu_contention"];
    let state = gc["state"].as_str().unwrap_or("unreported");
    if g.json {
        let mut out = serde_json::json!({"node": node, "state": state, "card_hold_capable": gc["card_hold_capable"].as_bool().unwrap_or(false), "cards": rows});
        if gc["lease"].is_object() {
            out["lease"] = gc["lease"].clone();
        }
        println!("{out}");
        return Ok(0);
    }
    if rows.is_empty() {
        ui::done(&format!("{node}: GPU {state}; the node reports no cards (an older agent, or no NVIDIA card)"));
        return Ok(0);
    }
    let held = rows.iter().filter(|r| r["held"] == true).count();
    ui::done(&format!("{node}: GPU {state} — {held} of {} cards held", rows.len()));
    let now = unix_secs();
    for r in &rows {
        let lanes = r["lanes"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let lanes = if lanes.is_empty() { "-".to_string() } else { lanes };
        let status = if r["held"] == true {
            let until = r["expires_at"].as_str().map(|e| match parse_rfc3339_secs(e) {
                Some(at) if at > now => format!(", expires in {}", ui::fmt_span((at - now) as u64)),
                _ => format!(", expires {e}"),
            }).unwrap_or_default();
            let scope = if r["scope"] == "node" { " (whole node)" } else { "" };
            format!("held by {}{scope}{until}", r["holder"].as_str().unwrap_or("operator"))
        } else {
            "free".to_string()
        };
        println!("  {}  {}  {}  {}  {}", r["index"], short_uuid(r["uuid"].as_str().unwrap_or("")), r["name"].as_str().unwrap_or("?"), lanes, status);
    }
    Ok(0)
}

/// Render the gateway's 409 for a hold or release: whose lease it is, what
/// still runs, or that another transition is in progress.
fn hold_refused(g: &Globals, node: &str, op: &str, status: u16, text: &str, gpu: Option<&[Value]>) -> ! {
    let cards = gpu.is_some();
    let body = serde_json::from_str::<Value>(text).ok();
    let msg = body.as_ref()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_else(|| text.trim().to_string());
    if cards {
        // A gateway that predates per-card holds has no such route: nothing was held.
        if status == 404 || status == 405 {
            fail(g.json, ExitCode::RemoteError, "gateway_lacks_card_holds",
                &format!("this gateway does not take a GPU {op} on single cards (it predates them); nothing was held on {node}"),
                Some("upgrade the controller's stack, then try again (the whole node is `noo cluster gpu hold <node>`)"));
        }
        if let Some(code) = body.as_ref().and_then(|v| v["code"].as_str()).filter(|c| CARD_REFUSAL_CODES.contains(c)) {
            let hint = match code {
                "gpu_card_hold_unsupported" => "noo upgrade --all   # the node's agent predates single-card holds".to_string(),
                _ => format!("noo cluster show {node}   # lists the node's cards"),
            };
            fail(g.json, ExitCode::RemoteError, code, &format!("{node}: GPU {op} refused — {msg}"), Some(&hint));
        }
    }
    if status != 409 {
        fail(g.json, ExitCode::RemoteError, "remote_error", &format!("gateway returned {status} for the GPU {op} on {node}: {msg}"), None);
    }
    let label = gpu.map(gpu_label);
    let (kind, hint) = refusal_hint_for(node, op, &msg, label.as_deref());
    let msg = format!("{msg}{}", lease_note(text, unix_secs()).map(|n| format!(" — {n}")).unwrap_or_default());
    fail(g.json, ExitCode::RemoteError, kind, &format!("{node}: GPU {op} refused — {msg}"), Some(&hint))
}

/// The codes a card hold or release is refused with beyond the lease ones:
/// the selector codes of a placement (`gateway-rust/src/lane_devices.rs`) and
/// `gpu_card_hold_unsupported`.
pub(crate) const CARD_REFUSAL_CODES: &[&str] = &[
    "node_reports_no_cards",
    "gpu_not_on_node",
    "gpu_duplicate",
    "gpu_selector_invalid",
    "gpu_card_hold_unsupported",
];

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
    refusal_hint_for(node, op, msg, None)
}

/// The same for a hold or release that named cards (`cards` is `--gpu` as
/// typed): every remedy keeps the card form, so a refused card ask never
/// points at a node-wide command.
pub(crate) fn refusal_hint_for(node: &str, op: &str, msg: &str, cards: Option<&str>) -> (&'static str, String) {
    let gpu = cards.map(|c| format!(" --gpu {c}")).unwrap_or_default();
    let look = if cards.is_some() { format!("noo cluster gpu status {node}") } else { format!("noo cluster verify {node}") };
    if msg.starts_with("held_by_other") {
        ("gpu_held_by_other", format!("noo cluster gpu {op} {node}{gpu} --force   # take it over (audited); or quote the lease's --operation and --generation"))
    } else if msg.starts_with("drain_timeout") {
        ("gpu_drain_timeout", format!("noo cluster gpu hold {node}{gpu} --timeout 600   # wait longer; --immediate cuts what runs (emergency)"))
    } else if msg.starts_with("transition_in_progress") || msg.contains("already in progress") {
        ("gpu_transition_in_progress", format!("{look}   # wait for the running hold or release to finish"))
    } else if msg.starts_with("not_held") {
        ("gpu_not_held", format!("{look}   # the {} shows what is held", if cards.is_some() { "card list" } else { "gpu row" }))
    } else {
        ("gpu_hold_refused", look)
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
        _ => card_hold_note(n),
    }
}

/// "1 of 2 cards held" for a node whose single cards are lent (the node as a
/// whole is not held). None when no card is.
pub(crate) fn card_hold_note(n: &Value) -> Option<String> {
    let id = n["id"].as_str().unwrap_or("?");
    let held = n["gpu_contention"]["held_cards"].as_array().filter(|a| !a.is_empty())?;
    let total = n["gpus"].as_array().map(Vec::len).unwrap_or(held.len()).max(held.len());
    let mut engines: Vec<&str> = held.iter().flat_map(|h| h["backends"].as_array().into_iter().flatten().filter_map(Value::as_str)).collect();
    engines.sort_unstable();
    engines.dedup();
    let paused = if engines.is_empty() { "no engine on them".to_string() } else { format!("{} paused", engines.join(", ")) };
    Some(format!("{id}: {} of {total} GPU cards held — {paused}", held.len()))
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
            Ok(GpuArgs::Hold { node: "host3".into(), reason: Some("voice".into()), operation: None, immediate: false, timeout: None, force: false, gpu: None }));
        assert_eq!(parse_gpu_hold(&a(&["host3", "--operation", "op-1", "--timeout", "300", "--immediate", "--force"])),
            Ok(GpuArgs::Hold { node: "host3".into(), reason: None, operation: Some("op-1".into()), immediate: true, timeout: Some(300), force: true, gpu: None }));
        assert!(parse_gpu_hold(&a(&[])).is_err());
        assert!(parse_gpu_hold(&a(&["host3", "--reason"])).is_err());
        assert!(parse_gpu_hold(&a(&["host3", "--timeout", "soon"])).is_err());
        assert!(parse_gpu_hold(&a(&["host3", "--bogus"])).is_err());
        assert_eq!(parse_gpu_release(&a(&["host3"])),
            Ok(GpuArgs::Release { node: "host3".into(), operation: None, generation: None, force: false, resume_now: false, gpu: None }));
        assert_eq!(parse_gpu_release(&a(&["host3", "--operation", "op-1", "--generation", "4", "--now"])),
            Ok(GpuArgs::Release { node: "host3".into(), operation: Some("op-1".into()), generation: Some(4), force: false, resume_now: true, gpu: None }));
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
    fn a_refused_card_ask_keeps_the_card_form_in_every_remedy() {
        let (k, h) = refusal_hint_for("host3", "release", "held_by_other: held by a (operation op-1, generation 2)", Some("1"));
        assert_eq!(k, "gpu_held_by_other");
        assert!(h.starts_with("noo cluster gpu release host3 --gpu 1 --force"), "{h}");
        let (_, h) = refusal_hint_for("host3", "hold", "held_by_other: x", Some("0,GPU-abc"));
        assert!(h.starts_with("noo cluster gpu hold host3 --gpu 0,GPU-abc --force"), "{h}");
        let (k, h) = refusal_hint_for("host3", "hold", "drain_timeout: still in flight after 2m0s (vllm:b: 1)", Some("1"));
        assert_eq!(k, "gpu_drain_timeout");
        assert!(h.starts_with("noo cluster gpu hold host3 --gpu 1 --timeout 600") && h.contains("--immediate"), "{h}");
        for msg in ["transition_in_progress: x", "not_held: the card is not held", "something else"] {
            let (_, h) = refusal_hint_for("host3", "release", msg, Some("1"));
            assert!(h.starts_with("noo cluster gpu status host3"), "{h}");
        }
        // No card named: the node-wide remedies, as they were.
        assert_eq!(refusal_hint_for("host3", "hold", "drain_timeout: x", None), refusal_hint("host3", "hold", "drain_timeout: x"));
        // Every remedy of the card path goes through the card hint.
        let own = crate::test_src::own_code(include_str!("cluster_gpu.rs"));
        let f = crate::test_src::fn_body(&own, "fn hold_refused(");
        assert!(f.contains("refusal_hint_for(node, op, &msg, label.as_deref())") && !f.contains("refusal_hint(node"), "{f}");
    }

    #[test]
    fn a_repeat_hold_that_added_a_card_prints_one_release_line_per_generation() {
        let c0 = serde_json::json!({"index": 0, "uuid": CARD_A, "generation": 1});
        let c1 = serde_json::json!({"index": 1, "uuid": "GPU-b", "generation": 2});
        let mine = vec![&c0, &c1];
        let both = vec![serde_json::json!(0), serde_json::json!(1)];
        assert_eq!(release_lines("n", "op-1", &mine, &both), [
            "noo cluster gpu release n --gpu 0 --operation op-1 --generation 1",
            "noo cluster gpu release n --gpu 1 --operation op-1 --generation 2",
        ]);
        // Only the cards the ask named (by index or UUID).
        let one = vec![serde_json::json!(CARD_A)];
        assert_eq!(release_lines("n", "op-1", &mine, &one), ["noo cluster gpu release n --gpu 0 --operation op-1 --generation 1"]);
        // One generation: one line listing the cards.
        let c2 = serde_json::json!({"index": 1, "uuid": "GPU-b", "generation": 1});
        assert_eq!(release_lines("n", "op-1", &[&c0, &c2], &both), ["noo cluster gpu release n --gpu 0,1 --operation op-1 --generation 1"]);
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

    const CARD_A: &str = "GPU-00000000-0000-0000-0000-00000000000a";

    #[test]
    fn gpu_selectors_parse_as_place_does_and_reject_what_place_rejects() {
        let hold = |v: &[&str]| parse_gpu_hold(&a(v));
        let GpuArgs::Hold { gpu, .. } = hold(&["host3", "--gpu", "1"]).unwrap() else { panic!() };
        assert_eq!(gpu, Some(vec![serde_json::json!(1)]));
        let GpuArgs::Hold { gpu, .. } = hold(&["host3", "--gpu", &format!("0,{CARD_A}")]).unwrap() else { panic!() };
        assert_eq!(gpu, Some(vec![serde_json::json!(0), serde_json::json!(CARD_A)]));
        let GpuArgs::Hold { gpu, .. } = hold(&["host3", "--gpu", "0", "--gpu", "1"]).unwrap() else { panic!() };
        assert_eq!(gpu, Some(vec![serde_json::json!(0), serde_json::json!(1)]));
        for bad in ["x", "0,", "1,1", "GPU-", "-1"] {
            assert!(hold(&["host3", "--gpu", bad]).is_err(), "{bad}");
        }
        assert!(hold(&["host3", "--gpu"]).is_err());
        let GpuArgs::Release { gpu, force, .. } = parse_gpu_release(&a(&["host3", "--gpu", "1", "--force"])).unwrap() else { panic!() };
        assert_eq!((gpu, force), (Some(vec![serde_json::json!(1)]), true));
        assert_eq!(parse_gpu_status(&a(&["host3"])), Ok(GpuArgs::Status { node: "host3".into() }));
        assert!(parse_gpu_status(&a(&[])).is_err() && parse_gpu_status(&a(&["a", "b"])).is_err() && parse_gpu_status(&a(&["a", "--x"])).is_err());
    }

    #[test]
    fn a_node_wide_hold_and_release_send_the_bodies_they_always_did() {
        let body = hold_body(Some("voice"), "op-1", false, 120, false, None);
        assert_eq!(body, serde_json::json!({"reason": "voice", "operation_id": "op-1", "mode": "drain", "timeout_secs": 120, "force": false}));
        assert!(body.get("gpu").is_none());
        let imm = hold_body(None, "op-2", true, 5, true, None);
        assert_eq!(imm, serde_json::json!({"reason": "", "operation_id": "op-2", "mode": "immediate", "timeout_secs": 5, "force": true}));
        assert_eq!(release_body(None, None, false, false, None), serde_json::json!({"force": true}));
        assert_eq!(release_body(Some("op-1"), Some(4), false, true, None),
            serde_json::json!({"force": false, "operation_id": "op-1", "generation": 4, "resume": "now"}));
        assert_eq!(gpu_path("host 3", "hold", false), "/api/cluster/nodes/host%203/gpu/hold");
        assert_eq!(gpu_path("host3", "release", false), "/api/cluster/nodes/host3/gpu/release");
    }

    #[test]
    fn a_card_hold_sends_gpu_to_its_own_routes() {
        let cards = vec![serde_json::json!(1), serde_json::json!(CARD_A)];
        let body = hold_body(None, "op-1", false, 120, false, Some(&cards));
        assert_eq!(body["gpu"], serde_json::json!([1, CARD_A]));
        assert_eq!(body["operation_id"], "op-1");
        let rel = release_body(Some("op-1"), Some(2), false, false, Some(&cards));
        assert_eq!(rel["gpu"], serde_json::json!([1, CARD_A]));
        assert_eq!(gpu_path("host3", "hold", true), "/api/cluster/nodes/host3/gpu/cards/hold");
        assert_eq!(gpu_path("host3", "release", true), "/api/cluster/nodes/host3/gpu/cards/release");
        assert_eq!(gpu_label(&cards), format!("1,{CARD_A}"));
        // The card forms never go to the whole-node routes: an older gateway ignores unknown keys.
        let own = crate::test_src::own_code(include_str!("cluster_gpu.rs"));
        for name in ["pub fn cluster_gpu_hold(", "pub fn cluster_gpu_release("] {
            let f = crate::test_src::fn_body(&own, name);
            assert!(f.contains("gpu_path(&node,") && f.contains("gpu.is_some()"), "{name} picks the route by the cards");
            assert!(!f.contains("/gpu/hold") && !f.contains("/gpu/release"), "{name} names no whole-node route itself");
        }
    }

    #[test]
    fn every_card_refusal_code_is_a_gateway_code() {
        let lanes = include_str!("../../../gateway-rust/src/lane_devices.rs");
        for code in CARD_REFUSAL_CODES {
            assert!(lanes.contains(&format!("= \"{code}\";")), "{code} is a gateway code");
        }
    }

    fn two_card_node() -> Value {
        serde_json::json!({"id": "node_a",
            "gpus": [{"index": 0, "uuid": CARD_A, "name": "Test Card", "vram_gb": 24.0},
                     {"index": 1, "uuid": "GPU-00000000-0000-0000-0000-00000000000b", "name": "Test Card", "vram_gb": 24.0}],
            "gpu_contention": {"state": "free", "card_hold_capable": true,
                "backend_cards": {"vllm": [CARD_A], "vllm:b": ["GPU-00000000-0000-0000-0000-00000000000b"]},
                "held_cards": [{"uuid": "GPU-00000000-0000-0000-0000-00000000000b", "index": 1, "backends": ["vllm:b"],
                    "owner": "alice", "operation_id": "op-1", "generation": 3, "since": "2026-12-13T10:00:00Z", "expires_at": "2026-12-13T12:00:00Z"}]}})
    }

    #[test]
    fn status_lists_each_card_with_its_lane_and_holder() {
        let rows = card_rows(&two_card_node());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["index"], 0);
        assert_eq!(rows[0]["lanes"], serde_json::json!(["vllm"]));
        assert_eq!(rows[0]["held"], false);
        assert!(rows[0].get("holder").is_none());
        assert_eq!(rows[1]["lanes"], serde_json::json!(["vllm:b"]));
        assert_eq!(rows[1]["held"], true);
        assert_eq!(rows[1]["scope"], "card");
        assert_eq!(rows[1]["holder"], "alice");
        assert_eq!(rows[1]["expires_at"], "2026-12-13T12:00:00Z");
        assert_eq!(rows[1]["generation"], 3);
        assert_eq!(rows[1]["name"], "Test Card");
        assert_eq!(short_uuid(CARD_A), "GPU-00000000");
    }

    #[test]
    fn a_node_wide_hold_holds_every_card() {
        let mut n = two_card_node();
        n["gpu_contention"] = serde_json::json!({"state": "held", "lease": {"owner": "bob", "operation_id": "op-9", "generation": 7, "since": "2026-12-13T10:00:00Z"},
            "backend_cards": {"vllm": [CARD_A]}});
        let rows = card_rows(&n);
        assert!(rows.iter().all(|r| r["held"] == true && r["scope"] == "node" && r["holder"] == "bob" && r["generation"] == 7), "{rows:?}");
        // A node that reports no cards has no rows.
        assert!(card_rows(&serde_json::json!({"id": "x", "gpu_contention": {"state": "free"}})).is_empty());
    }

    #[test]
    fn the_cluster_status_note_says_how_many_cards_are_held() {
        assert_eq!(gpu_status_note(&two_card_node()).unwrap(), "node_a: 1 of 2 GPU cards held — vllm:b paused");
        let mut none = two_card_node();
        none["gpu_contention"]["held_cards"] = serde_json::json!([]);
        assert_eq!(gpu_status_note(&none), None, "free stays silent, as it was");
        // A node-wide hold keeps its own note.
        let mut wide = two_card_node();
        wide["gpu_contention"]["state"] = serde_json::json!("held");
        assert!(gpu_status_note(&wide).unwrap().contains("GPU mode held"));
    }
}
