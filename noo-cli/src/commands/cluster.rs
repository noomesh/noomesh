// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo cluster …` — cluster node inventory and the desired-state control
//! plane, over the gateway's `routes/cluster.rs` (i191 D4: this header used
//! to describe an SSH program and an SSH-user ladder; neither exists).
//!
//! Every verb here is a gateway call, a local file operation, or a rail:
//!
//! * Inventory and state: status (`--watch`), show (with its alias
//!   `desired`: the node in full, desired config and placements included),
//!   fit, place, unplace, set-config, seed, proposals, maintenance, forget,
//!   clear-cooldowns, init-secret (local, no gateway call).
//! * Backends: down, restart-agent. The destructive ones use the
//!   agent-first confirm contract in `commands::confirm_destructive`
//!   (`--yes` skips; `--json` or a non-TTY never blocks on a prompt).
//! * Node logs: `logs` reads the node-agent's log route through the gateway
//!   (a one-shot tail, no follow).
//! * Weights: `sync-model-files` queues a job on the dispatch rail that
//!   fetches the files on the node itself.
//! * Retired stubs that name their replacement instead of answering "unknown
//!   command": exec, reconnect, clean-node, sync-models, up, scale, assign,
//!   add-companion, add-monitor, stage-images (i195 decision 1; stage-images is
//!   `sync-images --stage-only`).
//!
//! Nothing in this crate reaches a node over SSH. The controller-to-node
//! shell lane is retired; `tests/test_no_controller_ssh.py` is the full-tree
//! guard that keeps it retired, and the node-agent exposes named operations
//! only (no arbitrary exec). The `ssh_user` field survives only as inert
//! node metadata, and `--ssh-user` is a named retired flag.
//!
//! The provisioning surface (sync-images, upgrade-agents, set-primary,
//! ship-model, clean, invite, bootstrap-token) lives in
//! `cluster_provision.rs`; its retired stubs (auto-place, place-model,
//! reconcile-models, mint-join-key) live there too.

use std::path::PathBuf;
use std::process::Command;

use super::truncate;
use crate::args::{ArgError, Args};
use crate::http::{
    delete_json, get_json, post_json, post_json_try, put_json,
};
use crate::output::{fail, ExitCode};
use crate::ui::{self, Col, Glyph};
use crate::{Globals, Unhandled};

/// A node's load as a percentage, or "not reported" when the node sent no
/// number: a node that has not reported a load is not an idle one (i191 D5).
fn load_cell(v: &serde_json::Value) -> String {
    match v.as_f64() {
        Some(x) => format!("{:.0}%", x * 100.0),
        None => ui::state("not reported"),
    }
}

/// `noo cluster status` — node inventory from /api/cluster/nodes.
/// `--watch [SECS]` (default 2): redraw on a TTY until Ctrl-C. Rejected
/// under `--json`/`--quiet` and off a terminal, where it makes no sense.
pub fn cluster_status(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let Ok((rest, watch)) = crate::ui::take_watch(args) else { return Err(Unhandled) };
    let Some(secs) = watch else { return cluster_status_once(g, &rest) };
    if g.json || g.quiet || !crate::ui::styled() {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "usage",
            "--watch needs an interactive terminal (not --json/--quiet or a pipe)", None);
    }
    Ok(crate::ui::watch_loop(secs, || cluster_status_once(g, &rest).unwrap_or(2)))
}

fn cluster_status_once(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    let mut body = get_json(g, "/api/cluster/nodes", true, 10);
    if g.json {
        with_status_cards(&mut body);
        println!("{body}");
        return Ok(0);
    }

    let empty = Vec::new();
    let nodes = body["nodes"].as_array().unwrap_or(&empty);
    if nodes.is_empty() {
        println!("{}", ui::muted("no nodes"));
        return Ok(0);
    }
    println!("{}", ui::header("cluster", Some(&format!("{} nodes", nodes.len()))));
    println!("{}", ui::section("nodes"));
    // "can-run", not "backends": the column is the node's ADVERTISED
    // capability set, and the old name read as running services ("why does
    // host1 have all those backends?" — finding #50).
    let mut deaf: Vec<(&str, &str)> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut harness_refusals: Vec<(String, String)> = Vec::new();
    // Nodes whose GPU went to work outside noomesh (yielded or held): online,
    // by design, and the reason their GPU backend is missing from `running`.
    let mut gpu_notes: Vec<String> = Vec::new();
    for n in nodes {
        if let Some(note) = super::cluster_gpu::gpu_status_note(n) {
            gpu_notes.push(note);
        }
        let id = n["id"].as_str().unwrap_or("?");
        let status = n["status"].as_str().unwrap_or("?");
        // The node's own report of its NATS connection. `?` means the node
        // never sent one (an older agent build) — which is not the same as
        // "connected", and must not be printed as if it were.
        let bus = n["nats_state"].as_str().unwrap_or("?");
        if bus != "connected" && bus != "?" {
            deaf.push((id, n["nats_state_detail"].as_str().unwrap_or("no detail")));
        }
        // WHICH principal the node authenticates as. "node" = its own
        // per-principal credential; "shared" = the fleet-wide fallback;
        // "anonymous" = none. "?" = the agent does not report it, which is
        // NOT the same as shared and must not be shown as if it were.
        //
        // Two nodes on different credentials look identical in the bus column
        // — both "connected". Telling them apart was the whole diagnosis of
        // the 2026-09-05 gossip outage, where only the nodes holding a
        // per-principal credential had silently stopped announcing.
        let cred = n["nats_role"].as_str().unwrap_or("?");
        let load = load_cell(&n["current_load"]);
        let backends: Vec<&str> = n["capabilities"]["backends"]
            .as_array()
            .map(|a| a.iter().filter_map(|b| b.as_str()).collect())
            .unwrap_or_default();
        // Operator ask 2026-08-27 (the #50 conversation's other half):
        // capability said what a node COULD host; this says what it IS
        // hosting. The agent reports it every beat; empty = idle.
        // A `*` marks a backend served NATIVELY — found by the agent, not
        // started by it, and not reconciled against a placement. Same word,
        // different relationship; the legend below says so.
        // The model beside the backend: the
        // agent reports `backend → model` every beat and this column dropped
        // the model, so the one fleet-wide view could not answer "what is
        // deployed where" — `harrier` on host2 and `llama3.2:3b` on host6
        // both read as a bare `ollama`.
        let runtimes = n["backend_runtimes"].as_object();
        let running: Vec<String> = n["running_backends"]
            .as_object()
            .map(|m| m.iter().map(|(k, v)| {
                let native = matches!(
                    runtimes.and_then(|r| r.get(k)).and_then(|r| r.as_str()),
                    Some("native")
                );
                let cell = running_cell(k, v.as_str(), native);
                // The container runs but the node reports it does not hold
                // the placed model.
                if backend_model_missing(n, k) { format!("{cell} (model missing)") } else { cell }
            }).collect())
            .unwrap_or_default();
        let glyph = match status {
            "online" | "healthy" | "ready" | "running" => Glyph::Ok,
            "offline" | "unreachable" | "down" | "failed" => Glyph::Err,
            _ => Glyph::Warn,
        };
        rows.push(vec![
            ui::glyph_cell(glyph),
            id.to_string(),
            ui::state(status),
            if bus == "connected" { ui::state("connected") } else { ui::warn(bus) },
            match cred {
                "node" => ui::state("node"),
                // A shared or absent credential is weaker than the fleet's
                // intent, so neither is printed as if it were fine.
                "shared" => ui::warn("shared"),
                "anonymous" => ui::warn("anon"),
                other => ui::muted(other),
            },
            load,
            running.join(","),
            harness_cell(n),
            // Derived by the gateway from the node's ROLE placements
            // (chat:gemma4:26b · embed:harrier); `-` for an older gateway
            // that does not send the field, or a node with no placements.
            capabilities_cell(n),
            backends.join(","),
        ]);
        // The REASON a harness is not running is the half a cell cannot
        // carry, and it is what an operator acts on. It was never on this
        // screen: `desired: running` read as running for half an hour while
        // a harness failed to start every five minutes.
        if let Some(r) = n["reconcile_refusals"].as_array().and_then(|rs| {
            rs.iter().find(|r| r["target"] == "harness").and_then(|r| r["reason"].as_str())
        }) {
            harness_refusals.push((id.to_string(), truncate(r, 140)));
        }
    }
    print!(
        "{}",
        ui::table(
            &[
                Col::left(""),
                Col::left("node"),
                Col::left("status"),
                Col::left("bus"),
                Col::left("cred"),
                Col::right("load"),
                Col::left("running"),
                Col::left("harness"),
                Col::left("capabilities"),
                Col::left("can-run"),
            ],
            &rows,
        )
    );
    let card_lines: Vec<String> = nodes.iter().flat_map(status_card_lines).collect();
    if !card_lines.is_empty() {
        println!();
        println!("{}", ui::section("gpu cards"));
        for line in &card_lines {
            println!("{line}");
        }
    }
    if !harness_refusals.is_empty() {
        println!();
        for (id, reason) in &harness_refusals {
            println!("{}", ui::status_line(Glyph::Warn, &format!("{id} harness: {reason}")));
        }
    }
    if !gpu_notes.is_empty() {
        println!();
        for note in &gpu_notes {
            println!("{}", ui::status_line(Glyph::Warn, note));
        }
    }
    // A node can be HTTP-alive and bus-deaf at once; jobs dispatched to it
    // strand silently. Say so rather than leaving it to a column nobody reads.
    if !deaf.is_empty() {
        println!();
        for (id, detail) in deaf {
            println!("{}", ui::status_line(Glyph::Warn, &format!("{id} is off the bus: {detail}")));
        }
    }
    println!();
    println!(
        "{}",
        ui::muted("running = backend:model live now (agent-reported; - = idle; * = adopted, not managed: a native process or the controller's own stack) · \
                   can-run = able to host · \
                   cred = bus principal (node = its own, shared = fleet fallback, ? = not reported)")
    );
    ui::guide(&[
        ("noo cluster desired <node>", "the placements and config this node is meant to run"),
        ("noo cluster place <node> <backend> <model>", "assign a model to a node (desired state; the agent keeps it running)"),
    ]);
    Ok(0)
}

/// Whether a node's status shows its cards: it has more than one, or runs or
/// places a named lane. A node with one card and no lane shows nothing more
/// than it always did.
pub(crate) fn shows_cards(n: &serde_json::Value) -> bool {
    let lane = |b: &str| crate::backend_key::lane_of(b).is_some();
    n["gpus"].as_array().is_some_and(|c| c.len() > 1)
        || n["running_backends"].as_object().is_some_and(|m| m.keys().any(|k| lane(k.as_str())))
        || n["lanes"].as_array().is_some_and(|a| a.iter().any(|l| l["backend"].as_str().is_some_and(lane)))
}

/// `noo cluster fit --with <backend> ... --on cpu` names a vLLM (the default
/// lane, `vllm-secondary`, or a named lane): it runs on a GPU only. Pure.
pub(crate) fn vllm_asked_on_cpu(backend: &str, on: Option<&str>) -> bool {
    on == Some("cpu") && crate::backend_key::is_vllm(backend)
}

/// A node's cards for the status screen and `--json`: each card of
/// `cluster_gpu::card_rows` with `occupants`, the `{backend, model}` running on
/// it (the agent's `gpu_contention.backend_cards` says which). `occupants` is
/// null when the agent does not say which engine holds which card. Empty unless
/// [`shows_cards`].
pub(crate) fn status_cards(n: &serde_json::Value) -> Vec<serde_json::Value> {
    if !shows_cards(n) {
        return Vec::new();
    }
    let says = n["gpu_contention"]["backend_cards"].is_object();
    let mut rows = super::cluster_gpu::card_rows(n);
    for r in &mut rows {
        let on: Vec<serde_json::Value> = r["lanes"]
            .as_array()
            .map(|a| a.iter().filter_map(|b| b.as_str()).map(|b| serde_json::json!({"backend": b, "model": n["running_backends"][b].as_str().unwrap_or("")})).collect())
            .unwrap_or_default();
        r["occupants"] = if says { serde_json::Value::Array(on) } else { serde_json::Value::Null };
    }
    rows
}

/// `--json`: every node that shows its cards gains a `cards` array. A node
/// that does not is left exactly as the gateway sent it.
fn with_status_cards(body: &mut serde_json::Value) {
    let Some(nodes) = body["nodes"].as_array_mut() else { return };
    for n in nodes {
        let cards = status_cards(n);
        if !cards.is_empty() {
            n["cards"] = serde_json::Value::Array(cards);
        }
    }
}

/// One line per card of a node that shows its cards: `node-a  card 1
/// GPU-1a2b3c4d  NVIDIA T4  24.0 GB  vllm:b=gemma  held`. Empty for any other node.
pub(crate) fn status_card_lines(n: &serde_json::Value) -> Vec<String> {
    let id = n["id"].as_str().unwrap_or("?");
    status_cards(n)
        .iter()
        .map(|c| {
            let on = match c["occupants"].as_array() {
                Some(o) if o.is_empty() => "free".to_string(),
                Some(o) => o
                    .iter()
                    .map(|x| match x["model"].as_str().filter(|m| !m.is_empty()) {
                        Some(m) => format!("{}={m}", x["backend"].as_str().unwrap_or("?")),
                        None => x["backend"].as_str().unwrap_or("?").to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                None => "-".to_string(),
            };
            let vram = c["vram_gb"].as_f64().map(|g| format!("{g:.1} GB")).unwrap_or_else(|| "- GB".to_string());
            let held = if c["held"] == true { format!("  held by {}", c["holder"].as_str().unwrap_or("operator")) } else { String::new() };
            format!(
                "  {id}  card {}  {}  {}  {vram}  {on}{held}",
                c["index"].as_u64().map(|i| i.to_string()).unwrap_or_else(|| "?".into()),
                super::cluster_gpu::short_uuid(c["uuid"].as_str().unwrap_or("?")),
                c["name"].as_str().unwrap_or("?"),
            )
        })
        .collect()
}

/// `noo cluster forget NODE` — agent-less controller-side cleanup: removes
/// the node's DB row + mesh-KV entry so registration is first-contact again.
/// For a node that is already dismantled or unreachable (orphaned teardown,
/// dead hardware) — a LIVE node re-registers on its next heartbeat, so
/// dismantle it first (`noo cluster teardown-node`, or `sudo noo-deenroll`
/// on the box). Same route teardown calls internally; this is the manual
/// door for when teardown never got to run.
///
/// `--purge-tailscale` also deletes the node's device record from the
/// tailnet. Without it a dead node's device stayed forever: `teardown-node`
/// keeps the device until the node has collected its teardown (it needs the
/// tailnet to do so), a dead node never collects it, and `forget` did not
/// touch the tailnet at all — so the next enrollment under the same name
/// registered as `<name>-1`.
pub fn cluster_forget(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (node, purge_ts, yes) = parse_forget_args(args).ok_or(Unhandled)?;
    let node = &node;
    // Rows, enrollments and (optionally) the tailnet device go; only the PKI
    // directory is archived. Ask first, like `cluster down`.
    super::confirm_destructive(g, yes, "forget node", node);
    // Read the tailnet IP BEFORE the forget: forgetting deletes the row it
    // lives in.
    let ts_ip = if purge_ts {
        crate::commands::security_local::registered_tailnet_ip(g, node)
    } else {
        None
    };
    // The gateway's answer decides by its HTTP status. A node provisioned but
    // never registered has a bus credential and no registry row (404): the
    // install's own ledger, users file and store are the second source that
    // keeps it forgettable, and that makes a re-run finish a revoke an
    // earlier run could not complete.
    let forget_path = format!("/api/cluster/nodes/{}/forget", super::urlencode(node));
    let holds = super::nats_users::bus_holds(node);
    let body = match crate::http::delete_status(g, &forget_path, true, 15) {
        Ok((status, body)) => match super::nats_users::forget_step(status, holds) {
            super::nats_users::ForgetStep::Forgotten => body,
            super::nats_users::ForgetStep::NotRegisteredButHeld => serde_json::json!({
                "status": "not registered", "node": node,
                "note": "no registry row; its bus credential is revoked below",
            }),
            super::nats_users::ForgetStep::Refused => crate::output::fail(
                g.json, crate::output::ExitCode::Generic, "forget_failed",
                &format!("the gateway answered HTTP {status}: {}", body.get("error").and_then(|e| e.as_str()).unwrap_or(&body.to_string())),
                None),
        },
        Err(e) => crate::output::fail(g.json, crate::output::ExitCode::Generic, "forget_failed", &e, None),
    };
    // The bus user and credential go with the node: once forgotten it is not
    // on the bus, and a later provision of the same name mints a new one.
    let bus = super::nats_users::revoke_for_forget(g, node);
    // A forget whose bus revoke did not complete is not a success: it exits
    // non-zero, and running it again finishes the job.
    let report = super::nats_users::forget_report(&bus);
    // Forgetting a node removed its DB row and left its key material on the
    // controller's disk forever. That material then read as a NODE to
    // anything that enumerated `<pki>/nodes/*` — `noo security pki
    // rotate-signing-key` reported `host8`, forgotten months earlier, as a
    // straggler that could never be delivered to (2026-09-12). The registry
    // is the authority and the readers were fixed, but leaving the material
    // behind is what created the disagreement, so close it here too.
    //
    // ARCHIVED, not deleted. This is a private key: `forget` is a
    // registration operation and must not be a shredder, and an operator who
    // forgets the wrong node should be able to undo it. The archive is named
    // with a dot prefix and a timestamp so no enumerator can mistake it for
    // a node.
    let archived = archive_node_pki(node);
    let ts_outcome = purge_ts
        .then(|| crate::commands::security_local::delete_tailnet_device(g, node, ts_ip.as_deref()));
    if g.json {
        // Merge rather than print the gateway's body verbatim: a scripted
        // caller that cleans up after a forget needs to know a path was
        // moved on the controller's disk.
        let mut doc = body.clone();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("pki_archived".into(), match &archived {
                Some(p) => serde_json::Value::String(p.display().to_string()),
                None => serde_json::Value::Null,
            });
            if let Some(t) = &ts_outcome {
                obj.insert("tailnet_device".into(), serde_json::Value::String(t.clone()));
            }
            report.add_json(obj);
        }
        println!("{doc}");
        return Ok(report.exit);
    }
    let revoked = body.get("enrollments_revoked").and_then(|v| v.as_u64()).unwrap_or(0);
    let config_rows = body.get("config_rows").and_then(|v| v.as_u64()).unwrap_or(0);
    let placements = body.get("placements").and_then(|v| v.as_u64()).unwrap_or(0);
    ui::done(&format!(
        "{node} forgotten — node row + mesh entry removed, {config_rows} config row(s) and \
         {placements} placement(s) dropped, {revoked} enrollment(s) revoked; registration is first-contact again"
    ));
    match (&report.line, &report.remedy) {
        (Some(l), Some(r)) => {
            ui::warned(l);
            println!("  {}", ui::muted(&format!("run: {r}")));
        }
        (Some(l), None) => println!("  {}", ui::muted(l)),
        _ => {}
    }
    if let Some(path) = archived {
        println!("  {}", ui::muted(&format!(
            "its key material was archived to {} — delete it when you are sure, or move it back to restore",
            path.display()
        )));
    }
    match ts_outcome {
        Some(t) => println!("  {}", ui::muted(&format!("tailnet: {t}"))),
        None => println!("  {}", ui::muted(
            "its tailnet device was kept — `--purge-tailscale` removes it, or delete it in the Tailscale console",
        )),
    }
    Ok(report.exit)
}

/// `<node> [--purge-tailscale]`, in either order; anything else is a usage error.
fn parse_forget_args(args: &[String]) -> Option<(String, bool, bool)> {
    let mut node = None;
    let mut purge_ts = false;
    let mut yes = false;
    for a in args {
        match a.as_str() {
            "--purge-tailscale" => purge_ts = true,
            "-y" | "--yes" => yes = true,
            s if s.starts_with('-') => return None,
            s if node.is_none() => node = Some(s.to_string()),
            _ => return None,
        }
    }
    node.map(|n| (n, purge_ts, yes))
}

/// Move `<pki>/nodes/<node>` aside, returning where it went.
///
/// `None` when there was nothing there, which is the common case: the CLI
/// runs on plenty of boxes that are not the controller that issued the cert.
/// A failure to move is NOT fatal — the node is already forgotten by the
/// time this runs, and the readers no longer trust the directory anyway.
fn archive_node_pki(node: &str) -> Option<std::path::PathBuf> {
    // Refuse anything that is not a plain node name before it reaches a
    // filesystem path. `forget` takes its argument from argv.
    if node.is_empty()
        || !node.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || node.starts_with('.')
    {
        return None;
    }
    let dir = crate::pki::pki_dir().join("nodes").join(node);
    if !dir.is_dir() {
        return None;
    }
    let ts = crate::host_exec::now_unix();
    let dest = crate::pki::pki_dir().join(format!(".forgotten-{node}-{ts}"));
    std::fs::rename(&dir, &dest).ok().map(|()| dest)
}

/// A GPU UUID for a table cell: the full value when short, else its start and
/// end (`--json` carries the whole of it).
fn short_gpu_uuid(uuid: &str) -> String {
    let chars: Vec<char> = uuid.chars().collect();
    if chars.len() <= 20 {
        return uuid.to_string();
    }
    let head: String = chars[..12].iter().collect();
    let tail: String = chars[chars.len() - 6..].iter().collect();
    format!("{head}…{tail}")
}

/// The "GPUs" section of `cluster show`: one row per reported card (index,
/// name, memory, shortened uuid). None when the record has no `gpus` list,
/// so a node whose agent does not report cards prints nothing new.
fn gpu_cards_section(n: &serde_json::Value) -> Option<String> {
    let cards = n["gpus"].as_array().filter(|c| !c.is_empty())?;
    let rows: Vec<Vec<String>> = cards
        .iter()
        .map(|c| {
            vec![
                c["index"].as_u64().map(|i| i.to_string()).unwrap_or_default(),
                c["name"].as_str().unwrap_or_default().to_string(),
                c["vram_gb"].as_f64().map(|v| format!("{v:.1} GB")).unwrap_or_default(),
                c["uuid"].as_str().map(short_gpu_uuid).unwrap_or_default(),
            ]
        })
        .collect();
    Some(format!(
        "{}\n{}",
        ui::section("GPUs"),
        ui::table(&[Col::right("index"), Col::left("name"), Col::right("memory"), Col::left("uuid")], &rows)
    ))
}

/// `noo cluster show <node>` — everything known about ONE node, in one place.
///
/// `cluster status` is the fleet at a glance and cannot carry per-node depth;
/// `cluster desired` shows the DB config row and says "no config row" for a
/// node that is running perfectly well. Neither answered the questions that
/// actually came up: what memory does this box really have, which agent build
/// is it running, and does its declared tier still match what its hardware
/// says.
///
/// That gap had a cost. On 2026-09-05 a release reached no node — every bundle
/// applied `exit 0` while installing the previous release's agent — and the
/// only way to see it was to pipe `--json` and read `app_version` by eye.
/// Agent version beside stack version is the first row here for that reason.
///
/// The last sections are the DB-backed desired state the node-agent reconciles
/// toward every 5 min (GET /api/cluster/nodes/{node}/desired-config): config
/// row and placements with ACTUAL beside DESIRED. `noo cluster desired` is an
/// alias of this verb (i195 decision 1, A6).
pub fn cluster_show(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let [node] = args else { return Err(Unhandled) };
    if node.starts_with('-') {
        return Err(Unhandled);
    }
    let body = get_json(g, "/api/cluster/nodes", true, 10);
    let empty = vec![];
    let nodes = body["nodes"].as_array().unwrap_or(&empty);
    let Some(n) = nodes.iter().find(|n| n["id"].as_str() == Some(node.as_str())) else {
        if g.json {
            println!("{}", serde_json::json!({"error": "not_found", "node": node}));
            return Ok(1);
        }
        println!("{}", ui::status_line(Glyph::Err, &format!("{node} is not registered")));
        ui::guide(&[
            ("noo cluster status", "lists the nodes the controller knows about"),
            ("noo cluster bootstrap-token create --node <name>", "starts an enrollment for a new node"),
        ]);
        return Ok(1);
    };
    // The desired config + placements (the former `cluster desired` view). A
    // failed read leaves them off rather than failing the screen.
    let desired = crate::http::get_json_try(g, &format!("/api/cluster/nodes/{}/desired-config", super::urlencode(node)), true, 10).ok();
    if g.json {
        // Additive: the node row as before, plus the desired-config body
        // under `desired` (null when it could not be read).
        let mut out = n.clone();
        out["desired"] = desired.clone().unwrap_or(serde_json::Value::Null);
        // i802: the decided chat context per Ollama chat model, as the
        // gateway sent it (null from an older gateway or a failed read).
        out["chat_contexts"] = desired.as_ref().map(|d| d["chat_context_detail"].clone()).unwrap_or(serde_json::Value::Null);
        println!("{out}");
        return Ok(0);
    }

    let dash = ui::dash().to_string();
    let caps = &n["capabilities"];
    let str_of = |v: &serde_json::Value| v.as_str().unwrap_or(&dash).to_string();

    println!("{}", ui::header(node, Some("node detail")));

    // ── identity ────────────────────────────────────────────────────────
    // Declared vs DERIVED tier, side by side. The gateway re-derives tier
    // from live heartbeats every tick, but the declared value only changes
    // when a bundle re-renders the agent env — and node_tier_drift is
    // disarmed by default, so a disagreement is logged and nothing else.
    // host6 declared 4 while deriving 2 on a 24 GB Mac, and no view showed
    // both numbers.
    let declared = n["tier"].as_i64().map(|t| t.to_string()).unwrap_or(dash.clone());
    let derived = n["derived_tier"].as_i64().map(|t| t.to_string());
    let tier_cell = match &derived {
        Some(d) if *d != declared => format!("{declared} → {d} {}",
            ui::warn("(derived; declared is stale — `noo cluster provision <node> <tier>`)")),
        _ => declared.clone(),
    };
    println!("{}", ui::section("Identity"));
    println!("{}", ui::kv(&[
        ("status", format!("{} {}", str_of(&n["status"]), ui::muted(&str_of(&n["status_detail"])))),
        ("tier", tier_cell),
        ("agent", str_of(&n["app_version"])),
        ("address", match crate::commands::cluster_verify::outbound_only(n) {
            // No address, reached over its bus/tunnel: say what it is, once.
            Some(via) => format!("none — reached over {via}; {} need one (NODE_IP)", crate::commands::cluster_verify::NEEDS_ADDRESS),
            None => str_of(&n["ip_address"]),
        }),
        ("last beat", str_of(&n["last_heartbeat"])),
    ]));

    // ── hardware ────────────────────────────────────────────────────────
    // MEASURED, not declared. `vram` on a unified-memory box is the GPU's
    // addressable share of system RAM, not a discrete pool — the qualifier
    // is printed beside it so the number is not misread.
    let unified = caps["unified_memory"].as_bool().unwrap_or(false);
    let vram = caps["vram_gb"].as_f64();
    let vram_cell = match vram {
        Some(v) if unified => format!("{v:.0} GB {}", ui::muted("(unified — the GPU's share of system RAM)")),
        Some(v) if v > 0.0 => format!("{v:.0} GB {}", ui::muted("(dedicated)")),
        Some(_) => format!("{} {}", ui::dash(), ui::muted("(no GPU memory reported)")),
        None => dash.clone(),
    };
    println!("{}", ui::section("Hardware"));
    println!("{}", ui::kv(&[
        ("ram", caps["ram_gb"].as_f64().map(|v| format!("{v:.0} GB")).unwrap_or(dash.clone())),
        ("gpu memory", vram_cell),
        ("gpu api", str_of(&caps["gpu_api"])),
        ("gpu model", str_of(&n["gpu_model"])),
        ("cpu", caps["cpu_cores"].as_i64().map(|c| format!("{c} cores")).unwrap_or(dash.clone())),
        ("platform", format!("{}/{}", str_of(&caps["os"]), str_of(&caps["arch"]))),
        // i1058: the node's Docker Engine; `noo cluster verify` judges it.
        ("docker engine", match n["docker_engine"]["state"].as_str() {
            Some("ok") => format!("{} ({})", str_of(&n["docker_engine"]["version"]), str_of(&n["docker_engine"]["kind"])),
            Some("none") => "none (native backends only)".to_string(),
            Some("down") => ui::warn(&format!("installed, daemon not answering ({})", str_of(&n["docker_engine"]["installed_by"]))).to_string(),
            Some("unreadable") => ui::warn(&format!("unreadable: {}", str_of(&n["docker_engine"]["error"]))).to_string(),
            _ => ui::muted("not reported (agent predates this release)").to_string(),
        }),
        ("self node", match n["self_node"].as_bool() {
            Some(true) => "yes — the controller's own device (its ollama is the stack's, adopted)".to_string(),
            Some(false) => "no".to_string(),
            None => ui::muted("not reported (agent predates this release)").to_string(),
        }),
    ]));

    // The cards the node reports (`gpus`): nothing at all when it reports none.
    if let Some(cards) = gpu_cards_section(n) {
        print!("{cards}");
    }

    // ── bus ─────────────────────────────────────────────────────────────
    // The principal matters as much as the state: a node deliberately on the
    // shared fleet pair and one whose per-principal credential never arrived
    // both report connected, and telling them apart was the whole diagnosis
    // of a fleet-wide gossip outage.
    let bus = &n["nats_status"];
    let cred = match bus["role"].as_str() {
        Some("node") => "node (its own per-principal credential)".to_string(),
        Some("shared") => ui::warn("shared (fleet-wide fallback)").to_string(),
        Some("anonymous") => ui::warn("anonymous (no credential)").to_string(),
        Some(other) => other.to_string(),
        None => format!("{} {}", dash, ui::muted("(this agent build does not report it)")),
    };
    println!("{}", ui::section("Bus"));
    // Everything below is what the NODE said in its LAST heartbeat. The
    // gateway already decides liveness from gossip and puts the verdict in
    // `status`; when that verdict is anything but online, printing
    // "State connected / Job Dispatch bound" as bare fact is fiction — host6
    // showed exactly that for 2h36m while asleep (2026-09-06). Say whose
    // claim it is and when it was made, so a stale snapshot reads as one.
    let node_status = str_of(&n["status"]);
    if !node_status.is_empty() && node_status != "online" {
        println!("  {}", ui::muted(&format!(
            "as reported by the node at its last heartbeat ({}) — the gateway now says: {}",
            str_of(&n["last_heartbeat"]), node_status)));
    }
    println!("{}", ui::kv(&[
        ("state", str_of(&n["nats_state"])),
        ("credential", cred),
        ("principal", str_of(&bus["user"])),
        ("job dispatch", match bus["job_dispatch_bound"].as_bool() {
            Some(true) => "bound".to_string(),
            Some(false) => ui::warn("NOT bound — dispatched jobs will strand").to_string(),
            None => dash.clone(),
        }),
        ("detail", ui::muted(&str_of(&n["nats_state_detail"])).to_string()),
    ]));

    // ── backends ────────────────────────────────────────────────────────
    // WHICH runtime serves each backend, beside the model. "docker" and
    // "native" look identical in running_backends — one word, two
    // relationships — and the difference decides whether a placement can
    // converge. A native backend is one this agent FOUND; it will not be
    // started, stopped or reconciled by the controller.
    let runtimes = n["backend_runtimes"].as_object();
    let running: Vec<String> = n["running_backends"].as_object()
        .map(|m| m.iter().map(|(k, v)| {
            let model = v.as_str().unwrap_or("?");
            match runtimes.and_then(|r| r.get(k)).and_then(|r| r.as_str()) {
                Some("native") => format!("{k}: {model} {}",
                    ui::muted("(native — adopted, not managed by this agent)")),
                Some("stack") => format!("{k}: {model} {}",
                    ui::muted("(the controller's own stack — adopted, not managed by this agent)")),
                // "docker" is the historical default and needs no annotation;
                // an agent that reports nothing is not claimed to be either.
                _ => format!("{k}: {model}"),
            }
        }).collect())
        .unwrap_or_default();
    let can_run: Vec<&str> = caps["backends"].as_array()
        .map(|a| a.iter().filter_map(|b| b.as_str()).collect())
        .unwrap_or_default();
    println!("{}", ui::section("Backends"));
    println!("{}", ui::kv(&[
        ("running", if running.is_empty() { ui::muted("idle").to_string() } else { running.join(", ") }),
        ("can run", if can_run.is_empty() { dash.clone() } else { can_run.join(", ") }),
        ("load", load_cell(&n["current_load"])),
    ]));

    // ── roles ───────────────────────────────────────────────────────────
    // What the node SERVES, per role: derived by the gateway from the node's
    // role placements and its heartbeat (one ollama can serve chat AND
    // embed). A placed-but-missing model reads as missing, not as served.
    // The hardware each role runs on and the node's usage profile live in
    // the desired state; a failed read leaves them off rather than failing
    // the screen.
    println!("{}", ui::kv(&[
        ("harness", harness_show_cell(n)),
        ("node timing", node_timing_cell(n, desired.as_ref().map(|d| &d["node_timing"]))),
    ]));
    print!("{}", role_capabilities_section_with(n, desired.as_ref().map(|d| &d["placements"])));
    // ── chat context (i802) ─────────────────────────────────────────────
    if let Some(rows) = desired.as_ref().and_then(|d| d["chat_context_detail"].as_array()).filter(|r| !r.is_empty()) {
        println!("{}", ui::section("Chat context"));
        for r in rows {
            println!("  {}", chat_context_line(r));
        }
    }

    // ── desired state ───────────────────────────────────────────────────
    match desired.as_ref() {
        Some(d) => print_desired(node, d, n),
        None => {
            println!("{}", ui::section("Desired config"));
            println!("{}", ui::muted("could not read the desired config from the gateway"));
        }
    }

    ui::guide(&[
        (&format!("noo cluster place {node} <backend> <model>"), "give it something to run"),
        (&format!("noo cluster logs {node}"), "the agent's own log"),
    ]);
    Ok(0)
}

/// One `noo cluster show` line per Ollama chat model (i802), from a row of
/// desired-config's `chat_context_detail`:
/// `<model>  running <N|?> · decided <D> (<source>[; capped: <why>]) · slots <S> · ceiling <C|?>`.
/// `running` is what the daemon runs the model at now, `decided` what every
/// chat call asks it for, `capped` why memory took it below the declared one.
pub(crate) fn chat_context_line(r: &serde_json::Value) -> String {
    let num = |k: &str| r[k].as_u64().map(|n| n.to_string()).unwrap_or_else(|| "?".to_string());
    let model = r["model"].as_str().unwrap_or("?");
    let decided = match r["decided"].as_u64() {
        Some(d) => {
            let source = r["source"].as_str().unwrap_or("?");
            // The numbers behind it (a gateway with the declared basis).
            let basis = r["basis"].as_str().filter(|b| !b.is_empty()).map(|b| format!("; {b}")).unwrap_or_default();
            match r["capped"].as_str().filter(|c| !c.is_empty()) {
                Some(c) => format!("{d} ({source}; capped: {c}{basis})"),
                None => format!("{d} ({source}{basis})"),
            }
        }
        None => "- (nothing declares a context: the daemon keeps its own default)".to_string(),
    };
    format!("{model}  running {} \u{b7} decided {decided} \u{b7} slots {} \u{b7} ceiling {}", num("running"), num("slots"), num("ceiling"))
}

/// The CAPABILITIES cell of `noo cluster status`: the gateway's derived
/// `chat:<model> · embed:<model>`, `-` when it sent none.
pub(crate) fn capabilities_cell(n: &serde_json::Value) -> String {
    match n["capabilities_summary"].as_str().filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => ui::muted("-").to_string(),
    }
}

/// The per-role block of `noo cluster show`: one line per role placement with
/// its model, backend, present/missing and the resident size when the node
/// measured one. Pure (returns the text) so it is tested without a gateway.
#[cfg(test)]
pub(crate) fn role_capabilities_section(n: &serde_json::Value) -> String {
    role_capabilities_section_with(n, None)
}

/// The `place` line for the llama.cpp container's derived memory limit (the
/// gateway's `memory_limit`), if it chose one.
pub(crate) fn memory_limit_line(resp: &serde_json::Value) -> Option<String> {
    let m = resp["memory_limit"].as_object()?;
    let gb = m.get("bytes")?.as_u64()? as f64 / 1e9;
    let why = m.get("why").and_then(|w| w.as_str()).unwrap_or("");
    Some(format!("memory limit {gb:.1} GB  {}", ui::muted(why)))
}

/// The `mem` cell of `noo cluster desired`: a llama.cpp placement's derived
/// container memory limit, or `-` (the agent's own default).
pub(crate) fn mem_cell(p: &serde_json::Value) -> String {
    match p["memory_limit_bytes"].as_u64() {
        Some(b) => format!("{:.1} GB", b as f64 / 1e9),
        None => ui::muted("-").to_string(),
    }
}

/// The `desired` cell: the placement's desired state, and `warm (declared)`
/// for a placement placed with `--keep-warm`.
pub(crate) fn desired_cell(p: &serde_json::Value) -> String {
    let state = ui::state(p["desired_state"].as_str().unwrap_or("?"));
    if p["keep_warm"].as_bool() == Some(true) {
        return format!("{state} {}", ui::muted("· warm (declared)"));
    }
    match vllm_gpus(p) {
        Some(n) => format!("{state} {}", ui::muted(&format!("· {n} GPUs"))),
        None => state,
    }
}

/// The GPU count a vLLM placement asked for (`--gpus`, env GPU_COUNT) when it
/// is more than one; None otherwise, so the usual placement shows nothing new.
pub(crate) fn vllm_gpus(p: &serde_json::Value) -> Option<u64> {
    if p["backend"].as_str() != Some("vllm") {
        return None;
    }
    let raw = &p["env"]["GPU_COUNT"];
    let n = raw.as_str().and_then(|s| s.trim().parse::<u64>().ok()).or_else(|| raw.as_u64())?;
    (n > 1).then_some(n)
}

/// The `on` cell: the placement's declared hardware target, or what it falls
/// back to when undeclared. `node` is the node's record (its GPU facts).
pub(crate) fn target_cell(p: &serde_json::Value, node: &serde_json::Value) -> String {
    match p["target"].as_str() {
        // i545 45: a gpu target this node cannot honour runs on the cpu.
        Some(t) if super::cluster_tune::runs_on_cpu_regardless(p["backend"].as_str().unwrap_or(""), t, node) => {
            format!("{t} {}", ui::muted("(runs on cpu: this node cannot run the CUDA llama.cpp image)"))
        }
        Some(t) => t.to_string(),
        None if p["env"]["N_GPU_LAYERS"].as_str() == Some("0") => format!("cpu {}", ui::muted("(N_GPU_LAYERS=0)")),
        None => ui::muted("-").to_string(),
    }
}

/// The `vendor CLIs` row of `noo cluster desired`: the node's
/// `vendor_kinds`, carried besides its harness placement's CLI.
pub(crate) fn vendor_kinds_row(node_cfg: &serde_json::Value) -> String {
    match node_cfg["vendor_kinds"].as_array() {
        None => ui::muted("not reported (an older gateway)").to_string(),
        Some(a) if a.is_empty() => "the harness placement's only".to_string(),
        Some(a) => format!(
            "{} {}",
            a.iter().filter_map(|k| k.as_str()).collect::<Vec<_>>().join(", "),
            ui::muted("(besides the placement's; `noo cluster vendor install`)")
        ),
    }
}

/// The harness row of `noo cluster show`: the state the node reports and,
/// while running, the kind it is running (`host_services.harness.kind`).
pub(crate) fn harness_show_cell(n: &serde_json::Value) -> String {
    let h = &n["host_services"]["harness"];
    match (h["state"].as_str().filter(|s| !s.is_empty()), h["kind"].as_str().filter(|k| !k.is_empty())) {
        (None, _) => ui::muted("not reported").to_string(),
        (Some(st), Some(k)) => format!("{st} (kind {k})"),
        (Some(st), None) => st.to_string(),
    }
}

/// The node timing row of `noo cluster show`: the settings in force on the
/// node (its heartbeat's `node_timing`), and, for one that is not yet what the
/// controller delivers (desired-config's `node_timing`), the delivered value.
/// `reconcile at least every`: a node ticks sooner when its Ollama re-verify
/// needs it, so the setting is the longest time between passes.
pub(crate) fn node_timing_cell(n: &serde_json::Value, delivered: Option<&serde_json::Value>) -> String {
    let Some(in_force) = n["node_timing"].as_object() else {
        return ui::muted("not reported (an older agent or gateway)").to_string();
    };
    [("leftover_grace_secs", "leftover grace"), ("reconcile_every_secs", "reconcile at least every")]
        .iter()
        .filter_map(|(key, label)| {
            let now = in_force.get(*key)?.as_u64()?;
            Some(match delivered.and_then(|d| d[*key].as_u64()) {
                Some(sent) if sent != now => format!("{label} {now} s {}", ui::warn(&format!("(the controller delivers {sent} s; the node has not applied it)"))),
                _ => format!("{label} {now} s"),
            })
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The usage profile row: the effective profile and whether it was set or is
/// the default.
pub(crate) fn usage_cell(node_cfg: &serde_json::Value) -> String {
    match (node_cfg["usage_profile_effective"].as_str(), node_cfg["usage_profile_source"].as_str()) {
        (Some(u), Some(src)) => format!("{u} {}", ui::muted(&format!("({src}; `noo cluster set-config <node> --usage shared|dedicated`)"))),
        _ => match node_cfg["usage_profile"].as_str() {
            Some(u) => u.to_string(),
            None => ui::muted("not reported (an older gateway)").to_string(),
        },
    }
}

/// [`role_capabilities_section`] with each role's hardware target from the
/// desired placements (`placements`, when read).
pub(crate) fn role_capabilities_section_with(n: &serde_json::Value, placements: Option<&serde_json::Value>) -> String {
    let mut out = format!("{}\n", ui::section("Roles"));
    let caps = n["role_capabilities"].as_array();
    let Some(caps) = caps.filter(|c| !c.is_empty()) else {
        out.push_str(&format!("  {}\n", ui::muted("no role placements (or an older gateway that does not derive them)")));
        return out;
    };
    for c in caps {
        let state = c["state"].as_str().unwrap_or("?");
        let cell = match state {
            "live" => "present".to_string(),
            "unknown" => ui::muted("present? (the agent does not report model presence)").to_string(),
            "missing" => ui::warn("missing").to_string(),
            "down" => ui::warn("backend not running").to_string(),
            "stopped" => ui::muted("stopped").to_string(),
            other => other.to_string(),
        };
        let size = match c["resident_bytes"].as_u64() {
            Some(b) => format!("  resident {:.1} GB (measured)", b as f64 / 1e9),
            None => String::new(),
        };
        let on = placements
            .and_then(|ps| ps.as_array())
            .and_then(|ps| ps.iter().find(|p| p["backend"] == c["backend"] && p["role"].as_str().filter(|r| !r.is_empty()).unwrap_or("chat") == c["role"].as_str().unwrap_or("chat")))
            .map(|p| format!(" ({})", target_cell(p, n)))
            .unwrap_or_default();
        out.push_str(&format!(
            "  {:<8} {} on {}{}  {}{}\n",
            c["role"].as_str().unwrap_or("?"),
            c["model"].as_str().unwrap_or("?"),
            c["backend"].as_str().unwrap_or("?"),
            on,
            cell,
            size
        ));
    }
    out
}

/// The desired-state half of `noo cluster show` (what `noo cluster desired`
/// used to print on its own, i195 decision 1 A6: one implementation, `desired`
/// is an alias): the DB config row and every placement, with the node's own
/// ACTUAL beside the DESIRED. `body` is `/desired-config`, `node_live` the
/// node's row from `/api/cluster/nodes`.
fn print_desired(node: &str, body: &serde_json::Value, node_live: &serde_json::Value) {
    let n = &body["node"];
    let dash = ui::dash();
    println!("{}", ui::section("Desired config"));
    if n.is_null() {
        println!("{}", ui::muted("no config row"));
        ui::guide(&[
            (&format!("noo cluster set-config {node} --data-root <path>"), "creates the row; other keys: --gpu-limit, --backends"),
            (&format!("noo cluster place {node} <backend> <model>"), "adds a placement once the row exists"),
        ]);
    } else {
        let mut rows: Vec<(&str, String)> = vec![
            ("ip", n["ip_address"].as_str().unwrap_or(dash).to_string()),
            ("tier", n["tier"].as_i64().map(|t| t.to_string()).unwrap_or_else(|| dash.into())),
            ("ssh user", n["ssh_user"].as_str().unwrap_or(dash).to_string()),
            ("data root", n["data_root"].as_str().unwrap_or(dash).to_string()),
            ("models dir", n["models_dir"].as_str().unwrap_or(dash).to_string()),
        ];
        if !n["gpu_model"].is_null() || !n["vram_gb"].is_null() {
            let complete = !n["gpu_model"].is_null() && !n["vram_gb"].is_null();
            rows.push((
                "gpu override",
                format!(
                    "{} ({} GB){}",
                    n["gpu_model"].as_str().unwrap_or(dash),
                    n["vram_gb"].as_f64().map(|v| v.to_string()).unwrap_or_else(|| dash.into()),
                    if complete { String::new() } else { format!("  {}", ui::warn("inactive — needs BOTH gpu-model and vram-gb")) },
                ),
            ));
        }
        rows.push((
            "loop budget",
            match n["default_loop_budget"].as_i64() {
                Some(b) => format!("{b} loops per task (this node's default)"),
                None => "cluster default (NOO_TASK_LOOP_BUDGET, else 20)".to_string(),
            },
        ));
        rows.push(("usage", usage_cell(n)));
        rows.push(("vendor CLIs", vendor_kinds_row(n)));
        rows.push((
            "harness",
            match n["harness_policy"].as_str().unwrap_or("manual") {
                "auto" => "auto — follows this node's chat backend".to_string(),
                "off" => "off — never runs the loop here".to_string(),
                _ => "manual — only an explicit `cluster place <node> harness`".to_string(),
            },
        ));
        let pol = &n["companion_policy"];
        rows.push((
            "companion policy",
            if pol.is_null() {
                "gateway default (battery ≥ 25%, wifi/ethernet, not serious/critical)".to_string()
            } else {
                let mut parts = Vec::new();
                if let Some(p) = pol["min_battery_pct"].as_f64() { parts.push(format!("battery ≥ {p}%")); }
                if let Some(w) = pol["require_wifi"].as_bool() { parts.push(if w { "wifi/ethernet only".into() } else { "any network".into() }); }
                if let Some(a) = pol["blocked_thermal_states"].as_array() {
                    let s: Vec<&str> = a.iter().filter_map(|x| x.as_str()).collect();
                    parts.push(format!("not {}", s.join("/")));
                }
                format!("{} (own; unset keys follow the default)", parts.join(", "))
            },
        ));
        print!("{}", ui::kv(&rows));
    }
    let empty = Vec::new();
    let placements = body["placements"].as_array().unwrap_or(&empty);
    println!("{}", ui::section("Placements"));
    if placements.is_empty() {
        println!("{}", ui::muted("no placements"));
        return;
    }
    // ACTUAL beside DESIRED. `desired_state: running`
    // was read as "it is running" for half an hour while a harness failed
    // to start every five minutes, because the node's own report was on a
    // different screen. A second call rather than widening
    // /desired-config, which node-agents poll on every reconcile and which
    // is their contract, not ours.
    // AUTHENTICATED. This shipped with `false`, so the call sent no
    // credential and the gateway answered 401 — which the CLI then
    // rendered as "the stored credential is expired or revoked — run
    // `noo auth login` again". The operator ran it twice, with a fresh
    // read/write/admin token, and saw the same line both times, because
    // the credential was never the problem: none was sent.
    //
    // It also truncated the command: this call sits AFTER the
    // empty-placements early return, so a node WITH placements never got
    // its table, and a reader could reasonably conclude the node had
    // none. That happened on host3 (2026-09-21) and nearly cost a
    // needless re-placement of its vLLM backend.
    let rows: Vec<Vec<String>> = placements
        .iter()
        .map(|p| {
            let backend = p["backend"].as_str().unwrap_or("?");
            let role = p["role"].as_str().filter(|r| !r.is_empty()).unwrap_or("chat");
            // The role's own state when the gateway derived one (a second
            // role on the same backend must not read as the first's).
            let role_state = node_live["role_capabilities"].as_array().and_then(|cs| {
                cs.iter().find(|c| c["backend"] == backend && c["role"] == role).and_then(|c| c["state"].as_str())
            });
            vec![
                truncate(backend, 17),
                role.to_string(),
                truncate(p["model"].as_str().unwrap_or(""), 52),
                target_cell(p, node_live),
                mem_cell(p),
                p["port"].as_i64().map(|v| v.to_string()).unwrap_or_default(),
                if p["tls"].as_bool().unwrap_or(false) { "tls".into() } else { String::new() },
                desired_cell(p),
                match role_state {
                    Some("missing") => ui::warn("model missing").to_string(),
                    Some("down") => ui::warn("not running").to_string(),
                    _ => actual_cell(node_live, backend, dash),
                },
            ]
        })
        .collect();
    print!(
        "{}",
        ui::table(
            &[
                Col::left("backend"),
                Col::left("role"),
                Col::left("model"),
                Col::left("on"),
                Col::right("mem"),
                Col::right("port"),
                Col::left("tls"),
                Col::left("desired"),
                Col::left("actual"),
            ],
            &rows,
        )
    );
    if let Some(lanes) = lane_cards_section(placements, node_live) {
        print!("{lanes}");
    }
    if let Some(r) = refusal_for(node_live, "harness") {
        println!();
        ui::warned(&format!("harness: {r}"));
    }
    // Why a model is missing, with the command that fixes it.
    for p in placements {
        let backend = p["backend"].as_str().unwrap_or("?");
        if backend_model_missing(node_live, backend) {
            if let Some(r) = refusal_for(node_live, backend) {
                println!();
                ui::warned(&format!("{backend}: {r}"));
            }
        }
    }
}


/// `noo cluster desired <node>` — an alias of `noo cluster show <node>` (i195
/// decision 1, A6). `show` carries the desired config and placements as its
/// last sections, so the name stays and there is one implementation.
pub fn cluster_desired(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    cluster_show(g, args)
}

/// Parsed `noo cluster proposals` surface.
#[derive(Debug, PartialEq)]
pub(crate) struct ProposalsArgs {
    status: Option<String>,
    limit: Option<u64>,
}

fn parse_proposals_args(args: &[String]) -> Result<ProposalsArgs, Unhandled> {
    Ok(parse_proposals_with(&mut Args::new(args))?)
}

pub(crate) fn parse_proposals_with(a: &mut Args) -> Result<ProposalsArgs, ArgError> {
    let status = a.value(&["--status"])?;
    let limit = a.number::<u64>(&["--limit", "-n"])?;
    a.finish()?;
    Ok(ProposalsArgs { status, limit })
}

/// `noo cluster proposals [--status <s>] [--limit <n>]` — POST
/// /api/cluster/proposals.
///
/// The enrollment proposals agents file, with the host IN FULL. A channel
/// notice masks a tailnet host (the egress floor), so before this the only
/// way to see which machine was asking was the dashboard; the notice now
/// names this command as its next step.
pub fn cluster_proposals(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let a = parse_proposals_args(args)?;
    let mut req = serde_json::json!({});
    if let Some(s) = &a.status {
        req["status"] = s.as_str().into();
    }
    if let Some(n) = a.limit {
        req["limit"] = n.into();
    }
    let body = post_json(g, "/api/cluster/proposals", &req, true, 10);
    if g.json {
        println!("{body}");
        return Ok(0);
    }
    let empty = Vec::new();
    let proposals = body["proposals"].as_array().unwrap_or(&empty);
    let dash = ui::dash();
    let s = |v: &serde_json::Value| v.as_str().filter(|x| !x.is_empty()).unwrap_or(dash).to_string();
    if proposals.is_empty() {
        let scope = a.status.as_deref().map(|s| format!(" {s}")).unwrap_or_default();
        println!("{}", ui::muted(&format!("no{scope} enrollment proposals")));
        return Ok(0);
    }
    println!("{}", ui::header("enrollment proposals", Some(&format!("{} shown", proposals.len()))));
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut any_pending = false;
    for p in proposals {
        let status = s(&p["status"]);
        any_pending |= status == "pending";
        rows.push(vec![
            s(&p["id"]),
            ui::state(&status),
            s(&p["host"]),
            s(&p["user_name"]),
            s(&p["role"]),
            truncate(&s(&p["reason"]), 40),
            s(&p["created_at"]),
        ]);
    }
    print!(
        "{}",
        ui::table(
            &[Col::left("id"), Col::left("status"), Col::left("host"), Col::left("user"), Col::left("role"), Col::left("reason"), Col::left("filed")],
            &rows,
        )
    );
    if any_pending {
        println!(
            "{}",
            ui::muted("decide a pending one from the dashboard's proposals page or the chat card's buttons")
        );
    }
    Ok(0)
}

/// What the NODE says about `backend`, for the ACTUAL column.
///
/// A dash means the node has not said — never "stopped". A node that has
/// not reported is not a node reporting absence, and rendering the two the
/// same is the mistake this column exists to end (CLI_STYLE_GUIDE §4,
/// "Absence is never a negative").
fn actual_cell(node_live: &serde_json::Value, backend: &str, dash: &str) -> String {
    if node_live.is_null() {
        return ui::muted(dash);
    }
    // Host services (the harness) report a real state; containers are
    // reported by presence in running_backends.
    if let Some(st) = node_live["host_services"][backend]["state"].as_str() {
        return match st {
            "running" => ui::state("running"),
            "" => ui::muted(dash),
            other => ui::state(other),
        };
    }
    match node_live["running_backends"].as_object() {
        // The container runs but its model server does not hold the placed
        // model: requests to it 404, so it is not "running".
        // Only a node that REPORTS the absence reads this way; an older agent
        // that sends no `model_presence` keeps the container-level reading.
        Some(rb) if rb.contains_key(backend) && backend_model_missing(node_live, backend) => {
            ui::warn("model missing")
        }
        Some(rb) if rb.contains_key(backend) => ui::state("running"),
        // The node reported its backends and this one was not among them.
        Some(_) => ui::state("not running"),
        None => ui::muted(dash),
    }
}

/// True only when the node REPORTS that `backend`'s model is absent from its
/// model server (`model_presence.<backend>.present == false`).
/// No field, no entry or a non-boolean is "not said", never "missing".
fn backend_model_missing(node: &serde_json::Value, backend: &str) -> bool {
    node["model_presence"][backend]["present"].as_bool() == Some(false)
}

/// The node's standing refusal for `target`, if any — the REASON a thing
/// is not running, which is the half an ACTUAL column cannot carry.
fn refusal_for(node_live: &serde_json::Value, target: &str) -> Option<String> {
    node_live["reconcile_refusals"].as_array()?.iter().find_map(|r| {
        (r["target"].as_str() == Some(target)).then(|| r["reason"].as_str().unwrap_or("refused").to_string())
    })
}

/// The harness column of `noo cluster status`: what the node REPORTS its
/// harness is doing, from `host_services`.
///
/// A dash means the node has not said — an older agent, or one that has
/// not reported since it started. It is never rendered as "stopped":
/// absence is not a negative (CLI_STYLE_GUIDE §4). "absent" is the node
/// itself saying the unit is not installed, which is a real answer.
fn harness_cell(n: &serde_json::Value) -> String {
    match n["host_services"]["harness"]["state"].as_str() {
        None | Some("") => ui::muted(ui::dash()),
        Some("running") => match n["host_services"]["harness"]["kind"].as_str().filter(|k| !k.is_empty()) {
            Some(k) => format!("{} {k}", ui::state("running")),
            None => ui::state("running"),
        },
        Some("stopped") => ui::warn("stopped"),
        Some("absent") => ui::muted("absent"),
        Some(other) => ui::state(other),
    }
}

/// What `noo cluster place` was asked for.
pub(crate) struct PlaceArgs {
    node: String,
    backend: String,
    model: String,
    port: Option<i64>,
    tls: bool,
    image: Option<String>,
    stopped: bool,
    force: bool,
    role: Option<String>,
    kind: Option<String>,
    env_changes: Vec<(String, Option<String>)>,
    on: Option<String>,
    /// `--keep-warm` (Some(true)) / `--no-keep-warm` (Some(false)); None
    /// leaves the stored flag as it is.
    keep_warm: Option<bool>,
    /// `--retune`: re-run the tuner for the tuning keys this placement
    /// already holds (they are otherwise kept on a re-place of the same
    /// model and target, so an upgrade never moves a working context).
    retune: bool,
    /// `--gpu`: the cards a vLLM placement is bound to, as the body sends
    /// them (an index as a number, a GPU UUID as text). None: no cards named.
    gpu: Option<Vec<serde_json::Value>>,
}

/// The codes the gateway answers a refused lane or card ask with
/// (`gateway-rust/src/lane_devices.rs`, `CODES`); the CLI shows each with its
/// message.
pub(crate) const LANE_REFUSAL_CODES: &[&str] = &[
    "node_reports_no_cards",
    "gpu_not_on_node",
    "gpu_duplicate",
    "gpu_selector_invalid",
    "lane_not_vllm",
    "lane_needs_gpu",
    "gpu_not_for_backend",
    "gpu_with_cpu_target",
    "gpu_count_mismatch",
    "gpu_in_use",
    "gpu_unpinned_multi",
    "backend_key_invalid",
    "gpu_held",
];

/// `--gpu` values as the body's `gpu` list: each value is one entry or a comma
/// list; a card index becomes a number, a GPU UUID stays text. The same card
/// typed twice is refused here; an index and its UUID being one card is the
/// gateway's to say (it knows the node's cards). Pure.
pub(crate) fn parse_gpu_selectors(raw: &[String]) -> Result<Vec<serde_json::Value>, String> {
    let mut out: Vec<serde_json::Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for value in raw {
        for tok in value.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                return Err(format!("--gpu has an empty entry in `{value}`: list cards as `--gpu 0,1` or `--gpu 0 --gpu 1`"));
            }
            let entry = if tok.bytes().all(|b| b.is_ascii_digit()) {
                match tok.parse::<u64>() {
                    Ok(i) => serde_json::json!(i),
                    Err(_) => return Err(format!("--gpu `{tok}` is not a card index")),
                }
            } else if tok.starts_with("GPU-") && tok.len() > 4 {
                serde_json::json!(tok)
            } else {
                return Err(format!("--gpu takes card indices (1) or GPU UUIDs (GPU-...), got `{tok}`; `noo cluster show <node>` lists the cards"));
            };
            if seen.iter().any(|t| t == tok) {
                return Err(format!("--gpu names card `{tok}` twice"));
            }
            seen.push(tok.to_string());
            out.push(entry);
        }
    }
    Ok(out)
}

/// The backend key a place or unplace names: `backend` as typed, joined with
/// `--lane` when one is given. A lane is for vllm only; its name is 1 to 12
/// lowercase letters or digits and is not `secondary`. Pure.
pub(crate) fn lane_backend(backend: &str, lane: Option<&str>) -> Result<String, String> {
    use crate::backend_key as bk;
    let typed = match bk::parse(backend) {
        Ok((kind, l)) => (kind.to_string(), l.map(str::to_string)),
        Err(_) => {
            return Err(format!(
                "`{backend}` is not a backend or a <kind>:<lane> key: a lane name is 1 to 12 lowercase letters or digits and is not `secondary`"
            ))
        }
    };
    let lane = match (lane, typed.1) {
        (None, l) => l,
        (Some(flag), l) => {
            if !bk::valid_lane(flag) {
                return Err(format!("--lane takes 1 to 12 lowercase letters or digits and is not `secondary`, got `{flag}`"));
            }
            if let Some(l) = l.filter(|l| l != flag) {
                return Err(format!("the backend names lane `{l}` and --lane says `{flag}`: say it once"));
            }
            Some(flag.to_string())
        }
    };
    match lane {
        None => Ok(typed.0),
        Some(l) if typed.0 == "vllm" => Ok(format!("vllm{}{l}", bk::SEP)),
        Some(_) => Err(format!("a lane is for vllm only: `{}` runs one engine per node; place vllm with --lane to run a second one on its own cards", typed.0)),
    }
}

/// The checks `--lane` and `--gpu` make before anything is sent, with the
/// message that explains each. Pure.
pub(crate) fn check_lane_and_gpu(backend: &str, gpu: Option<&[serde_json::Value]>, gpus: Option<i64>, on: Option<&str>) -> Result<(), String> {
    let lane = crate::backend_key::parse(backend).ok().and_then(|(_, l)| l);
    if gpu.is_some() && gpus.is_some() {
        return Err("--gpus N and --gpu name two different things: --gpus asks for a COUNT of cards and the node picks them; --gpu NAMES the cards (its length is the count). Pass one".to_string());
    }
    if gpu.is_some() && crate::backend_key::kind_of(backend) != "vllm" {
        return Err(format!("--gpu is for a vllm placement: {backend} does not take named cards"));
    }
    if let Some(l) = lane {
        if gpu.is_none() {
            return Err(format!("lane `{l}` names no cards: a lane runs on the cards you give it, e.g. `--lane {l} --gpu 1` (`noo cluster show <node>` lists them)"));
        }
    }
    if gpu.is_some() && on == Some("cpu") {
        return Err("--gpu names GPU cards and --on cpu runs on the CPU: pass one".to_string());
    }
    Ok(())
}

pub(crate) fn parse_place_with(a: &mut Args) -> Result<PlaceArgs, ArgError> {
    // The hardware target (cpu | gpu), stored with the placement.
    let on = a.value(&["--on"])?;
    // Keep this ollama model loaded (stored with the placement; default off).
    let warm_on = a.flag(&["--keep-warm"]);
    let warm_off = a.flag(&["--no-keep-warm"]);
    if warm_on && warm_off {
        return Err(ArgError::new("--keep-warm and --no-keep-warm contradict each other: pass one"));
    }
    let keep_warm = match (warm_on, warm_off) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    };
    // Place even when `noo cluster fit` says the models do not fit.
    let force = a.flag(&["--force"]);
    // Re-run the tuner for keys the placement already holds.
    let retune = a.flag(&["--retune"]);
    // Placement env (repeatable); `KEY=` removes KEY.
    let mut env_changes = Vec::new();
    for raw in a.values(&["--env"])? {
        let change = parse_env_change(&raw).ok_or_else(|| ArgError::new(format!("--env needs KEY=VALUE, got `{raw}`")))?;
        env_changes.push(change);
    }
    // How many GPUs a vLLM placement spreads its model over (stored as GPU_COUNT).
    let gpus = a.number::<i64>(&["--gpus"])?;
    // A vLLM lane (`--lane b`: the backend key `vllm:b`) and the cards a vLLM
    // placement is bound to (`--gpu 1`, `--gpu 0,1`, `--gpu GPU-...`).
    let lane = a.value(&["--lane"])?;
    let gpu_raw = a.values(&["--gpu"])?;
    let port = a.number::<i64>(&["--port"])?;
    let tls = a.flag(&["--tls"]);
    let image = a.value(&["--image"])?;
    let stopped = a.flag(&["--stopped"]);
    // What the backend serves (chat | embed | rerank; the harness implies its own).
    let role = a.value(&["--role"])?;
    // Which harness runs on the node; only meaningful with the `harness` backend.
    let kind = a.value(&["--kind"])?;
    let [node, backend, model]: [String; 3] =
        a.positionals()?.try_into().map_err(|_| ArgError::new("expected <node> <backend> <model>"))?;
    let gpu = if gpu_raw.is_empty() { None } else { Some(parse_gpu_selectors(&gpu_raw).map_err(ArgError::new)?) };
    let backend = lane_backend(&backend, lane.as_deref()).map_err(ArgError::new)?;
    check_lane_and_gpu(&backend, gpu.as_deref(), gpus, on.as_deref()).map_err(ArgError::new)?;
    if let Some(change) = gpus_env_change(&backend, gpus, &env_changes).map_err(ArgError::new)? {
        env_changes.push(change);
    }
    Ok(PlaceArgs { node, backend, model, port, tls, image, stopped, force, role, kind, env_changes, on, keep_warm, retune, gpu })
}

/// `--gpus N` as the placement env change it stands for: `GPU_COUNT=N`, which
/// the node agent turns into N cards in the device request and tensor-parallel
/// size N. vLLM only, N a whole number of 1 or more, and not beside an
/// `--env GPU_COUNT=...` that would say it twice. None when no flag was given
/// (the placement then behaves as it always did). Pure.
pub(crate) fn gpus_env_change(backend: &str, gpus: Option<i64>, env_changes: &[(String, Option<String>)]) -> Result<Option<(String, Option<String>)>, String> {
    let Some(n) = gpus else { return Ok(None) };
    if backend != "vllm" {
        return Err(format!("--gpus is for a vllm placement: {backend} does not spread a model over GPUs this way"));
    }
    if n < 1 {
        return Err(format!("--gpus needs a whole number of GPUs, 1 or more, got `{n}`"));
    }
    if env_changes.iter().any(|(k, _)| k == "GPU_COUNT") {
        return Err("--gpus and --env GPU_COUNT=... say the same thing twice: pass one".to_string());
    }
    Ok(Some(("GPU_COUNT".to_string(), Some(n.to_string()))))
}

/// `auto` as the model is resolved only for the `harness` backend (the
/// gateway's `apply_harness_policy` points it at the node's chat
/// placement). For ollama, vllm or llamacpp it would place a model
/// literally named "auto": refused before anything is sent. Pure.
pub(crate) fn auto_model_refusal(backend: &str, model: &str) -> Option<&'static str> {
    (model == "auto" && backend != "harness")
        .then_some("auto picks a model only for harness: name a model, see `noo models recommended`")
}

/// The TEI engine was removed in 0.6.30 (i1182a): a new `embedding` placement,
/// or a `reranker` whose model is not a `.gguf` file (an HF repo id) or whose
/// image is the TEI one, is refused with the replacement. Not an auto-map: an
/// HF id is not an Ollama model name, and the embedding model is an
/// embedding-space decision. The gateway refuses the same (authoritative: the
/// API and MCP reach it too); this is the early, offline copy with the same
/// text. Pure.
pub(crate) fn removed_engine_refusal(node: &str, backend: &str, model: &str, image: Option<&str>) -> Option<String> {
    match backend {
        "embedding" => Some(format!(
            "the TEI embedding engine was removed in 0.6.30: new placements are refused; place an Ollama embedder instead: `noo cluster place {node} ollama <model> --role embed`"
        )),
        "reranker" => {
            let tei_image = image.is_some_and(|i| i.to_ascii_lowercase().contains("text-embeddings-inference"));
            let m = model.trim();
            let not_gguf = !m.is_empty() && !m.to_ascii_lowercase().ends_with(".gguf");
            (tei_image || not_gguf).then(|| format!(
                "the TEI reranker was removed in 0.6.30: new placements are refused; place a GGUF cross-encoder: `noo cluster place {node} reranker <file>.gguf` \
                 (e.g. bge-reranker-v2-m3-Q8_0.gguf; ship it with `noo cluster sync-model-files {node} -m <file>`)"
            ))
        }
        _ => None,
    }
}

/// The role a `place` of `backend` sends. A reranker (llama.cpp
/// `--reranking`) serves the rerank role only: a bare place, the documented
/// `noo cluster place <node> reranker <file>.gguf`, means `rerank`, and any
/// other `--role` is refused with the gateway's own message. Until
/// 0.6.30-rc.6 the bare form stored `chat` and the reranker never routed.
/// Every other backend keeps what was given (none = the chat default; an
/// llamacpp or ollama may still be placed `--role rerank`).
pub(crate) fn reranker_role(backend: &str, role: Option<&str>) -> Result<Option<String>, String> {
    if backend != "reranker" {
        return Ok(role.map(str::to_string));
    }
    match role.map(str::trim).filter(|r| !r.is_empty()) {
        None | Some("rerank") => Ok(Some("rerank".to_string())),
        Some(other) => Err(format!("a reranker serves the rerank role only, not {other:?}: place it with no role (or role rerank)")),
    }
}

/// Whether `--role` names a role a model may be placed for. The gateway judges
/// the engine (`decision` needs one with `constrained_choice`).
pub(crate) fn check_model_role(role: &str) -> Result<(), &'static str> {
    if matches!(role, "chat" | "embed" | "rerank" | "decision") {
        Ok(())
    } else {
        Err("--role must be chat, embed, rerank or decision")
    }
}

/// `noo cluster place NODE BACKEND MODEL [--on cpu|gpu] [--env KEY=VALUE]... [--port P] [--tls]
/// [--image IMG] [--stopped]` — PUT /api/cluster/nodes/{node}/placements/{backend}.
/// Declares that NODE should run BACKEND with MODEL; the node-agent
/// converges within 5 min.
///
/// `--on` declares the hardware (stored with the placement); the runtime
/// tuning keys (threads, context, batch, parallel slots) are then chosen from
/// the node's reported hardware and usage profile unless `--env` names them
/// (`cluster_tune`).
pub fn cluster_place(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let PlaceArgs { node, backend, model, port, tls, image, stopped, force, mut role, kind, mut env_changes, on, keep_warm, retune, gpu } =
        parse_place_with(&mut Args::new(args))?;
    let (node, backend, model) = (&node, &backend, &model);
    // The gateway names the engines once per run; its refusal stays the last word.
    if let Err(why) = crate::engines::check(&crate::engines::fetch(g), backend) {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "engine_unknown", &why, None);
    }
    if let Some(why) = auto_model_refusal(backend, model) {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_model", why, Some("noo models recommended"));
    }
    // A `--stopped` place goes through: it winds an old placement down.
    if !stopped {
        if let Some(why) = removed_engine_refusal(node, backend, model, image.as_deref()) {
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "removed_engine", &why, None);
        }
    }
    if let Some(k) = &kind {
        if backend != "harness" {
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_kind",
                "--kind belongs to the `harness` backend only", None);
        }
        let kinds = harness_kind_names();
        if !kinds.iter().any(|n| n == k) {
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_kind",
                &format!("--kind must be one of {}", kinds.join(", ")), None);
        }
    }
    // The harness is placed like a backend but serves the
    // LOOP, not a model: its "model" is the chat model on that node it
    // should point at, or `auto` for whichever chat placement the node has.
    // Its role is implied — `--role` on it is a mistake, not a choice.
    if backend == "harness" {
        match role.as_deref() {
            None | Some("harness") => role = Some("harness".to_string()),
            Some(_) => crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_role",
                "the harness has no --role: `noo cluster place <node> harness <model|auto>`", None),
        }
    }
    match reranker_role(backend, role.as_deref()) {
        Ok(r) => role = r,
        Err(why) => crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_role", &why,
            Some(&format!("noo cluster place {node} reranker {model}"))),
    }
    if let Some(r) = &role {
        if r == "harness" {
            if backend != "harness" {
                crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_role",
                    "--role harness belongs to the `harness` backend only", None);
            }
        } else if let Err(why) = check_model_role(r) {
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_role", why, None);
        }
    }
    if keep_warm == Some(true) && !can_keep_warm(backend, role.as_deref()) {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_keep_warm",
            "--keep-warm is for an ollama chat or decision placement: vllm and llamacpp hold their model while they run", None);
    }
    if on.is_some() && backend == "harness" {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_target",
            "the harness is a host service: --on belongs to model backends", None);
    }
    // The desired state, read once: the role guard, the env merge and the
    // tuning all start from it. get_json fails the command when the read
    // fails: merging onto nothing would silently drop the stored env.
    let desired = if backend != "harness" || !env_changes.is_empty() || kind.is_some() {
        get_json(g, &format!("/api/cluster/nodes/{}/desired-config", super::urlencode(node)), true, 10)
    } else {
        serde_json::Value::Null
    };
    // A bare `place` means the chat role (#837; a reranker's is rerank, set
    // above, so it never reaches this guard). If this node already runs
    // THIS model on THIS backend under another role, re-placing it without
    // --role would add a CHAT row serving that model (an embedder answering
    // chat). The operator meant the existing role: refuse and name it.
    if role.is_none() && backend != "harness" {
        if let Some(r) = other_role_for_same_model(&desired["placements"], backend, model) {
            let fix = format!("noo cluster place {node} {backend} {model} --role {r}");
            crate::output::fail(g.json, crate::output::ExitCode::Usage, "role_required",
                &format!("{node} already runs {model} on {backend} as role {r}; without --role this would add a chat placement for it"),
                Some(&fix));
        }
    }
    let mut body = serde_json::json!({
        "model": model,
        "desired_state": if stopped { "stopped" } else { "running" },
        "tls": tls,
    });
    if let Some(r) = &role {
        body["role"] = serde_json::json!(r);
    }
    if force {
        body["force"] = serde_json::json!(true);
    }
    apply_keep_warm(&mut body, keep_warm);
    if let Some(cards) = &gpu {
        body["gpu"] = serde_json::json!(cards);
    }
    if let Some(p) = port {
        body["port"] = serde_json::json!(p);
    }
    if let Some(img) = &image {
        body["image"] = serde_json::json!(img);
    }
    if let Some(k) = &kind {
        env_changes.push(("NOO_HARNESS_KIND".to_string(), Some(k.clone())));
    }
    // The controller REPLACES a placement's env with whatever is sent, so
    // merge onto the stored one here.
    let current = current_env_for(&desired["placements"], backend, role.as_deref(), model);
    let mut placed_on: Option<PlacedOn> = None;
    if backend != "harness" {
        let p = plan_target_and_tuning(g, node, backend, model, role.as_deref(), on.as_deref(), &desired, &current, &env_changes, retune);
        env_changes.extend(p.env_changes.iter().cloned());
        body["target"] = serde_json::json!(p.target);
        if let Some(b) = p.size_bytes {
            body["model_size_bytes"] = serde_json::json!(b);
        }
        placed_on = Some(p);
    }
    if !env_changes.is_empty() {
        body["env"] = merge_placement_env(&current, &env_changes);
    }
    let place_path = format!("/api/cluster/nodes/{}/placements/{}", super::urlencode(node), super::urlencode(backend));
    // The gateway refuses a placement whose image is not staged on the
    // artifact rail (nodes pull only from there). This CLI runs on the
    // controller with its registry login, so it stages the image and places
    // again — the operator gets the placement, not a homework assignment.
    let resp = match crate::http::put_json_try(g, &place_path, &body, true, 10) {
        Ok(v) => v,
        Err(e) => {
            // A refused lane or card ask: its code and its message, once.
            if let Some((code, msg)) = lane_refusal_body(&e) {
                crate::output::fail(g.json, ExitCode::RemoteError, &code, &msg, Some(&lane_refusal_hint(&code, node)));
            }
            // A gateway that predates lanes and cards.
            if (gpu.is_some() || crate::backend_key::lane_of(backend).is_some()) && gateway_lacks_lanes(&e) {
                crate::output::fail(g.json, ExitCode::RemoteError, "gateway_needs_upgrade", GATEWAY_LACKS_LANES, Some("noo upgrade"));
            }
            // The gateway's ollama tag refusal is not a staging the CLI can do
            // and retry: show it once, with its `next`, and stop.
            if let Some(refusal) = ollama_tag_refusal_body(&e) {
                place_refused_with_next(g.json, &refusal);
            }
            if let Some((img, arch)) = crate::commands::image_stage::parse_not_staged(&e) {
                if !g.json {
                    ui::step(&format!("{img} is not staged for {arch} — staging it on the artifact rail first"));
                }
                if let Err(se) = crate::commands::image_stage::stage_and_record(g, &img, &arch, "place") {
                    crate::output::fail(g.json, crate::output::ExitCode::Generic, "image_not_staged",
                        &format!("could not stage {img} for {arch}: {se}"),
                        Some(&crate::commands::image_stage::stage_remedy(&img, &arch,
                            crate::commands::image_stage::lock_pinned_refs_here().contains(&img))));
                }
            }
            // Placed again after staging, or the refusal surfaces through the
            // standard error path (exit code and all).
            put_json(g, &place_path, &body, true, 10)
        }
    };
    // "agent reconciles within 5 min" is FALSE for a backend the agent does
    // not manage. A native backend (a Metal ollama on a Mac, say) is one the
    // agent found, not one it starts: the reconciler skips it with a log
    // line, so this placement is recorded and never converges.
    //
    // Saying so HERE is the point. The information existed — the agent
    // returns 501 backend_runtime_unmanaged if you try to start it, and the
    // reconciler logs the skip — but only to someone who already suspected
    // something was wrong. A placement that will not happen should say so at
    // the moment it is made, not to whoever goes looking later. Read before
    // the --json answer, so a script is told too.
    let native = fetch_node_opt(g, node)
        .map(|n| n["backend_runtimes"][backend].as_str() == Some("native"))
        .unwrap_or(false);
    // A gateway that predates lanes stores what it can read and says nothing
    // of the cards: its answer names none. Say so, loudly, once.
    if (gpu.is_some() || crate::backend_key::lane_of(backend).is_some()) && resp.get("gpu_devices").is_none() {
        crate::output::fail(g.json, ExitCode::RemoteError, "gateway_needs_upgrade",
            &format!("{GATEWAY_LACKS_LANES}; this one stored {backend} on {node} without cards, so remove it: noo cluster unplace {node} {backend}"),
            Some("noo upgrade"));
    }
    if g.json {
        let mut resp = resp;
        if let Some(p) = &placed_on {
            resp["placed_on"] = p.to_json();
        }
        place_json(&mut resp, node, backend, native);
        println!("{resp}");
        return Ok(0);
    }
    if let Some(p) = &placed_on {
        print!("{}", p.render());
    }
    if let Some(line) = memory_limit_line(&resp) {
        println!("  {line}");
    }
    // The fit check's warnings (tight, forced, unestimated) are part of the
    // answer, not noise: a placement that squeezes the node should say so.
    if let Some(ws) = resp["warnings"].as_array() {
        for w in ws.iter().filter_map(|w| w.as_str()) {
            println!("{}", ui::status_line(Glyph::Warn, w));
        }
    }
    if native {
        ui::done(&format!("{node}: {backend} → {model} recorded"));
        println!("{}", ui::status_line(Glyph::Warn, &native_placement_warning(node, backend)));
        ui::guide(&[
            (&format!("noo cluster show {node}"), "shows which runtime serves each backend"),
            ("(on the node)", "start or change the model there — the agent will report it"),
        ]);
        return Ok(0);
    }
    ui::done(&format!(
        "{node}: {backend} → {model} ({}) — agent reconciles within 5 min",
        ui::state(if stopped { "stopped" } else { "running" })
    ));
    if let Some(line) = keep_warm_line(keep_warm, model) {
        println!("  {line}");
    }
    if let Some(line) = placed_cards_line(&resp, &node_rec_for_cards(g, node)) {
        println!("  {line}");
    }
    Ok(0)
}

/// The node's record, for naming the cards a placement landed on. Null when it
/// cannot be read: a card is then named by its UUID alone.
fn node_rec_for_cards(g: &Globals, node: &str) -> serde_json::Value {
    fetch_node_opt(g, node).unwrap_or(serde_json::Value::Null)
}

/// "cards 1 (GPU-...), 2 (GPU-...)" from the gateway's answer to a place.
/// None when the placement names no cards. Pure.
pub(crate) fn placed_cards_line(resp: &serde_json::Value, node: &serde_json::Value) -> Option<String> {
    let cards: Vec<String> = resp["gpu_devices"].as_array()?.iter().filter_map(|u| u.as_str()).map(|u| card_label(u, node)).collect();
    (!cards.is_empty()).then(|| format!("cards {}", cards.join(", ")))
}

/// What `place` says when the node serves `backend` natively: the agent
/// reports it but never converges it. The text line and the --json `warning`.
pub(crate) fn native_placement_warning(node: &str, backend: &str) -> String {
    format!(
        "{node} serves {backend} NATIVELY — this agent reports it but does not \
         start, stop or converge it, so this placement will not be applied"
    )
}

/// The fields `place --json` adds to the gateway's answer, as the text says
/// them: `converges` (false for a native backend), the native `warning`, and
/// `next` (verify the node once it converges; for a native backend, look at
/// which runtime serves it). Pure.
/// The code of the gateway's ollama tag refusal (gateway
/// `routes::cluster::OLLAMA_TAG_NOT_STAGED`): a 409 whose body carries
/// `next` (`noo models fetch ollama:<tag>`).
pub(crate) const OLLAMA_TAG_NOT_STAGED: &str = "ollama_tag_not_staged";

/// A refused lane or card ask, out of `put_json_try`'s error
/// (`HTTP 400: <body>`): its `code` (one of [`LANE_REFUSAL_CODES`]) and
/// message, recognised by the code, never by the text. None for any other
/// error. Pure.
pub(crate) fn lane_refusal_body(err: &str) -> Option<(String, String)> {
    let body: serde_json::Value = serde_json::from_str(err.strip_prefix("HTTP 400: ")?).ok()?;
    let code = body["code"].as_str().filter(|c| LANE_REFUSAL_CODES.contains(c))?;
    let msg = body["error"].as_str().unwrap_or("the gateway refused the placement");
    Some((code.to_string(), msg.to_string()))
}

/// What to run next after a refused lane or card ask. Pure.
pub(crate) fn lane_refusal_hint(code: &str, node: &str) -> String {
    match code {
        "gpu_in_use" | "gpu_unpinned_multi" => format!("noo cluster show {node}"),
        "node_reports_no_cards" | "gpu_not_on_node" | "gpu_duplicate" | "gpu_selector_invalid" => format!("noo cluster show {node}"),
        "gpu_held" => format!("noo cluster gpu status {node}"),
        _ => "noo cluster place --help".to_string(),
    }
}

/// What a gateway that predates lanes and `--gpu` leaves the operator with.
pub(crate) const GATEWAY_LACKS_LANES: &str =
    "this gateway does not take lanes or --gpu (it predates them): upgrade the controller's stack, then place again";

/// Whether a refused place is a gateway that does not know lanes: a route it
/// does not have (404), or the older refusal of any backend name with a `:`.
/// Pure.
pub(crate) fn gateway_lacks_lanes(err: &str) -> bool {
    if err.starts_with("HTTP 404") || err.starts_with("HTTP 405") {
        return true;
    }
    err.strip_prefix("HTTP 400: ")
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
        .is_some_and(|b| b["code"].as_str() == Some("backend_name_is_a_kind"))
}

/// A card as `noo cluster show` prints it: its index and shortened UUID,
/// resolved against the node's reported `gpus` (the UUID alone when the node
/// no longer lists it). Pure.
pub(crate) fn card_label(uuid: &str, node: &serde_json::Value) -> String {
    let index = node["gpus"].as_array().and_then(|cs| cs.iter().find(|c| c["uuid"].as_str() == Some(uuid))).and_then(|c| c["index"].as_u64());
    match index {
        Some(i) => format!("{i} ({})", short_gpu_uuid(uuid)),
        None => format!("{} (not on the node's card list)", short_gpu_uuid(uuid)),
    }
}

/// The "Lanes and cards" block of `cluster show`: each placement bound to
/// cards, with its lane and cards. None when no placement names cards. Pure.
pub(crate) fn lane_cards_section(placements: &[serde_json::Value], node: &serde_json::Value) -> Option<String> {
    let rows: Vec<Vec<String>> = placements
        .iter()
        .filter_map(|p| {
            let cards: Vec<String> = p["gpu_devices"].as_array()?.iter().filter_map(|u| u.as_str()).map(|u| card_label(u, node)).collect();
            if cards.is_empty() {
                return None;
            }
            let backend = p["backend"].as_str().unwrap_or("?");
            let lane = p["lane"].as_str().map(str::to_string).or_else(|| crate::backend_key::lane_of(backend).map(str::to_string));
            Some(vec![backend.to_string(), lane.unwrap_or_else(|| "default".to_string()), cards.join(", ")])
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    Some(format!(
        "{}\n{}",
        ui::section("Lanes and cards"),
        ui::table(&[Col::left("backend"), Col::left("lane"), Col::left("cards")], &rows)
    ))
}

/// The gateway's ollama tag refusal body, out of `put_json_try`'s error
/// (`HTTP 409: <body>`), recognised by its `code`, never by its text. None
/// for any other error. Pure.
pub(crate) fn ollama_tag_refusal_body(err: &str) -> Option<serde_json::Value> {
    let body: serde_json::Value = serde_json::from_str(err.strip_prefix("HTTP 409: ")?).ok()?;
    (body["code"].as_str() == Some(OLLAMA_TAG_NOT_STAGED)).then_some(body)
}

/// The commands a refusal's `next` names, in order. Pure.
pub(crate) fn next_commands(body: &serde_json::Value) -> Vec<String> {
    body["next"]
        .as_array()
        .map(|a| a.iter().filter_map(|s| s["command"].as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// What a refusal with `next` prints in text mode: the error line, then the
/// guide entries (each `next` command, "stage it first"). Pure.
pub(crate) fn refusal_with_next_text(body: &serde_json::Value) -> (String, Vec<String>) {
    let msg = body["error"].as_str().unwrap_or("the gateway refused the placement").to_string();
    (msg, next_commands(body))
}

/// Print a refusal that carries `next` once and exit as a refusal does
/// (exit 5, remote error). `--json`: the gateway's body as is, on stderr
/// where every error goes.
fn place_refused_with_next(json: bool, body: &serde_json::Value) -> ! {
    if json {
        eprintln!("{body}");
    } else {
        let (msg, cmds) = refusal_with_next_text(body);
        ui::failed(&msg, None);
        let entries: Vec<(&str, &str)> = cmds.iter().map(|c| (c.as_str(), "stage it first, then place again")).collect();
        ui::guide(&entries);
    }
    ui::pager_finish();
    std::process::exit(ExitCode::RemoteError as i32);
}

pub(crate) fn place_json(resp: &mut serde_json::Value, node: &str, backend: &str, native: bool) {
    resp["converges"] = serde_json::json!(!native);
    let next = if native {
        resp["warning"] = serde_json::json!(native_placement_warning(node, backend));
        format!("noo cluster show {node}")
    } else {
        format!("noo cluster verify {node} --wait")
    };
    resp["next"] = serde_json::json!([crate::output::next_cmd(&next, &[node])]);
}

/// Whether `--keep-warm` fits this placement: an ollama model asked over the
/// chat API. No role is the chat role. The controller checks the same.
pub(crate) fn can_keep_warm(backend: &str, role: Option<&str>) -> bool {
    backend == "ollama" && matches!(role, None | Some("chat") | Some("decision"))
}

/// `keep_warm` on the place body, only when a flag asked: absent, the
/// controller keeps the stored flag (off for a new placement).
pub(crate) fn apply_keep_warm(body: &mut serde_json::Value, keep_warm: Option<bool>) {
    if let Some(k) = keep_warm {
        body["keep_warm"] = serde_json::json!(k);
    }
}

/// What `place` says about `--keep-warm` / `--no-keep-warm`, when one was given.
pub(crate) fn keep_warm_line(keep_warm: Option<bool>, model: &str) -> Option<String> {
    match keep_warm? {
        true => Some(format!("{model}: warm (declared) — the agent keeps it loaded on this node's ollama, whatever runs it")),
        false => Some(format!("{model}: keep-warm cleared — it unloads after the daemon's own idle expiry")),
    }
}

/// What `place` decided about the hardware: the target, why, and each tuned key.
pub(crate) struct PlacedOn {
    target: &'static str,
    target_why: String,
    usage: String,
    usage_source: String,
    applied: Vec<super::cluster_tune::Applied>,
    /// The env changes the target and the tuning add (explicit `--env` is not here).
    env_changes: Vec<(String, Option<String>)>,
    size_bytes: Option<u64>,
    notes: Vec<String>,
}

impl PlacedOn {
    fn to_json(&self) -> serde_json::Value {
        use super::cluster_tune::Applied;
        serde_json::json!({
            "target": self.target,
            "target_why": self.target_why,
            "usage_profile": self.usage,
            "usage_profile_source": self.usage_source,
            "model_size_bytes": self.size_bytes,
            "tuning": self.applied.iter().map(|a| match a {
                Applied::Set(c) => serde_json::json!({"key": c.key, "value": c.value, "why": c.why, "how": "tuned"}),
                Applied::Explicit(k) => serde_json::json!({"key": k, "how": "explicit --env"}),
                Applied::Kept(k, v) => serde_json::json!({"key": k, "value": v, "how": "kept"}),
            }).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }

    /// The lines `place` prints: what it chose and why.
    pub(crate) fn render(&self) -> String {
        use super::cluster_tune::Applied;
        let mut out = format!(
            "{}\n",
            ui::status_line(Glyph::Step, &format!("on {} — {}; {} node ({})", self.target, self.target_why, self.usage, self.usage_source))
        );
        for a in &self.applied {
            let line = match a {
                Applied::Set(c) => format!("{}={}  {}", c.key, c.value, ui::muted(&c.why)),
                Applied::Explicit(k) => format!("{k} {}", ui::muted("from --env (yours wins)")),
                Applied::Kept(k, v) => format!("{k}={v} {}", ui::muted("kept (already on this placement)")),
            };
            out.push_str(&format!("  {line}\n"));
        }
        for n in &self.notes {
            out.push_str(&format!("  {}\n", ui::muted(n)));
        }
        out
    }
}

/// Resolve `--on` and tune the runtime keys for a placement (`cluster_tune`).
/// Fails the command on an impossible target (vllm on cpu, gpu on a node with
/// none); every other gap (an older gateway, an unreported node) degrades to
/// fewer tuned keys with a note, never to a refusal.
#[allow(clippy::too_many_arguments)]
fn plan_target_and_tuning(
    g: &Globals,
    node: &str,
    backend: &str,
    model: &str,
    role: Option<&str>,
    on: Option<&str>,
    desired: &serde_json::Value,
    current: &serde_json::Value,
    explicit: &[(String, Option<String>)],
    retune_asked: bool,
) -> PlacedOn {
    use super::cluster_tune as t;
    let role_eff = role.unwrap_or("chat");
    // The tuner and the target rules know engine KINDS: a lane (`vllm:b`) is
    // tuned as its kind, and judged by the fit under its own key.
    let kind = crate::backend_key::kind_of(backend);
    let stored_target = desired["placements"].as_array().and_then(|ps| {
        ps.iter().find(|p| {
            p["backend"].as_str() == Some(backend)
                && p["role"].as_str().filter(|r| !r.is_empty()).unwrap_or("chat") == role_eff
                && p["model"].as_str() == Some(model)
        })
    }).and_then(|p| p["target"].as_str()).map(str::to_string);
    let node_rec = fetch_node_opt(g, node);
    let hw = node_rec.as_ref().map(t::Hardware::of).unwrap_or_default();
    let node_facts = node_rec.clone().unwrap_or(serde_json::Value::Null);
    let pre_env = merge_placement_env(current, explicit);
    let target = t::resolve_target(on, kind, &hw, stored_target.as_deref(), &pre_env)
        .unwrap_or_else(|e| fail(g.json, ExitCode::Usage, "bad_target", &e, Some(&format!("noo cluster show {node}"))));
    // i545 45/46: a GPU target this node cannot honour (llamacpp where the
    // CUDA image cannot run: t::llamacpp_gpu_usable) is placed on cpu, with
    // CPU sizing and N_GPU_LAYERS=0, and said so; never a GPU-sized
    // placement that silently runs on the CPU. On a node that can, gpu stays.
    let cpu_build = t::runs_on_cpu_regardless(kind, target, &node_facts);
    let target = if cpu_build { "cpu" } else { target };
    let target_why = match (on, stored_target.as_deref()) {
        _ if cpu_build => "this node cannot run the CUDA llama.cpp image".to_string(),
        (Some(_), _) => "--on".to_string(),
        (None, Some(s)) if s == target => "as already placed".to_string(),
        _ if t::target_env(kind, "gpu", &pre_env).iter().any(|(k, _)| k == "N_GPU_LAYERS") && target == "cpu" => "N_GPU_LAYERS=0 pins it to cpu".to_string(),
        _ => match hw.has_gpu() {
            Some(true) => "the node has a GPU".to_string(),
            Some(false) => "the node has no GPU".to_string(),
            None => "the node reports no hardware yet: assumed gpu".to_string(),
        },
    };
    let mut env_changes: Vec<(String, Option<String>)> = t::target_env(kind, target, &pre_env)
        .into_iter()
        .filter(|(k, _)| !explicit.iter().any(|(e, _)| e == k))
        .collect();
    let usage = desired["node"]["usage_profile_effective"].as_str().unwrap_or("dedicated").to_string();
    let usage_source = desired["node"]["usage_profile_source"].as_str().unwrap_or("an older gateway: assumed").to_string();
    let size_bytes = t::store_size_bytes(&t::model_store(), model);
    let mut notes = Vec::new();
    // Size the KV from the fit the gateway would judge (read-only).
    let mut fit_env = merge_placement_env(current, explicit);
    fit_env = merge_placement_env(&fit_env, &env_changes);
    let fit = post_json_try(
        g,
        &format!("/api/cluster/nodes/{}/fit", super::urlencode(node)),
        &serde_json::json!({"with": {"backend": backend, "model": model, "role": role, "env": fit_env, "target": target, "model_size_bytes": size_bytes}}),
        true,
        10,
    );
    let (weights_gb, free_gb, kv) = match &fit {
        Ok(f) => (t::weights_in(f, backend, role_eff), t::free_for_kv(f, backend, role_eff, target), t::kv_in(f, backend, role_eff)),
        Err(e) => {
            notes.push(format!("fit unavailable ({e}): context left at the default"));
            (None, None, None)
        }
    };
    if hw.cpu_cores.is_none() && target == "cpu" && backend == "llamacpp" {
        notes.push("the node reports no cpu_cores: threads left at the backend default".into());
    }
    if backend == "ollama" && target == "cpu" {
        notes.push("ollama on cpu: the agent gives the container no GPU device".into());
    }
    if cpu_build {
        let note = format!("{}; placed on cpu instead. For a GPU, use a node that reports both, or place the model on ollama or vllm", t::LLAMACPP_NO_GPU_NOTE);
        if !g.json {
            ui::warned(&note);
        }
        notes.push(note);
    }
    let choices = t::tune(&t::TuneInput {
        backend: kind,
        role: role_eff,
        target,
        usage: &usage,
        cpu_cores: hw.cpu_cores,
        weights_gb,
        free_gb,
        kv,
    });
    let retune = retune_asked || stored_target.as_deref().is_some_and(|s| s != target);
    let applied = t::apply_choices(choices, explicit, current, retune);
    for a in &applied {
        if let t::Applied::Set(c) = a {
            env_changes.push((c.key.to_string(), Some(c.value.clone())));
        }
    }
    PlacedOn { target, target_why, usage, usage_source, applied, env_changes, size_bytes, notes }
}

/// The env a `place` should merge its `--env` changes onto: the stored env of
/// the SAME (backend, role) placement, and only when the model is unchanged.
/// A different role is a different placement, and a new model starts clean -
/// re-placing gemma over harrier inherited harrier's OLLAMA_NUM_PARALLEL=4
/// (2026-10-08). The gateway applies the same rule to an omitted env.
/// The non-chat role under which `placements` already hold `model` on
/// `backend`, if any (a bare `place` of it would add a chat row instead).
pub(crate) fn other_role_for_same_model(
    placements: &serde_json::Value,
    backend: &str,
    model: &str,
) -> Option<String> {
    placements.as_array()?.iter().find_map(|p| {
        let r = p["role"].as_str().filter(|r| !r.is_empty()).unwrap_or("chat");
        (p["backend"].as_str() == Some(backend) && p["model"].as_str() == Some(model) && r != "chat")
            .then(|| r.to_string())
    })
}

pub(crate) fn current_env_for(
    placements: &serde_json::Value,
    backend: &str,
    role: Option<&str>,
    model: &str,
) -> serde_json::Value {
    let want_role = role.unwrap_or(if backend == "harness" { "harness" } else { "chat" });
    placements
        .as_array()
        .and_then(|ps| {
            // A node may serve several embed models (one row each), so the
            // row is found by model as well as (backend, role).
            ps.iter().find(|p| {
                p["backend"].as_str() == Some(backend)
                    && p["role"].as_str().filter(|r| !r.is_empty()).unwrap_or("chat") == want_role
                    && (want_role != "embed" || p["model"].as_str() == Some(model))
            })
        })
        .filter(|p| p["model"].as_str() == Some(model))
        .map(|p| p["env"].clone())
        .unwrap_or(serde_json::Value::Null)
}

/// `fetch_node` without the exit-on-miss. Used where a node's absence is not
/// worth failing over — an advisory lookup after the real work succeeded.
pub(crate) fn fetch_node_opt(g: &Globals, node_id: &str) -> Option<serde_json::Value> {
    let body = get_json(g, "/api/cluster/nodes", true, 10);
    body["nodes"].as_array()?.iter().find(|n| {
        n["id"].as_str() == Some(node_id) || n["hostname"].as_str() == Some(node_id)
    }).cloned()
}

/// Parse one `--env KEY=VALUE`. An empty VALUE means "remove KEY". Keys are
/// environment-variable names: letters, digits and `_`, not starting with a
/// digit — anything else is a typo the node would refuse anyway.
fn parse_env_change(arg: &str) -> Option<(String, Option<String>)> {
    let (key, value) = arg.split_once('=')?;
    let key = key.trim();
    let valid = !key.is_empty()
        && !key.starts_with(|c: char| c.is_ascii_digit())
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return None;
    }
    Some((key.to_string(), (!value.is_empty()).then(|| value.to_string())))
}

/// Apply env changes onto a placement's stored env (an object, or null for
/// none). Later changes win; a `None` value removes the key.
fn merge_placement_env(current: &serde_json::Value, changes: &[(String, Option<String>)]) -> serde_json::Value {
    let mut env = current.as_object().cloned().unwrap_or_default();
    for (k, v) in changes {
        match v {
            Some(v) => {
                env.insert(k.clone(), serde_json::json!(v));
            }
            None => {
                env.remove(k);
            }
        }
    }
    serde_json::Value::Object(env)
}

#[cfg(test)]
mod gpu_build_tests {
    /// i545 45/46: `place --on gpu` for a backend whose image has no GPU build
    /// is placed on cpu (the target, its env and the fit all CPU) and says
    /// so, before the target's env and the fit are derived from it.
    #[test]
    fn a_gpu_target_the_image_cannot_honour_is_placed_on_cpu_and_said() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let b = crate::test_src::fn_body(&own, "fn plan_target_and_tuning(");
        let check = b.find("let cpu_build = t::runs_on_cpu_regardless(kind, target, &node_facts);").expect("the check");
        let swap = b.find("let target = if cpu_build { \"cpu\" } else { target };").expect("the swap");
        let env = b.find("t::target_env(kind, target, &pre_env)").expect("the target env");
        let fit = b.find("\"target\": target, \"model_size_bytes\"").expect("the fit");
        assert!(check < swap && swap < env && swap < fit, "the cpu target drives the env and the fit");
        assert!(b.contains("t::LLAMACPP_NO_GPU_NOTE") && b.contains("notes.push(note);"), "and it is said");
    }

    #[test]
    fn status_marks_a_gpu_target_that_runs_on_the_cpu() {
        let llama = serde_json::json!({"backend": "llamacpp", "target": "gpu"});
        let old_gpu = serde_json::json!({"vram_gb": 8.0, "nvidia_runtime": true, "gpu_compute_cap": "5.2"});
        assert!(super::target_cell(&llama, &old_gpu).contains("runs on cpu"), "{}", super::target_cell(&llama, &old_gpu));
        let usable = serde_json::json!({"vram_gb": 8.0, "nvidia_runtime": true, "gpu_compute_cap": "6.1"});
        assert_eq!(super::target_cell(&llama, &usable), "gpu", "a node that can run the CUDA image runs it on the GPU");
        let ollama = serde_json::json!({"backend": "ollama", "target": "gpu"});
        assert_eq!(super::target_cell(&ollama, &old_gpu), "gpu");
        let cpu = serde_json::json!({"backend": "llamacpp", "target": "cpu"});
        assert_eq!(super::target_cell(&cpu, &old_gpu), "cpu");
    }
}

#[cfg(test)]
mod placement_env_tests {
    /// A bare re-place of the embedder (live 2026-10-08: `noo cluster place
    /// host9 ollama harrier` after #837) would add a chat row serving an
    /// embedding model. The guard names the existing role; a different model,
    /// or a model only placed as chat, is not refused.
    #[test]
    fn a_bare_place_of_a_model_held_under_another_role_names_that_role() {
        let ps = serde_json::json!([
            {"backend": "ollama", "model": "gemma4:26b-a4b-it-qat", "role": "chat"},
            {"backend": "ollama", "model": "harrier", "role": "embed"},
            {"backend": "llamacpp", "model": "bge-reranker", "role": "rerank"},
        ]);
        assert_eq!(other_role_for_same_model(&ps, "ollama", "harrier").as_deref(), Some("embed"));
        assert_eq!(other_role_for_same_model(&ps, "llamacpp", "bge-reranker").as_deref(), Some("rerank"));
        assert_eq!(other_role_for_same_model(&ps, "ollama", "gemma4:26b-a4b-it-qat"), None, "already chat");
        assert_eq!(other_role_for_same_model(&ps, "ollama", "llama3.2:3b"), None, "a new model is not refused");
        assert_eq!(other_role_for_same_model(&ps, "vllm", "harrier"), None, "another backend is not refused");
        assert_eq!(other_role_for_same_model(&serde_json::json!(null), "ollama", "harrier"), None);
        // an old row with no role is chat
        let legacy = serde_json::json!([{"backend": "ollama", "model": "harrier"}]);
        assert_eq!(other_role_for_same_model(&legacy, "ollama", "harrier"), None);
    }

    /// The documented `noo cluster place <node> reranker <file>.gguf` (no
    /// --role) sends role rerank; `--role rerank` is the same.
    #[test]
    fn a_bare_reranker_place_sends_the_rerank_role() {
        assert_eq!(super::reranker_role("reranker", None).unwrap().as_deref(), Some("rerank"));
        assert_eq!(super::reranker_role("reranker", Some("rerank")).unwrap().as_deref(), Some("rerank"));
        assert_eq!(super::reranker_role("reranker", Some("")).unwrap().as_deref(), Some("rerank"));
    }

    /// `--role chat|embed` on a reranker is refused, with the gateway's text.
    #[test]
    fn a_reranker_with_another_role_is_refused() {
        for r in ["chat", "embed"] {
            let e = super::reranker_role("reranker", Some(r)).expect_err(r);
            assert_eq!(e, format!("a reranker serves the rerank role only, not {r:?}: place it with no role (or role rerank)"));
        }
    }

    /// Every other backend is untouched: a bare place is the chat default
    /// (None), and an llamacpp may still be placed for rerank.
    #[test]
    fn other_backends_keep_the_role_they_were_given() {
        assert_eq!(super::reranker_role("llamacpp", None).unwrap(), None);
        assert_eq!(super::reranker_role("llamacpp", Some("rerank")).unwrap().as_deref(), Some("rerank"));
        assert_eq!(super::reranker_role("ollama", Some("embed")).unwrap().as_deref(), Some("embed"));
        assert_eq!(super::reranker_role("harness", Some("harness")).unwrap().as_deref(), Some("harness"));
    }

    /// The roles `place` and `import-model` take, and the ones their usage
    /// lines name, are the same list.
    #[test]
    fn a_model_role_is_chat_embed_rerank_or_decision() {
        for r in ["chat", "embed", "rerank", "decision"] {
            assert!(super::check_model_role(r).is_ok(), "{r}");
        }
        for r in ["", "harness", "Decision", "vision"] {
            assert_eq!(super::check_model_role(r), Err("--role must be chat, embed, rerank or decision"), "{r:?}");
        }
        for path in [["cluster", "place"], ["cluster", "unplace"], ["cluster", "import-model"]] {
            let (_, syntax, _) = crate::usage::USAGE.iter().find(|(p, _, _)| **p == path).expect("a usage line");
            assert!(syntax.contains("[--role chat|embed|rerank|decision]"), "{path:?}: {syntax}");
        }
        assert_eq!(super::reranker_role("ollama", Some("decision")).unwrap().as_deref(), Some("decision"));
        assert!(super::reranker_role("reranker", Some("decision")).is_err(), "a reranker serves rerank only");
    }

    use super::{capabilities_cell, chat_context_line, current_env_for, merge_placement_env, other_role_for_same_model, parse_env_change, removed_engine_refusal, render_fit, role_capabilities_section, role_capabilities_section_with, target_cell, usage_cell, memory_limit_line, mem_cell, harness_cell, harness_show_cell, node_timing_cell, vendor_kinds_row};
    use serde_json::json;

    /// i1182a: the TEI engine was removed in 0.6.30; the CLI refuses early with the
    /// gateway's text, naming the Ollama embedder or the GGUF reranker.
    #[test]
    fn place_refuses_the_unsupported_tei_engine_with_the_replacement() {
        let e = removed_engine_refusal("n1", "embedding", "BAAI/bge-small-en-v1.5", None).expect("refused");
        assert_eq!(
            e,
            "the TEI embedding engine was removed in 0.6.30: new placements are refused; place an Ollama embedder instead: `noo cluster place n1 ollama <model> --role embed`"
        );
        let r = removed_engine_refusal("n1", "reranker", "BAAI/bge-reranker-v2-m3", None).expect("an HF id is refused");
        assert!(r.starts_with("the TEI reranker was removed in 0.6.30: new placements are refused; place a GGUF cross-encoder: `noo cluster place n1 reranker <file>.gguf`"), "{r}");
        assert!(r.contains("bge-reranker-v2-m3-Q8_0.gguf") && r.contains("`noo cluster sync-model-files n1 -m <file>`"), "{r}");
        assert!(removed_engine_refusal("n1", "reranker", "x.gguf", Some("ghcr.io/huggingface/text-embeddings-inference:cpu-1.9.4")).is_some(), "a TEI image");
        assert!(removed_engine_refusal("n1", "reranker", "bge-reranker-v2-m3-Q8_0.gguf", None).is_none(), "a GGUF reranker is unchanged");
        assert!(removed_engine_refusal("n1", "ollama", "harrier", None).is_none());
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let place = crate::test_src::fn_body(&own, "pub fn cluster_place(");
        let at = place.find("removed_engine_refusal(").expect("cluster_place asks");
        assert!(place[..at].contains("if !stopped"), "a --stopped place still goes through");
        assert!(at < place.find("get_json(").unwrap(), "before any request");
    }

    #[test]
    fn place_merges_env_only_from_the_same_role_and_model() {
        let placements = json!([
            {"backend": "ollama", "role": "embed", "model": "harrier", "env": {"OLLAMA_NUM_PARALLEL": "4"}},
            {"backend": "ollama", "role": "chat", "model": "gemma", "env": {"A": "1"}}
        ]);
        // The incident: gemma over harrier, no --role -> the chat role, which has its own env.
        assert_eq!(current_env_for(&placements, "ollama", None, "gemma"), json!({"A": "1"}));
        // A new model in the role starts clean.
        assert_eq!(current_env_for(&placements, "ollama", None, "gemma4:new"), serde_json::Value::Null);
        // Embed re-placed with the same model keeps its env; never the chat row's.
        assert_eq!(current_env_for(&placements, "ollama", Some("embed"), "harrier"), json!({"OLLAMA_NUM_PARALLEL": "4"}));
        // A role with no row yet has nothing to inherit.
        assert_eq!(current_env_for(&placements, "ollama", Some("rerank"), "x"), serde_json::Value::Null);
    }

    /// A node serving two embedding spaces has two embed rows: each model
    /// finds its own env, whichever row comes first.
    #[test]
    fn place_finds_the_embed_row_by_model() {
        let placements = json!([
            {"backend": "ollama", "role": "embed", "model": "harrier", "env": {"OLLAMA_NUM_PARALLEL": "4"}},
            {"backend": "ollama", "role": "embed", "model": "nomic-embed-code", "env": {"OLLAMA_NUM_PARALLEL": "2"}}
        ]);
        assert_eq!(current_env_for(&placements, "ollama", Some("embed"), "nomic-embed-code"), json!({"OLLAMA_NUM_PARALLEL": "2"}));
        assert_eq!(current_env_for(&placements, "ollama", Some("embed"), "harrier"), json!({"OLLAMA_NUM_PARALLEL": "4"}));
        assert_eq!(current_env_for(&placements, "ollama", Some("embed"), "bge-m3"), serde_json::Value::Null);
    }

    /// The settings in force on the node; one the node has not applied names
    /// what the controller delivers; an agent that reports none is said so.
    #[test]
    fn show_renders_the_node_timing_in_force_beside_what_is_delivered() {
        let n = json!({"node_timing": {"leftover_grace_secs": 600, "reconcile_every_secs": 60}});
        let same = json!({"leftover_grace_secs": 600, "reconcile_every_secs": 60});
        assert_eq!(node_timing_cell(&n, Some(&same)), "leftover grace 600 s, reconcile at least every 60 s");
        // An older gateway delivers none, and a failed read says nothing.
        assert_eq!(node_timing_cell(&n, Some(&serde_json::Value::Null)), "leftover grace 600 s, reconcile at least every 60 s");
        assert_eq!(node_timing_cell(&n, None), "leftover grace 600 s, reconcile at least every 60 s");
        let out = node_timing_cell(&n, Some(&json!({"leftover_grace_secs": 120, "reconcile_every_secs": 60})));
        assert!(out.contains("leftover grace 600 s") && out.contains("the controller delivers 120 s"), "{out}");
        assert_eq!(out.matches("the controller delivers").count(), 1, "{out}");
        assert!(node_timing_cell(&json!({}), Some(&same)).contains("not reported"));
    }

    /// i802: one line per Ollama chat model: running, decided and why,
    /// slots, ceiling; `?` for what the node does not report.
    #[test]
    fn show_renders_the_chat_context_line() {
        let row = json!({"model": "gemma4:e2b", "running": 4096, "decided": 16384, "declared": 32768,
            "source": "OLLAMA_CONTEXT_LENGTH on its ollama placement", "capped": "32768 needs 4.2 GiB of cache",
            "slots": 4, "ceiling": 131072});
        assert_eq!(
            chat_context_line(&row),
            "gemma4:e2b  running 4096 \u{b7} decided 16384 (OLLAMA_CONTEXT_LENGTH on its ollama placement; capped: 32768 needs 4.2 GiB of cache) \u{b7} slots 4 \u{b7} ceiling 131072"
        );
        let fits = json!({"model": "m", "running": null, "decided": 16384, "source": "the harness profile's context", "capped": null, "slots": 1, "ceiling": null});
        assert_eq!(chat_context_line(&fits), "m  running ? \u{b7} decided 16384 (the harness profile's context) \u{b7} slots 1 \u{b7} ceiling ?");
        // The numbers behind the decision, when the gateway sends them.
        let based = json!({"model": "gemma4:e2b", "running": 32768, "decided": 32768, "source": "OLLAMA_CONTEXT_LENGTH on its ollama placement",
            "capped": null, "slots": 1, "ceiling": 131072, "basis": "5.9 GiB for cache on the declared basis, 16 KiB/token (measured)"});
        assert!(chat_context_line(&based).contains("decided 32768 (OLLAMA_CONTEXT_LENGTH on its ollama placement; 5.9 GiB for cache on the declared basis, 16 KiB/token (measured))"), "{}", chat_context_line(&based));
        let none = json!({"model": "q", "running": 2048, "decided": null, "slots": null, "ceiling": 40960});
        let line = chat_context_line(&none);
        assert!(line.starts_with("q  running 2048 \u{b7} decided - (nothing declares") && line.ends_with("slots ? \u{b7} ceiling 40960"), "{line}");
    }

    #[test]
    fn status_and_show_render_the_per_role_capabilities() {
        let n = json!({"capabilities_summary": "chat:gemma4:26b \u{b7} embed:harrier",
            "role_capabilities": [
                {"role": "chat", "backend": "ollama", "model": "gemma4:26b", "state": "live", "resident_bytes": 17_000_000_000u64},
                {"role": "embed", "backend": "ollama", "model": "harrier", "state": "missing", "resident_bytes": null}]});
        assert_eq!(capabilities_cell(&n), "chat:gemma4:26b \u{b7} embed:harrier");
        assert!(!capabilities_cell(&json!({})).is_empty(), "an older gateway renders a placeholder");
        let out = role_capabilities_section(&n);
        assert!(out.contains("gemma4:26b on ollama") && out.contains("present") && out.contains("resident 17.0 GB (measured)"), "{out}");
        assert!(out.contains("harrier on ollama") && out.contains("missing"), "{out}");
    }

    #[test]
    fn fit_screen_shows_the_table_the_verdict_and_the_shortfall() {
        let r = json!({"verdict": "does_not_fit", "total_gb": 18.47, "shortfall_gb": 0.47,
            "budget": {"kind": "unified", "total_gb": 18.0, "headroom_gb": 1.8},
            "warnings": ["w1"],
            "models": [{"model": "harrier", "role": "embed", "weights_gb": 0.4, "kv_gb": 0.0, "overhead_gb": 0.6, "total_gb": 1.0, "source": "estimated"}]});
        let out = render_fit("host6", &r);
        for want in ["harrier", "estimated", "unified", "short by 0.5 GB", "--force", "w1"] {
            assert!(out.contains(want), "missing {want:?} in {out}");
        }
    }

    /// The host8 report: a CPU placement shows its RAM pool, not "6.0 GB vram",
    /// and an unknown size reads "can't judge", not "tight".
    #[test]
    fn fit_screen_shows_each_pool_the_target_and_cant_judge() {
        let r = json!({"verdict": "fits", "total_gb": 18.5, "usage_profile": "shared", "usage_profile_source": "default for a worker",
            "budget": {"kind": "vram", "target": "gpu", "total_gb": 6.0, "headroom_gb": 2.0},
            "budgets": [
                {"kind": "vram", "target": "gpu", "total_gb": 6.0, "headroom_gb": 2.0, "used_gb": 1.0, "verdict": "fits"},
                {"kind": "ram", "target": "cpu", "total_gb": 32.0, "headroom_gb": 3.2, "used_gb": 17.5, "verdict": "fits"}],
            "models": [
                {"model": "harrier", "role": "embed", "target": "gpu", "weights_gb": 0.4, "weights_source": "known", "kv_gb": 0.0, "overhead_gb": 0.6, "total_gb": 1.0, "source": "estimated"},
                {"model": "gemma.gguf", "role": "chat", "target": "cpu", "weights_gb": 15.8, "weights_source": "controller-store", "kv_gb": 1.1, "overhead_gb": 0.6, "total_gb": 17.5, "source": "estimated"}]});
        let out = render_fit("host8", &r).to_lowercase();
        for want in ["budget gpu", "budget cpu", "32.0 gb ram", "17.5 gb used", "controller-store", "shared (default for a worker)", " cpu "] {
            assert!(out.contains(want), "missing {want:?} in {out}");
        }
        let unknown = json!({"verdict": "unknown", "total_gb": 0.6,
            "budgets": [{"kind": "vram", "target": "gpu", "total_gb": 24.0, "headroom_gb": 2.4, "used_gb": 0.6, "verdict": "unknown"}],
            "warnings": ["can't judge Mystery.gguf: no node reports its size"],
            "models": [{"model": "Mystery.gguf", "role": "chat", "target": "gpu", "weights_gb": null, "weights_source": "unknown", "kv_gb": 0.0, "overhead_gb": 0.6, "total_gb": 0.6, "source": "estimated"}]});
        let out = render_fit("host3", &unknown);
        assert!(out.contains("can't judge") && !out.contains("tight"), "{out}");
    }

    /// A multi-GPU pool prints the gateway's span (cards, per-card reserve,
    /// usable sum) in place of the one headroom.
    #[test]
    fn fit_screen_names_the_cards_of_a_multi_gpu_pool() {
        let r = json!({"verdict": "fits", "total_gb": 40.0,
            "budgets": [{"kind": "vram", "target": "gpu", "total_gb": 48.0, "headroom_gb": 4.8, "used_gb": 40.0, "verdict": "fits",
                "span": "across 2 GPUs (24.0 + 24.0 GB, 2.4 GB reserved each, 43.2 GB usable)"}],
            "models": []});
        let out = render_fit("node_a", &r);
        assert!(out.contains("48.0 GB vram across 2 GPUs (24.0 + 24.0 GB, 2.4 GB reserved each, 43.2 GB usable): 40.0 GB used"), "{out}");
        assert!(!out.contains("headroom reserved"), "{out}");
    }

    #[test]
    fn desired_and_show_render_vendor_kinds_and_the_running_kind() {
        use serde_json::json;
        assert!(vendor_kinds_row(&json!({"vendor_kinds": ["codex", "copilot"]})).starts_with("codex, copilot "));
        assert_eq!(vendor_kinds_row(&json!({"vendor_kinds": []})), "the harness placement's only");
        assert!(vendor_kinds_row(&json!({})).contains("older gateway"));
        let n = json!({"host_services": {"harness": {"state": "running", "kind": "copilot"}}});
        assert_eq!(harness_show_cell(&n), "running (kind copilot)");
        assert!(harness_cell(&n).ends_with(" copilot"));
        assert_eq!(harness_show_cell(&json!({"host_services": {"harness": {"state": "stopped"}}})), "stopped");
        assert!(harness_show_cell(&json!({})).contains("not reported"));
    }

    #[test]
    fn show_and_desired_render_the_target_and_the_usage_profile() {
        let n = json!({"role_capabilities": [
            {"role": "chat", "backend": "llamacpp", "model": "g.gguf", "state": "live"},
            {"role": "embed", "backend": "ollama", "model": "harrier", "state": "live"}]});
        let ps = json!([
            {"backend": "llamacpp", "role": "chat", "model": "g.gguf", "target": "cpu"},
            {"backend": "ollama", "role": "embed", "model": "harrier", "target": null, "env": {}}]);
        let out = role_capabilities_section_with(&n, Some(&ps));
        assert!(out.contains("g.gguf on llamacpp (cpu)"), "{out}");
        let legacy = json!({"backend": "llamacpp", "target": null, "env": {"N_GPU_LAYERS": "0"}});
        assert!(target_cell(&legacy, &n).starts_with("cpu"));
        let cfg = json!({"usage_profile": null, "usage_profile_effective": "shared", "usage_profile_source": "default for a worker"});
        let u = usage_cell(&cfg);
        assert!(u.contains("shared") && u.contains("default for a worker") && u.contains("--usage"), "{u}");
    }

    #[test]
    fn place_and_desired_show_the_derived_memory_limit() {
        let resp = json!({"memory_limit": {"bytes": 17_500_000_000u64, "why": "model + KV + overhead, 17.5 GB (the fit estimate)"}});
        let line = memory_limit_line(&resp).unwrap();
        assert!(line.contains("memory limit 17.5 GB") && line.contains("fit estimate"), "{line}");
        assert!(memory_limit_line(&json!({"memory_limit": null})).is_none());
        assert_eq!(mem_cell(&json!({"memory_limit_bytes": 16_000_000_000u64})), "16.0 GB");
        assert!(!mem_cell(&json!({})).contains("GB"));
    }

    #[test]
    fn env_args_parse_and_reject_typos() {
        assert_eq!(parse_env_change("VLLM_TOOL_PARSER=gemma4"), Some(("VLLM_TOOL_PARSER".into(), Some("gemma4".into()))));
        assert_eq!(parse_env_change("A=b=c"), Some(("A".into(), Some("b=c".into()))));
        assert_eq!(parse_env_change("VLLM_TOOL_PARSER="), Some(("VLLM_TOOL_PARSER".into(), None)));
        for bad in ["noequals", "=v", "1A=v", "BAD-KEY=v", "SP ACE=v"] {
            assert_eq!(parse_env_change(bad), None, "{bad} should be refused");
        }
    }

    /// The controller replaces env wholesale, so the CLI must carry the keys
    /// it was not asked to touch — host3's parser pair, 2026-09-29.
    #[test]
    fn merge_keeps_untouched_keys_and_removes_on_empty() {
        let current = json!({"VLLM_REASONING_PARSER": "gemma4", "VLLM_TOOL_PARSER": "pythonic"});
        let merged = merge_placement_env(&current, &[("VLLM_TOOL_PARSER".into(), Some("gemma4".into()))]);
        assert_eq!(merged, json!({"VLLM_REASONING_PARSER": "gemma4", "VLLM_TOOL_PARSER": "gemma4"}));

        let removed = merge_placement_env(&merged, &[("VLLM_TOOL_PARSER".into(), None)]);
        assert_eq!(removed, json!({"VLLM_REASONING_PARSER": "gemma4"}));

        let from_none = merge_placement_env(&serde_json::Value::Null, &[("NOO_HARNESS_KIND".into(), Some("noo".into()))]);
        assert_eq!(from_none, json!({"NOO_HARNESS_KIND": "noo"}));
    }
}

/// What `noo cluster unplace` was asked for.
pub(crate) struct UnplaceArgs {
    node: String,
    backend: String,
    role: Option<String>,
    model: Option<String>,
}

pub(crate) fn parse_unplace_with(a: &mut Args) -> Result<UnplaceArgs, ArgError> {
    let role = a.value(&["--role"])?;
    // `vllm --lane b` is the key `vllm:b`, as `noo cluster place` takes it.
    let lane = a.value(&["--lane"])?;
    // Which embed model to remove: a node may serve several.
    let model = a.value(&["--model"])?;
    let [node, backend]: [String; 2] = a.positionals()?.try_into().map_err(|_| ArgError::new("expected <node> <backend>"))?;
    let backend = match lane.as_deref() {
        Some(_) => lane_backend(&backend, lane.as_deref()).map_err(ArgError::new)?,
        None => backend,
    };
    Ok(UnplaceArgs { node, backend, role, model })
}

/// `noo cluster unplace NODE BACKEND [--role R [--model M]]` —
/// DELETE /api/cluster/nodes/{node}/placements/{backend}. The agent stops
/// managing the backend.
///
/// The gateway records the unplace with the DELETE (an unplace tombstone,
/// shipped to that node only, for 24 h). The node agent removes the
/// backend's container once it has seen it in two consecutive reads and no
/// placement wants the backend any more; it never removes a container just
/// because a placement is absent (that one is reported by `noo cluster
/// verify`, and removed by `noo cluster stop-backend`). The HARNESS is
/// stopped as before.
pub fn cluster_unplace(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let parsed = parse_unplace_with(&mut Args::new(args))?;
    let (node, backend) = (&parsed.node, &parsed.backend);
    let (role, model) = (parsed.role.as_ref(), parsed.model.as_ref());
    if model.is_some() && role.map(|r| r.as_str()) != Some("embed") {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "bad_model",
            "--model names which embed model to remove: pass it with --role embed", None);
    }
    let mut path = format!(
        "/api/cluster/nodes/{}/placements/{}",
        super::urlencode(node),
        super::urlencode(backend)
    );
    if let Some(r) = role {
        path.push_str(&format!("?role={}", super::urlencode(r)));
        if let Some(m) = model {
            path.push_str(&format!("&model={}", super::urlencode(m)));
        }
    }
    let mut resp = delete_json(g, &path, true, 10);
    // What happens to the container next depends on the controller: one
    // that advertises `reap_unplaced_backends` has the agent remove it; an
    // older one does not. Its desired-config says which, and whether another
    // placement still wants the backend.
    let deleted = resp["deleted"].as_u64().unwrap_or(0);
    let desired = if deleted > 0 && backend != "harness" {
        crate::http::get_json_opt(g, &format!("/api/cluster/nodes/{}/desired-config", super::urlencode(node)), true, 15)
    } else {
        None
    };
    let note = unplace_note(node, backend, deleted, desired.as_ref());
    if g.json {
        if let (Some(n), Some(o)) = (&note, resp.as_object_mut()) {
            o.insert("note".into(), serde_json::json!(n));
        }
        println!("{resp}");
        return Ok(0);
    }
    match (role, model) {
        (Some(r), Some(m)) => ui::done(&format!("{node}: {backend} {r} placement of {m} removed")),
        (Some(r), None) => ui::done(&format!("{node}: {backend} {r} placement removed")),
        _ => ui::done(&format!("{node}: {backend} placement removed")),
    }
    if let Some(n) = note {
        println!("{}", ui::note(&n));
    }
    Ok(0)
}

/// The one line `noo cluster unplace` adds after a removal: when the agent
/// stops the container (the controller advertises `reap_unplaced_backends`:
/// two reconcile passes, about 10 minutes), or that this controller does
/// not, with the command that stops it now. `desired` is the node's
/// desired-config read after the DELETE (`None`: unreadable). Nothing for a
/// removal that removed nothing, or for the harness (stopped as before).
pub(crate) fn unplace_note(node: &str, backend: &str, deleted: u64, desired: Option<&serde_json::Value>) -> Option<String> {
    if deleted == 0 || backend == "harness" {
        return None;
    }
    let stop = format!("noo cluster stop-backend {node} {backend}");
    let Some(d) = desired else {
        return Some(format!("unplaced; to stop the container now: {stop}"));
    };
    let still = d["placements"].as_array().is_some_and(|ps| ps.iter().any(|p| p["backend"].as_str() == Some(backend)));
    if still {
        return Some(format!("unplaced; {backend} keeps running on {node}: another placement of it remains"));
    }
    let reaps = d["gateway_features"].as_array().is_some_and(|f| f.iter().any(|x| x.as_str() == Some("reap_unplaced_backends")));
    Some(if reaps {
        format!("unplaced: {node} stops {backend} within about 10 minutes (after two reconcile passes); to stop it now: {stop}")
    } else {
        format!("unplaced; this controller does not stop the container: {stop}")
    })
}

/// `noo cluster fit NODE [--with BACKEND MODEL [--on cpu|gpu] [--role R] [--gpus N] [--env K=V]...]` -
/// POST /api/cluster/nodes/{node}/fit. Prints each placement's estimated or
/// measured resident memory against its pool (GPU memory for a gpu
/// placement, RAM for a cpu one) and the verdict (fits / tight / does not fit
/// / can't judge). A GGUF in the controller model store sizes the model.
/// Changes nothing.
pub fn cluster_fit(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut node: Option<&String> = None;
    let mut with: Option<(String, String)> = None;
    let mut role: Option<String> = None;
    let mut on: Option<String> = None;
    let mut env = serde_json::Map::new();
    let mut gpus: Option<i64> = None;
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "--on" => {
                let v = iter.next().ok_or(Unhandled)?.clone();
                if !matches!(v.as_str(), "cpu" | "gpu") {
                    fail(g.json, ExitCode::Usage, "bad_target", "--on must be cpu or gpu", None);
                }
                on = Some(v);
            }
            "--with" => {
                let b = iter.next().ok_or(Unhandled)?.clone();
                let m = iter.next().ok_or(Unhandled)?.clone();
                with = Some((b, m));
            }
            "--role" => role = Some(iter.next().ok_or(Unhandled)?.clone()),
            "--gpus" => {
                let n = iter.next().and_then(|v| v.trim().parse::<i64>().ok()).ok_or(Unhandled)?;
                gpus = Some(n);
            }
            "--env" => {
                let (k, v) = parse_env_change(iter.next().ok_or(Unhandled)?).ok_or(Unhandled)?;
                if let Some(v) = v {
                    env.insert(k, serde_json::json!(v));
                }
            }
            t if t.starts_with('-') => return Err(Unhandled),
            _ if node.is_none() => node = Some(tok),
            _ => return Err(Unhandled),
        }
    }
    let Some(node) = node else { return Err(Unhandled) };
    if with.is_none() && (role.is_some() || !env.is_empty() || on.is_some() || gpus.is_some()) {
        return Err(Unhandled);
    }
    if let (Some((b, _)), Some(_)) = (&with, gpus) {
        let have: Vec<(String, Option<String>)> = env.keys().map(|k| (k.clone(), None)).collect();
        match gpus_env_change(b, gpus, &have) {
            Ok(Some((k, Some(v)))) => {
                env.insert(k, serde_json::json!(v));
            }
            Ok(_) => {}
            Err(why) => fail(g.json, ExitCode::Usage, "bad_gpus", &why, None),
        }
    }
    let mut body = serde_json::json!({});
    if let Some((b, m)) = &with {
        if vllm_asked_on_cpu(b, on.as_deref()) {
            fail(g.json, ExitCode::Usage, "bad_target", "vLLM runs on a GPU only; try llamacpp or ollama with --on cpu", None);
        }
        // With no --on the gateway judges the target the placement would get
        // (declared, else N_GPU_LAYERS=0 means cpu, else the node's GPU).
        let size = super::cluster_tune::store_size_bytes(&super::cluster_tune::model_store(), m);
        body["with"] = serde_json::json!({"backend": b, "model": m, "role": role, "env": env, "target": on, "model_size_bytes": size});
    }
    let resp = post_json(g, &format!("/api/cluster/nodes/{}/fit", super::urlencode(node)), &body, true, 10);
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    print!("{}", render_fit(node, &resp));
    Ok(if resp["verdict"] == "does_not_fit" { 1 } else { 0 })
}

/// The `noo cluster fit` screen. Pure, so the table and the verdict wording
/// are tested without a gateway.
///
/// One budget line per pool the placements draw on (GPU memory, RAM), each
/// with its own verdict; "can't judge" when a size or the pool is unknown -
/// never dressed up as "tight".
/// The per-card lines of the fit screen: `card 1  GPU-1a2b3c4d  24.0 GB:
/// vllm:b 21.6 GB claimed, fits`. Empty when the report names no cards.
fn render_fit_cards(cards: &serde_json::Value, verdict_cell: &dyn Fn(&str) -> String) -> String {
    let Some(cards) = cards.as_array().filter(|c| !c.is_empty()) else { return String::new() };
    let mut out = String::new();
    for c in cards {
        let claims: Vec<String> = c["claims"]
            .as_array()
            .map(|a| a.iter().map(|x| format!("{} {:.1} GB", x["backend"].as_str().unwrap_or("?"), x["gb"].as_f64().unwrap_or(0.0))).collect())
            .unwrap_or_default();
        let by = if claims.is_empty() { "free".to_string() } else { format!("{} claimed", claims.join(" + ")) };
        // A card that reports no memory is listed, never judged.
        let (size, verdict) = if c["size_known"] == false {
            ("size not reported".to_string(), "not judged".to_string())
        } else {
            (format!("{:.1} GB", c["vram_gb"].as_f64().unwrap_or(0.0)), verdict_cell(c["verdict"].as_str().unwrap_or("?")))
        };
        out.push_str(&format!(
            "  card {}  {}  {size}: {by}, {verdict}\n",
            c["index"].as_u64().map(|i| i.to_string()).unwrap_or_else(|| "?".into()),
            super::cluster_gpu::short_uuid(c["uuid"].as_str().unwrap_or("?")),
        ));
    }
    out
}

pub(crate) fn render_fit(node: &str, r: &serde_json::Value) -> String {
    let gb = |v: &serde_json::Value| v.as_f64().map(|x| format!("{x:.1}")).unwrap_or_else(|| "-".to_string());
    let verdict_cell = |v: &str| match v {
        "fits" => ui::state("fits").to_string(),
        "tight" => ui::warn("tight").to_string(),
        "does_not_fit" => ui::warn("does not fit").to_string(),
        "unknown" => ui::warn("can't judge").to_string(),
        other => other.to_string(),
    };
    let mut out = format!("{}\n", ui::header(node, Some("memory fit")));
    // Older gateways send one `budget` and no `budgets`.
    let pools: Vec<serde_json::Value> = match r["budgets"].as_array() {
        Some(b) => b.clone(),
        None => r["budget"].as_object().map(|_| vec![r["budget"].clone()]).unwrap_or_default(),
    };
    let usage = r["usage_profile"].as_str().map(|u| match r["usage_profile_source"].as_str() {
        Some(src) => format!("{u} ({src})"),
        None => u.to_string(),
    });
    let mut kv: Vec<(&str, String)> = Vec::new();
    let labels: Vec<String> = pools.iter().map(|b| format!("budget {}", b["target"].as_str().unwrap_or(""))).collect();
    for (b, label) in pools.iter().zip(&labels) {
        let line = if b["total_gb"].is_null() {
            format!("{} {}", ui::warn("can't judge"), ui::muted("the node reports no memory for this pool"))
        } else {
            // A multi-GPU pool (a newer gateway): its cards, each card's
            // reserve and the usable sum, in place of the one headroom.
            let room = match b["span"].as_str() {
                Some(span) => span.to_string(),
                None => format!("({} GB headroom reserved)", gb(&b["headroom_gb"])),
            };
            format!(
                "{} GB {} {}: {} GB used{}",
                gb(&b["total_gb"]),
                b["kind"].as_str().unwrap_or("?"),
                room,
                gb(&b["used_gb"]),
                b["verdict"].as_str().map(|v| format!(", {}", verdict_cell(v))).unwrap_or_default(),
            )
        };
        kv.push((label.trim_end(), line));
    }
    if let Some(u) = usage {
        kv.push(("usage", u));
    }
    if pools.is_empty() && r["models"].as_array().is_none_or(|m| m.is_empty()) {
        out.push_str(&format!("  {}\n", ui::muted("no running placements hold memory on this node")));
    } else if pools.is_empty() {
        out.push_str(&format!("  {}\n", ui::muted("the node reports no memory: can't judge the fit")));
    }
    if !kv.is_empty() {
        out.push_str(&format!("{}\n", ui::kv(&kv)));
    }
    // A node with a placement bound to cards (a newer gateway): one line per
    // card with what each placement claims of it. Absent otherwise.
    out.push_str(&render_fit_cards(&r["cards"], &verdict_cell));
    let rows: Vec<Vec<String>> = r["models"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .map(|m| {
                    vec![
                        m["model"].as_str().unwrap_or("?").to_string(),
                        m["role"].as_str().unwrap_or("?").to_string(),
                        m["target"].as_str().unwrap_or("-").to_string(),
                        gb(&m["weights_gb"]),
                        gb(&m["kv_gb"]),
                        gb(&m["overhead_gb"]),
                        gb(&m["total_gb"]),
                        match (m["source"].as_str(), m["weights_source"].as_str()) {
                            (Some("measured"), _) => "measured".to_string(),
                            (Some(s), Some(w)) if w != "vllm" => format!("{s} ({w})"),
                            (Some(s), _) => s.to_string(),
                            _ => "?".to_string(),
                        },
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    out.push_str(&ui::table(
        &[Col::left("model"), Col::left("role"), Col::left("on"), Col::right("weights GB"), Col::right("kv GB"), Col::right("overhead GB"), Col::right("total GB"), Col::left("source")],
        &rows,
    ));
    let total_of = if pools.len() == 1 { format!(" of {} GB", gb(&pools[0]["total_gb"])) } else { String::new() };
    out.push_str(&format!("total {} GB{}: {}\n", gb(&r["total_gb"]), total_of, verdict_cell(r["verdict"].as_str().unwrap_or("?"))));
    if r["verdict"] == "does_not_fit" {
        // With a per-card ledger the figure is the larger of the pool's and the
        // largest card's shortfall (never their sum): say which it is.
        let on = match r["shortfall_card"].as_u64() {
            Some(i) => format!(" on card {i} (the most any one card is over; the pool alone is short by less)"),
            None => String::new(),
        };
        out.push_str(&format!("short by {} GB{on}; `noo cluster place` refuses this unless --force\n", gb(&r["shortfall_gb"])));
    }
    if r["verdict"] == "unknown" {
        out.push_str("can't judge: a size or a memory figure is missing (see below); `noo cluster place` does not refuse on that\n");
    }
    if let Some(ws) = r["warnings"].as_array() {
        for w in ws.iter().filter_map(|w| w.as_str()) {
            out.push_str(&format!("  {}\n", ui::muted(w)));
        }
    }
    out
}

// ── SSH commands (exec / logs) ──────────────────────────────────────
//
// Node resolution mirrors the Python `_resolve_node`: look the node up in
// GET /api/cluster/nodes by id or hostname, take ip_address|ip|hostname as
// the SSH host. Invocation mirrors `_ssh_pai` minus the venv wrap (worker
// nodes have no Python noo install; the raw command is what agents want):
//   ssh -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=10 \
//       [user@]ip <command>

/// Look a node up by id or hostname via the gateway; exits if not found.
pub(crate) fn fetch_node(g: &Globals, node_id: &str) -> serde_json::Value {
    let body = get_json(g, "/api/cluster/nodes", true, 10);
    let empty = Vec::new();
    let nodes = body["nodes"].as_array().unwrap_or(&empty);
    for n in nodes {
        if n["id"].as_str() == Some(node_id) || n["hostname"].as_str() == Some(node_id) {
            return n.clone();
        }
    }
    let known: Vec<&str> = nodes.iter().filter_map(|n| n["id"].as_str()).collect();
    fail(
        g.json,
        ExitCode::Generic,
        "node_not_found",
        &format!("Node '{node_id}' not found"),
        Some(&format!("known nodes: {}", known.join(", "))),
    );
}

/// What `noo cluster logs` was asked for.
pub(crate) struct LogsArgs {
    node: Option<String>,
    service: Option<String>,
    backend: Option<String>,
    tail: u64,
}

pub(crate) fn parse_logs_with(a: &mut Args) -> Result<LogsArgs, ArgError> {
    let backend = a.value(&["--backend", "-b"])?;
    let tail = a.number::<u64>(&["--tail", "-n"])?.unwrap_or(50);
    let mut words = a.positionals()?.into_iter();
    let (node, service) = (words.next(), words.next());
    if let Some(extra) = words.next() {
        return Err(ArgError::new(format!("unexpected argument `{extra}`")));
    }
    Ok(LogsArgs { node, service, backend, tail })
}

/// `noo cluster logs [NODE] [SERVICE] [-b BACKEND] [-n TAIL]` — container
/// logs from a node, over the mesh.
///
/// Was `ssh node docker logs …`. The controller's SSH
/// lane is retired and the fleet is pull-only, so that path is dead on arrival: the
/// node-agent already exposes `GET /logs/{container}` and the gateway
/// already proxies it at `/api/logs/node/{node}/{container}`. This uses
/// that rail, which also works on a node the operator has no key for —
/// which is now every node.
pub fn cluster_logs(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    // `-f` streamed because ssh held the pipe open. The rail is a one-shot
    // tail, so rather than fake it with a poll loop, say where streaming lives.
    if args.iter().any(|t| t == "-f" || t == "--follow") {
        fail(
            g.json,
            ExitCode::Usage,
            "follow_unsupported",
            "`--follow` is not available over the mesh log rail (it is a one-shot tail)",
            Some("no live follow yet — poll the log store instead: `noo logs query <logql>`"),
        );
    }
    // `-u` chose the SSH user. There is no SSH user any more.
    if args.iter().any(|t| t == "-u" || t == "--user") {
        fail(
            g.json,
            ExitCode::Usage,
            "user_unsupported",
            "`--user` selected an SSH account; cluster logs no longer uses SSH",
            Some("drop the flag — the node-agent serves these logs over the mesh"),
        );
    }
    let LogsArgs { node, service, backend, tail } = parse_logs_with(&mut Args::new(args))?;
    let backend = backend.or(service);
    let container = match &backend {
        Some(b) if b.starts_with("noo-") => b.clone(),
        Some(b) => format!("noo-{b}"),
        None => "noo-node-agent".to_string(),
    };

    let tail = tail.min(2000);
    if let Some(node) = node {
        let n = fetch_node(g, &node);
        let id = n["id"].as_str().unwrap_or(node.as_str()).to_string();
        if !g.json {
            println!("{}", ui::section(&format!("{id} ({container})")));
        }
        return Ok(print_node_logs(g, &id, &container, tail));
    }

    let body = get_json(g, "/api/cluster/nodes", true, 10);
    let empty = Vec::new();
    let nodes: Vec<&serde_json::Value> = body["nodes"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|n| n["status"].as_str() == Some("online"))
        .collect();
    if nodes.is_empty() {
        println!("{}", ui::muted("no online nodes"));
        return Ok(0);
    }
    let mut rc = 0;
    for n in nodes {
        let id = n["id"].as_str().unwrap_or("?");
        println!("{}", ui::section(&format!("{id} ({container})")));
        let code = print_node_logs(g, id, &container, tail);
        if code != 0 && rc == 0 {
            rc = code;
        }
    }
    Ok(rc)
}

/// One node's container log lines, via the gateway's node-agent proxy.
/// Content goes to stdout so a pipe stays pure; the failure note does not.
fn print_node_logs(g: &Globals, node_id: &str, container: &str, tail: u64) -> i32 {
    let path = format!("/api/logs/node/{node_id}/{container}?tail={tail}");
    let body = match crate::http::get_json_try(g, &path, true, 30) {
        Ok(b) => b,
        Err(e) => {
            ui::failed(&format!("{node_id}: {e}"), None);
            return 1;
        }
    };
    if let Some(err) = body["error"].as_str() {
        ui::failed(&format!("{node_id}: {err}"), None);
        return 1;
    }
    match body["logs"].as_array() {
        Some(lines) => {
            for l in lines {
                if let Some(t) = l.as_str() {
                    println!("{t}");
                }
            }
            if let Some(n) = logs_notice(node_id, &body) {
                eprintln!("{}", ui::warn(&n));
            }
            0
        }
        // Absence is not emptiness: a body with no `logs` key is a
        // contract break, not a quiet container.
        None => {
            ui::failed(
                &format!("{node_id}: the gateway returned no `logs` array for {container}"),
                None,
            );
            1
        }
    }
}

/// The agent's `notice` (i1225): Docker could not read lines it holds, so
/// an empty or old answer is not a quiet backend. To stderr, so a pipe of
/// the lines stays pure.
fn logs_notice(node_id: &str, body: &serde_json::Value) -> Option<String> {
    body["notice"].as_str().filter(|n| !n.is_empty()).map(|n| format!("{node_id}: {n}"))
}

/// `noo cluster restart-agent NODE` —
/// POST /api/cluster/nodes/{node}/restart-agent (gateway proxies to the
/// node-agent's /restart; the agent re-registers on the way back up).
pub fn cluster_restart_agent(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let [node] = args else { return Err(Unhandled) };
    if node.starts_with('-') {
        return Err(Unhandled);
    }
    let resp = post_json(
        g,
        &format!("/api/cluster/nodes/{}/restart-agent", super::urlencode(node)),
        &serde_json::json!({}),
        true,
        30,
    );
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    ui::done(resp["message"].as_str().unwrap_or("agent restart triggered"));
    Ok(0)
}

pub(crate) fn parse_stop_backend_with(a: &mut Args) -> Result<(String, String, bool), ArgError> {
    let yes = a.flag(&["--yes", "-y"]);
    let [node, backend]: [String; 2] = a.positionals()?.try_into().map_err(|_| ArgError::new("expected <node> <backend>"))?;
    Ok((node, backend, yes))
}

/// The body `noo cluster stop-backend` posts to `/api/cluster/backends/stop`.
/// `leftover`: when the node's backend of this kind is served by an adopted
/// runtime (the stack's Ollama on a controller, a Mac's native Ollama), the
/// agent removes the container it made for it before, a leftover from an
/// earlier placement, instead of refusing the whole kind; the adopted runtime
/// is never touched. An agent that predates it ignores the key.
pub(crate) fn stop_backend_body(node: &str, backend: &str) -> serde_json::Value {
    serde_json::json!({"backend": backend, "node_id": node, "leftover": true})
}

/// `noo cluster stop-backend NODE BACKEND [-y/--yes]` — POST
/// /api/cluster/backends/stop for one node: the agent stops the backend's
/// container (with its drain timeout) and removes it and its door. It
/// changes no placement: the remedy for a container `noo cluster verify`
/// reports running with no placement, and for one left over beside an
/// adopted runtime (`leftover backends`). A placed backend comes back on the
/// agent's next pass; unplace it instead (`noo cluster unplace`).
pub fn cluster_stop_backend(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (node, backend, yes) = parse_stop_backend_with(&mut Args::new(args))?;
    super::confirm_destructive(g, yes, "stop backend", &format!("{backend} on {node}"));
    let resp = post_json(g, "/api/cluster/backends/stop", &stop_backend_body(&node, &backend), true, 60);
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    ui::done(&format!("stop {backend} on {node}: {}", ui::state(resp["status"].as_str().unwrap_or("unknown"))));
    ui::guide(&[
        (&format!("noo cluster verify {node}"), "the `unplaced backends` and `leftover backends` rows read clear once the node reports"),
        (&format!("noo cluster place {node} {backend} <model>"), "declares it instead, if it should run"),
    ]);
    Ok(0)
}

pub(crate) fn parse_down_with(a: &mut Args) -> Result<(String, Option<String>, bool), ArgError> {
    let node = a.value(&["--node"])?;
    let yes = a.flag(&["--yes", "-y"]);
    let backend = a.one("<backend>")?;
    Ok((backend, node, yes))
}

/// `noo cluster down BACKEND [--node NODE] [-y/--yes]` —
/// POST /api/cluster/backends/stop. Stops BACKEND on NODE, or on ALL nodes
/// when --node is omitted (Python parity: `node_id` travels as null).
/// Destructive → confirms first ("stop backend {backend} on {node|all
/// nodes}?", exactly Python's prompt); `--yes` skips, and unlike Python a
/// --json or non-TTY invocation errors instead of blocking on the prompt.
pub fn cluster_down(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (backend, node, yes) = parse_down_with(&mut Args::new(args))?;

    let target = match &node {
        Some(n) => format!("{backend} on {n}"),
        None => format!("{backend} on all nodes"),
    };
    super::confirm_destructive(g, yes, "stop backend", &target);

    let resp = post_json(
        g,
        "/api/cluster/backends/stop",
        &serde_json::json!({"backend": backend, "node_id": node}),
        true,
        60,
    );
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    if resp["status"].as_str() == Some("not_running") {
        ui::warned(&format!("{backend} not running on any nodes"));
    } else {
        // The stop route answers {status, backend, node_id} — it has never
        // sent `stopped_count`, so this printed "Stopped X on null node(s)".
        // Report the node and status the gateway actually returned.
        let status = resp["status"].as_str().unwrap_or("unknown");
        match resp["node_id"].as_str() {
            Some(n) => ui::done(&format!("stop {backend} on {n}: {}", ui::state(status))),
            None => ui::done(&format!("stop {backend}: {} (node not reported)", ui::state(status))),
        }
    }
    ui::guide(&[
        ("noo cluster status", "RUNNING column confirms the backend is gone from the node"),
        (&format!("noo cluster place <node> {backend} <model>"), "declares it again"),
    ]);
    Ok(0)
}

// ── Batch 3 helpers ─────────────────────────────────────────────────

/// `secrets.token_urlsafe(nbytes)` parity: base64url(/dev/urandom) with `=`
/// stripped (32 bytes → 43 chars). Same primitive the onboard wizard uses;
/// duplicated here to avoid coupling the `commands` and `onboard` modules.
fn token_urlsafe(nbytes: usize) -> String {
    use std::io::Read as _;
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut buf = vec![0u8; nbytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("read /dev/urandom");
    let mut out = String::with_capacity(buf.len().div_ceil(3) * 4);
    for chunk in buf.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        }
    }
    out
}

/// Online nodes from the gateway (parity with Python `_get_online_nodes`).
pub(crate) fn online_nodes(g: &Globals) -> Vec<serde_json::Value> {
    let body = get_json(g, "/api/cluster/nodes", true, 10);
    body["nodes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|n| n["status"].as_str() == Some("online"))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Spawn a local subprocess with INHERITED stdio (streams live, propagates
/// rc). Used for local helper scripts; nothing here dials a node.
pub(crate) fn spawn_inherited(g: &Globals, program: &str, args: &[String]) -> i32 {
    if g.verbose {
        eprintln!("{program} {}", args.join(" "));
    }
    match Command::new(program).args(args).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => fail(
            g.json,
            ExitCode::Generic,
            "subprocess_failed",
            &format!("failed to spawn {program}: {e}"),
            None,
        ),
    }
}

// ── init-secret (LOCAL crypto, no gateway) ────────────

/// `noo cluster init-secret` — print a fresh `token_urlsafe(32)` cluster
/// secret (LOCAL; parity with `cluster_auth.generate_cluster_secret`). No
/// gateway call. `--json` emits `{"secret": …}` (the Python version only
/// console-prints).
pub fn cluster_init_secret(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    let secret = token_urlsafe(32);
    if g.json {
        println!("{}", serde_json::json!({ "secret": secret }));
        return Ok(0);
    }
    // --quiet: only the secret (guide §7). Narration around it is gated.
    if !ui::quiet() {
        println!("{}", ui::header("cluster secret", None));
    }
    ui::value(&secret);
    if !ui::quiet() {
        println!();
        println!("  {}", ui::muted("add this to your controller .env and worker .env files:"));
        println!("  {}", ui::cmd(&format!("NOO_CLUSTER_SECRET={secret}")));
        println!("  {}", ui::muted("if NOO_CLUSTER_SECRET is unset, the gateway rejects node-agent calls (it does not fall back to open)"));
    }
    ui::guide(&[
        ("noo security secrets absorb-files", "stores the value in the encrypted secrets file instead of a plain .env"),
        ("noo cluster push-secrets", "converges every worker onto the controller's value"),
    ]);
    Ok(0)
}

// ── set-config / clear-cooldowns ────────────────────────────────────

/// Flags `set-config` used to take that no longer do anything. The message
/// names why, so a stale runbook gets an answer rather than a silent no-op.
fn retired_set_config_flag(flag: &str) -> Option<&'static str> {
    match flag {
        "--ssh-user" => Some("--ssh-user is retired: the controller no longer reaches nodes over SSH, so the value would be stored and never used"),
        _ => None,
    }
}

/// What `noo cluster set-config` was asked for, before any value is judged.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct SetConfigArgs {
    node: String,
    data_root: Option<String>,
    models_dir: Option<String>,
    ip: Option<String>,
    tier: Option<i64>,
    gpu_model: Option<String>,
    min_battery: Option<f64>,
    require_wifi: Option<bool>,
    block_thermal: Option<String>,
    policy_default: bool,
    harness: Option<String>,
    /// `None` not given, `Some(None)` is `default`, `Some(Some(n))` a number.
    loop_budget: Option<Option<i64>>,
    vram_gb: Option<f64>,
    usage: Option<String>,
    vendor_kinds: Option<String>,
}

pub(crate) fn parse_set_config_with(a: &mut Args) -> Result<SetConfigArgs, ArgError> {
    let usage = a.value(&["--usage"])?;
    let harness = a.value(&["--harness"])?;
    let loop_budget = match a.value(&["--loop-budget"])? {
        None => None,
        Some(v) if v == "default" => Some(None),
        Some(v) => {
            let n = v.parse::<i64>().map_err(|_| ArgError::new(format!("--loop-budget needs a number or `default`, got `{v}`")))?;
            Some(Some(n))
        }
    };
    let data_root = a.value(&["--data-root"])?;
    let models_dir = a.value(&["--models-dir"])?;
    let ip = a.value(&["--ip"])?;
    let tier = a.number::<i64>(&["--tier"])?;
    let gpu_model = a.value(&["--gpu-model"])?;
    let vram_gb = a.number::<f64>(&["--vram-gb"])?;
    // Companion policy: each flag sets one key of the stored object.
    let min_battery = a.number::<f64>(&["--min-battery"])?;
    let require_wifi = match a.value(&["--require-wifi"])?.as_deref() {
        None => None,
        Some("true" | "yes" | "1") => Some(true),
        Some("false" | "no" | "0") => Some(false),
        Some(v) => return Err(ArgError::new(format!("--require-wifi needs true or false, got `{v}`"))),
    };
    let block_thermal = a.value(&["--block-thermal"])?;
    let policy_default = a.flag(&["--policy-default"]);
    let vendor_kinds = a.value(&["--vendor-kinds"])?;
    let node = a.one("<node>")?;
    Ok(SetConfigArgs {
        node,
        data_root,
        models_dir,
        ip,
        tier,
        gpu_model,
        min_battery,
        require_wifi,
        block_thermal,
        policy_default,
        harness,
        loop_budget,
        vram_gb,
        usage,
        vendor_kinds,
    })
}

/// `noo cluster set-config NODE [--usage shared|dedicated|default] [--data-root P] [--models-dir P]
/// [--ip A] [--tier T] [--gpu-model G] [--vram-gb V]` —
/// PUT /api/cluster/nodes/{node}/config with only the provided keys (parity
/// with Python's non-None body build). Errors if nothing was passed.
pub fn cluster_set_config(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    // `--ssh-user` is retired, not unknown: say why.
    if args.iter().any(|t| t == "--ssh-user") {
        fail(
            g.json,
            ExitCode::Usage,
            "ssh_user_retired",
            retired_set_config_flag("--ssh-user").unwrap_or("retired flag"),
            Some("nothing connects to a node over SSH any more; see `noo cluster show <node>` for what the controller uses"),
        );
    }
    let p = parse_set_config_with(&mut Args::new(args))?;
    let node = p.node;
    let mut body = serde_json::Map::new();
    let mut policy = serde_json::Map::new();
    let clear_policy = p.policy_default;
    if let Some(root) = p.data_root {
        // The data root becomes this node's allowed host root, so only
        // a dedicated, conventional `noo` directory may be declared.
        let (macos, home) = crate::commands::data_root::infer_os(&root);
        if let Some((code, why)) = crate::commands::data_root::shape_problem(&root, macos, &home) {
            fail(
                g.json,
                ExitCode::Usage,
                "data_root_policy",
                &format!("data root refused ({code}): {why}"),
                Some("use /var/lib/noo, or a dedicated <data disk>/noo (macOS: ~/noomesh or /Volumes/<disk>/noo)"),
            );
        }
        body.insert("data_root".into(), serde_json::json!(root));
    }
    if let Some(v) = p.models_dir {
        body.insert("models_dir".into(), serde_json::json!(v));
    }
    if let Some(v) = p.ip {
        body.insert("ip_address".into(), serde_json::json!(v));
    }
    if let Some(v) = p.tier {
        body.insert("tier".into(), serde_json::json!(v));
    }
    if let Some(v) = p.gpu_model {
        body.insert("gpu_model".into(), serde_json::json!(v));
    }
    if let Some(v) = p.min_battery {
        policy.insert("min_battery_pct".into(), serde_json::json!(v));
    }
    if let Some(v) = p.require_wifi {
        policy.insert("require_wifi".into(), serde_json::json!(v));
    }
    if let Some(v) = p.block_thermal {
        let states: Vec<String> = v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
        policy.insert("blocked_thermal_states".into(), serde_json::json!(states));
    }
    // The harness policy: whether the loop follows this node's chat backend on its own.
    if let Some(v) = p.harness {
        if !matches!(v.as_str(), "auto" | "manual" | "off") {
            fail(g.json, ExitCode::Usage, "bad_harness_policy", "--harness must be auto, manual or off", None);
        }
        body.insert("harness_policy".into(), serde_json::json!(v));
    }
    // The loop budget a task gets when it lands on this node and named none; `default` clears it.
    match p.loop_budget {
        None => {}
        Some(None) => {
            body.insert("default_loop_budget".into(), serde_json::Value::Null);
        }
        Some(Some(n)) => {
            if !(1..=500).contains(&n) {
                fail(g.json, ExitCode::Usage, "bad_loop_budget", "--loop-budget must be 1..=500, or `default`", None);
            }
            body.insert("default_loop_budget".into(), serde_json::json!(n));
        }
    }
    if let Some(v) = p.vram_gb {
        body.insert("vram_gb".into(), serde_json::json!(v));
    }
    // How much of the node a placement may assume: `shared`, `dedicated`, or
    // `default` (clears it: dedicated on the controller, shared elsewhere).
    if let Some(v) = p.usage {
        match v.as_str() {
            "shared" | "dedicated" => body.insert("usage_profile".into(), serde_json::json!(v)),
            "default" => body.insert("usage_profile".into(), serde_json::Value::Null),
            _ => fail(g.json, ExitCode::Usage, "bad_usage_profile", "--usage must be shared, dedicated or default", None),
        };
    }
    // The vendor CLIs this node carries whatever its harness placement names;
    // `none` clears. Delivered by the next restage.
    if let Some(v) = p.vendor_kinds {
        match super::cluster_vendor::parse_vendor_kinds(&v, &crate::harness_kinds::shipped()) {
            Ok(k) => body.insert("vendor_kinds".into(), serde_json::json!(k)),
            Err(e) => fail(g.json, ExitCode::Usage, "bad_vendor_kinds", &e, None),
        };
    }
    if clear_policy && !policy.is_empty() {
        fail(g.json, ExitCode::Usage, "policy_conflict",
            "--policy-default clears the stored companion policy; do not combine it with --min-battery / --require-wifi / --block-thermal", None);
    }
    if clear_policy {
        body.insert("companion_policy".into(), serde_json::Value::Null);
    } else if !policy.is_empty() {
        body.insert("companion_policy".into(), serde_json::Value::Object(policy));
    }
    if body.is_empty() {
        fail(
            g.json,
            ExitCode::Generic,
            "nothing_to_set",
            "Nothing to set — pass at least one option",
            Some("e.g. --data-root <path> / --ip <ip> / --tier <n> / --min-battery <pct>"),
        );
    }
    // Asked BEFORE the body is handed to the request, which consumes it.
    let needs_bundle = ["data_root", "models_dir"].iter().any(|k| body.contains_key(*k));
    let vendor_change = body.contains_key("vendor_kinds");
    let resp = put_json(
        g,
        &format!("/api/cluster/nodes/{}/config", super::urlencode(&node)),
        &serde_json::Value::Object(body),
        true,
        10,
    );
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    // A path change is NOT a reconcile. The node declares which host roots a
    // controller-supplied path may live under from the env vars its BUNDLE
    // renders, so a new data root only becomes legal on the node once a bundle
    // carries it. Saying "agent reconciles within 5 min" for these two flags
    // sent the operator away believing a change had landed, and what actually
    // happened was `reconcile.models_dir_refused` on the node naming the old
    // roots (host3, 2026-09-12).
    if vendor_change && !needs_bundle {
        // Like a path: the CLIs reach the node in its bundle, never on a
        // reconcile.
        ui::done(&format!("{node}: config updated — vendor CLIs reach the node with its next restage"));
        ui::guide(&[
            ("noo cluster vendor status", "what the node will carry, and what is still to stage"),
            (&format!("noo cluster provision {node}"), "restage so its bundle carries them"),
        ]);
    } else if needs_bundle {
        ui::done(&format!("{node}: config updated — a path change needs a BUNDLE, not a reconcile"));
        ui::guide(&[(
            &format!("noo cluster provision {node} --wait"),
            "renders the new path into the node's env, which is what makes it legal there",
        )]);
    } else {
        ui::done(&format!("{node}: config updated — agent reconciles within 5 min"));
    }
    Ok(0)
}

/// `noo cluster clear-cooldowns` —
/// POST /api/cluster/backends/clear-cooldowns. Clears backend auto-start
/// backoff for ALL nodes: the gateway has no per-node form, so the command
/// takes no node argument.
pub fn cluster_clear_cooldowns(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    // The gateway clears every node's cooldowns and ignores a node filter,
    // so a node argument would only imply a scope that is not applied.
    if !args.is_empty() {
        return Err(Unhandled);
    }
    let resp = post_json(g, "/api/cluster/backends/clear-cooldowns", &serde_json::json!({}), true, 10);
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    let cleared = resp["cleared"].as_i64().unwrap_or(0);
    ui::done(&format!("cleared {cleared} cooldown entries for all nodes"));
    Ok(0)
}

// ── up / scale / assign / add-companion / add-monitor (RETIRED, i195) ─

/// `noo cluster up` — RETIRED (i195 decision 1, A1). The imperative start
/// route raced the desired-state reconciler; `place` declares the backend and
/// the node-agent converges to it. (Kept in dispatch for one release so an old
/// runbook gets this answer instead of "unknown command".)
pub fn cluster_up(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "up is retired: it started a backend imperatively, outside the desired state \
         the node-agent converges to",
        Some(
            "declare a backend:  noo cluster place <node> <backend> <model>\n  \
             stop one:           noo cluster unplace <node> <backend>",
        ),
    );
}

/// `noo cluster scale` — RETIRED (i195 decision 1, A1). Replica counts were
/// the imperative start/stop loop; declare each placement instead.
pub fn cluster_scale(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "scale is retired: it started and stopped replicas imperatively, outside the \
         desired state the node-agent converges to",
        Some(
            "one more replica:   noo cluster place <node> <backend> <model>\n  \
             one fewer:          noo cluster unplace <node> <backend>",
        ),
    );
}

/// `noo cluster assign` — RETIRED (i195 decision 1, A4). It picked the
/// least-loaded node and submitted a pinned job; `jobs run --node` is the same
/// rail with the node named by you.
pub fn cluster_assign(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "assign is retired: it was `jobs run --node` with a load-based node pick",
        Some(
            "pin a job to a node:  noo jobs run <prompt> --node <node>\n  \
             see load per node:   noo cluster status",
        ),
    );
}

/// `noo cluster add-companion` — RETIRED (i195 decision 1, A5). Tier-5
/// devices join through the agent like every node and register themselves on
/// the first heartbeat; a hand-registered row had no agent behind it.
pub fn cluster_add_companion(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "add-companion is retired: a companion device joins through the agent like \
         every node, and registers itself on its first heartbeat",
        Some("on the device:  noo enroll --url <controller-url> --token <token>"),
    );
}

/// `noo cluster add-monitor` — RETIRED (i195 decision 1, A5); same reason and
/// successor as `add-companion`.
pub fn cluster_add_monitor(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "add-monitor is retired: a monitor node joins through the agent like every \
         node, and registers itself on its first heartbeat",
        Some("on the device:  noo enroll --url <controller-url> --token <token>"),
    );
}

// ── clean-node (RETIRED container-era verb) ─────────────────────────

/// `noo cluster stage-images` — RETIRED (i195 A7). It was phase 1 of
/// `sync-images` under its own name; `sync-images --stage-only` is the same
/// operation with the same flags. Answers with the exact equivalent for one
/// release, then goes. (`noo upgrade` stages through the shared function in
/// image_stage.rs, not through this verb.)
pub fn cluster_stage_images(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let rest = if args.is_empty() { "--lock".to_string() } else { args.join(" ") };
    let hint = format!("noo cluster sync-images --stage-only {rest}");
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "cluster stage-images is retired: it is phase 1 of sync-images, now one verb with --stage-only",
        Some(&hint),
    );
}

/// `noo cluster clean-node` — RETIRED (fu72 #4). The old body root-SSHed
/// docker greps that match NOTHING on a pull-architecture node (native
/// systemd agent, no PAI containers), exited 0, printed "cleaned", then
/// DE-REGISTERED the node — a live box the operator now believed was gone.
/// The honest verbs replaced it; this stub names them instead of faking
/// success. (Not removed from dispatch: an old runbook hitting a missing
/// command gets "unknown command", which explains nothing.)
pub fn cluster_clean_node(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "clean-node is retired: it assumed container-era nodes and reported \
         success while doing nothing on a pull node (then de-registered it)",
        Some(
            "dismantle a node:      noo cluster teardown-node <name>\n  \
             forget a dead node:    noo cluster forget <name>\n  \
             node-side (orphaned):  sudo noo-deenroll",
        ),
    );
}

// ── sync-models (RETIRED misnomer, container-era) ───────────────────

/// `noo cluster sync-models` — RETIRED. It held the last ssh call site in
/// this crate — deliberately not spelled out here, so a future audit grepping
/// for one does not match this comment. Three separate things had already
/// killed it:
///
///   1. **The name was never true.** It pulled Docker IMAGES, not models —
///      `cli.py` says so in its own note. Images are `noo cluster
///      sync-images`, which ships controller-BUILT images over the artifact
///      rail; a node pulls PUBLISHED images itself when a backend starts.
///      Weights are `sync-model-files`, on the dispatch rail since #1182.
///   2. **The remote command assumed a repo and a venv** on the node
///      (`cd ~/pai-assistant && source venv/bin/activate`). Enrollment stopped
///      creating either when the agent became a host process; fu72 flagged it
///      then and said to retire it with the ansible era, which has since gone.
///   3. **It needed SSH**, which the fleet does not have.
///
/// Any one of those would make it fail; together they make it unrevivable.
/// Kept as a stub rather than deleted for the reason `clean-node` was: an old
/// runbook hitting a missing command gets "unknown command", which explains
/// nothing.
pub fn cluster_sync_models(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "sync-models is retired: despite the name it pulled docker IMAGES, \
         over SSH, into a repo checkout and venv that nodes no longer have",
        Some(
            "controller-built images:  noo cluster sync-images [<node>...]\n  \
             published images:         a node pulls its own when a backend starts\n  \
             model weights:            noo cluster sync-model-files <node> -m <file>\n  \
             what should be running:   noo cluster place / noo cluster desired",
        ),
    );
}

// ── exec / reconnect (retired stubs — the SSH lane is gone) ─────────

/// `noo cluster exec` — RETIRED 2026-09-11.
///
/// It only ever existed as a Python-CLI verb that ssh'd into the node and ran
/// a shell command. There is no rail replacement and that is deliberate:
/// the node-agent exposes named operations (`/start`, `/stop`, `/restart`,
/// `/pull`, `/clean`, `/logs/*`, skills) and NO arbitrary-exec endpoint. An
/// agent that ran whatever the controller sent would be the SSH lane again,
/// wearing an HTTP hat.
///
/// A stub rather than nothing, for the reason `clean-node` and `sync-models`
/// are stubs: an old runbook hitting a missing command gets "unknown
/// command", which explains nothing.
pub fn cluster_exec(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "cluster exec is retired: it ran a shell command on the node over SSH, \
         and the controller\u{2192}node SSH lane was removed 2026-09-11",
        Some(
            "container logs:      noo cluster logs <node> [<service>]\n               restart the agent:   noo cluster restart-agent <node>\n               stop/start backends: noo cluster up / down / place / unplace\n               remove containers:   noo cluster clean <node>\n               anything else:       run it ON the node — by design there is no \
             remote shell",
        ),
    );
}

/// `noo cluster reconnect` — RETIRED 2026-09-11.
///
/// The Python verb ssh'd into every node to rewrite the `noo-controller`
/// line in `/etc/hosts`. A node finds the controller through its own
/// enrollment config and MagicDNS now; when that is wrong, re-running the
/// enrollment paste on the node fixes it in place.
pub fn cluster_reconnect(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "cluster reconnect is retired: it rewrote /etc/hosts on every node over \
         SSH, and the controller\u{2192}node SSH lane was removed 2026-09-11",
        Some(
            "one flapping agent:   noo cluster restart-agent <node>\n               a node that moved:    re-run the enrollment paste on it (noo enroll \
             adapts in place)\n               a node that is gone:  noo cluster forget <node>",
        ),
    );
}

// ── sync-model-files (ship gguf weights over the artifact rail) ─────

pub(crate) fn parse_sync_model_files_with(a: &mut Args) -> Result<(Vec<String>, Vec<String>, bool), ArgError> {
    let models = a.values(&["--model", "-m"])?;
    let dry_run = a.flag(&["--dry-run"]);
    let nodes = a.positionals()?;
    Ok((nodes, models, dry_run))
}

/// `noo cluster sync-model-files [NODE…] [-m/--model FILE]… [--dry-run]` —
/// ship gguf weights from the controller store to worker nodes. Source =
/// $MODELS_DIR else $NOO_DATA_ROOT/models (default DEFAULT_DATA_ROOT/models).
/// The gateway hashes each file first (warming its manifest), then one
/// `model_file` job per (node, file) goes out on the dispatch rail; each node
/// pulls the file from the controller's model cache and verifies the digest,
/// and a file already present with the right hash is a no-op. `--dry-run`
/// lists the jobs it would send and sends none. `-u/--user` is a retired
/// flag (there is no account to name) and is refused.
pub fn cluster_sync_model_files(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    // `-u` chose an SSH account. There is no SSH account: the node
    // pulls its own copy. Refusing beats silently ignoring it.
    if args.iter().any(|t| t == "-u" || t == "--user") {
        fail(
            g.json,
            ExitCode::Usage,
            "user_unsupported",
            "`--user` selected an SSH account; sync-model-files no longer pushes over SSH",
            Some("drop the flag — each node pulls from the model cache and verifies the digest"),
        );
    }
    let (want_nodes, want_models, dry_run) = parse_sync_model_files_with(&mut Args::new(args))?;

    // Resolve the controller store (env already carries .env via ensure_repo_env).
    // One resolver with `noo models fetch`, so the file it downloads is the
    // file this finds.
    let store = crate::commands::models_fetch::controller_store_dir();
    let store_path = PathBuf::from(&store);
    if !store_path.is_dir() {
        fail(g.json, ExitCode::Generic, "no_store", &format!("Controller model store not found: {store}"), None);
    }

    // Gather source files.
    let files: Vec<PathBuf> = if !want_models.is_empty() {
        let mut v = Vec::new();
        for m in &want_models {
            let p = store_path.join(m);
            if !p.exists() {
                fail(
                    g.json,
                    ExitCode::Generic,
                    "not_in_store",
                    &format!(
                        "Not in controller store: {} (store {store}, from MODELS_DIR, else NOO_DATA_ROOT/models)",
                        p.display()
                    ),
                    Some("download it into the store first: `noo models fetch <hf_repo> <file.gguf>` (uses the controller's HF token)"),
                );
            }
            v.push(p);
        }
        v
    } else {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&store_path)
            .map(|rd| {
                rd.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("gguf"))
                    // A weight `noo models fetch ollama:<tag>` staged rides a
                    // placement (the node imports it), not a push to every node.
                    .filter(|p| !p.file_name().and_then(|n| n.to_str()).is_some_and(crate::commands::ollama_stage::is_staged_name))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    };
    if files.is_empty() {
        fail(g.json, ExitCode::Generic, "no_files", &format!("No .gguf files in controller store {store}"), None);
    }
    let total_mb: u64 = files.iter().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum::<u64>() / (1024 * 1024);
    println!("{}", ui::header("sync model files", Some(&format!("{store} · {} file(s) · {total_mb} MB", files.len()))));

    // Resolve targets: online nodes minus self, optionally filtered by NODE args.
    let my_id = std::env::var("NOO_CONTROLLER_NODE_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            std::process::Command::new("uname")
                .arg("-n")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        });
    let online = online_nodes(g);
    let targets: Vec<serde_json::Value> = online
        .into_iter()
        .filter(|n| {
            let id = n["id"].as_str().unwrap_or("");
            let host = n["hostname"].as_str().unwrap_or("");
            if id == my_id || host == my_id {
                return false;
            }
            want_nodes.is_empty()
                || want_nodes.iter().any(|w| w == id || w == host)
        })
        .collect();
    if targets.is_empty() {
        println!("{}", ui::muted("no target nodes"));
        return Ok(0);
    }

    // Delivery is the artifact rail: one `model_file` job per (node, file).
    // The node pulls from the model cache and verifies against the gateway's
    // manifest digest — the same control plane images and agent binaries
    // already use. This replaced scp over SSH (retired 2026-09-05); nothing
    // new was built for it beyond a caller for kind=gguf.
    //
    // Better than the push it replaced in three ways: it works on a node the
    // controller holds no key for (now every node), the digest is stated by
    // the manifest rather than assumed from the transport, and a file already
    // present with the right hash is a no-op rather than a re-transfer.
    if dry_run {
        println!("{}", ui::section("would dispatch"));
        for n in &targets {
            let nid = n["id"].as_str().unwrap_or("?");
            for f in &files {
                let fname = f.file_name().and_then(|x| x.to_str()).unwrap_or("?");
                println!("{}", ui::item(&format!("{nid}  {fname}")));
            }
        }
        ui::close_done(&format!(
            "{} job(s) would be dispatched",
            targets.len() * files.len()
        ));
        return Ok(0);
    }

    // Have the gateway hash each file BEFORE the jobs ask for it. The
    // manifest route hashes on first request; on 2026-10-10 a 3.3 GB GGUF on
    // the NFS store took 13.5 s, the node gave up first, and its job failed
    // until a retry 3 minutes later. Warming here makes the nodes' requests
    // cache hits. Best effort: a file still hashing when the budget ends is
    // dispatched anyway (the agent follows the gateway's 202s).
    println!("{}", ui::phase("digest"));
    for f in &files {
        let Some(fname) = f.file_name().and_then(|x| x.to_str()) else {
            continue;
        };
        let line = match warm_gguf_manifest(g, fname, MANIFEST_WARM_BUDGET) {
            ManifestWarm::Ready(sha) => ui::status_line(
                Glyph::Ok,
                &format!("{fname}  {}", ui::muted(&format!("sha256 {}…", &sha[..sha.len().min(12)]))),
            ),
            ManifestWarm::Hashing(_) => ui::status_line(
                Glyph::Warn,
                &format!("{fname}: the gateway is still hashing it — the nodes will wait for the digest"),
            ),
            ManifestWarm::Missing => ui::status_line(
                Glyph::Err,
                &format!(
                    "{fname}: the gateway's artifact store does not see it — is the gateway's \
                     NOO_ARTIFACT_GGUF_DIR mount the same directory as {store}?"
                ),
            ),
            ManifestWarm::Failed(why) => ui::status_line(Glyph::Warn, &format!("{fname}: digest not pre-computed ({why})")),
        };
        println!("{}", ui::sub(&line));
    }

    println!("{}", ui::phase("dispatch"));
    let mut failed = 0;
    let mut queued = 0;
    for n in &targets {
        let nid = n["id"].as_str().unwrap_or("?");
        println!("{}", ui::item(nid));
        for f in &files {
            let Some(fname) = f.file_name().and_then(|x| x.to_str()) else {
                continue;
            };
            let body = serde_json::json!({
                "type": "model_file",
                "force_node": nid,
                "payload": {"model": fname},
                // A 15 GB pull over a home LAN is not a 300s job.
                "timeout_sec": 5400,
            });
            match crate::http::post_json_try(g, "/api/jobs/submit", &body, true, 30) {
                Ok(v) => {
                    let jid = v["job_id"].as_str().or_else(|| v["id"].as_str()).unwrap_or("?");
                    println!("{}", ui::sub(&ui::status_line(Glyph::Ok, &format!("{fname}  {}", ui::muted(jid)))));
                    queued += 1;
                }
                Err(e) => {
                    println!("{}", ui::sub(&ui::status_line(Glyph::Err, &format!("{fname}: {e}"))));
                    failed += 1;
                }
            }
        }
    }

    println!();
    // Queued is not delivered. The jobs run asynchronously on each node, so
    // saying "synced" here would be a claim this command cannot make.
    if failed == 0 {
        ui::close_done(&format!("{queued} job(s) queued across {} node(s)", targets.len()));
        ui::guide(&[
            ("noo jobs list", "watch them run; each node pulls and verifies its own copy"),
        ]);
        Ok(0)
    } else {
        ui::close_failed(
            &format!("{queued} queued, {failed} could not be submitted"),
            Some("noo cluster sync-model-files"),
        );
        Ok(1)
    }
}

/// How long `sync-model-files` waits for the gateway to hash the files it is
/// about to ship. A 15 GB GGUF at ~100 MB/s is ~2.5 minutes.
pub(crate) const MANIFEST_WARM_BUDGET: std::time::Duration = std::time::Duration::from_secs(600);

/// What the gateway's artifact manifest route said about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManifestWarm {
    /// 200 with a digest: cached, so every node's request is instant.
    Ready(String),
    /// 202: hashing in the background; ask again after this many seconds.
    Hashing(u64),
    /// 404: the gateway's store does not have the file.
    Missing,
    /// Anything else (transport, 5xx, an older gateway's answer).
    Failed(String),
}

/// Classify one manifest answer. Pure, so the protocol is tested.
pub(crate) fn classify_manifest_answer(status: u16, body: &str) -> ManifestWarm {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    match status {
        200 => match v["sha256"].as_str() {
            Some(sha) if sha.len() == 64 => ManifestWarm::Ready(sha.to_ascii_lowercase()),
            _ => ManifestWarm::Failed("200 without a sha256".into()),
        },
        202 => ManifestWarm::Hashing(v["retry_after_secs"].as_u64().unwrap_or(5).clamp(1, 15)),
        404 => ManifestWarm::Missing,
        s => ManifestWarm::Failed(format!(
            "HTTP {s}{}",
            v["error"].as_str().map(|e| format!(": {e}")).unwrap_or_default()
        )),
    }
}

/// Path-escape a bare filename for the manifest route (RFC 3986 unreserved
/// characters pass through; everything else is %-encoded).
fn path_escape(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Ask the gateway for a GGUF's manifest until it is ready or `budget`
/// runs out, which makes the gateway compute and cache the digest. Shared
/// by `sync-model-files` and anything else that places a file in the store.
pub(crate) fn warm_gguf_manifest(g: &Globals, name: &str, budget: std::time::Duration) -> ManifestWarm {
    let path = format!("/api/artifacts/manifest/gguf/{}", path_escape(name));
    let start = std::time::Instant::now();
    loop {
        let answer = match crate::http::request_try(g, "GET", &path, None, true, 30) {
            Ok((status, body)) => classify_manifest_answer(status, &body),
            Err(why) => ManifestWarm::Failed(why),
        };
        match answer {
            ManifestWarm::Hashing(secs) => {
                let wait = std::time::Duration::from_secs(secs);
                if start.elapsed() + wait > budget {
                    return ManifestWarm::Hashing(secs);
                }
                std::thread::sleep(wait);
            }
            other => return other,
        }
    }
}

// ── reconnect (fleet /etc/hosts controller-IP update via SSH) ───────

/// Node config PUT body from a seed-file node entry (key mapping + None
/// filtering, Python parity: `ip` → `ip_address`).
fn seed_node_body(cfg: &serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    for (src, dst) in [
        ("data_root", "data_root"),
        ("models_dir", "models_dir"),
        ("ssh_user", "ssh_user"),
        ("ip", "ip_address"),
        ("tier", "tier"),
        ("gpu_model", "gpu_model"),
        ("vram_gb", "vram_gb"),
        ("companion_policy", "companion_policy"),
        ("harness_policy", "harness_policy"),
        ("default_loop_budget", "default_loop_budget"),
    ] {
        let v = &cfg[src];
        if !v.is_null() {
            body.insert(dst.to_string(), v.clone());
        }
    }
    serde_json::Value::Object(body)
}

/// Placement PUT body from a seed-file placement entry (Python parity:
/// `model` always present even when null; `tls` coerced to bool;
/// `state` → `desired_state` defaulting "running"; port when present,
/// image/env only when truthy).
fn seed_placement_body(p: &serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert("model".into(), p["model"].clone());
    body.insert("tls".into(), serde_json::json!(p["tls"].as_bool().unwrap_or(false)));
    body.insert(
        "desired_state".into(),
        p["state"].as_str().map(serde_json::Value::from).unwrap_or_else(|| "running".into()),
    );
    if !p["port"].is_null() {
        body.insert("port".into(), p["port"].clone());
    }
    if p["image"].as_str().map(|s| !s.is_empty()).unwrap_or(false) {
        body.insert("image".into(), p["image"].clone());
    }
    if p["env"].as_object().map(|m| !m.is_empty()).unwrap_or(false) {
        body.insert("env".into(), p["env"].clone());
    }
    if let Some(r) = p["role"].as_str().filter(|r| !r.is_empty()) {
        body.insert("role".into(), serde_json::json!(r));
    }
    serde_json::Value::Object(body)
}

/// Seed-file node entry from a desired-config `node` record (export
/// direction; key order + None filtering match Python's dict literal).
fn seed_export_node(n: &serde_json::Value) -> serde_yaml::Value {
    let mut m = serde_yaml::Mapping::new();
    for (dst, src) in [
        ("ip", "ip_address"),
        ("ssh_user", "ssh_user"),
        ("tier", "tier"),
        ("data_root", "data_root"),
        ("models_dir", "models_dir"),
        ("gpu_model", "gpu_model"),
        ("vram_gb", "vram_gb"),
        ("companion_policy", "companion_policy"),
        ("harness_policy", "harness_policy"),
        ("default_loop_budget", "default_loop_budget"),
    ] {
        let v = &n[src];
        if !v.is_null() {
            if let Ok(yv) = serde_yaml::to_value(v) {
                m.insert(serde_yaml::Value::String(dst.to_string()), yv);
            }
        }
    }
    serde_yaml::Value::Mapping(m)
}

/// Seed-file placement entry from a desired-config `placements` record
/// (export direction; Python drops falsy `tls` and empty `env`).
fn seed_export_placement(nid: &str, p: &serde_json::Value) -> serde_yaml::Value {
    let mut m = serde_yaml::Mapping::new();
    let mut put = |k: &str, v: &serde_json::Value| {
        if !v.is_null() {
            if let Ok(yv) = serde_yaml::to_value(v) {
                m.insert(serde_yaml::Value::String(k.to_string()), yv);
            }
        }
    };
    put("node", &serde_json::json!(nid));
    put("backend", &p["backend"]);
    put("model", &p["model"]);
    put("port", &p["port"]);
    // `p.get("tls") or None` — false/absent is omitted.
    if p["tls"].as_bool() == Some(true) {
        put("tls", &serde_json::json!(true));
    }
    put("image", &p["image"]);
    // `p.get("env") or None` — empty map is omitted.
    if p["env"].as_object().map(|o| !o.is_empty()).unwrap_or(false) {
        put("env", &p["env"]);
    }
    put("state", &p["desired_state"]);
    // A role other than the default (chat) is part of the placement's key; a
    // seed with two roles of one backend would otherwise collide.
    if let Some(r) = p["role"].as_str().filter(|r| !r.is_empty() && *r != "chat" && *r != "harness") {
        put("role", &serde_json::json!(r));
    }
    serde_yaml::Value::Mapping(m)
}

/// Model-class PUT body from a seed-file entry:
/// `{aliases: [..], pool?: true, candidates: [{node, backend, model?, degraded?}]}`.
/// `model` is sent only when given — absent means the placement's model —
/// and `degraded` and `pool` only when true.
fn seed_model_class_body(spec: &serde_json::Value) -> serde_json::Value {
    let empty = Vec::new();
    let candidates: Vec<serde_json::Value> = spec["candidates"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter_map(|c| {
            let node = c["node"].as_str()?;
            let backend = c["backend"].as_str()?;
            let mut out = serde_json::json!({"node": node, "backend": backend});
            if let Some(m) = c["model"].as_str().filter(|m| !m.is_empty()) {
                out["model"] = serde_json::json!(m);
            }
            if c["degraded"].as_bool() == Some(true) {
                out["degraded"] = serde_json::json!(true);
            }
            Some(out)
        })
        .collect();
    let aliases: Vec<serde_json::Value> = spec["aliases"].as_array().cloned().unwrap_or_default();
    let mut body = serde_json::json!({"candidates": candidates, "aliases": aliases});
    if spec["pool"].as_bool() == Some(true) {
        body["pool"] = serde_json::json!(true);
    }
    body
}

/// Seed-file `model_classes` map from `GET /api/cluster/model-classes`:
/// declared classes only, each `{aliases?, candidates: [{node, backend,
/// model?, degraded?}]}`. A candidate's `model` is written only when the
/// DECLARATION carried one (`declared_model`); a candidate that meant "the
/// placement's model" is exported without one, so the seed file never
/// restates a placement.
fn seed_export_model_classes(classes: &serde_json::Value) -> serde_yaml::Mapping {
    let empty = Vec::new();
    let mut out = serde_yaml::Mapping::new();
    let aliases_of = |name: &str| -> Vec<serde_yaml::Value> {
        classes["aliases"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .filter(|a| a["class"].as_str() == Some(name) && a["builtin"].as_bool() != Some(true))
            .filter_map(|a| a["alias"].as_str().map(|s| serde_yaml::Value::String(s.to_string())))
            .collect()
    };
    for c in classes["classes"].as_array().unwrap_or(&empty) {
        if c["declared"].as_bool() != Some(true) {
            continue;
        }
        let Some(name) = c["name"].as_str() else { continue };
        let mut spec = serde_yaml::Mapping::new();
        let aliases = aliases_of(name);
        if !aliases.is_empty() {
            spec.insert("aliases".into(), serde_yaml::Value::Sequence(aliases));
        }
        if c["pool"].as_bool() == Some(true) {
            spec.insert("pool".into(), serde_yaml::Value::Bool(true));
        }
        let cands: Vec<serde_yaml::Value> = c["candidates"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .map(|cand| {
                let mut m = serde_yaml::Mapping::new();
                m.insert("node".into(), serde_yaml::Value::String(cand["node_id"].as_str().unwrap_or("").into()));
                m.insert("backend".into(), serde_yaml::Value::String(cand["backend"].as_str().unwrap_or("").into()));
                if let Some(model) = cand["declared_model"].as_str().filter(|m| !m.is_empty()) {
                    m.insert("model".into(), serde_yaml::Value::String(model.into()));
                }
                if cand["degraded"].as_bool() == Some(true) {
                    m.insert("degraded".into(), serde_yaml::Value::Bool(true));
                }
                serde_yaml::Value::Mapping(m)
            })
            .collect();
        spec.insert("candidates".into(), serde_yaml::Value::Sequence(cands));
        out.insert(serde_yaml::Value::String(name.to_string()), serde_yaml::Value::Mapping(spec));
    }
    out
}

pub(crate) fn parse_seed_with(a: &mut Args) -> Result<(PathBuf, bool, bool), ArgError> {
    let file = a.value(&["--file", "-f"])?.map_or_else(|| PathBuf::from("config/cluster-seed.yaml"), PathBuf::from);
    let export = a.flag(&["--export"]);
    let dry_run = a.flag(&["--dry-run"]);
    a.finish()?;
    Ok((file, export, dry_run))
}

/// `noo cluster seed [-f/--file PATH] [--export] [--dry-run]` — apply (or
/// export) the cluster's desired state from a local seed file. The default
/// path is relative to the CURRENT directory (Python parity).
pub fn cluster_seed(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (file, export, dry_run) = parse_seed_with(&mut Args::new(args))?;
    // Per-item progress is narration: stderr in both modes (the human path used to print it on stdout).

    if export {
        // Node list is the one hard dependency — failures exit with the
        // typed transport/auth/remote codes (Python: fatal, exit 1).
        let body = crate::http::get_json(g, "/api/cluster/nodes", true, 10);
        let empty = Vec::new();
        let mut node_ids: Vec<String> = body["nodes"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .filter_map(|n| n["node_id"].as_str().or_else(|| n["id"].as_str()))
            .map(str::to_string)
            .collect();
        node_ids.sort();
        node_ids.dedup();

        let mut nodes_out = serde_yaml::Mapping::new();
        let mut placements_out: Vec<serde_yaml::Value> = Vec::new();
        for nid in &node_ids {
            let data = match crate::http::get_json_try(
                g,
                &format!("/api/cluster/nodes/{}/desired-config", super::urlencode(nid)),
                true,
                10,
            ) {
                Ok(d) => d,
                Err(e) => {
                    ui::warned(&format!("{nid}: could not fetch desired config ({e}); skipped"));
                    continue;
                }
            };
            let n = &data["node"];
            if !n.is_null() {
                nodes_out.insert(serde_yaml::Value::String(nid.clone()), seed_export_node(n));
            }
            for p in data["placements"].as_array().unwrap_or(&empty) {
                placements_out.push(seed_export_placement(nid, p));
            }
        }
        let node_count = nodes_out.len();
        let mut doc = serde_yaml::Mapping::new();
        doc.insert("nodes".into(), serde_yaml::Value::Mapping(nodes_out));
        doc.insert("placements".into(), serde_yaml::Value::Sequence(placements_out));
        // Declared model classes. Derived ones are what the
        // fleet serves and are not a declaration, so they are not exported.
        if let Some(classes) = crate::http::get_json_opt(g, "/api/cluster/model-classes", true, 15) {
            let out = seed_export_model_classes(&classes);
            if !out.is_empty() {
                doc.insert("model_classes".into(), serde_yaml::Value::Mapping(out));
            }
        }
        let text = serde_yaml::to_string(&serde_yaml::Value::Mapping(doc)).unwrap_or_default();
        if let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(&file, text) {
            fail(
                g.json,
                ExitCode::Generic,
                "write_failed",
                &format!("could not write {}: {e}", file.display()),
                None,
            );
        }
        if g.json {
            println!(
                "{}",
                serde_json::json!({"status": "ok", "action": "export", "nodes": node_count, "file": file.display().to_string()})
            );
        } else {
            ui::done(&format!("exported desired state for {node_count} node(s)"));
            ui::value(&file.display().to_string());
            ui::guide(&[
                (&format!("noo cluster seed -f {}", file.display()), "re-applies this snapshot to the fleet"),
                (&format!("noo cluster seed -f {} --dry-run", file.display()), "shows what would change first"),
            ]);
        }
        return Ok(0);
    }

    if !file.is_file() {
        fail(
            g.json,
            ExitCode::Generic,
            "seed_file_not_found",
            &format!(
                "Seed file not found: {} — copy config/cluster-seed.yaml.example and fill in \
                 your nodes, or snapshot a live cluster with --export",
                file.display()
            ),
            None,
        );
    }
    let doc: serde_json::Value = std::fs::read_to_string(&file)
        .map_err(|e| e.to_string())
        .and_then(|t| serde_yaml::from_str::<serde_yaml::Value>(&t).map_err(|e| e.to_string()))
        .and_then(|y| serde_json::to_value(&y).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| {
            fail(
                g.json,
                ExitCode::Generic,
                "seed_file_invalid",
                &format!("Failed to parse {}: {e}", file.display()),
                None,
            )
        });

    // Warn-and-continue per item, Python parity: apply as much of the seed
    // as possible; item failures are printed, the command still exits 0.
    let mut applied = 0usize;
    let mut failed = 0usize;
    let empty_map = serde_json::Map::new();
    let node_map = doc["nodes"].as_object().unwrap_or(&empty_map);
    if !g.json && !node_map.is_empty() {
        println!("{}", ui::phase("node config"));
    }
    for (nid, cfg) in node_map {
        let body = seed_node_body(cfg);
        if dry_run {
            println!("{}", ui::status_line(Glyph::Step, &format!("would set-config {nid}: {body}")));
            continue;
        }
        match crate::http::put_json_try(
            g,
            &format!("/api/cluster/nodes/{}/config", super::urlencode(nid)),
            &body,
            true,
            10,
        ) {
            Ok(_) => {
                ui::done(&format!("{nid}: config applied"));
                applied += 1;
            }
            Err(e) => {
                println!("{}", ui::status_line(Glyph::Err, &format!("{nid}: config failed ({e})")));
                failed += 1;
            }
        }
    }
    let empty_list = Vec::new();
    let placements = doc["placements"].as_array().unwrap_or(&empty_list);
    if !g.json && !placements.is_empty() {
        println!("{}", ui::phase("placements"));
    }
    for p in placements {
        let (Some(nid), Some(backend)) = (p["node"].as_str(), p["backend"].as_str()) else {
            ui::warned(&format!("skipped placement missing node/backend: {p}"));
            continue;
        };
        let body = seed_placement_body(p);
        if dry_run {
            println!("{}", ui::status_line(Glyph::Step, &format!("would place {nid}/{backend}: {body}")));
            continue;
        }
        match crate::http::put_json_try(
            g,
            &format!(
                "/api/cluster/nodes/{}/placements/{}",
                super::urlencode(nid),
                super::urlencode(backend)
            ),
            &body,
            true,
            10,
        ) {
            Ok(_) => {
                ui::done(&format!(
                    "{nid}: {backend} → {} placed",
                    p["model"].as_str().unwrap_or("None")
                ));
                applied += 1;
            }
            Err(e) => {
                println!("{}", ui::status_line(Glyph::Err, &format!("{nid}/{backend}: placement failed ({e})")));
                failed += 1;
            }
        }
    }
    let empty_classes = serde_json::Map::new();
    let classes = doc["model_classes"].as_object().unwrap_or(&empty_classes);
    if !g.json && !classes.is_empty() {
        println!("{}", ui::phase("model classes"));
    }
    for (name, spec) in classes {
        let body = seed_model_class_body(spec);
        if body["candidates"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
            ui::warned(&format!("skipped model class {name}: no candidates"));
            continue;
        }
        if dry_run {
            println!("{}", ui::status_line(Glyph::Step, &format!("would declare class {name}: {body}")));
            continue;
        }
        match crate::http::put_json_try(g, &format!("/api/cluster/model-classes/{}", super::urlencode(name)), &body, true, 15) {
            Ok(_) => {
                ui::done(&format!("{name}: {} candidate(s) declared", body["candidates"].as_array().map(|a| a.len()).unwrap_or(0)));
                applied += 1;
            }
            Err(e) => {
                println!("{}", ui::status_line(Glyph::Err, &format!("{name}: class failed ({e})")));
                failed += 1;
            }
        }
    }
    if !dry_run && !g.json {
        if failed == 0 {
            ui::close_done(&format!("{applied} change(s) applied"));
        } else {
            ui::close_failed(&format!("{applied} applied, {failed} failed"), Some("noo cluster desired <node>"));
        }
        println!("{}", ui::note("node-agents reconcile within 5 min"));
        ui::guide(&[("noo cluster status", "shows the nodes picking up the new placements")]);
    }
    if g.json {
        println!(
            "{}",
            serde_json::json!({"status": "ok", "action": if dry_run { "seed-dry-run" } else { "seed" }, "applied": applied, "failed": failed})
        );
    }
    Ok(0)
}

/// One RUNNING cell: `backend:model`, `backend*:model` when the backend is
/// native (found, not managed), and the bare backend when the agent reported
/// no model name (an older agent, or a backend that serves none).
fn running_cell(backend: &str, model: Option<&str>, native: bool) -> String {
    let name = if native { format!("{backend}*") } else { backend.to_string() };
    match model.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => format!("{name}:{m}"),
        None => name,
    }
}

/// The harness kinds a `--kind` may name: config/harness-kinds.json, the
/// table the gateway and the node agent are built with too
/// (`crate::harness_kinds`).
fn harness_kind_names() -> Vec<String> {
    crate::harness_kinds::names()
}

#[cfg(test)]
mod harness_kind_tests {
    use super::*;

    /// `auto` is a model only the harness resolves; for a model backend it
    /// would place a model literally named "auto".
    #[test]
    fn auto_as_a_model_is_refused_for_every_backend_but_the_harness() {
        assert_eq!(auto_model_refusal("harness", "auto"), None);
        for backend in ["ollama", "vllm", "llamacpp"] {
            let why = auto_model_refusal(backend, "auto").unwrap_or_else(|| panic!("{backend} auto must be refused"));
            assert!(why.contains("only for harness") && why.contains("`noo models recommended`"), "{why}");
            assert_eq!(auto_model_refusal(backend, "gemma4:e2b"), None, "{backend}: a named model is placed");
        }
        let (_, about) = crate::usage::lookup(&["cluster", "place"]).expect("cluster place usage");
        assert!(about.contains("auto: harness only"), "the usage line says auto is harness only: {about:?}");
    }

    #[test]
    fn the_kinds_come_from_the_shipped_table() {
        let kinds = harness_kind_names();
        assert_eq!(kinds.first().map(String::as_str), Some("noo"), "{kinds:?}");
        assert!(kinds.iter().any(|k| k == "codex"), "{kinds:?}");
    }

    #[test]
    fn the_place_usage_line_names_every_kind() {
        let (usage, _) = crate::usage::lookup(&["cluster", "place"]).expect("cluster place usage");
        let want = format!("[--kind {}]", harness_kind_names().join("|"));
        assert!(usage.contains(&want), "usage {usage:?} must carry {want:?}");
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    #[test]
    fn node_body_maps_ip_and_drops_nulls() {
        let cfg = serde_json::json!({
            "ip": "10.0.0.5", "ssh_user": "youruser", "tier": 1,
            "data_root": null, "gpu_model": "RTX 3080", "vram_gb": 10.0,
        });
        let body = seed_node_body(&cfg);
        assert_eq!(body["ip_address"].as_str(), Some("10.0.0.5"));
        assert_eq!(body["ssh_user"].as_str(), Some("youruser"));
        assert_eq!(body["tier"].as_i64(), Some(1));
        assert!(body.get("data_root").is_none(), "null values must be dropped");
        assert!(body.get("ip").is_none(), "seed key `ip` maps to `ip_address`");
    }

    #[test]
    fn placement_body_defaults_and_optionals() {
        // Minimal entry: model rides through (even null), tls coerces false,
        // state defaults running; port/image/env omitted.
        let p = serde_json::json!({"node": "n1", "backend": "vllm"});
        let body = seed_placement_body(&p);
        assert!(body["model"].is_null());
        assert_eq!(body["tls"].as_bool(), Some(false));
        assert_eq!(body["desired_state"].as_str(), Some("running"));
        assert!(body.get("port").is_none() && body.get("image").is_none() && body.get("env").is_none());

        // Full entry: everything mapped, `state` renamed to `desired_state`.
        let p = serde_json::json!({
            "node": "n1", "backend": "vllm", "model": "org/M", "port": 8000,
            "tls": true, "image": "img:1", "env": {"A": "1"}, "state": "stopped",
        });
        let body = seed_placement_body(&p);
        assert_eq!(body["model"].as_str(), Some("org/M"));
        assert_eq!(body["port"].as_i64(), Some(8000));
        assert_eq!(body["tls"].as_bool(), Some(true));
        assert_eq!(body["image"].as_str(), Some("img:1"));
        assert_eq!(body["env"]["A"].as_str(), Some("1"));
        assert_eq!(body["desired_state"].as_str(), Some("stopped"));
    }

    #[test]
    fn export_shapes_match_python() {
        let n = serde_json::json!({"ip_address": "10.0.0.5", "ssh_user": null, "tier": 2,
                                   "data_root": "/data", "models_dir": null});
        let y = seed_export_node(&n);
        assert_eq!(y["ip"].as_str(), Some("10.0.0.5"));
        assert_eq!(y["tier"].as_i64(), Some(2));
        assert!(y.get("ssh_user").is_none() && y.get("models_dir").is_none());

        let p = serde_json::json!({"backend": "ollama", "model": "qwen3:8b", "port": 11434,
                                   "tls": false, "image": null, "env": {}, "desired_state": "running"});
        let y = seed_export_placement("n1", &p);
        assert_eq!(y["node"].as_str(), Some("n1"));
        assert_eq!(y["backend"].as_str(), Some("ollama"));
        assert_eq!(y["state"].as_str(), Some("running"));
        assert!(y.get("tls").is_none(), "falsy tls omitted (Python `or None`)");
        assert!(y.get("env").is_none(), "empty env omitted (Python `or None`)");
    }
}

#[cfg(test)]
mod running_cell_tests {
    use super::running_cell;

    /// A seed-file `model_classes` entry becomes the same PUT body
    /// `cluster class set` sends, and a declared class exports back.
    #[test]
    fn seed_model_classes_round_trip() {
        let spec = serde_json::json!({
            "aliases": ["gemma4:12b-any"],
            "candidates": [
                {"node": "host3", "backend": "vllm"},
                {"node": "host6", "backend": "ollama", "model": "gemma4:12b"},
                {"node": "host8", "backend": "ollama", "degraded": true},
            ],
        });
        let body = super::seed_model_class_body(&spec);
        let c = body["candidates"].as_array().unwrap();
        assert_eq!(c.len(), 3);
        assert!(c[0].get("model").is_none() && c[0].get("degraded").is_none());
        assert_eq!(c[1]["model"], "gemma4:12b");
        assert_eq!(c[2]["degraded"], true);
        assert_eq!(body["aliases"][0], "gemma4:12b-any");

        let live = serde_json::json!({
            "classes": [
                {"name": "chat-default", "declared": true, "candidates": [
                    {"node_id": "host3", "backend": "vllm", "model": "HF", "declared_model": null, "degraded": false},
                    {"node_id": "host6", "backend": "ollama", "model": "gemma4:12b", "declared_model": "gemma4:12b", "degraded": false},
                    {"node_id": "host8", "backend": "ollama", "model": "gemma4:e2b-it-qat", "declared_model": null, "degraded": true},
                ]},
                {"name": "HF", "declared": false, "candidates": [{"node_id": "host3", "backend": "vllm", "model": "HF"}]},
            ],
            "aliases": [
                {"alias": "default", "class": "chat-default", "builtin": true},
                {"alias": "gemma4:12b-any", "class": "chat-default", "builtin": false},
            ],
        });
        let out = super::seed_export_model_classes(&live);
        assert_eq!(out.len(), 1, "derived classes are not exported: {out:?}");
        let text = serde_yaml::to_string(&serde_yaml::Value::Mapping(out)).unwrap();
        assert!(text.contains("chat-default:") && text.contains("gemma4:12b-any") && text.contains("degraded: true"), "{text}");
        assert!(text.contains("model: gemma4:12b"), "a declared model is exported: {text}");
        assert!(!text.contains("HF") && !text.contains("e2b"), "a resolved placement model is NOT restated: {text}");
        assert!(!text.contains("default\n") || !text.contains("- default"), "built-in aliases are not exported: {text}");
    }

    #[test]
    fn running_cell_shows_the_model_beside_the_backend() {
        assert_eq!(running_cell("ollama", Some("harrier"), false), "ollama:harrier");
        assert_eq!(running_cell("ollama", Some("llama3.2:3b"), true), "ollama*:llama3.2:3b");
        assert_eq!(running_cell("vllm", None, false), "vllm");
        assert_eq!(running_cell("vllm", Some("  "), false), "vllm");
    }
}

#[cfg(test)]
mod model_presence_tests {
    use super::*;
    use serde_json::json;

    /// host9, 2026-10-03: container up, model absent.
    #[test]
    fn actual_reads_model_missing_when_the_node_reports_the_model_absent() {
        let n = json!({"id": "host9", "running_backends": {"ollama": "harrier"},
            "model_presence": {"ollama": {"model": "harrier", "role": "embed", "present": false}}});
        let cell = actual_cell(&n, "ollama", "-");
        assert!(cell.contains("model missing"), "{cell}");
        assert!(!cell.to_lowercase().contains("running"), "{cell}");
    }

    #[test]
    fn an_old_agent_or_a_held_model_still_reads_running() {
        let old = json!({"running_backends": {"ollama": "harrier"}});
        assert!(actual_cell(&old, "ollama", "-").to_lowercase().contains("running"));
        let held = json!({"running_backends": {"ollama": "harrier"},
            "model_presence": {"ollama": {"model": "harrier", "present": true}}});
        assert!(actual_cell(&held, "ollama", "-").to_lowercase().contains("running"));
        // Absent from running_backends stays "not running", whatever the report says.
        let down = json!({"running_backends": {}, "model_presence": {"ollama": {"present": false}}});
        assert!(actual_cell(&down, "ollama", "-").to_lowercase().contains("not running"));
    }
}

#[cfg(test)]
mod authenticated_fleet_reads_tests {
    /// Every read of `/api/cluster/nodes` in this file must send a
    /// credential. One of the nine shipped with `with_auth: false`, and
    /// the 401 it earned was rendered as "your token is expired or
    /// revoked" — sending the operator to `noo auth login` twice for a
    /// problem no login could fix (2026-09-21). An unauthenticated read
    /// of a fleet endpoint has no legitimate caller here, so the guard is
    /// a flat ban rather than a count.
    #[test]
    fn no_fleet_read_goes_out_without_a_credential() {
        let src = include_str!("cluster.rs");
        let calls = src.matches("\"/api/cluster/nodes\"").count();
        // Nine readers in 2026-09; i195 decision 1 retired two of them (2026-10-23).
        assert!(calls >= 7, "expected the fleet endpoint to be read here, found {calls}");
        let unauthenticated: Vec<&str> = src
            .lines()
            .filter(|l| l.contains("\"/api/cluster/nodes\", false"))
            .map(|l| l.trim())
            .collect();
        assert!(
            unauthenticated.is_empty(),
            "these read the fleet without a credential and will 401: {unauthenticated:#?}"
        );
    }
}

#[cfg(test)]
mod forget_args_tests {
    use super::parse_forget_args;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn forget_yes_flag_is_parsed_in_either_position() {
        assert_eq!(parse_forget_args(&a(&["gpu-1", "-y"])), Some(("gpu-1".into(), false, true)));
        assert_eq!(parse_forget_args(&a(&["--yes", "gpu-1", "--purge-tailscale"])), Some(("gpu-1".into(), true, true)));
    }

    #[test]
    fn forget_takes_a_node_and_an_optional_tailnet_purge_in_either_order() {
        assert_eq!(parse_forget_args(&a(&["gpu-1"])), Some(("gpu-1".into(), false, false)));
        assert_eq!(parse_forget_args(&a(&["gpu-1", "--purge-tailscale"])), Some(("gpu-1".into(), true, false)));
        assert_eq!(parse_forget_args(&a(&["--purge-tailscale", "gpu-1"])), Some(("gpu-1".into(), true, false)));
    }

    #[test]
    fn forget_refuses_what_it_does_not_understand() {
        assert_eq!(parse_forget_args(&a(&[])), None, "no node");
        assert_eq!(parse_forget_args(&a(&["--purge-tailscale"])), None, "flag without a node");
        assert_eq!(parse_forget_args(&a(&["gpu-1", "gpu-2"])), None, "two nodes");
        assert_eq!(parse_forget_args(&a(&["gpu-1", "--purge-data"])), None, "a teardown flag is not a forget flag");
    }
}

#[cfg(test)]
mod proposals_args_tests {
    use super::{parse_proposals_args, ProposalsArgs};

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn proposals_takes_an_optional_status_and_limit() {
        assert_eq!(parse_proposals_args(&a(&[])).unwrap(), ProposalsArgs { status: None, limit: None });
        assert_eq!(
            parse_proposals_args(&a(&["--status", "pending", "--limit", "5"])).unwrap(),
            ProposalsArgs { status: Some("pending".into()), limit: Some(5) }
        );
        assert_eq!(parse_proposals_args(&a(&["-n", "3"])).unwrap().limit, Some(3));
    }

    #[test]
    fn proposals_refuses_what_it_does_not_understand() {
        assert!(parse_proposals_args(&a(&["pending"])).is_err(), "a bare positional");
        assert!(parse_proposals_args(&a(&["--status"])).is_err(), "a flag with no value");
        assert!(parse_proposals_args(&a(&["--limit", "many"])).is_err(), "a non-numeric limit");
    }
}

/// What `noo cluster maintenance` was asked to do.
#[derive(Debug, PartialEq)]
enum MaintenanceArgs {
    List,
    On { node: String, reason: String, until_secs: Option<i64> },
    Off { node: String },
}

/// `30s`, `45m`, `4h`, `2d` as seconds. Nothing else: a bare number would
/// not say its unit.
fn parse_until(s: &str) -> Option<i64> {
    let (num, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = num.parse().ok().filter(|n| *n > 0)?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(mult)
}

pub(crate) fn parse_maintenance_on_with(a: &mut Args) -> Result<(String, Option<i64>), ArgError> {
    let reason = a.value(&["--reason"])?;
    let until_secs = match a.value(&["--until"])? {
        None => None,
        Some(v) => Some(
            parse_until(&v).ok_or_else(|| ArgError::new(format!("--until needs a window like 30s, 45m, 4h or 2d, got `{v}`")))?,
        ),
    };
    a.finish()?;
    let reason = reason.filter(|r| !r.trim().is_empty()).ok_or_else(|| ArgError::new("--reason needs some text"))?;
    Ok((reason, until_secs))
}

fn parse_maintenance_args(args: &[String]) -> Result<MaintenanceArgs, ()> {
    match args {
        [l] if l == "list" => Ok(MaintenanceArgs::List),
        [node, off] if off == "off" && !node.starts_with('-') => {
            Ok(MaintenanceArgs::Off { node: node.clone() })
        }
        [node, on, rest @ ..] if on == "on" && !node.starts_with('-') => {
            let (reason, until_secs) = parse_maintenance_on_with(&mut Args::new(rest)).map_err(|_| ())?;
            Ok(MaintenanceArgs::On { node: node.clone(), reason, until_secs })
        }
        _ => Err(()),
    }
}

/// `noo cluster maintenance <node> on --reason <text> [--until <duration>]`,
/// `<node> off`, or `list`. Mutes (and unmutes) a known-down node's operator
/// alerts at the gateway; operator-only.
pub fn cluster_maintenance(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let parsed = parse_maintenance_args(args).map_err(|_| Unhandled)?;
    match parsed {
        MaintenanceArgs::On { node, reason, until_secs } => {
            let resp = put_json(
                g,
                &format!("/api/cluster/nodes/{}/maintenance", super::urlencode(&node)),
                &serde_json::json!({"reason": reason, "until_secs": until_secs}),
                true,
                10,
            );
            if g.json {
                println!("{resp}");
                return Ok(0);
            }
            match until_secs {
                Some(_) => ui::done(&format!("{node} is in maintenance; its alerts are muted until the window ends")),
                None => ui::done(&format!("{node} is in maintenance; its alerts are muted until you turn it off")),
            }
            ui::guide(&[("noo cluster maintenance list", "shows every node in maintenance"), ("noo cluster maintenance <node> off", "restores its alerts")]);
            Ok(0)
        }
        MaintenanceArgs::Off { node } => {
            let resp = delete_json(
                g,
                &format!("/api/cluster/nodes/{}/maintenance", super::urlencode(&node)),
                true,
                10,
            );
            if g.json {
                println!("{resp}");
                return Ok(0);
            }
            if resp["was_on"].as_bool().unwrap_or(false) {
                ui::done(&format!("{node} is out of maintenance; its alerts are delivered again"));
            } else {
                ui::done(&format!("{node} was not in maintenance"));
            }
            Ok(0)
        }
        MaintenanceArgs::List => {
            let body = get_json(g, "/api/cluster/maintenance", true, 10);
            if g.json {
                println!("{body}");
                return Ok(0);
            }
            let empty = Vec::new();
            let entries = body["maintenance"].as_array().unwrap_or(&empty);
            println!("{}", ui::header("maintenance", Some("nodes whose alerts are muted")));
            if entries.is_empty() {
                println!("{}", ui::muted("no node is in maintenance"));
                return Ok(0);
            }
            let now = crate::host_exec::now_unix();
            let rows: Vec<Vec<String>> = entries
                .iter()
                .map(|m| {
                    let until = match m["until"].as_i64() {
                        Some(u) => format!("{} left", fmt_span(u - now)),
                        None => "until turned off".to_string(),
                    };
                    vec![
                        m["node"].as_str().unwrap_or("?").to_string(),
                        m["reason"].as_str().unwrap_or("").to_string(),
                        until,
                        m["by"].as_str().unwrap_or("").to_string(),
                    ]
                })
                .collect();
            print!(
                "{}",
                ui::table(&[Col::left("node"), Col::left("reason"), Col::left("window"), Col::left("set by")], &rows)
            );
            Ok(0)
        }
    }
}

fn fmt_span(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 86_400 {
        format!("{}d {}h", s / 86_400, (s % 86_400) / 3600)
    } else if s >= 3600 {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}m", s / 60)
    }
}

#[cfg(test)]
mod maintenance_args_tests {
    use super::{parse_maintenance_args, parse_until, MaintenanceArgs};

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn on_needs_a_reason_and_takes_an_optional_window() {
        assert_eq!(
            parse_maintenance_args(&a(&["alpha", "on", "--reason", "disk swap", "--until", "4h"])),
            Ok(MaintenanceArgs::On { node: "alpha".into(), reason: "disk swap".into(), until_secs: Some(14_400) })
        );
        assert_eq!(
            parse_maintenance_args(&a(&["alpha", "on", "--reason", "moving"])),
            Ok(MaintenanceArgs::On { node: "alpha".into(), reason: "moving".into(), until_secs: None })
        );
        assert!(parse_maintenance_args(&a(&["alpha", "on"])).is_err(), "no reason");
        assert!(parse_maintenance_args(&a(&["alpha", "on", "--reason", " "])).is_err(), "blank reason");
        assert!(parse_maintenance_args(&a(&["alpha", "on", "--reason", "x", "--until", "4"])).is_err(), "unitless window");
        assert!(parse_maintenance_args(&a(&["alpha", "on", "--reason", "x", "--bogus"])).is_err());
    }

    #[test]
    fn off_and_list_take_no_extras() {
        assert_eq!(parse_maintenance_args(&a(&["alpha", "off"])), Ok(MaintenanceArgs::Off { node: "alpha".into() }));
        assert_eq!(parse_maintenance_args(&a(&["list"])), Ok(MaintenanceArgs::List));
        assert!(parse_maintenance_args(&a(&["alpha"])).is_err());
        assert!(parse_maintenance_args(&a(&["list", "alpha"])).is_err());
        assert!(parse_maintenance_args(&a(&[])).is_err());
    }

    #[test]
    fn windows_need_a_unit() {
        assert_eq!(parse_until("90s"), Some(90));
        assert_eq!(parse_until("45m"), Some(2700));
        assert_eq!(parse_until("2d"), Some(172_800));
        assert_eq!(parse_until("0h"), None);
        assert_eq!(parse_until("h"), None);
        assert_eq!(parse_until("5"), None);
        assert_eq!(parse_until(""), None);
    }
}

#[cfg(test)]
mod cluster_fix_tests {
    use super::*;

    fn g() -> Globals {
        Globals { json: false, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: false }
    }

    #[test]
    fn clear_cooldowns_refuses_a_node_argument_instead_of_ignoring_it() {
        // Returns before any network call: the gateway clears every node.
        assert!(cluster_clear_cooldowns(&g(), &["gpu-1".to_string()]).is_err());
    }

    #[test]
    fn ssh_user_is_a_named_retired_flag() {
        assert!(retired_set_config_flag("--ssh-user").unwrap().contains("retired"));
        assert!(retired_set_config_flag("--ip").is_none());
    }
}

#[cfg(test)]
mod manifest_warm_tests {
    use super::{classify_manifest_answer as c, path_escape, ManifestWarm as W};

    #[test]
    fn the_gateway_answers_map_to_what_sync_does_next() {
        let sha = "AB".repeat(32);
        assert_eq!(c(200, &format!(r#"{{"sha256":"{sha}"}}"#)), W::Ready("ab".repeat(32)));
        assert!(matches!(c(200, "{}"), W::Failed(_)), "a 200 without a digest is not ready");
        assert_eq!(c(202, r#"{"status":"hashing","retry_after_secs":5}"#), W::Hashing(5));
        assert_eq!(c(202, "{}"), W::Hashing(5), "a bare 202 still means retry");
        assert_eq!(c(202, r#"{"retry_after_secs":3600}"#), W::Hashing(15), "capped");
        assert_eq!(c(404, r#"{"error":"no gguf artifact"}"#), W::Missing);
        assert_eq!(c(500, r#"{"error":"hashing x: read: EIO"}"#), W::Failed("HTTP 500: hashing x: read: EIO".into()));
    }

    #[test]
    fn filenames_are_path_escaped() {
        assert_eq!(path_escape("gemma-4-E2B_q4_0-it.gguf"), "gemma-4-E2B_q4_0-it.gguf");
        assert_eq!(path_escape("a b+c.gguf"), "a%20b%2Bc.gguf");
        assert_eq!(path_escape("../x"), "..%2Fx");
    }
}

#[cfg(test)]
mod load_cell_tests {
    use super::load_cell;

    #[test]
    fn a_node_that_reports_no_load_is_not_idle() {
        assert_eq!(load_cell(&serde_json::json!(0.25)), "25%");
        assert_eq!(load_cell(&serde_json::json!(0.0)), "0%");
        for v in [serde_json::Value::Null, serde_json::json!("high"), serde_json::json!({})] {
            let c = load_cell(&v);
            assert!(c.contains("Not reported") && !c.contains('%') && !c.contains('0'), "{v}: {c}");
        }
        // A missing key indexes to Null.
        assert!(load_cell(&serde_json::json!({})["current_load"]).contains("Not reported"));
    }
}

#[cfg(test)]
mod keep_warm_tests {
    use super::{apply_keep_warm, can_keep_warm, desired_cell, keep_warm_line, parse_place_with};
    use crate::args::Args;
    use serde_json::json;

    fn parse(args: &[&str]) -> Result<Option<bool>, String> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_place_with(&mut Args::new(&v)).map(|p| p.keep_warm).map_err(|e| e.0)
    }

    /// Off unless asked; `--no-keep-warm` clears; both at once is refused.
    #[test]
    fn keep_warm_flags_parse_and_default_to_unset() {
        assert_eq!(parse(&["n", "ollama", "gemma4:12b"]).unwrap(), None);
        assert_eq!(parse(&["n", "ollama", "gemma4:12b", "--keep-warm"]).unwrap(), Some(true));
        assert_eq!(parse(&["n", "ollama", "gemma4:12b", "--no-keep-warm"]).unwrap(), Some(false));
        let e = parse(&["n", "ollama", "m", "--keep-warm", "--no-keep-warm"]).unwrap_err();
        assert!(e.contains("contradict"), "{e}");
    }

    #[test]
    fn keep_warm_fits_an_ollama_chat_or_decision_placement() {
        for role in [None, Some("chat"), Some("decision")] {
            assert!(can_keep_warm("ollama", role), "{role:?}");
            assert!(!can_keep_warm("vllm", role) && !can_keep_warm("llamacpp", role), "{role:?}");
        }
        assert!(!can_keep_warm("ollama", Some("embed")) && !can_keep_warm("ollama", Some("rerank")));
    }

    fn parse_env(args: &[&str]) -> Result<Vec<(String, Option<String>)>, String> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_place_with(&mut Args::new(&v)).map(|p| p.env_changes).map_err(|e| e.0)
    }

    /// `--gpus N` is the placement env `GPU_COUNT=N`, for vllm only; with no
    /// flag nothing is added, so a placement that does not ask is unchanged.
    #[test]
    fn gpus_flag_becomes_gpu_count_for_vllm_and_is_absent_otherwise() {
        assert_eq!(parse_env(&["n", "vllm", "m", "--gpus", "2"]).unwrap(), vec![("GPU_COUNT".to_string(), Some("2".to_string()))]);
        assert!(parse_env(&["n", "vllm", "m"]).unwrap().is_empty(), "no flag, no GPU_COUNT");
        assert!(parse_env(&["n", "vllm", "m", "--env", "VLLM_MAX_MODEL_LEN=8192"]).unwrap().iter().all(|(k, _)| k != "GPU_COUNT"));
    }

    /// Refused before anything is sent: another backend, 0 or less, not a
    /// number, and the flag beside an --env that sets the same key.
    #[test]
    fn gpus_flag_refusals() {
        assert!(parse_env(&["n", "ollama", "m", "--gpus", "2"]).unwrap_err().contains("vllm placement"));
        assert!(parse_env(&["n", "vllm", "m", "--gpus", "0"]).unwrap_err().contains("1 or more"));
        assert!(parse_env(&["n", "vllm", "m", "--gpus", "two"]).unwrap_err().contains("needs a number"));
        assert!(parse_env(&["n", "vllm", "m", "--gpus", "2", "--env", "GPU_COUNT=2"]).unwrap_err().contains("twice"));
    }

    /// `desired` / `show` name the count when it is more than one, and only then.
    #[test]
    fn desired_shows_the_gpu_count_only_when_it_is_not_one() {
        let two = json!({"backend": "vllm", "desired_state": "running", "env": {"GPU_COUNT": "2"}});
        assert!(desired_cell(&two).contains("2 GPUs"), "{}", desired_cell(&two));
        for p in [
            json!({"backend": "vllm", "desired_state": "running", "env": {"GPU_COUNT": "1"}}),
            json!({"backend": "vllm", "desired_state": "running", "env": {}}),
            json!({"backend": "ollama", "desired_state": "running", "env": {"GPU_COUNT": "2"}}),
        ] {
            assert!(!desired_cell(&p).contains("GPUs"), "{}", desired_cell(&p));
        }
    }

    /// The flag reaches the PUT body as `keep_warm` only when given: with no
    /// flag the controller keeps what it stored (and a new row is off).
    #[test]
    fn keep_warm_rides_the_place_body_only_when_given() {
        let mut body = json!({"model": "gemma4:12b"});
        apply_keep_warm(&mut body, None);
        assert!(body.get("keep_warm").is_none(), "{body}");
        apply_keep_warm(&mut body, Some(true));
        assert_eq!(body["keep_warm"], json!(true));
        apply_keep_warm(&mut body, Some(false));
        assert_eq!(body["keep_warm"], json!(false), "--no-keep-warm sends false, which clears");
    }

    /// `noo cluster show` marks a warm placement in its desired column.
    #[test]
    fn show_marks_a_warm_placement_declared() {
        let warm = json!({"backend": "ollama", "desired_state": "running", "keep_warm": true});
        let cell = desired_cell(&warm).to_lowercase(); // ui::state capitalises ("Running")
        assert!(cell.contains("running") && cell.contains("warm (declared)"), "{cell}");
        for cold in [json!({"desired_state": "running", "keep_warm": false}), json!({"desired_state": "running"})] {
            assert!(!desired_cell(&cold).contains("warm"), "{}", desired_cell(&cold));
        }
        assert!(keep_warm_line(Some(true), "gemma4:12b").unwrap().contains("warm (declared)"));
        assert!(keep_warm_line(Some(false), "gemma4:12b").unwrap().contains("cleared"));
        assert!(keep_warm_line(None, "gemma4:12b").is_none());
    }
}

#[cfg(test)]
mod place_json_tests {
    use super::*;

    /// A managed backend converges: `next` verifies the node, no warning.
    /// A native one never does: `converges` false, the text's own warning.
    #[test]
    fn place_json_says_whether_the_placement_converges() {
        let mut resp = serde_json::json!({ "ok": true, "warnings": ["tight"] });
        place_json(&mut resp, "node_a", "vllm", false);
        assert_eq!(resp["converges"], true);
        assert_eq!(resp["next"], serde_json::json!([{ "kind": "command", "command": "noo cluster verify node_a --wait", "nodes": ["node_a"] }]));
        assert!(resp.get("warning").is_none());
        assert_eq!(resp["warnings"][0], "tight", "the gateway's fields stay");
        let mut resp = serde_json::json!({ "ok": true });
        place_json(&mut resp, "node_b", "ollama", true);
        assert_eq!(resp["converges"], false);
        assert_eq!(resp["warning"], native_placement_warning("node_b", "ollama").as_str());
        assert_eq!(resp["next"], serde_json::json!([{ "kind": "command", "command": "noo cluster show node_b", "nodes": ["node_b"] }]));
    }

    /// One string for the human line and the --json `warning`.
    #[test]
    fn native_placement_warning_names_node_backend_and_the_consequence() {
        assert_eq!(
            native_placement_warning("node_b", "ollama"),
            "node_b serves ollama NATIVELY — this agent reports it but does not start, stop or converge it, so this placement will not be applied"
        );
    }
}

#[cfg(test)]
mod ollama_tag_refusal_tests {
    use super::*;

    /// The gateway's 409 as `put_json_try` hands it over.
    const CANNED: &str = "HTTP 409: {\"error\":\"node_a cannot pull gemma4:12b from the public registry (nodes pull models only from the controller's store); stage it first: `noo models fetch ollama:gemma4:12b`, then place again; --force places it anyway\",\"code\":\"ollama_tag_not_staged\",\"next\":[{\"kind\":\"command\",\"command\":\"noo models fetch ollama:gemma4:12b\"}]}";

    /// Recognised by its code; its error and `next` are what prints.
    #[test]
    fn the_refusal_is_read_by_its_code_and_shows_next() {
        let body = ollama_tag_refusal_body(CANNED).expect("the ollama tag refusal");
        let (msg, cmds) = refusal_with_next_text(&body);
        assert!(msg.starts_with("node_a cannot pull gemma4:12b from the public registry"), "{msg}");
        assert_eq!(cmds, vec!["noo models fetch ollama:gemma4:12b".to_string()]);
        assert_eq!(body["next"][0]["kind"], "command", "--json prints the body as is, next included");
        // Not this refusal: another 409, the image refusal's text, a non-409.
        assert!(ollama_tag_refusal_body("HTTP 409: {\"error\":\"x\",\"code\":\"other\"}").is_none());
        assert!(ollama_tag_refusal_body("HTTP 409: {\"error\":\"image a:b for amd64 is not staged on the controller\"}").is_none());
        assert!(ollama_tag_refusal_body(&CANNED.replacen("409", "500", 1)).is_none());
        assert!(ollama_tag_refusal_body("connection refused").is_none());
    }

    /// The place command stops on it before the image-staging retry: the
    /// refusal is printed once, never PUT again.
    #[test]
    fn place_does_not_retry_the_refusal() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let place = crate::test_src::fn_body(&own, "pub fn cluster_place(");
        let check = place.find("if let Some(refusal) = ollama_tag_refusal_body(&e) {").expect("the place path reads the refusal");
        let stop = place.find("place_refused_with_next(g.json, &refusal);").expect("and stops on it");
        let retry = place.find("put_json(g, &place_path, &body, true, 10)").expect("the retry");
        assert!(check < stop && stop < retry, "the refusal stops before the retry PUT");
        let stops = crate::test_src::fn_body(&own, "fn place_refused_with_next(");
        assert!(stops.contains("std::process::exit(ExitCode::RemoteError as i32);"), "it exits as a refusal does");
    }
}

#[cfg(test)]
mod logs_notice_tests {
    use super::logs_notice;
    use serde_json::json;

    #[test]
    fn the_agents_notice_is_printed_with_the_node() {
        let body = json!({"container": "noo-vllm", "logs": [], "notice": "Docker could not read noo-vllm's log past its start"});
        assert_eq!(
            logs_notice("node_a", &body).as_deref(),
            Some("node_a: Docker could not read noo-vllm's log past its start")
        );
    }

    #[test]
    fn no_notice_says_nothing() {
        assert_eq!(logs_notice("node_a", &json!({"logs": ["a"]})), None);
        assert_eq!(logs_notice("node_a", &json!({"logs": [], "notice": ""})), None);
    }
}

#[cfg(test)]
mod stop_backend_tests {
    use super::*;

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// `noo cluster stop-backend <node> <backend> [-y]` parses to the node and
    /// backend, and posts the stop route's body for that one node.
    #[test]
    fn stop_backend_parses_and_names_the_node_and_backend() {
        let a = argv(&["node-a", "reranker", "-y"]);
        let (node, backend, yes) = parse_stop_backend_with(&mut Args::new(&a)).expect("parses");
        assert_eq!((node.as_str(), backend.as_str(), yes), ("node-a", "reranker", true));
        let a = argv(&["node-a", "reranker"]);
        assert!(!parse_stop_backend_with(&mut Args::new(&a)).expect("parses").2, "asks without -y");
        let a = argv(&["node-a"]);
        assert!(parse_stop_backend_with(&mut Args::new(&a)).is_err(), "a backend is required");
        assert_eq!(stop_backend_body("node-a", "reranker"), serde_json::json!({"backend": "reranker", "node_id": "node-a", "leftover": true}));
        let src = crate::test_src::own_code(include_str!("cluster.rs"));
        let f = crate::test_src::fn_body(&src, "pub fn cluster_stop_backend(");
        assert!(f.contains("post_json(g, \"/api/cluster/backends/stop\", &stop_backend_body(&node, &backend), true, 60)"), "the existing stop route");
        assert!(f.contains("confirm_destructive(g, yes, "), "asks first");
        assert!(crate::usage::lookup(&["cluster", "stop-backend"]).is_some(), "in the usage table");
    }
}

#[cfg(test)]
mod unplace_note_tests {
    use super::unplace_note;
    use serde_json::json;

    /// The line names the real node and backend, the bound and the stop
    /// command when the controller reaps; the other wording when it does not.
    #[test]
    fn the_unplace_note_says_what_happens_to_the_container() {
        let reaps = json!({"placements": [], "gateway_features": ["node_restarting", "reap_unplaced_backends"]});
        assert_eq!(
            unplace_note("gpu-2", "reranker", 1, Some(&reaps)).as_deref(),
            Some("unplaced: gpu-2 stops reranker within about 10 minutes (after two reconcile passes); to stop it now: noo cluster stop-backend gpu-2 reranker")
        );
        let older = json!({"placements": [], "gateway_features": ["node_restarting"]});
        assert_eq!(
            unplace_note("gpu-2", "reranker", 1, Some(&older)).as_deref(),
            Some("unplaced; this controller does not stop the container: noo cluster stop-backend gpu-2 reranker")
        );
        let still = json!({"placements": [{"backend": "ollama", "role": "embed"}], "gateway_features": ["reap_unplaced_backends"]});
        assert_eq!(unplace_note("gpu-2", "ollama", 1, Some(&still)).as_deref(), Some("unplaced; ollama keeps running on gpu-2: another placement of it remains"));
        assert_eq!(unplace_note("gpu-2", "reranker", 1, None).as_deref(), Some("unplaced; to stop the container now: noo cluster stop-backend gpu-2 reranker"));
        assert_eq!(unplace_note("gpu-2", "reranker", 0, Some(&reaps)), None, "nothing removed, nothing to say");
        assert_eq!(unplace_note("gpu-2", "harness", 1, Some(&reaps)), None, "the harness is stopped as before");
        assert!(!unplace_note("gpu-2", "reranker", 1, Some(&reaps)).unwrap().contains('\n'), "one line");
    }
}

#[cfg(test)]
mod gpu_cards_tests {
    use super::*;
    use serde_json::json;

    const A: &str = "GPU-00000000-0000-0000-0000-00000000000a";
    const B: &str = "GPU-00000000-0000-0000-0000-00000000000b";

    #[test]
    fn cluster_show_lists_the_reported_cards_with_a_short_uuid() {
        let n = json!({"id": "n1", "gpus": [
            {"index": 0, "uuid": A, "name": "Tesla P40", "vram_gb": 24.0},
            {"index": 1, "uuid": B, "name": "Tesla P40", "vram_gb": 24.0},
        ]});
        let out = crate::ui::plain(&gpu_cards_section(&n).expect("cards render"));
        assert!(out.contains("GPUs") && out.contains("Tesla P40") && out.contains("24.0 GB"), "{out}");
        assert!(out.contains("GPU-00000000…00000a") && out.contains("GPU-00000000…00000b"), "{out}");
        assert!(!out.contains(A), "text mode shortens the uuid: {out}");
        assert_eq!(out.lines().filter(|l| l.contains("Tesla P40")).count(), 2, "{out}");
    }

    #[test]
    fn cluster_show_prints_nothing_without_cards() {
        for n in [json!({"id": "n1"}), json!({"id": "n1", "gpus": []}), json!({"id": "n1", "gpus": null})] {
            assert!(gpu_cards_section(&n).is_none(), "{n}");
        }
    }

    #[test]
    fn short_uuids_stay_whole_and_long_ones_keep_both_ends() {
        assert_eq!(short_gpu_uuid("GPU-abcd"), "GPU-abcd");
        assert_eq!(short_gpu_uuid(A), "GPU-00000000…00000a");
    }

    /// `--json` prints the node record as the gateway sent it, so the full
    /// uuid is there; a source pin because the verb needs a live gateway.
    #[test]
    fn json_mode_prints_the_record_whole() {
        let src = include_str!("cluster.rs");
        let body = src.split("pub fn cluster_show(").nth(1).expect("cluster_show");
        let json_arm = body.split("// Additive: the node row as before").nth(1).expect("json arm").split("return Ok(0);").next().unwrap();
        assert!(json_arm.contains("let mut out = n.clone();"), "the --json record is the node row, gpus included");
        assert!(body.contains("gpu_cards_section(n)"), "text mode renders the cards");
    }
}

#[cfg(test)]
mod lane_tests {
    //! `noo cluster place <node> vllm <model> --lane b --gpu 1`: the flags, the
    //! body, the refusals the gateway answers with, and `cluster show`.
    use super::*;
    use crate::args::Args;
    use serde_json::json;

    const A: &str = "GPU-00000000-0000-0000-0000-00000000000a";
    const B: &str = "GPU-00000000-0000-0000-0000-00000000000b";

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    fn parse(args: &[&str]) -> Result<PlaceArgs, String> {
        parse_place_with(&mut Args::new(&v(args))).map_err(|e| e.0)
    }

    fn node() -> serde_json::Value {
        json!({"id": "n1", "gpus": [
            {"index": 0, "uuid": A, "name": "T", "vram_gb": 24.0},
            {"index": 1, "uuid": B, "name": "T", "vram_gb": 24.0},
        ]})
    }

    #[test]
    fn lane_and_gpu_forms_parse_into_the_key_and_the_selectors() {
        let p = parse(&["n1", "vllm", "m", "--lane", "b", "--gpu", "1"]).unwrap();
        assert_eq!((p.backend.as_str(), p.gpu.clone()), ("vllm:b", Some(vec![json!(1)])));
        // The key typed whole, a comma list, repeats, UUIDs and a mix.
        assert_eq!(parse(&["n1", "vllm:b", "m", "--gpu", "0,1"]).unwrap().gpu, Some(vec![json!(0), json!(1)]));
        assert_eq!(parse(&["n1", "vllm", "m", "--lane", "b", "--gpu", "0", "--gpu", "1"]).unwrap().gpu, Some(vec![json!(0), json!(1)]));
        assert_eq!(parse(&["n1", "vllm", "m", "--lane", "b", "--gpu", A]).unwrap().gpu, Some(vec![json!(A)]));
        assert_eq!(parse(&["n1", "vllm", "m", "--lane", "b", "--gpu", &format!("1,{A}")]).unwrap().gpu, Some(vec![json!(1), json!(A)]));
        assert_eq!(parse(&["n1", "vllm:b", "m", "--lane", "b", "--gpu", "1"]).unwrap().backend, "vllm:b", "the same lane twice is one");
        // The default lane pinned to a card.
        let d = parse(&["n1", "vllm", "m", "--gpu", "0"]).unwrap();
        assert_eq!((d.backend.as_str(), d.gpu), ("vllm", Some(vec![json!(0)])));
        // Nothing asked: exactly what it was.
        let plain = parse(&["n1", "vllm", "m"]).unwrap();
        assert_eq!((plain.backend.as_str(), plain.gpu), ("vllm", None));
        assert_eq!(parse(&["n1", "ollama", "m"]).unwrap().backend, "ollama");
        // `--gpus N` still asks for a count on the default lane.
        let two = parse(&["n1", "vllm", "m", "--gpus", "2"]).unwrap();
        assert_eq!(two.env_changes, vec![("GPU_COUNT".to_string(), Some("2".to_string()))]);
    }

    #[test]
    fn the_flag_refusals_say_what_to_do() {
        let e = parse(&["n1", "vllm", "m", "--gpus", "2", "--gpu", "1"]).err().expect("refused");
        assert!(e.contains("COUNT") && e.contains("NAMES"), "the difference is explained: {e}");
        let e = parse(&["n1", "vllm", "m", "--lane", "b"]).err().expect("refused");
        assert!(e.contains("names no cards") && e.contains("--gpu"), "{e}");
        for bad in ["B", "secondary", "thirteenchars1", "a-b", "a:b", ""] {
            let e = parse(&["n1", "vllm", "m", "--lane", bad, "--gpu", "1"]).err().expect("refused");
            assert!(e.contains("--lane"), "{bad}: {e}");
        }
        assert!(parse(&["n1", "ollama", "m", "--lane", "b", "--gpu", "1"]).err().expect("refused").contains("vllm only"));
        assert!(parse(&["n1", "ollama:b", "m", "--gpu", "1"]).err().expect("refused").contains("vllm only"));
        assert!(parse(&["n1", "vllm-secondary", "m", "--lane", "b", "--gpu", "1"]).err().expect("refused").contains("vllm only"));
        assert!(parse(&["n1", "ollama", "m", "--gpu", "1"]).err().expect("refused").contains("vllm placement"));
        assert!(parse(&["n1", "vllm:b", "m", "--lane", "c", "--gpu", "1"]).err().expect("refused").contains("say it once"));
        assert!(parse(&["n1", "vllm:B", "m", "--gpu", "1"]).err().expect("refused").contains("not a backend"));
        assert!(parse(&["n1", "vllm", "m", "--gpu", "1", "--on", "cpu"]).err().expect("refused").contains("--on cpu"));
        for (bad, why) in [("x", "indices"), ("1,,2", "empty"), ("1,1", "twice"), ("-1", "indices"), ("GPU-", "indices")] {
            let e = parse(&["n1", "vllm", "m", "--gpu", bad]).err().expect("refused");
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(parse(&["n1", "vllm", "m", "--gpu", A, "--gpu", A]).err().expect("refused").contains("twice"));
    }

    #[test]
    fn the_body_carries_backend_and_gpu_and_the_tuner_sees_the_kind() {
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let place = crate::test_src::fn_body(&own, "pub fn cluster_place(");
        assert!(place.contains("body[\"gpu\"] = serde_json::json!(cards);"), "the selectors are sent as given");
        assert!(place.contains("super::urlencode(backend)"), "the lane key rides the path");
        let tune = crate::test_src::fn_body(&own, "fn plan_target_and_tuning(");
        assert!(tune.contains("let kind = crate::backend_key::kind_of(backend);") && tune.contains("backend: kind,"), "a lane is tuned as its kind");
        // The refusal and the older-gateway answer are read before the generic error path.
        let refused = place.find("lane_refusal_body(&e)").expect("refusal");
        let old = place.find("gateway_lacks_lanes(&e)").expect("old gateway");
        let generic = place.find("put_json(g, &place_path, &body, true, 10)").expect("generic path");
        assert!(refused < old && old < generic);
    }

    #[test]
    fn every_gateway_code_for_a_lane_ask_is_shown_with_its_message() {
        for code in LANE_REFUSAL_CODES {
            let err = format!("HTTP 400: {}", json!({"error": format!("because {code}"), "code": code}));
            assert_eq!(lane_refusal_body(&err), Some((code.to_string(), format!("because {code}"))), "{code}");
        }
        assert_eq!(LANE_REFUSAL_CODES.len(), 13, "the thirteen codes of the gateway's lane_devices::CODES");
        let gateway = include_str!("../../../gateway-rust/src/lane_devices.rs");
        for code in LANE_REFUSAL_CODES {
            assert!(gateway.contains(&format!("= \"{code}\";")), "{code} is a gateway code");
        }
        // Another 400, another status, another body: not ours.
        assert_eq!(lane_refusal_body(&format!("HTTP 400: {}", json!({"error": "x", "code": "backend_name_is_a_kind"}))), None);
        assert_eq!(lane_refusal_body(&format!("HTTP 409: {}", json!({"error": "x", "code": "gpu_in_use"}))), None);
        assert_eq!(lane_refusal_body("HTTP 400: not json"), None);
        assert_eq!(lane_refusal_body("connection refused"), None);
        assert!(lane_refusal_hint("gpu_in_use", "n1").contains("noo cluster show n1"));
    }

    #[test]
    fn an_older_gateway_is_told_to_upgrade() {
        assert!(gateway_lacks_lanes("HTTP 404: {\"error\":\"not found\"}"));
        assert!(gateway_lacks_lanes("HTTP 405: method not allowed"));
        assert!(gateway_lacks_lanes(&format!("HTTP 400: {}", json!({"error": "x", "code": "backend_name_is_a_kind"}))));
        assert!(!gateway_lacks_lanes(&format!("HTTP 400: {}", json!({"error": "x", "code": "gpu_in_use"}))));
        assert!(!gateway_lacks_lanes("HTTP 500: boom"));
        assert!(GATEWAY_LACKS_LANES.contains("upgrade"));
        // A gateway that stored the row but names no cards in its answer.
        let own = crate::test_src::own_code(include_str!("cluster.rs"));
        let place = crate::test_src::fn_body(&own, "pub fn cluster_place(");
        assert!(place.contains("resp.get(\"gpu_devices\").is_none()"), "an answer without gpu_devices is an older gateway");
    }

    #[test]
    fn show_lists_each_lane_with_its_cards_and_nothing_without_lanes() {
        let placements = [
            json!({"backend": "vllm", "model": "m", "gpu_devices": [A]}),
            json!({"backend": "vllm:b", "model": "m", "lane": "b", "gpu_devices": [B]}),
            json!({"backend": "ollama", "model": "g"}),
        ];
        let out = lane_cards_section(&placements, &node()).expect("a section");
        assert!(out.to_lowercase().contains("lanes and cards"), "{out}");
        assert!(out.contains("vllm:b") && out.contains("default") && out.contains(" b "), "{out}");
        assert!(out.contains("1 (GPU-0000000") && out.contains("0 (GPU-0000000"), "index + short uuid: {out}");
        // No placement names cards: nothing printed.
        assert_eq!(lane_cards_section(&[json!({"backend": "vllm", "model": "m"}), json!({"backend": "ollama"})], &node()), None);
        assert_eq!(lane_cards_section(&[], &node()), None);
        // A card the node no longer lists is named by its uuid, and said so.
        let gone = lane_cards_section(&[json!({"backend": "vllm:c", "gpu_devices": ["GPU-00000000-0000-0000-0000-0000000000ff"]})], &node()).unwrap();
        assert!(gone.contains("not on the node's card list"), "{gone}");
        // The lane comes from the key when the row carries no `lane`.
        assert!(lane_cards_section(&[json!({"backend": "vllm:d", "gpu_devices": [A]})], &node()).unwrap().contains(" d "));
    }

    #[test]
    fn the_place_answer_names_the_cards_it_landed_on() {
        let line = placed_cards_line(&json!({"gpu_devices": [B, A]}), &node()).unwrap();
        assert!(line.starts_with("cards 1 (") && line.contains(", 0 ("), "{line}");
        assert_eq!(placed_cards_line(&json!({"gpu_devices": null}), &node()), None);
        assert_eq!(placed_cards_line(&json!({"ok": true}), &node()), None);
        assert_eq!(card_label(A, &json!({})), format!("{} (not on the node's card list)", short_gpu_uuid(A)));
    }

    #[test]
    fn unplace_takes_a_lane_key_or_the_lane_flag() {
        let un = |args: &[&str]| parse_unplace_with(&mut Args::new(&v(args))).map(|p| p.backend).map_err(|e| e.0);
        assert_eq!(un(&["n1", "vllm:b"]).unwrap(), "vllm:b");
        assert_eq!(un(&["n1", "vllm", "--lane", "b"]).unwrap(), "vllm:b");
        assert_eq!(un(&["n1", "vllm"]).unwrap(), "vllm", "the default lane is its own placement");
        assert_eq!(un(&["n1", "ollama"]).unwrap(), "ollama");
        assert!(un(&["n1", "ollama", "--lane", "b"]).unwrap_err().contains("vllm only"));
        assert!(un(&["n1", "vllm", "--lane", "B"]).unwrap_err().contains("--lane"));
        // The key is the path segment, so one DELETE removes exactly that row.
        assert_eq!(super::super::urlencode("vllm:b"), "vllm%3Ab");
    }
}

#[cfg(test)]
mod status_cards_tests {
    use super::*;
    use serde_json::json;

    const A: &str = "GPU-1a2b3c4d-0000-0000-0000-00000000000a";
    const B: &str = "GPU-5e6f7a8b-0000-0000-0000-00000000000b";

    fn two_cards() -> serde_json::Value {
        json!({"id": "node-a",
            "gpus": [{"index": 0, "uuid": A, "name": "T4", "vram_gb": 16.0}, {"index": 1, "uuid": B, "name": "T4", "vram_gb": 16.0}],
            "running_backends": {"vllm": "gemma", "vllm:b": "qwen"},
            "gpu_contention": {"state": "free", "backend_cards": {"vllm": [A], "vllm:b": [B]},
                "held_cards": [{"uuid": B, "index": 1, "backends": ["vllm:b"], "owner": "alice"}]}})
    }

    /// Single card, no lane: the status screen and `--json` print what they
    /// always did (no card section, the body untouched).
    #[test]
    fn a_single_card_node_with_no_lane_shows_nothing_more() {
        let one = json!({"id": "node-a", "gpus": [{"index": 0, "uuid": A, "name": "T4", "vram_gb": 16.0}],
            "running_backends": {"vllm": "gemma", "ollama": "q"}, "gpu_contention": {"state": "free", "backend_cards": {"vllm": [A]}}});
        assert!(!shows_cards(&one));
        assert!(status_cards(&one).is_empty() && status_card_lines(&one).is_empty());
        let none = json!({"id": "node-b", "running_backends": {"ollama": "q"}});
        assert!(status_card_lines(&none).is_empty());
        let mut body = json!({"nodes": [one.clone(), none.clone()]});
        let before = body.clone();
        with_status_cards(&mut body);
        assert_eq!(body, before, "--json is the gateway's body, untouched");
    }

    #[test]
    fn a_node_with_two_cards_prints_one_line_per_card_with_what_is_on_it() {
        let lines = status_card_lines(&two_cards());
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "  node-a  card 0  GPU-1a2b3c4d  T4  16.0 GB  vllm=gemma");
        assert_eq!(lines[1], "  node-a  card 1  GPU-5e6f7a8b  T4  16.0 GB  vllm:b=qwen  held by alice");
        // A free card says so; an agent that does not say which engine holds which says `-`.
        let mut free = two_cards();
        free["gpu_contention"]["backend_cards"] = json!({"vllm": [A]});
        free["gpu_contention"]["held_cards"] = json!([]);
        assert!(status_card_lines(&free)[1].ends_with("16.0 GB  free"), "{:?}", status_card_lines(&free));
        let mut silent = two_cards();
        silent["gpu_contention"] = json!({"state": "free"});
        assert!(status_card_lines(&silent)[0].ends_with("16.0 GB  -"), "{:?}", status_card_lines(&silent));
    }

    /// One card is enough when a named lane runs or is placed.
    #[test]
    fn a_single_card_node_with_a_lane_shows_its_card() {
        let mut n = two_cards();
        n["gpus"] = json!([{"index": 1, "uuid": B, "name": "T4", "vram_gb": 16.0}]);
        n["running_backends"] = json!({"vllm:b": "qwen"});
        assert!(shows_cards(&n));
        assert_eq!(status_card_lines(&n).len(), 1);
        let mut placed = json!({"id": "node-a", "gpus": [{"index": 0, "uuid": A}], "lanes": [{"backend": "vllm:b", "model": "m", "state": "down"}]});
        assert!(shows_cards(&placed));
        placed["lanes"] = json!([{"backend": "vllm", "model": "m", "state": "down"}]);
        assert!(!shows_cards(&placed));
    }

    #[test]
    fn json_gains_a_cards_array_only_for_a_node_that_shows_them() {
        let mut body = json!({"nodes": [two_cards(), {"id": "node-b"}]});
        with_status_cards(&mut body);
        let cards = body["nodes"][0]["cards"].as_array().expect("cards");
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[1]["occupants"][0], json!({"backend": "vllm:b", "model": "qwen"}));
        assert_eq!(cards[1]["held"], true);
        assert!(body["nodes"][1].get("cards").is_none());
    }

    /// `fit --with vllm:b --on cpu` is refused as `fit --with vllm --on cpu` is.
    #[test]
    fn a_vllm_lane_is_refused_on_cpu_like_the_default_lane() {
        for b in ["vllm", "vllm-secondary", "vllm:b"] {
            assert!(vllm_asked_on_cpu(b, Some("cpu")), "{b}");
            assert!(!vllm_asked_on_cpu(b, Some("gpu")) && !vllm_asked_on_cpu(b, None), "{b}");
        }
        for b in ["ollama", "llamacpp", "ollama:b", "vllm:", "vllm:B"] {
            assert!(!vllm_asked_on_cpu(b, Some("cpu")), "{b}");
        }
    }

    /// The fit screen: the card lines appear with the report's cards and not without.
    #[test]
    fn the_fit_screen_lists_cards_only_when_the_report_has_them() {
        let base = json!({"verdict": "fits", "total_gb": 1.0, "budgets": [], "models": []});
        let plain = render_fit("node-a", &base);
        assert!(!plain.contains("card "), "{plain}");
        let mut with = base.clone();
        with["cards"] = json!([
            {"index": 0, "uuid": A, "vram_gb": 24.0, "claims": [{"backend": "vllm", "gb": 21.6}], "verdict": "fits"},
            {"index": 1, "uuid": B, "vram_gb": 24.0, "claims": [], "verdict": "fits"}]);
        let out = render_fit("node-a", &with);
        assert!(out.contains("card 0  GPU-1a2b3c4d  24.0 GB: vllm 21.6 GB claimed,"), "{out}");
        assert!(out.contains("card 1  GPU-5e6f7a8b  24.0 GB: free,"), "{out}");
    }

    /// With a card ledger the shortfall is the larger of the pool's and one
    /// card's: the fit screen says it is a card's, and a card that reports no
    /// memory is listed, not judged.
    #[test]
    fn the_fit_screen_says_which_shortfall_it_prints_and_lists_an_unsized_card() {
        let mut r = json!({"verdict": "does_not_fit", "total_gb": 64.8, "shortfall_gb": 19.2, "budgets": [], "models": [],
            "cards": [{"index": 0, "uuid": A, "vram_gb": 24.0, "claims": [{"backend": "vllm", "gb": 21.6}], "verdict": "does_not_fit"},
                      {"index": 1, "uuid": B, "vram_gb": 0.0, "size_known": false, "claims": [{"backend": "vllm:b", "gb": 0.0}], "verdict": "unknown"}]});
        let plain = render_fit("node-a", &r);
        assert!(plain.contains("short by 19.2 GB;"), "{plain}");
        assert!(plain.contains("card 1  GPU-5e6f7a8b  size not reported: vllm:b 0.0 GB claimed, not judged"), "{plain}");
        r["shortfall_card"] = json!(0);
        let on = render_fit("node-a", &r);
        assert!(on.contains("short by 19.2 GB on card 0 ("), "{on}");
    }
}
