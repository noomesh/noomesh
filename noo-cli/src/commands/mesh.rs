// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo stack …` — Docker service management, the SELF-MANAGEMENT surface.
//!
//! Unlike every other native group these handlers spawn subprocesses
//! (docker, the repo's `scripts/*.sh`) instead of calling the gateway: they
//! must keep working when the Python venv or the gateway itself is broken —
//! that is the point of the static Rust binary. No http.rs/auth usage.
//!
//! JSON contract (mirrors `noomesh/mesh_cli.py`):
//!   - action commands (start/stop/restart/rebuild) redirect the script's
//!     stdout to OUR stderr (stdout stays data-only) and emit
//!     `{"status":"ok","action":…}` on success; a failed script exits with
//!     the child's code (never 0) after `{"error":…,"code":…}` on stderr.
//!   - `status --json` skips the script and emits structured container JSON
//!     straight from `docker ps`.
//!
//! WP-B2 adds the remaining self-management commands: `reset` (spawns
//! scripts/noomesh-reset.sh; destructive → agent-first confirm contract),
//! `ollama` (docker-exec pass-through with inherited stdio), and
//! `install-watcher` — now a retired stub (the bash host watcher is gone;
//! noo-hostd executes the host spool).

use std::io::Write as _;
use std::os::unix::io::FromRawFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::envfile::repo_root;
use crate::output::{fail, ExitCode};
use crate::ui::{self, Col, Glyph};
use crate::{Globals, Unhandled};

fn print_json(v: &serde_json::Value) {
    // Python's output_json uses indent=2 — match it.
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()));
}

/// Run a `scripts/` bash script with cwd = repo root (the scripts reference
/// docker-compose.cluster.yml relatively). Human mode: inherited stdio,
/// return the child's exit code; on a terminal, `start` and `restart` fold
/// compose's per-container lines into one live line ([`fold_launcher_output`]). `--json` mode with `json_action`: child
/// stdout → our stderr, then the `{"status":"ok","action":…}` contract.
fn run_script(g: &Globals, name: &str, args: &[String], json_action: Option<&str>) -> i32 {
    // i677 #10: right after onboard installs Docker, the user's shell is not
    // yet in the docker group, and every launcher fails at its first docker
    // call ("permission denied"). That one case is run again with the group
    // active; the launcher reports any other docker problem itself.
    if let Err(why) = super::offboard::docker_access() {
        if let Some(code) = crate::docker_group::relaunch_if_needed(&why) {
            return code;
        }
    }
    let root = repo_root();
    let script = root.join("scripts").join(name);
    if !script.is_file() {
        fail(
            g.json,
            ExitCode::Generic,
            "error",
            &format!("Script not found: {}", script.display()),
            None,
        );
    }

    // The gateway mounts `pki/public/{nodes,services}` and `pki/sso`, not
    // the PKI root. Re-sync the certificate-only view
    // before every launcher that can (re)create the gateway, so a cert
    // written by anything but this CLI's issuer is current and the bind
    // sources exist as the operator's. Silent when it works; a failure is
    // one stderr line, and the launcher's bind-source check has the final
    // word on a missing directory.
    if ["start", "restart", "rebuild"].iter().any(|verb| name == format!("noomesh-{verb}.sh")) {
        // First of all, before anything is written, stopped or removed. A run
        // of other services goes on: the launcher's own check warns there.
        let gateway = crate::host_spool::gateway_in(name, args, super::upgrade::install_mode(&root) == "dist");
        if gateway != crate::host_spool::GatewayRun::Absent {
            if let Some(why) = crate::host_spool::refused_here(&root) {
                fail(g.json, ExitCode::Generic, "host_gid_invalid", &format!("{why} — nothing was changed"), None);
            }
        }
        let ca = crate::pki::ClusterCa::new(crate::pki::pki_dir());
        if ca.ca_cert_path().is_file() {
            for e in ca.sync_public_view().errors {
                let why = super::pki::public_view_hint(&ca, &e).unwrap_or(e);
                eprintln!("warning: gateway certificate view (pki/public/): {why} — then: noo security pki fix-modes");
            }
        }
        // The group the gateway writes the host spool with, before the
        // launcher renders the compose config. Any other run leaves `.env` to
        // what the gateway and the directory have.
        if gateway == crate::host_spool::GatewayRun::Recreated {
            crate::host_spool::settle_env(&root);
        }
    }

    // Postgres role leaves (i132). This release's pg_hba requires a client
    // certificate whose CN is the role being asked for, and its compose points
    // each DSN at `gateway/pg/<role>.*` or `<leaf>/pg/<role>.*`. An install
    // started from a checkout that predates them (no `noo upgrade --stack`
    // in between) has none: mint what is absent, as the operator, BEFORE the
    // launcher recreates anything. Idempotent; a leaf that cannot be issued
    // refuses the start here, with the fix, instead of leaving the database
    // unreachable for every container.
    if ["start", "restart", "rebuild"].iter().any(|verb| name == format!("noomesh-{verb}.sh")) {
        let ca = crate::pki::ClusterCa::new(crate::pki::pki_dir());
        if ca.ca_exists() {
            let failed: Vec<String> = ca
                .ensure_pg_leaves(crate::pki::DEFAULT_DAYS)
                .into_iter()
                .filter_map(|(l, r)| r.err().map(|e| format!("{} ({}): {e}", l.role, l.cert_rel())))
                .collect();
            if !failed.is_empty() {
                fail(
                    g.json,
                    ExitCode::Generic,
                    "pg_role_leaf_failed",
                    &format!(
                        "could not issue the Postgres client certificate(s) this release's pg_hba requires: {} — nothing was started",
                        failed.join("; ")
                    ),
                    Some("noo security pki fix-modes   # then re-run the same command"),
                );
            }
        }
    }

    // The gateway refuses to boot without its audit key. Mint it into the
    // encrypted store when absent, BEFORE the launcher can recreate the
    // gateway; a store that cannot be read is left to the launcher, which
    // fails closed on it with its own explanation.
    if ["start", "restart", "rebuild"].iter().any(|verb| name == format!("noomesh-{verb}.sh")) {
        match super::upgrade::ensure_audit_key_for_launch(&root) {
            Ok(true) => eprintln!("minted NOO_AUDIT_HMAC_KEY into the encrypted store (the gateway will not start without the audit log's signing key)"),
            Ok(false) => {}
            Err(e) => eprintln!("warning: could not check NOO_AUDIT_HMAC_KEY in the encrypted store: {e}"),
        }
    }

    let mut cmd = Command::new("bash");
    cmd.arg(&script).args(args).current_dir(&root);
    // The launcher's lib-ui.sh mirrors the CLI palette; hand it the
    // CLI's resolved mode so `noo --color=never stack start` and a piped
    // stdout render the script's output the same way as ours.
    cmd.env("NOO_COLOR", if crate::ui::styled() { "always" } else { "never" });
    // The launcher's `noo_bin` helper (scripts/lib-config.sh) prefers this
    // over `command -v noo` so it calls the SAME binary that invoked it —
    // not whatever else happens to be on PATH — for its internal
    // `config launch-render` reads of noomesh.yaml (2026-09-29: a
    // newcomer host with neither PATH `noo` nor host PyYAML was silently
    // skipping compose_env/addons/mounts).
    if let Ok(exe) = std::env::current_exe() {
        cmd.env("NOO_CLI_BIN", exe);
    }

    if let (true, Some(action)) = (g.json, json_action) {
        // stdout stays data-only in json mode: route the script's stdout to
        // our stderr (dup(2) so the child owns its copy of the fd).
        let stderr_copy = unsafe { libc::dup(2) };
        if stderr_copy >= 0 {
            cmd.stdout(unsafe { Stdio::from_raw_fd(stderr_copy) });
        }
        let status = match cmd.status() {
            Ok(s) => s,
            Err(e) => fail(
                g.json,
                ExitCode::Generic,
                "subprocess_failed",
                &format!("failed to run {name}: {e}"),
                None,
            ),
        };
        if status.success() {
            print_json(&serde_json::json!({"status": "ok", "action": action}));
            return 0;
        }
        let rc = status.code().unwrap_or(1);
        eprintln!(
            "{}",
            serde_json::json!({"error": format!("{name} exited with {rc}"), "code": "subprocess_failed"})
        );
        return if rc == 0 { 1 } else { rc };
    }

    if fold_launcher_output(name, g.json, g.verbose, ui::quiet(), ui::styled() && ui::stderr_is_tty()) {
        return match run_live(cmd) {
            Ok(code) => code,
            Err(e) => fail(g.json, ExitCode::Generic, "subprocess_failed", &format!("failed to run {name}: {e}"), None),
        };
    }

    match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => fail(
            g.json,
            ExitCode::Generic,
            "subprocess_failed",
            &format!("failed to run {name}: {e}"),
            None,
        ),
    }
}

/// Does this launcher run fold compose's per-container lines into one live
/// status line? Only `start` and `restart` (their `docker compose up` is
/// piped through `tee` to find a stuck container, so compose prints a plain
/// line per container and state: about 100 on one start, 0.6.18 roll,
/// i570), only on a terminal that can rewrite a line, and never with
/// `--verbose`, `--quiet` or `--json`: those keep every line, as before.
fn fold_launcher_output(name: &str, json: bool, verbose: bool, quiet: bool, live_tty: bool) -> bool {
    matches!(name, "noomesh-start.sh" | "noomesh-restart.sh") && !json && !verbose && !quiet && live_tty
}

/// The live sink: one `ui::Poll` line saying how far the containers are,
/// rewritten in place; every line the tally does not absorb (the launcher's
/// own steps, REFUSED add-ons, warnings, compose errors) is printed above it.
struct LiveSink {
    poll: ui::Poll,
    started: std::time::Instant,
    drawn: Option<std::time::Instant>,
}

impl crate::onboard::sh::FoldSink for LiveSink {
    fn line(&mut self, is_err: bool, line: &str) {
        self.poll.lift();
        if is_err {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
        self.drawn = None;
    }
    fn progress(&mut self, tally: &crate::onboard::sh::ComposeTally, idle: bool) {
        // A pull prints many lines a second: redraw at most ten times.
        if !idle && self.drawn.is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(100)) {
            return;
        }
        self.poll.set_msg(&tally.live_status());
        self.poll.tick(self.started.elapsed().as_secs());
        self.drawn = Some(std::time::Instant::now());
    }
}

/// Run the launcher through [`crate::onboard::sh::run_folded`] with the live
/// sink, then say where the containers ended. A failed run also shows the
/// launcher's last lines unfiltered.
fn run_live(cmd: Command) -> std::io::Result<i32> {
    let mut sink = LiveSink { poll: ui::Poll::start("starting the stack"), started: std::time::Instant::now(), drawn: None };
    let (status, tally, tail) = crate::onboard::sh::run_folded(cmd, std::time::Duration::from_millis(250), &mut sink)?;
    drop(sink);
    let code = status.code().unwrap_or(1);
    for s in [tally.pull_summary(), tally.summary()].into_iter().flatten() {
        if tally.failed() > 0 || code != 0 {
            ui::failed(&s, None);
        } else {
            ui::done(&s);
        }
    }
    for l in crate::onboard::sh::failure_tail(code == 0, &tail, "re-run with --verbose") {
        eprintln!("{l}");
    }
    Ok(code)
}

/// Recreate ONE compose service (`noomesh-restart.sh --force <service>`) so
/// it re-reads `.env` / the store. For callers that must keep their own
/// stdout clean (posture commands under `--json`): the script's stdout goes to
/// our stderr. `Err` carries the exit status.
pub(crate) fn recreate_service(service: &str) -> Result<(), String> {
    let root = repo_root();
    let script = root.join("scripts/noomesh-restart.sh");
    if !script.is_file() {
        return Err(format!("{} not found: cannot recreate {service}", script.display()));
    }
    // The script's stdout goes to our stderr (see the doc comment); if the
    // dup fails, it inherits ours.
    let stderr_copy = unsafe { libc::dup(2) };
    let stdout = if stderr_copy >= 0 { unsafe { Stdio::from_raw_fd(stderr_copy) } } else { Stdio::inherit() };
    let status = Command::new("bash")
        .arg(&script)
        .arg("--force")
        .arg(service)
        .current_dir(&root)
        .env("NOO_COLOR", "never")
        .envs(std::env::current_exe().ok().map(|exe| ("NOO_CLI_BIN", exe)))
        .stdout(stdout)
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) if s.code() == Some(75) => Err(format!("noomesh-restart.sh --force {service} left {service} out: Docker does not answer for it or a container it is linked to (named above); a reboot of this host clears it")),
        Ok(s) => Err(format!("noomesh-restart.sh --force {service} exited {}", s.code().unwrap_or(1))),
        Err(e) => Err(format!("could not run noomesh-restart.sh: {e}")),
    }
}

/// `noo stack status` — every `noo-*` container from `docker ps -a`,
/// rendered natively (human: glyph table; `--json`: `{containers, count}`).
/// `--watch [SECS]` (default 2): redraw on a TTY until Ctrl-C. Rejected
/// under `--json`/`--quiet` and off a terminal, where it makes no sense.
pub fn mesh_status(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let Ok((rest, watch)) = crate::ui::take_watch(args) else { return Err(Unhandled) };
    let Some(secs) = watch else { return mesh_status_once(g, &rest) };
    if g.json || g.quiet || !crate::ui::styled() {
        crate::output::fail(g.json, crate::output::ExitCode::Usage, "usage",
            "--watch needs an interactive terminal (not --json/--quiet or a pipe)", None);
    }
    Ok(crate::ui::watch_loop(secs, || mesh_status_once(g, &rest).unwrap_or(2)))
}

fn mesh_status_once(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }

    let serve = controller_serve_status();
    let out = Command::new("docker")
        .args(["ps", "-a", "--filter", "name=noo-", "--format", "{{json .}}"])
        .output();
    let out = match out {
        Ok(o) => o,
        Err(_) => fail(g.json, ExitCode::Generic, "subprocess_failed", "docker not found on PATH", None),
    };
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if msg.is_empty() { "docker ps failed".to_string() } else { msg };
        let rc = out.status.code().unwrap_or(1);
        if g.json {
            eprintln!("{}", serde_json::json!({"error": msg, "code": "subprocess_failed"}));
        } else {
            ui::failed(&msg, Some("sudo systemctl start docker"));
        }
        return Ok(if rc == 0 { 1 } else { rc });
    }
    let mut containers = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(c) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        containers.push(serde_json::json!({
            "name": c["Names"].as_str().unwrap_or(""),
            "service": compose_service(c["Labels"].as_str().unwrap_or("")),
            "image": c["Image"].as_str().unwrap_or(""),
            "state": c["State"].as_str().unwrap_or(""),
            "status": c["Status"].as_str().unwrap_or(""),
            "ports": c["Ports"].as_str().unwrap_or(""),
        }));
    }
    let count = containers.len();
    // A container docker keeps restarting is broken, not "up" (i58); so is
    // one that EXITED, unless it is a declared one-shot that exited 0 (i64a):
    // the exit code says so, whatever the table prints.
    let failed = failed_containers(&containers, crate::oneshots::declared());
    let exit = i32::from(!failed.is_empty());
    if g.json {
        print_json(&serde_json::json!({
            "containers": containers, "count": count, "failed": failed, "tailnet_serve": serve_word(&serve),
        }));
        return Ok(exit);
    }

    // Human view: the same container set rendered natively. (Until
    // 2026-09-03 this path ran scripts/noomesh-status.sh — compose ps plus a
    // "spawned backends" tail; the native table shows every noo-* container
    // in one list, compose-managed and node-agent-spawned alike.)
    let right = format!("{} on {}", crate::role::detect().label(), std::env::var("NOO_INSTANCE").unwrap_or_else(|_| "default".into()));
    println!("{}", ui::header("stack", Some(&right)));
    if containers.is_empty() {
        println!("{}", ui::muted("no containers"));
        println!("{}", ui::hint("noo stack start"));
        return Ok(0);
    }
    println!("{}", ui::section("containers"));
    let mut running = 0usize;
    let rows: Vec<Vec<String>> = containers
        .iter()
        .map(|c| {
            let state = c["state"].as_str().unwrap_or("");
            let glyph = match state {
                "running" => {
                    running += 1;
                    Glyph::Ok
                }
                // A declared one-shot that finished cleanly is done, not down.
                "exited" if finished_oneshot(c, crate::oneshots::declared()) => {
                    running += 1;
                    Glyph::Ok
                }
                "exited" | "dead" => Glyph::Err,
                _ => Glyph::Warn,
            };
            // docker's own "Up 3 days (healthy)" is the detail; strip the
            // leading state word it repeats.
            let detail = c["status"].as_str().unwrap_or("").to_string();
            vec![
                ui::glyph_cell(glyph),
                c["name"].as_str().unwrap_or("").trim_start_matches("noo-").to_string(),
                ui::state(state),
                detail,
                c["image"].as_str().unwrap_or("").to_string(),
                c["ports"].as_str().unwrap_or("").to_string(),
            ]
        })
        .collect();
    print!(
        "{}",
        ui::table(
            &[Col::left(""), Col::left("service"), Col::left("state"), Col::left("since"), Col::left("image"), Col::left("ports")],
            &rows,
        )
    );
    if running < count {
        println!();
        println!("{}", ui::status_line(Glyph::Warn, &format!("{} of {count} containers not running", count - running)));
        let looping: Vec<&str> = containers.iter()
            .filter(|c| c["state"].as_str() == Some("restarting"))
            .filter_map(|c| c["name"].as_str())
            .collect();
        if !looping.is_empty() {
            println!("{}", ui::status_line(Glyph::Err, &format!("crash-looping (Restarting): {}", looping.join(", "))));
        }
        let exited: Vec<&str> = failed.iter().map(String::as_str).filter(|n| !looping.contains(n)).collect();
        if !exited.is_empty() {
            println!("{}", ui::status_line(Glyph::Err, &format!("exited and not a finished one-shot: {}", exited.join(", "))));
        }
        println!("{}", ui::hint("noo stack logs <service>"));
    }
    // A controller with no serve mapping is reachable by IP and by nothing
    // else — the dashboard URL and every MCP door are dead while every
    // container is green (host8 after the 2026-09-01 promote).
    match &serve {
        Some(crate::tailnet_serve::Status::NotMapped) => {
            println!();
            println!("{}", ui::status_line(Glyph::Warn, "tailnet serve: no mapping — the dashboard and MCP doors are not fronted on the tailnet"));
            println!("{}", ui::hint("noo controller promote"));
        }
        Some(crate::tailnet_serve::Status::Mapped { fronts_gateway: false, paths }) => {
            println!();
            println!("{}", ui::status_line(Glyph::Warn, &format!("tailnet serve: maps {} but nothing reaches the gateway", paths.join(", "))));
        }
        // Fronted: say WHERE. This was the one healthy case that printed
        // nothing, so the operator's own URL lived only in onboarding's
        // scrollback.
        Some(crate::tailnet_serve::Status::Mapped { fronts_gateway: true, .. }) => {
            crate::tailnet_serve::print_front_door(8080 + crate::envfile::port_offset(), &crate::envfile::instance());
        }
        _ => {}
    }
    Ok(exit)
}

/// The compose service from docker's `Labels` (`k=v,k=v`), or "".
fn compose_service(labels: &str) -> String {
    labels
        .split(',')
        .find_map(|kv| kv.strip_prefix("com.docker.compose.service="))
        .unwrap_or("")
        .to_string()
}

/// A declared one-shot (by its compose service, else its container name)
/// that exited 0.
fn finished_oneshot(c: &serde_json::Value, oneshots: &[String]) -> bool {
    let service = c["service"].as_str().unwrap_or("");
    let name = c["name"].as_str().unwrap_or("");
    let declared = (!service.is_empty() && crate::oneshots::is_oneshot_in(service, oneshots))
        || crate::oneshots::is_oneshot_in(name, oneshots);
    declared && crate::oneshots::exit_code(c["status"].as_str().unwrap_or("")) == Some(0)
}

/// The containers that make `noo stack status` exit 1: `restarting`
/// (crash-looping, i58), `dead`, and `exited` unless a declared one-shot
/// that exited 0 (i64a). Named, in docker's order.
fn failed_containers(containers: &[serde_json::Value], oneshots: &[String]) -> Vec<String> {
    containers
        .iter()
        .filter(|c| match c["state"].as_str().unwrap_or("") {
            "restarting" | "dead" => true,
            "exited" => !finished_oneshot(c, oneshots),
            _ => false,
        })
        .map(|c| c["name"].as_str().unwrap_or("").to_string())
        .collect()
}

/// `tailscale serve status` on a CONTROLLER (a worker fronts nothing);
/// None elsewhere or when tailscale is absent.
fn controller_serve_status() -> Option<crate::tailnet_serve::Status> {
    crate::role::detect().controller.as_ref()?;
    if Command::new("tailscale").arg("--version").output().is_err() {
        return None;
    }
    Some(crate::tailnet_serve::status(8080))
}

fn serve_word(s: &Option<crate::tailnet_serve::Status>) -> serde_json::Value {
    match s {
        None => serde_json::Value::Null,
        Some(crate::tailnet_serve::Status::NotMapped) => "none".into(),
        Some(crate::tailnet_serve::Status::Mapped { fronts_gateway: true, .. }) => "gateway".into(),
        Some(crate::tailnet_serve::Status::Mapped { .. }) => "other".into(),
        Some(crate::tailnet_serve::Status::Unknown(_)) => "unknown".into(),
    }
}

/// `noo stack logs [SERVICES…] [-f/--follow] [-n/--tail LINES]`
/// One service → `docker logs` on the container directly (fast, works with
/// container names like noo-gateway; bare compose names get a `noo-` prefix
/// probe). Zero or many services → scripts/noomesh-logs.sh (compose logs,
/// Python parity). Streaming: inherited stdio so `-f` + Ctrl-C behave.
pub fn mesh_logs(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut follow = false;
    let mut tail: Option<u64> = None;
    let mut services: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "-f" | "--follow" => follow = true,
            "-n" | "--tail" => {
                tail = Some(iter.next().and_then(|v| v.parse().ok()).ok_or(Unhandled)?)
            }
            t if t.starts_with('-') => return Err(Unhandled),
            t => services.push(t.to_string()),
        }
    }

    if services.len() == 1 {
        let container = resolve_container(&services[0]);
        let mut cmd = Command::new("docker");
        cmd.args(["logs", "--tail", &tail.unwrap_or(50).to_string()]);
        if follow {
            cmd.arg("-f");
        }
        cmd.arg(&container);
        return match cmd.status() {
            Ok(s) => Ok(s.code().unwrap_or(1)),
            Err(_) => {
                fail(g.json, ExitCode::Generic, "subprocess_failed", "docker not found on PATH", None)
            }
        };
    }

    // 0 or ≥2 services: the compose script (same as the Python CLI).
    let mut script_args: Vec<String> = Vec::new();
    if follow {
        script_args.push("-f".into());
    }
    if let Some(n) = tail {
        script_args.push(format!("--tail={n}"));
    }
    script_args.extend(services);
    Ok(run_script(g, "noomesh-logs.sh", &script_args, None))
}

/// Resolve a name to a live container of THIS instance: the first of
/// [`container_candidates`] that exists, else the name as given (docker
/// reports the error). `noo --instance galaxy stack logs gateway` used to
/// read the DEFAULT stack's `noo-gateway`: the lookup never applied the
/// instance prefix, while every other docker boundary in the CLI does
/// (envfile::container / envfile::instanced).
pub(crate) fn resolve_container(name: &str) -> String {
    let exists = |n: &str| {
        Command::new("docker")
            .args(["container", "inspect", "--format", "{{.Name}}", n])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    container_candidates(name, &crate::envfile::container_prefix())
        .into_iter()
        .find(|c| exists(c))
        .unwrap_or_else(|| name.to_string())
}

/// The names [`resolve_container`] tries, in order, for `name` under the
/// container `prefix` (`noo` on the default instance, `noo-<name>` on a
/// named one). Pure.
/// - default instance: `name`, then `noo-<name>` (unchanged behaviour);
/// - named instance: a `noo-X` name maps to `<prefix>-X` FIRST (never the
///   default stack's `noo-X`); a bare `X` tries `X`, then `<prefix>-X`; a
///   name already under the prefix is tried as given.
pub(crate) fn container_candidates(name: &str, prefix: &str) -> Vec<String> {
    let own = format!("{prefix}-");
    let mut out: Vec<String> = Vec::new();
    if name.starts_with(&own) {
        out.push(name.to_string());
        return out;
    }
    if prefix != "noo" {
        if let Some(rest) = name.strip_prefix("noo-") {
            // On a named instance a `noo-X` name means this instance's X.
            out.push(format!("{own}{rest}"));
            return out;
        }
    }
    out.push(name.to_string());
    if !name.starts_with("noo-") {
        out.push(format!("{own}{name}"));
    }
    out
}

/// `noo stack restart [--profile P] [--force] [SERVICES…]` → scripts/noomesh-restart.sh
///
/// `--force` = RECREATE (compose up -d --force-recreate) instead of a plain
/// restart. The difference is load-bearing: a plain restart keeps the OLD
/// container environment, so changed secrets (env.sops) never reach the
/// process — the script always supported --force, the CLI never forwarded
/// it, leaving no first-class way to reload a secret into one service
/// (first-contact finding #42).
pub fn mesh_restart(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    restart_reporting(g, args, true)
}

/// [`mesh_restart`], with the i509 `started` post optional. `noo addons
/// after-boot` restarts an add-on and posts its OWN record for the boot; with
/// the restart posting too, one start made two gateway records (0.6.24-rc.7
/// rehearsal). It passes `false`; `noo stack restart` itself always reports.
pub(crate) fn restart_reporting(g: &Globals, args: &[String], report_started: bool) -> Result<i32, Unhandled> {
    let mut profile: Option<String> = None;
    let mut force = false;
    let mut services: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "--profile" => profile = Some(iter.next().ok_or(Unhandled)?.clone()),
            "--force" => force = true,
            t if t.starts_with('-') => return Err(Unhandled),
            t => services.push(t.to_string()),
        }
    }
    let mut script_args: Vec<String> = Vec::new();
    if let Some(p) = profile {
        script_args.extend(["--profile".into(), p]);
    }
    if force {
        script_args.push("--force".into());
    }
    script_args.extend(services.iter().cloned());
    let rc = run_script(g, "noomesh-restart.sh", &script_args, Some("restart"));
    if rc == 0 {
        front_addon_uis(g);
        // i509: a restarted add-on that runs clears its boot-start alert.
        if report_started {
            super::addon_after_boot::report_restarted(g, &services);
        }
    }
    Ok(rc)
}

/// Front each add-on UI origin the gateway allocated with `tailscale serve
/// --https=<port>`, and drop our entries for ports it no longer allocates.
/// Called after a successful `noo stack start`, `noo stack restart` and
/// `noo upgrade --stack`
/// (tailnet_serve.rs "Add-on UI origins"). Asks the gateway which ports
/// (`GET /api/addons/ui`); when it cannot be asked, or on a worker, nothing
/// is written or removed. Never fails the start: what could not be written is
/// printed as the exact line to run.
pub(crate) fn front_addon_uis(g: &Globals) {
    if crate::role::detect().controller.is_none() {
        return;
    }
    // Called seconds after a start/restart/roll: the gateway may not be
    // listening yet. Wait, bounded, for it to answer; a timeout falls through
    // to the same "not checked" note below.
    let _ = crate::http::wait_for_gateway_answer(g);
    let listing = match crate::http::get_json_try(g, "/api/addons/ui", true, 15) {
        Ok(v) => v,
        Err(e) => {
            if !g.json {
                println!("{}", ui::note(&format!("add-on UI ports not checked: the gateway did not list them ({e})")));
            }
            return;
        }
    };
    let ports: Vec<u32> = listing["uis"]
        .as_array()
        .map(|a| a.iter().filter_map(|u| u["port"].as_u64()).map(|p| p as u32).collect())
        .unwrap_or_default();
    crate::envfile::ensure_repo_env();
    let range = crate::tailnet_serve::addon_ui_range(std::env::var("NOO_ADDON_UI_PORTS").ok().as_deref());
    let Some(report) = crate::tailnet_serve::ensure_addon_ui_fronted(&ports, range, true) else {
        return; // no tailscale, or it cannot say: not our call
    };
    if g.json {
        return;
    }
    for p in &report.written {
        ui::done(&format!("tailscale serve now fronts the add-on UI origin on :{p}"));
    }
    for p in &report.removed {
        ui::done(&format!("tailscale serve no longer fronts :{p} (no add-on UI is allocated there)"));
    }
    for (p, what) in &report.occupied {
        ui::warned(&format!("add-on UI port :{p} is already served by tailscale ({what}); noo leaves it alone — that add-on's UI is not reachable until the port is free"));
    }
    if !report.failed.is_empty() {
        ui::warned("could not change tailscale serve for the add-on UI ports; run:");
        for (cmd, detail) in &report.failed {
            println!("    {}    # {detail}", crate::tailnet_serve::manual_line(cmd));
        }
    }
}

/// `noo stack start [--profile P] [--pull] [--build] [--recreate]` → scripts/noomesh-start.sh
///
/// A plain start recreates only the containers whose compose config or
/// secret/config file contents changed (scripts/lib-start-inputs.sh);
/// `--recreate` recreates every one.
pub fn mesh_start(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let script_args = for_launcher(start_script_args(args)?, &repo_root().join("scripts/noomesh-start.sh"));
    let rc = run_script(g, "noomesh-start.sh", &script_args, Some("start"));
    // The launcher's banner shows the bound IP; the address an operator
    // actually shares is the tailnet name, which the shell can't read
    // without jq. Say it here, where tailscale's JSON is easy.
    if rc == 0 && !g.json {
        crate::tailnet_serve::print_front_door(8080 + crate::envfile::port_offset(), &crate::envfile::instance());
    }
    if rc == 0 {
        front_addon_uis(g);
    }
    Ok(rc)
}

/// An older launcher on disk (a checkout, a slice kept at the stack's release
/// until `noo upgrade --stack`) forces every full start already, and would
/// read `--recreate` as a service name: it gets everything else.
fn for_launcher(mut script_args: Vec<String>, launcher: &std::path::Path) -> Vec<String> {
    if !crate::onboard::sh::launcher_takes_recreate(launcher) {
        script_args.retain(|a| a != "--recreate");
    }
    script_args
}

/// `noo stack start`'s words → the launcher's arguments.
fn start_script_args(args: &[String]) -> Result<Vec<String>, Unhandled> {
    let mut profile: Option<String> = None;
    let (mut pull, mut build, mut dist, mut dev, mut recreate) = (false, false, false, false, false);
    let mut tag: Option<String> = None;
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "--profile" => profile = Some(iter.next().ok_or(Unhandled)?.clone()),
            "--pull" => pull = true,
            "--build" => build = true,
            // Launcher-script modes: the flags were Python-CLI-only, which
            // made a worker-less controller (no Python CLI) unable to spell
            // `noo stack start --dist --tag vX` at all (host8, 2026-08-31).
            "--dist" => dist = true,
            "--dev" => dev = true,
            "--recreate" => recreate = true,
            "--tag" => tag = Some(iter.next().ok_or(Unhandled)?.clone()),
            t if t.starts_with("--tag=") => tag = Some(t["--tag=".len()..].to_string()),
            _ => return Err(Unhandled),
        }
    }
    let mut script_args: Vec<String> = Vec::new();
    if let Some(p) = profile {
        script_args.extend(["--profile".into(), p]);
    }
    if pull {
        script_args.push("--pull".into());
    }
    if build {
        script_args.push("--build".into());
    }
    if dist {
        script_args.push("--dist".into());
    }
    if dev {
        script_args.push("--dev".into());
    }
    if let Some(t) = tag {
        script_args.extend(["--tag".into(), t]);
    }
    if recreate {
        script_args.push("--recreate".into());
    }
    Ok(script_args)
}

#[cfg(test)]
mod resolve_container_tests {
    use super::container_candidates;

    fn c(name: &str, prefix: &str) -> Vec<String> {
        container_candidates(name, prefix)
    }

    #[test]
    fn the_default_instance_resolves_as_before() {
        assert_eq!(c("gateway", "noo"), ["gateway", "noo-gateway"]);
        assert_eq!(c("noo-gateway", "noo"), ["noo-gateway"]);
    }

    #[test]
    fn a_named_instance_never_reads_the_default_stacks_container() {
        // `noo --instance galaxy stack logs gateway` read the default
        // stack's noo-gateway: the lookup ignored the instance.
        assert_eq!(c("gateway", "noo-galaxy"), ["gateway", "noo-galaxy-gateway"]);
        assert_eq!(c("noo-gateway", "noo-galaxy"), ["noo-galaxy-gateway"]);
        assert!(!c("noo-gateway", "noo-galaxy").contains(&"noo-gateway".to_string()));
    }

    #[test]
    fn a_name_already_under_the_instance_prefix_is_taken_as_given() {
        assert_eq!(c("noo-galaxy-gateway", "noo-galaxy"), ["noo-galaxy-gateway"]);
    }
}

#[cfg(test)]
mod start_args_tests {
    use super::{for_launcher, start_script_args};

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// A plain start recreates only what changed (scripts/lib-start-inputs.sh);
    /// `--recreate` reaches the launcher, which then recreates every container.
    #[test]
    fn recreate_reaches_the_launcher_and_a_plain_start_does_not_pass_it() {
        assert_eq!(start_script_args(&[]).unwrap(), Vec::<String>::new());
        assert_eq!(start_script_args(&a(&["--recreate"])).unwrap(), a(&["--recreate"]));
        assert_eq!(start_script_args(&a(&["--dist", "--recreate", "--tag", "v1"])).unwrap(), a(&["--dist", "--tag", "v1", "--recreate"]));
        assert!(start_script_args(&a(&["--force-recreate"])).is_err());
    }

    #[test]
    fn an_older_launcher_never_gets_the_word() {
        let dir = crate::private_tmp::Dir::new("noo-start-args").unwrap();
        let new = dir.path().join("new.sh");
        let old = dir.path().join("old.sh");
        std::fs::write(&new, "case $1 in\n        --recreate)  START_RECREATE=true; shift ;;\nesac\n").unwrap();
        std::fs::write(&old, "case $1 in\n        --dist)      DIST=true; shift ;;\nesac\n").unwrap();
        let args = a(&["--dist", "--recreate"]);
        assert_eq!(for_launcher(args.clone(), &new), a(&["--dist", "--recreate"]));
        assert_eq!(for_launcher(args, &old), a(&["--dist"]));
    }
}

/// `noo stack stop [--volumes]` → scripts/noomesh-stop.sh
///
/// NOTE: Python's `stop -v` means --volumes, but the Rust front door consumes
/// a bare `-v` as the global --verbose flag before handlers run. To avoid
/// silently dropping a volume-removal request we refuse a literal `-v` on the
/// command line with a usage error (use `--volumes`); the old Python
/// semantics were the reference.
pub fn mesh_stop(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    refuse_short_v(g, "stop");
    let (mut volumes, mut yes) = (false, false);
    for tok in args {
        match tok.as_str() {
            "--volumes" => volumes = true,
            "-y" | "--yes" => yes = true,
            _ => return Err(Unhandled),
        }
    }
    let project = crate::envfile::compose_project();
    Ok(stop_on(&mut LiveStop { g, yes, project: &project }, volumes, &project))
}

/// What `stack stop` does to the machine; [`stop_on`] holds every decision,
/// so a test drives it with a fake. The docker answer, the relaunch and the
/// refusal are offboard's gate.
trait StopHost: super::offboard::GateHost {
    /// This project's volumes (`stack_volumes`).
    fn volumes(&mut self) -> Result<Vec<String>, String>;
    /// A line to stderr.
    fn tell(&mut self, line: &str);
    /// The typed confirmation (or -y); a no ends the process.
    fn confirm_volumes(&mut self);
    /// noomesh-stop.sh; `volumes` adds `-v` (compose `down -v`). Its exit code.
    fn run_stop(&mut self, volumes: bool) -> i32;
}

/// `stack stop [--volumes]`: the exit code.
fn stop_on(h: &mut impl StopHost, volumes: bool, project: &str) -> i32 {
    if volumes {
        if let Err(code) = stop_volumes_listing(h, project) {
            return code;
        }
        h.confirm_volumes();
    }
    h.run_stop(volumes)
}

/// `--volumes`: name what `down -v` will delete BEFORE the prompt (or -y):
/// a removal of volumes that hold data is only ever one the user saw by name
/// (i677 #20). A docker that does not answer is refused, never read as "no
/// volumes": `Err(exit code)`, before the prompt and before `down -v`.
fn stop_volumes_listing(h: &mut impl StopHost, project: &str) -> Result<(), i32> {
    // No docker binary at all is a positive answer (nothing of this stack
    // can exist here), the same reading offboard gives it.
    let listed = match h.access() {
        Ok(super::offboard::DockerAccess::NotInstalled) => Ok(Vec::new()),
        Ok(super::offboard::DockerAccess::Reachable) => h.volumes(),
        Err(why) => Err(why),
    };
    match listed {
        Ok(v) if v.is_empty() => h.tell(&format!("no volumes of compose project {project} on this host")),
        Ok(v) => h.tell(&format!("this deletes {} volume(s) of compose project {project}: {}", v.len(), v.join(", "))),
        Err(why) => {
            if let Some(code) = h.relaunch(&why) {
                return Err(code);
            }
            h.refuse(&super::offboard::docker_unreachable_refusal(&why, "noo stack stop --volumes"));
            return Err(1);
        }
    }
    Ok(())
}

struct LiveStop<'a> {
    g: &'a Globals,
    yes: bool,
    project: &'a str,
}

impl super::offboard::GateHost for LiveStop<'_> {
    fn access(&mut self) -> Result<super::offboard::DockerAccess, String> {
        super::offboard::GateHost::access(&mut super::offboard::LiveGate)
    }
    fn relaunch(&mut self, why: &str) -> Option<i32> {
        super::offboard::GateHost::relaunch(&mut super::offboard::LiveGate, why)
    }
    fn refuse(&mut self, lines: &[String]) {
        super::offboard::GateHost::refuse(&mut super::offboard::LiveGate, lines)
    }
}

impl StopHost for LiveStop<'_> {
    fn volumes(&mut self) -> Result<Vec<String>, String> {
        super::offboard::stack_volumes(self.project)
    }
    fn tell(&mut self, line: &str) {
        eprintln!("{line}");
    }
    fn confirm_volumes(&mut self) {
        confirm_stop_volumes(self.g, self.yes);
    }
    fn run_stop(&mut self, volumes: bool) -> i32 {
        let script_args: Vec<String> = if volumes { vec!["-v".into()] } else { Vec::new() };
        run_script(self.g, "noomesh-stop.sh", &script_args, Some("stop"))
    }
}

/// The front door eats a bare `-v` as the global `--verbose`, so a handler
/// cannot tell `stack stop -v` (Python's `--volumes`) from verbose. Treating
/// it as verbose would silently drop the volume removal, so a `-v`
/// AFTER the verb is refused here: use `--volumes`.
fn short_v_after(argv: &[String], verb: &str) -> bool {
    argv.iter().position(|a| a == verb).is_some_and(|i| argv[i + 1..].iter().any(|a| a == "-v"))
}

fn refuse_short_v(g: &Globals, verb: &str) {
    let argv: Vec<String> = std::env::args().collect();
    if short_v_after(&argv, verb) {
        fail(
            g.json,
            ExitCode::Usage,
            "usage",
            &format!("`-v` after `stack {verb}` is ambiguous (verbose or volumes): use --volumes"),
            None,
        );
    }
}

/// The phrase typed to confirm deleting the database.
const STOP_VOLUMES_PHRASE: &str = "delete database";

/// What `stack stop --volumes` does before it touches anything.
#[derive(Debug, PartialEq, Eq)]
enum VolumesGate {
    /// `-y`: go ahead.
    Proceed,
    /// No terminal to ask on (pipe, agent, `--json`): refuse.
    Refuse,
    /// Ask for the typed phrase.
    Prompt,
}

fn stop_volumes_gate(yes: bool, json: bool, tty: bool) -> VolumesGate {
    if yes {
        VolumesGate::Proceed
    } else if json || !tty {
        VolumesGate::Refuse
    } else {
        VolumesGate::Prompt
    }
}

/// "3h 12m", "2d 4h": how old a backup is, for the prompt.
fn format_age(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86399 => format!("{}h {}m", secs / 3600, (secs % 3600) / 60),
        _ => format!("{}d {}h", secs / 86400, (secs % 86400) / 3600),
    }
}

/// The warning shown before the typed confirmation. States plainly that the
/// database and every stack volume are deleted, and names the backup to take
/// first. `last_backup_age` is `None` when it cannot be read cheaply.
fn stop_volumes_warning(backup_cmd: &str, last_backup_age: Option<u64>) -> String {
    let last = match last_backup_age {
        Some(s) => format!("last backup: {} ago\n", format_age(s)),
        None => String::new(),
    };
    format!(
        "`stack stop --volumes` DELETES THE DATABASE and every other volume of this stack. \
         This cannot be undone.\n\
         Take a fresh backup first:\n  {backup_cmd}\n{last}\
         To proceed, type \"{STOP_VOLUMES_PHRASE}\" (or pass -y to skip this prompt)."
    )
}

fn confirm_stop_volumes(g: &Globals, yes: bool) {
    use std::io::BufRead as _;
    let tty = unsafe { libc::isatty(0) } == 1;
    let backup_cmd = format!("bash {}", repo_root().join("scripts").join("backup-controller.sh").display());
    match stop_volumes_gate(yes, g.json, tty) {
        VolumesGate::Proceed => {}
        VolumesGate::Refuse => fail(
            g.json,
            ExitCode::Generic,
            "confirmation_required",
            "refusing to delete the database and every stack volume without a terminal to confirm on",
            Some("take a backup first, then re-run with -y: noo stack stop --volumes -y"),
        ),
        VolumesGate::Prompt => {
            let age = super::secrets::backup_artifacts("pg_*.sql.gz.enc")
                .first()
                .and_then(|p| std::fs::metadata(p).ok())
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs());
            eprintln!("{}", stop_volumes_warning(&backup_cmd, age));
            eprint!("> ");
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            if line.trim() != STOP_VOLUMES_PHRASE {
                eprintln!("Aborted. Nothing was stopped.");
                std::process::exit(ExitCode::Generic as i32);
            }
        }
    }
}

/// `noo stack clean [--volumes] [--images] [--all] [--deep] [--cache]
/// [--hf-cache] [-y/--yes]` → scripts/noomesh-clean.sh
///
/// Destructive: with --volumes/--all/--deep it confirms exactly like the
/// Python CLI ("Clean all Docker resources on this host?") unless --yes.
/// Agent-first confirm contract (see `commands::confirm_destructive`):
/// --json never prompts (requires --yes), a non-TTY stdin errors instead
/// of blocking. Script-arg mapping is Python parity: --deep wins, else
/// --all, else the individual -v/--images/--cache/--hf-cache flags.
///
/// NOTE: Python's `-v` short flag means --volumes here but the front door
/// consumes a bare `-v` as the global --verbose before handlers run — a
/// literal `-v` on the command line is refused with a usage error (same
/// pattern as `stack stop`). The `--volumes` long form is native.
pub fn mesh_clean(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    refuse_short_v(g, "clean");
    let (mut volumes, mut images, mut all, mut deep) = (false, false, false, false);
    let (mut cache, mut hf_cache, mut yes) = (false, false, false);
    for tok in args {
        match tok.as_str() {
            "--volumes" => volumes = true,
            "--images" => images = true,
            "--all" => all = true,
            "--deep" => deep = true,
            "--cache" => cache = true,
            "--hf-cache" => hf_cache = true,
            "-y" | "--yes" => yes = true,
            _ => return Err(Unhandled),
        }
    }

    // i677a 3d: a deep clean with no data root is refused HERE, before docker
    // is asked, the confirm, and the self-heal daemons are stopped. The script
    // refuses too, but by then this wrapper had already stopped them, so its
    // "nothing was changed" was false.
    if deep {
        let env_val = std::env::var("NOO_DATA_ROOT").ok();
        let dotenv = std::fs::read_to_string(crate::envfile::repo_root().join(".env")).ok();
        if deep_clean_data_root(env_val.as_deref(), dotenv.as_deref()).is_none() {
            println!("{}", ui::note("set NOO_DATA_ROOT to this install's data root, then re-run --deep"));
            ui::close_failed(DEEP_NO_DATA_ROOT, None);
            return Ok(1);
        }
    }

    // i677 #20: docker must ANSWER before anything is asked, stopped or removed
    // (the relaunch, i677 #10, runs BEFORE the confirm, so it is asked once,
    // in the relaunched child). A
    // shell outside the docker group made every docker call fail, and a
    // failure read as "nothing there" deletes the wrong things. Not installed
    // at all is a positive answer (the script then cleans what is on disk).
    if let Err(why) = super::offboard::docker_access() {
        if let Some(code) = crate::docker_group::relaunch_if_needed(&why) {
            return Ok(code);
        }
        let lines = super::offboard::docker_unreachable_refusal(&why, "noo stack clean");
        for l in &lines[1..] {
            println!("{}", ui::note(l));
        }
        ui::close_failed(&lines[0], Some("docker ps"));
        return Ok(1);
    }
    // Every variant that deletes something confirms (unless -y).
    if all || deep || volumes || images || cache || hf_cache {
        super::confirm_destructive(g, yes, "Clean all Docker resources on", "this host");
    }
    if all || deep || volumes {
        // The self-heal watcher would resurrect the stack onto the box we
        // are about to declare clean (host8, 2026-08-31). Full teardown
        // variants remove the unit like offboard does; volumes-only stops
        // the processes but leaves the unit for the next `stack start`.
        super::offboard::stop_self_heal_daemons(all || deep);
        if !g.json {
            ui::done(&format!("self-heal daemons stopped{}", if all || deep { " + watcher unit removed" } else { "" }));
        }
        if all || deep {
            // We remove what we install (#1108). `sudo -n`: a clean never prompts.
            match crate::netns_unit::remove(false) {
                Ok(true) if !g.json => ui::done(&format!("{} removed", crate::netns_unit::UNIT_NAME)),
                Err(e) if !g.json => ui::warned(&format!("{e} — by hand: {}", crate::netns_unit::manual_removal())),
                _ => {}
            }
        }
    }

    let script_args = clean_script_args(volumes, images, all, deep, cache, hf_cache, yes);
    Ok(run_script(g, "noomesh-clean.sh", &script_args, Some("clean")))
}

/// The refusal both this wrapper and `noomesh-clean.sh` print.
pub(crate) const DEEP_NO_DATA_ROOT: &str =
    "NOO_DATA_ROOT is not set (environment or .env) — refusing --deep, nothing was changed";

/// The data root `noomesh-clean.sh --deep` would wipe under, from the same
/// sources in the same order: the environment (empty = unset, as bash's
/// `${NOO_DATA_ROOT:-}`), then the repo's `.env`, last assignment. None =
/// not set, and `--deep` is refused.
pub(crate) fn deep_clean_data_root(env_val: Option<&str>, dotenv: Option<&str>) -> Option<String> {
    env_val.filter(|v| !v.is_empty()).map(str::to_string)
        .or_else(|| dotenv.and_then(|t| crate::envfile::dotenv_last(t, "NOO_DATA_ROOT")).filter(|v| !v.is_empty()))
}

/// Script arguments for `noomesh-clean.sh`. `--deep` wins, else `--all`,
/// else the individual flags; `--yes` is forwarded so the script's own
/// sub-prompts (pg/redis volumes, PKI, secrets) do not ask again.
fn clean_script_args(volumes: bool, images: bool, all: bool, deep: bool, cache: bool, hf_cache: bool, yes: bool) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    if deep {
        a.push("--deep".into());
    } else if all {
        a.push("--all".into());
    } else {
        if volumes {
            a.push("-v".into());
        }
        if images {
            a.push("--images".into());
        }
        if cache {
            a.push("--cache".into());
        }
        if hf_cache {
            a.push("--hf-cache".into());
        }
    }
    if yes {
        a.push("--yes".into());
    }
    a
}

/// `noo stack rebuild [SERVICES…] [-q/--quick] [--no-cache] [--profile P]
/// [--gateway-engine E] [--node-engine E] [-b/--background]`
/// Foreground → scripts/noomesh-rebuild.sh (`--profile` becomes a script
/// arg; the engine flags become GATEWAY_ENGINE/NODE_ENGINE env vars, same
/// as the Python CLI). Background → spool a `stack-rebuild` command for
/// noo-hostd (detached; follow with `noo stack rebuild-status`);
/// profile/engine flags are rejected there because the detached hostd
/// job doesn't inherit this process's environment (Python parity).
pub fn mesh_rebuild(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (mut quick, mut no_cache, mut background) = (false, false, false);
    let mut profile: Option<String> = None;
    let mut gateway_engine: Option<String> = None;
    let mut node_engine: Option<String> = None;
    let mut services: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "-q" | "--quick" => quick = true,
            "--no-cache" => no_cache = true,
            "-b" | "--background" => background = true,
            "--profile" => profile = Some(iter.next().ok_or(Unhandled)?.clone()),
            "--gateway-engine" => gateway_engine = Some(iter.next().ok_or(Unhandled)?.clone()),
            "--node-engine" => node_engine = Some(iter.next().ok_or(Unhandled)?.clone()),
            t if t.starts_with('-') => return Err(Unhandled),
            t => services.push(t.to_string()),
        }
    }

    if background && (profile.is_some() || gateway_engine.is_some() || node_engine.is_some()) {
        // Same refusal (and reason) as the Python CLI: the detached job
        // runs with noo-hostd's environment, so these overrides would
        // silently not apply.
        fail(
            g.json,
            ExitCode::Generic,
            "error",
            "--gateway-engine/--node-engine/--profile need a foreground run \
             (they work via environment variables the detached noo-hostd \
             job doesn't inherit).",
            None,
        );
    }

    // Engine selection travels as env vars the script reads
    // (GATEWAY_ENGINE defaults rust, NODE_ENGINE defaults go) — children
    // inherit our environment, mirroring Python's os.environ mutation.
    if let Some(e) = &gateway_engine {
        std::env::set_var("GATEWAY_ENGINE", e);
    }
    if let Some(e) = &node_engine {
        std::env::set_var("NODE_ENGINE", e);
    }

    let mut script_args: Vec<String> = Vec::new();
    if quick {
        script_args.push("--quick".into());
    }
    if no_cache {
        script_args.push("--no-cache".into());
    }
    if let Some(p) = &profile {
        script_args.extend(["--profile".into(), p.clone()]);
    }
    script_args.extend(services);

    if background {
        return Ok(queue_background_rebuild(g, &script_args));
    }
    Ok(run_script(g, "noomesh-rebuild.sh", &script_args, Some("rebuild")))
}

pub(crate) fn spool_dir() -> PathBuf {
    repo_root().join(".noo-host-spool")
}

/// Does the spool executor run here: noo-hostd in controller mode (a user
/// unit)? Asked before a command is written, because one nobody picks up is
/// worse than an error.
pub(crate) fn hostd_up() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "noo-hostd"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Write one spool command for noo-hostd (same schema as
/// `noomesh/gateway/host_spool.py::write_command`), for the whole stack.
/// Returns its name: the command is `<name>.cmd.json`, the answer comes in
/// `<name>.result.json`.
pub(crate) fn write_spool_command(op: &str, args: &[String], requested_by: &str) -> std::io::Result<String> {
    let payload = serde_json::json!({
        "op": op,
        "service": "stack",
        "health_check": false,
        "rollback": null,
        "args": args,
        "requested_by": requested_by,
        "ts": utc_now_iso(),
    });
    // <unix_nanos>-<8 hex>: unique + lexically ordered, same as Python.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = format!("{nanos}-{}", random_hex8());
    let dir = spool_dir();
    crate::host_spool::create_dir(&dir)?;
    // Temp file in the SAME dir, then atomic rename — the watcher must
    // never observe a half-written command.
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut f = crate::host_spool::new_request_file(&tmp)?;
    f.write_all(payload.to_string().as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(format!("{name}.cmd.json"))).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(name)
}

/// Queue a `stack-rebuild` for noo-hostd.
fn queue_background_rebuild(g: &Globals, args: &[String]) -> i32 {
    if !hostd_up() {
        fail(
            g.json,
            ExitCode::Generic,
            "error",
            "noo-hostd is not running — nothing would pick the rebuild up. Install or restart it with: noo onboard --only services",
            Some("or rebuild in the foreground: noo stack rebuild"),
        );
    }

    let final_name = match write_spool_command("stack-rebuild", args, "cli:mesh_rebuild") {
        Ok(name) => format!("{name}.cmd.json"),
        Err(e) => fail(
            g.json,
            ExitCode::Generic,
            "error",
            &format!("Could not write the spool command: {e}"),
            None,
        ),
    };

    if g.json {
        print_json(&serde_json::json!({
            "status": "ok",
            "action": "rebuild-queued",
            "command": final_name,
        }));
        return 0;
    }
    ui::done(&format!("rebuild queued through noo-hostd ({final_name})"));
    println!("{}", ui::note("the dashboard shows the same job under Self-Regulation → Host Operations"));
    ui::guide(&[
        ("noo stack rebuild-status --follow", "streams the build log until it finishes"),
        ("noo stack status", "afterwards: confirms every service came back on the new image"),
    ]);
    0
}

/// The newest background stack rebuild by its result in `dir`: the command's
/// name and the result. Only results [`crate::spool_read`] takes count.
fn latest_rebuild(dir: &std::path::Path) -> Option<(String, serde_json::Value)> {
    let mut result_files: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.ends_with(".result.json"))
                .collect()
        })
        .unwrap_or_default();
    result_files.sort_by(|a, b| b.cmp(a)); // newest first (time_ns-prefixed names)
    result_files.iter().find_map(|fname| {
        let name = fname.strip_suffix(".result.json")?;
        let data = crate::spool_read::result(dir, name).ok()?;
        (data["op"].as_str() == Some("stack-rebuild")).then(|| (name.to_string(), data))
    })
}

/// The last 15 lines of the log of the rebuild `name`, `None` when there is no
/// log. `Err` is a sentence that says which file is not read, and why.
fn rebuild_log(dir: &std::path::Path, name: &str) -> Result<Option<Vec<String>>, String> {
    use crate::spool_read::Unread;
    match crate::spool_read::log_tail(dir, &format!("{name}.rebuild.log")) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            Ok(Some(lines[lines.len().saturating_sub(15)..].iter().map(|s| s.to_string()).collect()))
        }
        Err(Unread::Absent) => Ok(None),
        Err(Unread::Refused(why)) => Err(format!("the build log is not read: {why}")),
    }
}

/// Add the log to the JSON answer: its lines, or why there are none.
fn with_log(mut payload: serde_json::Value, log: &Result<Option<Vec<String>>, String>) -> serde_json::Value {
    match log {
        Ok(Some(lines)) => payload["log_tail"] = serde_json::json!(lines),
        Ok(None) => {}
        Err(why) => payload["log_not_read"] = serde_json::json!(why),
    }
    payload
}

/// What noo-hostd last logged of its start in the spool `dir`, for a caller
/// that restarted it; `None` when its log has no such line. A log that is not
/// read gives the sentence that says so.
pub(crate) fn hostd_start_line(dir: &std::path::Path) -> Option<String> {
    use crate::spool_read::Unread;
    match crate::spool_read::log_tail(dir, "hostd.log") {
        Ok(text) => text.lines().rev().find(|l| l.contains("started;")).map(|l| format!("hostd: {}", l.trim())),
        Err(Unread::Absent) => None,
        Err(Unread::Refused(why)) => Some(format!("noo-hostd's log is not read: {why}")),
    }
}

#[cfg(test)]
mod latest_rebuild_tests {
    use super::{hostd_start_line, latest_rebuild, rebuild_log, with_log};

    #[test]
    fn the_rebuild_log_is_its_last_lines_and_a_refused_one_is_said() {
        let d = crate::private_tmp::Dir::new("noo-rebuild-log").unwrap();
        let answer = || with_log(serde_json::json!({"op": "stack-rebuild"}), &rebuild_log(d.path(), "1-a"));
        assert_eq!(answer(), serde_json::json!({"op": "stack-rebuild"}), "no log yet");
        let text: String = (1..=20).map(|n| format!("line {n}\n")).collect();
        let p = d.path().join("1-a.rebuild.log");
        crate::spool_read::put(&p, &text);
        let shown = answer();
        let lines = shown["log_tail"].as_array().unwrap();
        assert_eq!((lines.len(), lines[0].as_str(), lines[14].as_str()), (15, Some("line 6"), Some("line 20")));
        let target = d.path().join("target");
        std::fs::rename(&p, &target).unwrap();
        std::os::unix::fs::symlink(&target, &p).unwrap();
        let shown = answer();
        let why = shown["log_not_read"].as_str().unwrap();
        assert!(why.starts_with("the build log is not read: ") && why.ends_with("1-a.rebuild.log is a link, which is not followed"), "{why}");
        assert!(shown.get("log_tail").is_none(), "{shown}");
    }

    #[test]
    fn the_helpers_last_start_is_shown_and_a_refused_log_is_said() {
        let d = crate::private_tmp::Dir::new("noo-hostd-log").unwrap();
        assert_eq!(hostd_start_line(d.path()), None, "no log");
        let p = d.path().join("hostd.log");
        crate::spool_read::put(&p, "noo-hostd 1 started; a\nOK\n  noo-hostd 2 started; b\nOK\n");
        assert_eq!(hostd_start_line(d.path()).as_deref(), Some("hostd: noo-hostd 2 started; b"));
        let target = d.path().join("target");
        std::fs::rename(&p, &target).unwrap();
        std::os::unix::fs::symlink(&target, &p).unwrap();
        let said = hostd_start_line(d.path()).unwrap();
        assert!(said.starts_with("noo-hostd's log is not read: ") && said.ends_with("hostd.log is a link, which is not followed"), "{said}");
    }

    #[test]
    fn the_newest_rebuild_is_found_and_a_link_is_none() {
        let d = crate::private_tmp::Dir::new("noo-rebuild-status").unwrap();
        assert_eq!(latest_rebuild(&d.path().join("none")), None);
        let put = |name: &str, body: &str| crate::spool_read::put(&d.path().join(name), body);
        put("1-a.result.json", r#"{"op": "stack-rebuild", "status": "done"}"#);
        put("2-b.result.json", r#"{"op": "stack-rebuild", "status": "running"}"#);
        put("3-c.result.json", r#"{"op": "restart"}"#);
        put("4-d.result.json", "not json");
        put("6-f.result.json", r#"{"request": "1-a", "op": "stack-rebuild", "status": "done"}"#);
        std::os::unix::fs::symlink(d.path().join("1-a.result.json"), d.path().join("5-e.result.json")).unwrap();
        let (name, data) = latest_rebuild(d.path()).unwrap();
        assert_eq!((name.as_str(), data["status"].as_str()), ("2-b", Some("running")));
    }
}

/// `noo stack rebuild-status [-f/--follow]` — most recent background
/// stack-rebuild result from the spool dir (`*.result.json` + rebuild log).
pub fn mesh_rebuild_status(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut follow = false;
    for tok in args {
        match tok.as_str() {
            "-f" | "--follow" => follow = true,
            _ => return Err(Unhandled),
        }
    }

    let dir = spool_dir();
    let Some((name, data)) = latest_rebuild(&dir) else {
        if g.json {
            print_json(&serde_json::json!({"rebuild": null}));
        } else {
            println!("{}", ui::muted("no background rebuild"));
            println!("{}", ui::hint("noo stack rebuild -b"));
        }
        return Ok(0);
    };

    let mut status = data["status"].as_str().unwrap_or("done").to_string();
    if status == "done" && data["ok"].as_bool() != Some(true) {
        status = "failed".into();
    }
    let log = rebuild_log(&dir, &name);

    if g.json {
        let mut payload = data.clone();
        payload["name"] = name.into();
        payload["status"] = status.into();
        print_json(&with_log(payload, &log));
        return Ok(0);
    }

    let glyph = match status.as_str() {
        "running" => Glyph::Step,
        "done" => Glyph::Ok,
        "failed" => Glyph::Err,
        _ => Glyph::Warn,
    };
    println!(
        "{}",
        ui::status_line(
            glyph,
            &format!(
                "stack rebuild {}  {}",
                ui::state(&status),
                ui::muted(&format!("at {} · rc {}", data["ts"].as_str().unwrap_or("?"), data["rc"]))
            )
        )
    );
    if let Some(stderr) = data["stderr"].as_str().filter(|s| !s.is_empty()) {
        println!("  {}", ui::muted(stderr));
    }

    let lines = match log {
        Ok(Some(lines)) => lines,
        Ok(None) => return Ok(0),
        Err(why) => {
            ui::warned(&why);
            return Ok(0);
        }
    };
    if follow && status == "running" {
        // tail is given the file this CLI opened, not its name.
        let file = format!("{name}.rebuild.log");
        match crate::spool_read::open(&dir, &file) {
            Ok(f) => {
                println!("{}", ui::section(&format!("tailing {} (Ctrl-C to stop)", dir.join(&file).display())));
                let _ = Command::new("tail").arg("-f").stdin(Stdio::from(f)).status();
            }
            Err(crate::spool_read::Unread::Absent) => {}
            Err(crate::spool_read::Unread::Refused(why)) => ui::warned(&format!("the build log is not read: {why}")),
        }
    } else if !lines.is_empty() {
        println!("{}", ui::section(&format!("last {} log lines", lines.len())));
        for line in &lines {
            println!("  {line}");
        }
    }
    Ok(0)
}

// ── WP-B2: stack mgmt ───────────────────────────────────────────────────

/// `noo stack reset [--dist] [--tag T] [--ci] [--keep-env] [-y/--yes]` →
/// scripts/noomesh-reset.sh (deep clean → onboard → start; DESTRUCTIVE).
///
/// Python's handler passes the flags straight through and relies on the
/// script's own "Type 'reset' to confirm" prompt. The Rust port keeps that
/// interactive prompt (inherited stdio) but adds the agent-first confirm
/// contract for the non-interactive paths, same as `stack clean`:
/// `--json` without `--yes` errors (never prompts), and a non-TTY stdin
/// errors instead of letting the script block on `read` forever.
pub fn mesh_reset(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let (mut dist, mut ci, mut keep_env, mut yes) = (false, false, false, false);
    let mut tag: Option<String> = None;
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "--dist" => dist = true,
            "--tag" => tag = Some(iter.next().ok_or(Unhandled)?.clone()),
            t if t.starts_with("--tag=") => tag = Some(t["--tag=".len()..].to_string()),
            "--ci" => ci = true,
            "--keep-env" => keep_env = true,
            "-y" | "--yes" => yes = true,
            _ => return Err(Unhandled),
        }
    }
    if tag.is_some() && !dist {
        // Same message + json shape ({"error","code":"error"}) as Python's _err.
        fail(g.json, ExitCode::Generic, "error", "--tag only applies with --dist.", None);
    }

    // Agent-first confirm contract (see commands::confirm_destructive): the
    // json/non-TTY paths must never hang on the script's stdin prompt. A real
    // TTY without --yes proceeds — the script itself asks for the stronger
    // "Type 'reset' to confirm" (Python parity: one prompt, not two).
    if !yes {
        if g.json {
            fail(
                true,
                ExitCode::Generic,
                "confirmation_required",
                "confirmation required: pass --yes",
                Some("refusing to prompt in --json mode; the reset script would ask: Type 'reset' to confirm"),
            );
        }
        if unsafe { libc::isatty(0) } != 1 {
            fail(
                false,
                ExitCode::Generic,
                "confirmation_required",
                "confirmation required: pass --yes (stdin is not a TTY; refusing to block on the reset script's confirmation prompt)",
                Some("agents and pipes must confirm destructive commands explicitly with --yes/-y"),
            );
        }
    }

    // Script-arg order is Python parity: --dist, --tag, --ci, --keep-env, --yes.
    let mut script_args: Vec<String> = Vec::new();
    if dist {
        script_args.push("--dist".into());
    }
    if let Some(t) = &tag {
        script_args.extend(["--tag".into(), t.clone()]);
    }
    if ci {
        script_args.push("--ci".into());
    }
    if keep_env {
        script_args.push("--keep-env".into());
    }
    if yes {
        script_args.push("--yes".into());
    }
    Ok(run_script(g, "noomesh-reset.sh", &script_args, Some("reset")))
}

/// `noo stack ollama [ARGS…] [-c/--container NAME]` — run ollama inside the
/// Docker container (`docker exec NAME ollama ARGS…`, default action `list`)
/// with inherited stdio, propagating the exit code.
///
/// NOTE: bare tokens that collide with our global flags (`-v`, `--verbose`,
/// `--json`, `--gateway`/`-G`, `--timeout`) are consumed by the front door
/// before handlers run and could be MEANT for ollama (`ollama show -v`), so
/// their presence anywhere on the raw command line is a usage error (same
/// pattern as `stack stop`). Other dash tokens are refused too — there is no
/// Python typer surface behind them any more.
pub fn mesh_ollama(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    const GLOBALS: &[&str] = &["-v", "--verbose", "--json", "--gateway", "-G", "--timeout"];
    if std::env::args().any(|a| GLOBALS.contains(&a.as_str())) {
        return Err(Unhandled);
    }
    let mut container = "noo-ollama".to_string();
    let mut ollama_args: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        match tok.as_str() {
            "-c" | "--container" => container = iter.next().ok_or(Unhandled)?.clone(),
            t if t.starts_with('-') => return Err(Unhandled),
            t => ollama_args.push(t.to_string()),
        }
    }
    if ollama_args.is_empty() {
        ollama_args.push("list".into()); // default to list (Python parity)
    }
    let mut cmd = Command::new("docker");
    cmd.args(["exec", &container, "ollama"]).args(&ollama_args);
    match cmd.status() {
        Ok(s) => Ok(s.code().unwrap_or(1)),
        Err(_) => {
            fail(g.json, ExitCode::Generic, "subprocess_failed", "docker not found on PATH", None)
        }
    }
}

/// `noo stack sync-assets` — re-materialise the standalone deploy slice
/// (scripts, compose, templates) from THIS binary's embedded assets.
/// No-op on non-standalone installs. `noo upgrade` runs it via the NEW
/// binary so the slice always matches the CLI version (#14).
pub fn mesh_sync_assets(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    let home = crate::onboard::standalone::default_home();
    if !home.join(".noo-standalone").is_file() {
        if !g.json {
            ui::done("no change: not a standalone install — nothing to sync");
        }
        return Ok(0);
    }
    // i458 (b): the slice moves with the pin. This binary's slice belongs to
    // a stack the install does not run yet, so `noo upgrade --stack` writes
    // it when the pin moves; writing it now would put the new compose and
    // scripts over the old images.
    if let Some((pin, paired)) = crate::commands::upgrade::slice_waits_for_stack(&home) {
        if g.json {
            println!("{}", serde_json::json!({
                "status":"deferred","action":"sync-assets","stack":pin,"paired":paired,
            }));
        } else {
            ui::done(&format!(
                "deploy slice kept at the stack's release ({pin}): this noo pairs with {paired}, and the stack stage writes its slice when the pin moves"));
            ui::guide(&[("noo upgrade --stack", "moves the stack and its deploy slice together")]);
        }
        return Ok(0);
    }
    match crate::onboard::standalone::materialize(&home) {
        Ok(report) => {
            if g.json {
                println!("{}", serde_json::json!({
                    "status":"ok","action":"sync-assets",
                    "retired":report.retired,"moved_aside":report.moved_aside,"skipped":report.skipped,
                }));
            } else {
                for line in report.retired.iter().chain(&report.moved_aside).chain(&report.skipped) {
                    println!("{}", ui::note(line));
                }
                ui::done(&format!("deploy slice refreshed under {}", home.display()));
                ui::guide(&[
                    ("noo stack restart", "running containers keep the old compose until restarted"),
                    ("noo stack status", "confirms the stack tag the slice now carries"),
                ]);
            }
            Ok(0)
        }
        Err(e) => {
            ui::failed(&format!("sync-assets failed: {e}"), Some("noo upgrade --check"));
            Ok(1)
        }
    }
}

/// `noo stack install-watcher` — RETIRED. It installed the bash host
/// watcher (scripts/noo-host-watcher.sh) as a systemd user unit. noo-hostd
/// took over the host spool on 2026-09-24 and the watcher
/// was removed from the tree on 2026-09-27, `--legacy` rollback included.
/// Kept as a stub for the reason `cluster clean-node` is: an old runbook
/// hitting a missing command gets "unknown command", which explains
/// nothing.
pub fn mesh_install_watcher(g: &Globals, _args: &[String]) -> Result<i32, Unhandled> {
    fail(
        g.json,
        ExitCode::Generic,
        "retired_command",
        "install-watcher is retired: noo-hostd runs host commands now",
        Some(
            "install or repair it:     noo onboard --only services\n  \
             check it:                 systemctl --user status noo-hostd\n  \
             stop a leftover watcher:  systemctl --user disable --now noo-host-watcher",
        ),
    );
}

/// 4 random bytes as 8 hex chars (spool-name uniqueness; time-derived fallback).
fn random_hex8() -> String {
    use std::io::Read;
    let mut buf = [0u8; 4];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if ok {
        return hex::encode(buf);
    }
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{n:08x}")
}

/// Current UTC time as ISO-8601 (`YYYY-MM-DDTHH:MM:SS+00:00`, matching
/// Python's `datetime.now(timezone.utc).isoformat()` shape, sans micros).
fn utc_now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}+00:00")
}

/// `noo stack sandbox <up|status|run|rehearse|down> …` — throwaway
/// full-stack Mesh in a docker-in-docker container, fully isolated from
/// the live system. Thin exec of noomesh-sandbox.sh; the
/// subcommand surface is validated there (unknown → usage, exit 2).
pub fn mesh_sandbox(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    Ok(run_script(g, "noomesh-sandbox.sh", args, None))
}

#[cfg(test)]
mod stop_clean_tests {
    #[test]
    fn stack_exit_is_nonzero_when_a_container_is_restarting() {
        let c = |state: &str| serde_json::json!({"name": "noo-x", "state": state});
        let none: Vec<String> = Vec::new();
        assert!(failed_containers(&[c("running"), c("running")], &none).is_empty());
        assert_eq!(failed_containers(&[c("running"), c("restarting")], &none).len(), 1);
        assert!(failed_containers(&[], &none).is_empty());
    }

    /// i64a: an Exited container fails `noo stack status` unless it is a
    /// declared one-shot that exited 0; the failure names the container.
    #[test]
    fn an_exited_container_fails_unless_it_is_a_finished_declared_one_shot() {
        let ex = |name: &str, service: &str, status: &str| {
            serde_json::json!({"name": name, "service": service, "state": "exited", "status": status})
        };
        let list = crate::oneshots::parse(include_str!("../../../config/oneshot-services.txt"));
        // A long-running service that exited, cleanly or not: a failure.
        assert_eq!(failed_containers(&[ex("noo-worker", "worker", "Exited (1) 2 minutes ago")], &list), ["noo-worker"]);
        assert_eq!(failed_containers(&[ex("noo-redis", "redis", "Exited (0) 2 minutes ago")], &list), ["noo-redis"]);
        // The evolve route one-shot that finished: done (by label or by name).
        assert!(failed_containers(&[ex("noo-evolve-routes", "noo-evolve-routes", "Exited (0) 3 hours ago")], &list).is_empty());
        assert!(failed_containers(&[ex("noo-evolve-routes", "", "Exited (0) 3 hours ago")], &list).is_empty());
        // A declared one-shot that FAILED is still a failure.
        assert_eq!(
            failed_containers(&[ex("noo-evolve-routes", "noo-evolve-routes", "Exited (2) 3 hours ago")], &list),
            ["noo-evolve-routes"]
        );
        // dead is never fine.
        let dead = serde_json::json!({"name": "noo-nats", "state": "dead", "status": "Dead"});
        assert_eq!(failed_containers(&[dead], &list), ["noo-nats"]);
    }

    #[test]
    fn the_compose_service_is_read_from_the_labels() {
        assert_eq!(compose_service("com.docker.compose.project=noomesh,com.docker.compose.service=gateway,x=y"), "gateway");
        assert_eq!(compose_service("a=b"), "");
        assert_eq!(compose_service(""), "");
    }

    use super::*;

    #[test]
    fn volumes_gate_refuses_without_a_terminal_or_in_json() {
        assert_eq!(stop_volumes_gate(false, false, false), VolumesGate::Refuse);
        assert_eq!(stop_volumes_gate(false, true, true), VolumesGate::Refuse);
        assert_eq!(stop_volumes_gate(false, false, true), VolumesGate::Prompt);
        assert_eq!(stop_volumes_gate(true, false, false), VolumesGate::Proceed);
        assert_eq!(stop_volumes_gate(true, true, false), VolumesGate::Proceed);
    }

    #[test]
    fn volumes_warning_names_the_deletion_and_the_backup() {
        let w = stop_volumes_warning("bash /srv/noo/scripts/backup-controller.sh", Some(3 * 3600 + 120));
        assert!(w.contains("DELETES THE DATABASE"), "{w}");
        assert!(w.contains("bash /srv/noo/scripts/backup-controller.sh"), "{w}");
        assert!(w.contains("last backup: 3h 2m ago"), "{w}");
        assert!(w.contains(STOP_VOLUMES_PHRASE), "{w}");
        // Unreadable age is skipped, not guessed.
        assert!(!stop_volumes_warning("x", None).contains("last backup"));
    }

    #[test]
    fn short_v_after_the_verb_is_detected_only_there() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(short_v_after(&a(&["noo", "stack", "stop", "-v"]), "stop"));
        assert!(!short_v_after(&a(&["noo", "-v", "stack", "stop"]), "stop"));
        assert!(!short_v_after(&a(&["noo", "stack", "stop", "--volumes"]), "stop"));
    }

    #[test]
    fn clean_forwards_yes_to_the_script() {
        let a = clean_script_args(false, false, false, true, false, false, true);
        assert_eq!(a, ["--deep", "--yes"]);
        let a = clean_script_args(true, true, false, false, false, false, false);
        assert_eq!(a, ["-v", "--images"]);
        let a = clean_script_args(false, false, true, false, false, false, true);
        assert_eq!(a, ["--all", "--yes"]);
    }

    /// i570 1: only `start` and `restart`, only on a terminal that can
    /// rewrite a line, and never with `--verbose`, `--quiet` or `--json`.
    #[test]
    fn only_a_terminal_start_or_restart_folds_the_compose_lines() {
        for n in ["noomesh-start.sh", "noomesh-restart.sh"] {
            assert!(fold_launcher_output(n, false, false, false, true), "{n}");
            assert!(!fold_launcher_output(n, false, false, false, false), "{n}: not a terminal keeps plain lines");
            assert!(!fold_launcher_output(n, false, true, false, true), "{n}: --verbose keeps every line");
            assert!(!fold_launcher_output(n, false, false, true, true), "{n}: --quiet");
            assert!(!fold_launcher_output(n, true, false, false, true), "{n}: --json");
        }
        for n in ["noomesh-rebuild.sh", "noomesh-stop.sh", "noomesh-reset.sh"] {
            assert!(!fold_launcher_output(n, false, false, false, true), "{n}");
        }
    }

    #[derive(Default)]
    struct Recorded {
        lines: Vec<(bool, String)>,
        status: Vec<String>,
    }

    impl crate::onboard::sh::FoldSink for Recorded {
        fn line(&mut self, is_err: bool, line: &str) {
            self.lines.push((is_err, line.to_string()));
        }
        fn progress(&mut self, tally: &crate::onboard::sh::ComposeTally, _idle: bool) {
            self.status.push(tally.live_status());
        }
    }

    /// i570 1: a launcher run through the fold. Compose's per-container
    /// lines become the live status; the launcher's own lines, a REFUSED
    /// add-on with its Fix, a warning and a compose error reach the operator
    /// verbatim on the stream they came from; the exit code is the
    /// launcher's.
    #[test]
    fn the_fold_keeps_every_launcher_line_and_absorbs_only_container_progress() {
        let script = r#"
echo "→ starting the stack"
echo "REFUSED add-on rhaddon: resource peer-key (shared_secret): NOO_X is not in the encrypted store" >&2
echo "  Fix:  noo addons enable rhaddon   (or turn it off: noo addons disable rhaddon)" >&2
echo " Network noomesh_default  Created" >&2
for c in noo-gateway noo-redis noo-bad; do
  for st in Recreate Recreated Starting Started Waiting; do echo " Container $c  $st" >&2; done
done
echo " Container noo-gateway  Healthy" >&2
echo " Container noo-redis  Healthy" >&2
echo " Container noo-bad  Error response from daemon: boom" >&2
echo "WARNING: something the operator must see" >&2
echo "✓ launcher done"
exit 3
"#;
        let mut cmd = Command::new("bash");
        cmd.arg("-c").arg(script);
        let mut rec = Recorded::default();
        let (status, tally, tail) =
            crate::onboard::sh::run_folded(cmd, std::time::Duration::from_millis(50), &mut rec).expect("ran");
        assert_eq!(status.code(), Some(3));
        let shown: Vec<&str> = rec.lines.iter().map(|(_, l)| l.as_str()).collect();
        for want in ["→ starting the stack", "REFUSED add-on rhaddon:", "  Fix:  noo addons enable rhaddon", "Container noo-bad  Error",
            "WARNING: something the operator must see", "✓ launcher done"] {
            assert!(shown.iter().any(|l| l.contains(want)), "{want:?} was folded away: {shown:?}");
        }
        for folded in ["Recreate", "Starting", "Started", "Waiting", "Healthy", "Network"] {
            assert!(!shown.iter().any(|l| l.contains(folded) && !l.contains("Error")), "{folded} reached the operator: {shown:?}");
        }
        assert!(rec.lines.iter().any(|(e, l)| *e && l.starts_with("REFUSED")), "a stderr line stays on stderr");
        assert!(rec.lines.iter().any(|(e, l)| !*e && l.starts_with("✓")), "a stdout line stays on stdout");
        assert!(rec.status.iter().any(|s| s.starts_with("containers: ")), "the live line followed the containers: {:?}", rec.status);
        assert_eq!(tally.live_status(), "containers: 2 of 3 up, 1 failed");
        assert_eq!(tally.failed(), 1);
        assert!(tail.iter().any(|l| l.contains("Recreated")), "the failure tail keeps the absorbed lines");
    }

    /// The live line before any container: the pull, then a plain start.
    #[test]
    fn the_live_line_says_pulling_before_any_container() {
        let mut t = crate::onboard::sh::ComposeTally::default();
        assert_eq!(t.live_status(), "starting the stack");
        assert!(!t.feed("0123456789ab Downloading 20.97MB"));
        assert!(!t.feed("abcdef012345 Already exists"));
        assert_eq!(t.live_status(), "pulling images: 2 layers seen (1 already present)");
        assert!(!t.feed(" Container noo-a  Started"));
        assert_eq!(t.live_status(), "containers: 1 of 1 up");
    }
}

#[cfg(test)]
mod deep_clean_data_root_tests {
    use super::*;

    /// i677a 3d: the same answer the script computes, env first, then `.env`.
    #[test]
    fn the_data_root_comes_from_the_env_then_the_dotenv_and_empty_is_unset() {
        assert_eq!(deep_clean_data_root(Some("/srv/noo"), Some("NOO_DATA_ROOT=/x\n")).as_deref(), Some("/srv/noo"));
        assert_eq!(deep_clean_data_root(Some(""), Some("NOO_DATA_ROOT=/x\n")).as_deref(), Some("/x"), "empty env is unset");
        assert_eq!(deep_clean_data_root(None, Some("NOO_DATA_ROOT=\"/a\"\nNOO_DATA_ROOT=/b\n")).as_deref(), Some("/b"));
        assert_eq!(deep_clean_data_root(None, Some("NOO_DATA_ROOT=\n")), None);
        assert_eq!(deep_clean_data_root(None, Some("OTHER=1\n")), None);
        assert_eq!(deep_clean_data_root(None, None), None);
    }

    /// The refusal comes BEFORE docker is asked, the confirm, and the daemon
    /// stop, so its "nothing was changed" is true.
    #[test]
    fn deep_without_a_data_root_is_refused_before_anything_is_stopped() {
        let own = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&own, "pub fn mesh_clean(");
        let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("{s} not in mesh_clean"));
        let refuse = at("deep_clean_data_root(env_val.as_deref(), dotenv.as_deref()).is_none()");
        assert!(refuse < at("docker_access()"));
        assert!(refuse < at("confirm_destructive("));
        assert!(refuse < at("stop_self_heal_daemons("));
    }

    /// The wrapper and the script print the same refusal.
    #[test]
    fn the_script_and_the_wrapper_say_the_same_thing() {
        assert!(include_str!("../../../scripts/noomesh-clean.sh").contains(DEEP_NO_DATA_ROOT));
    }
}

#[cfg(test)]
mod docker_gate_order_tests {
    /// `noo stack clean`: the docker gate refuses (exit 1) before the
    /// confirm and before the self-heal daemons are stopped, so its "nothing
    /// was removed" is true (rc.2 matrix: offboard stopped them first).
    #[test]
    fn stack_clean_asks_docker_before_it_stops_anything() {
        let own = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&own, "pub fn mesh_clean(");
        let gate = body.find("if let Err(why) = super::offboard::docker_access() {").expect("the gate");
        let refuse = body[gate..].find("return Ok(1);").map(|i| i + gate).expect("it refuses");
        let confirm = body.find("confirm_destructive(").expect("the confirm");
        let stop = body.find("stop_self_heal_daemons(").expect("the daemon stop");
        assert!(gate < refuse && refuse < confirm && confirm < stop, "{body}");
    }

    /// `noo stack stop` goes through [`stop_on`]: nothing in the wrapper
    /// asks, lists or runs on its own (what it decides: `stop_volumes_tests`).
    #[test]
    fn stack_stop_decides_everything_in_stop_on() {
        let own = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&own, "pub fn mesh_stop(");
        assert!(body.contains("Ok(stop_on(&mut LiveStop { g, yes, project: &project }, volumes, &project))"), "{body}");
        for m in ["confirm_stop_volumes(", "run_script(", "docker_access(", "stack_volumes("] {
            assert!(!body.contains(m), "{m} in mesh_stop: {body}");
        }
    }

    /// `noo stack reset`: the wrapper changes nothing before the script; the
    /// script's first change is noomesh-clean.sh, whose own gate runs first
    /// (tests/test_reset_changes_nothing_before_the_clean_gate.py).
    #[test]
    fn stack_reset_changes_nothing_before_the_script() {
        let own = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&own, "pub fn mesh_reset(");
        for m in ["stop_self_heal_daemons(", "Command::new(\"docker\")", "remove_file(", "remove_dir_all("] {
            assert!(!body.contains(m), "{m} in mesh_reset: {body}");
        }
        assert!(body.contains("run_script(g, \"noomesh-reset.sh\""), "{body}");
    }
}

#[cfg(test)]
mod host_spool_wiring_tests {
    /// A run that includes the gateway is refused a `NOO_HOST_GID` it cannot be
    /// given before anything else, and only one that makes the gateway again
    /// writes the group into `.env`, before the script runs. Which run is
    /// which is `host_spool::gateway_in`'s own test. `run_script` ends the
    /// process or runs the real launcher, so the order is read, not run.
    #[test]
    fn a_launcher_runs_after_the_host_gid_is_judged_and_written() {
        let own = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&own, "fn run_script(");
        let mut last = 0;
        for step in [
            "let gateway = crate::host_spool::gateway_in(name, args, super::upgrade::install_mode(&root) == \"dist\");",
            "if gateway != crate::host_spool::GatewayRun::Absent {",
            "host_spool::refused_here(&root)",
            "fail(g.json, ExitCode::Generic, \"host_gid_invalid\"",
            "sync_public_view()",
            "if gateway == crate::host_spool::GatewayRun::Recreated {",
            "host_spool::settle_env(&root)",
            "Command::new(\"bash\")",
        ] {
            let at = body.find(step).unwrap_or_else(|| panic!("{step} is not in run_script"));
            assert!(at > last, "{step} is out of order");
            last = at;
        }
        assert_eq!(body.matches("settle_env(").count(), 1, "one place writes it");
    }
}

#[cfg(test)]
mod netns_unit_clean_tests {
    #[test]
    fn a_full_clean_removes_the_namespace_restore_unit() {
        let own = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&own, "pub fn mesh_clean(");
        let stop = body.find("stop_self_heal_daemons(").expect("the stop");
        let rm = body.find("crate::netns_unit::remove(false)").expect("the clean removes the unit");
        assert!(stop < rm, "{body}");
    }
}

#[cfg(test)]
mod stop_volumes_tests {
    use super::super::offboard::{DockerAccess, GateHost};
    use super::*;

    /// A fake `stack stop` host: docker's answers and every effect, in order.
    struct FakeStop {
        access: Result<DockerAccess, String>,
        volumes: Result<Vec<String>, String>,
        relaunch: Option<i32>,
        events: Vec<String>,
    }

    impl GateHost for FakeStop {
        fn access(&mut self) -> Result<DockerAccess, String> {
            self.access.clone()
        }
        fn relaunch(&mut self, _why: &str) -> Option<i32> {
            self.relaunch
        }
        fn refuse(&mut self, lines: &[String]) {
            self.events.push(format!("refuse {}", lines[0]));
        }
    }

    impl StopHost for FakeStop {
        fn volumes(&mut self) -> Result<Vec<String>, String> {
            self.volumes.clone()
        }
        fn tell(&mut self, line: &str) {
            self.events.push(format!("tell {line}"));
        }
        fn confirm_volumes(&mut self) {
            self.events.push("confirm".into());
        }
        fn run_stop(&mut self, volumes: bool) -> i32 {
            self.events.push(format!("run volumes={volumes}"));
            0
        }
    }

    fn host(access: Result<DockerAccess, String>, volumes: Result<Vec<String>, String>) -> FakeStop {
        FakeStop { access, volumes, relaunch: None, events: Vec::new() }
    }

    /// m12: `stack stop --volumes` with a docker that does not answer is
    /// refused (exit 1) BEFORE the confirm prompt and before the script that
    /// runs `down -v`. A listing that fails is refused the same way.
    #[test]
    fn stack_stop_volumes_refuses_before_it_prompts_when_docker_does_not_answer() {
        let mut h = host(Err("permission denied".into()), Ok(vec![]));
        assert_eq!(stop_on(&mut h, true, "noomesh"), 1);
        assert_eq!(h.events, ["refuse cannot reach docker (permission denied): nothing was removed"]);
        let mut h = host(Ok(DockerAccess::Reachable), Err("permission denied".into()));
        assert_eq!(stop_on(&mut h, true, "noomesh"), 1);
        assert_eq!(h.events, ["refuse cannot reach docker (permission denied): nothing was removed"]);
        // A relaunch with the docker group: its exit, and nothing else here.
        let mut h = FakeStop { relaunch: Some(0), ..host(Err("permission denied".into()), Ok(vec![])) };
        assert_eq!((stop_on(&mut h, true, "noomesh"), h.events.len()), (0, 0));
    }

    /// The volumes are named before the prompt, and the prompt comes before
    /// `down -v`.
    #[test]
    fn the_volumes_are_named_before_the_prompt_and_the_prompt_before_down_v() {
        let mut h = host(Ok(DockerAccess::Reachable), Ok(vec!["noomesh_noo-data".into(), "noomesh_postgres-data".into()]));
        assert_eq!(stop_on(&mut h, true, "noomesh"), 0);
        assert_eq!(h.events, [
            "tell this deletes 2 volume(s) of compose project noomesh: noomesh_noo-data, noomesh_postgres-data",
            "confirm",
            "run volumes=true",
        ]);
        let mut h = host(Ok(DockerAccess::NotInstalled), Err("never asked".into()));
        assert_eq!(stop_on(&mut h, true, "noomesh"), 0);
        assert_eq!(h.events, ["tell no volumes of compose project noomesh on this host", "confirm", "run volumes=true"]);
    }

    /// A plain stop asks docker nothing and prompts nothing.
    #[test]
    fn a_plain_stop_asks_nothing() {
        let mut h = host(Err("never asked".into()), Err("never asked".into()));
        assert_eq!(stop_on(&mut h, false, "noomesh"), 0);
        assert_eq!(h.events, ["run volumes=false"]);
    }
}
