// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo upgrade` — in-process self-update of the `noo` binary.
//!
//! Native equivalent of re-running `noo-cli/install.sh`: resolve the target
//! release, download the musl asset + its `.sha256`, verify, and atomically
//! swap the running binary. The point is a discoverable, apt-like verb that
//! works on a box with NO repo checkout — so this must not shell out to the
//! repo's install.sh.
//!
//! Asset selection mirrors install.sh exactly: Linux only, musl target
//! (`{arch}-unknown-linux-musl`), asset name `noo-{target}`, `.sha256` sidecar
//! of the form `<hex>  <name>`.
//!
//! The release repo is public, so an anonymous download is the normal path.
//! Source precedence mirrors install.sh's `download()`:
//!   1. `NOO_CLI_BASE_URL` — a mirror serving `noo-<target>` + `.sha256`
//!      directly (no auth), used for internal/air-gapped mirrors.
//!   2. `gh release download` when `gh` is on PATH (authenticated: lifts the
//!      anonymous rate limit, and reads a private `NOO_CLI_REPO` fork).
//!   3. a direct fetch, with `GH_TOKEN`/`GITHUB_TOKEN` when set.
//! A private `NOO_CLI_REPO` with none of these fails with actionable guidance
//! rather than a bare 404 — same posture as the installer.
//!
//! `--stack` (the controller roll, `upgrade_stack`) is a literal ordered list
//! of phases; read that function for the order. In order:
//!   1. `standalone_root`, `resolve_target_tag` — which install, which tag.
//!   2. refusals, nothing written: `refuse_below_secrets_floor`,
//!      `refuse_install_without_core_secrets`, `refuse_plaintext_install`,
//!      `refuse_unusable_host_gid`, `refuse_unrequested_downgrade`, then
//!      `announce_roll`.
//!   3. `preflight_db_compat` (the target must run on the DB it will meet),
//!      `preflight_service_keys`, `refuse_unlocked_dist_roll`,
//!      `addon_preflight` — still nothing moves.
//!   4. mint what the release needs: `mint_audit_key`, `mint_integration_key`, `mint_bus_keys`,
//!      `mint_system_credentials`, `issue_pg_role_leaves`,
//!      `retire_legacy_addon_leaves`, `warn_door_node_id`.
//!   5. prepare and pin: `migrate_retired_yaml_gates`,
//!      `rerender_nats_users_for_roll`, `refresh_deploy_slice`, `move_pin`.
//!   6. launcher inputs: service certs, grafana door, gateway PKI view, voice
//!      models, add-on NATS principals.
//!   7. node-image staging runs to completion, then `launch_stack` (the new
//!      gateway hands nodes the new refs; they must already be staged).
//! The source-reading tests read the list for ORDER and the owning phase for
//! CONTENT (`phase_src` at the bottom of this file).

use std::process::Command;
use crate::commands::gpu_recover;
use crate::host_exec::which;
use crate::output::{fail, ExitCode};
use crate::release_fetch::{self, FetchError};
use crate::{Globals, Unhandled};
use crate::ui::{self, Glyph};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// The DEFAULT release repo (public). `NOO_CLI_REPO` overrides it — the
/// distribution CHANNEL knob: another release repo (a private fork reads
/// through gh or a token) is a config flip, not a code change.
/// `NOO_CLI_BASE_URL` (a full asset mirror) still outranks both.
const DEFAULT_REPO: &str = crate::registry::RELEASE_REPO;
const TAG_PREFIX: &str = "noo-cli-v";
/// The release installer, served by the controller mirror as `install.sh`.
const INSTALLER: &str = include_str!("../../install.sh");
const UPGRADE_USAGE: &str =
    "usage: noo upgrade [--check] [--version X.Y.Z] [--stack] [--nodes] [--seats|--no-seats] [--all] [--tag vX.Y.Z] [--controller] [--allow-unsigned] [--skip-gateway-key-check] [--allow-downgrade] [--recreate] [--allow-unserved | --keep-served] [--channel public|rollback|custom [--release-repo <owner/repo> --image-prefix <registry/path> [--base-registry <registry/path>]]] [--yes]";

/// THE release repo, for every caller. `NOO_CLI_REPO` overrides the default.
///
/// pub(crate) because five other call sites had the literal typed out and so
/// silently ignored the override — including the darwin agent download, which
/// is the lane that already shipped a three-month-stale agent to a Mac. Moving
/// the release location would have moved SOME traffic and left the rest
/// pointing at the old repo, reporting success either way.
/// Resolution order is `release_var`'s, not a second one written here:
/// process env, then `~/.noo/.env`, then the compiled default.
///
/// It used to read the env var directly, so `NOO_CLI_REPO` was settable only
/// for the life of one shell — while its sibling `NOO_IMAGE_PREFIX` was
/// persistable in `~/.noo/.env`. Two release variables, two resolvers, one of
/// them forgetting between invocations. That gap matters exactly once and at
/// the worst moment: moving the release channel needs ONE bridging upgrade
/// run with the new repo set, on a binary whose compiled default is still the
/// old one. Retry it in a fresh shell without the export and it silently
/// queries the old repository again and reports "already up to date".
pub(crate) fn repo() -> String {
    let v = super::provision::release_var("NOO_CLI_REPO");
    if v.is_empty() { DEFAULT_REPO.into() } else { v }
}
fn releases_api() -> String {
    format!("https://api.github.com/repos/{}/releases", repo())
}
fn dl_base() -> String {
    format!("https://github.com/{}/releases/download", repo())
}

/// `noo upgrade [--version X.Y.Z] [--check] [--stack] [--nodes] [--all] [--tag vX.Y.Z]`
///
/// Fleet upgrade: the CLI already knows which stack
/// release it is PAIRED with (STANDALONE_STACK_TAG, baked at build), and the
/// pull-provisioning channel already carries node-agent binaries — so:
///   --stack  after the self-update, bump the standalone install's
///            NOO_IMAGE_TAG pin to the paired tag, refresh the embedded
///            assets, and re-run the launcher (compose recreates changed
///            containers — on standalone, compose owns every container).
///   --controller  build + install the controller host daemons
///            (noo-node-agent, noo-hostd, noo-apply) from this checkout
///            and restart them — attended (sudo prompts)..
///   --nodes  restage a provision bundle for every pull-capable mesh node
///            (nodes fetch + apply on their own timer; no SSH).
///   --all    both.
///   --tag    override the paired stack tag (e.g. a hotfix stack release).
///   --recreate  with --stack/--all: recreate every stack container (the
///            escape). Without it the roll recreates only the containers
///            that are out of line and keeps the rest (nats, redis, ...).
/// After the binary swap the OLD process is still running — it re-execs the
/// NEW binary (`upgrade --stage2 …`) so the paired tag and embedded assets
/// used are the new release's, not the old one's.
pub fn upgrade(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut check_only = false;
    let mut pin: Option<String> = None;
    let mut stack = false;
    let mut nodes = false;
    // Kiosk seats (i77): `--nodes`/`--all` include them ("the fleet");
    // `--seats` alone restages only the seats; `--no-seats` leaves them out.
    let mut seats_only = false;
    let mut no_seats = false;
    let mut stage2 = false;
    let mut tag_override: Option<String> = None;
    let mut allow_unsigned = std::env::var("NOO_ALLOW_UNSIGNED").map(|v| v == "1").unwrap_or(false);
    // Overrides the gateway-older-than-nodes refusal (see gateway_older_than_bundle).
    let mut force = false;
    // Skips ONLY the running gateway's
    // service-key listing in the pre-roll check — the store check stays.
    // Separate from --force, which overrides unrelated refusals.
    let mut skip_gw_key_check = false;
    // `--stack` only: an explicit rollback may take a licensed add-on back to
    // an older signed version with it. Refused by default (add-ons may carry
    // database migrations).
    let mut allow_downgrade = false;
    // The node phase: a node held for a group does not wait for a member
    // that has been missing since the stack stage (roll_stagger).
    let mut allow_unserved = false;
    // The node phase: a node that is the only server of a model class or
    // embedding space refuses the roll before anything is staged. Without it
    // that node is rolled last, named up front and its gap reported.
    let mut keep_served = false;
    // Retired: accepted for this release as a no-op, never forwarded. The
    // CLI of the release before forwards it to this binary's stage 2.
    let mut sole_server_given = false;
    // `--stack` only: the explicit escape. Every container is recreated, as
    // every roll did before 0.6.30; without it the roll recreates only what
    // is out of line (compose's config hash plus the `noo.inputs` label).
    let mut recreate = false;
    // Move this install between release channels.
    let mut chan = super::channel::Flags::default();
    let mut yes = false;
    let mut it = args.iter();
    while let Some(tok) = it.next() {
        match tok.as_str() {
            "--check" => check_only = true,
            "--stack" => stack = true,
            "--controller" => return upgrade_controller(g),
            "--nodes" => nodes = true,
            "--seats" => seats_only = true,
            "--no-seats" => no_seats = true,
            "--all" => { stack = true; nodes = true; }
            "--stage2" => stage2 = true,
            "--allow-unsigned" => allow_unsigned = true,
            "--force" => force = true,
            "--skip-gateway-key-check" => skip_gw_key_check = true,
            "--allow-downgrade" => allow_downgrade = true,
            "--allow-unserved" => allow_unserved = true,
            "--keep-served" => keep_served = true,
            "--allow-sole-server" => sole_server_given = true,
            "--recreate" => recreate = true,
            "--yes" | "-y" => yes = true,
            "--channel" | "--release-repo" | "--image-prefix" | "--base-registry" => match it.next() {
                Some(v) => {
                    let slot = match tok.as_str() {
                        "--channel" => &mut chan.channel,
                        "--release-repo" => &mut chan.release_repo,
                        "--image-prefix" => &mut chan.image_prefix,
                        _ => &mut chan.base_registry,
                    };
                    *slot = Some(v.clone());
                }
                None => fail(g.json, ExitCode::Usage, "usage", &format!("{tok} needs a value"),
                    Some(UPGRADE_USAGE)),
            },
            "--tag" => match it.next() {
                Some(v) => tag_override = Some(v.clone()),
                None => fail(g.json, ExitCode::Usage, "usage", "--tag needs a value",
                    Some(UPGRADE_USAGE)),
            },
            v if v.starts_with("--tag=") => {
                tag_override = Some(v["--tag=".len()..].to_string());
            }
            "--version" => match it.next() {
                Some(v) => pin = Some(v.trim_start_matches("noo-cli-v").to_string()),
                None => fail(g.json, ExitCode::Usage, "usage", "--version needs a value",
                    Some(UPGRADE_USAGE)),
            },
            v if v.starts_with("--version=") => {
                pin = Some(v["--version=".len()..].trim_start_matches("noo-cli-v").to_string());
            }
            // Native-only command: bad args must print usage HERE. (Returning
            // Unhandled used to fall through to a Python CLI, which has no
            // `upgrade` at all — an operator on an older binary running a
            // newer flag got "No such command 'upgrade'" (live 2026-08-23
            // with 0.2.23 + --all).)
            // `noo upgrade --stack v0.2.8` — a bare stack version is the tag
            // (the operator typed exactly this on the first rail walk).
            v if v.starts_with('v') && v.len() > 1
                && v[1..].chars().all(|c| c.is_ascii_digit() || c == '.') => {
                tag_override = Some(v.to_string());
            }
            t => fail(g.json, ExitCode::Usage, "usage",
                &format!("unknown argument: {t}"), Some(UPGRADE_USAGE)),
        }
    }

    if sole_server_given {
        ui::say(&ui::note(SOLE_SERVER_RETIRED));
    }
    if let Some(e) = keep_served_conflict(keep_served, allow_unserved, sole_server_given) {
        fail(g.json, ExitCode::Usage, "usage", e, Some(UPGRADE_USAGE));
    }
    if keep_served && !nodes {
        fail(g.json, ExitCode::Usage, "usage", "--keep-served applies to the node roll only (--nodes or --all)",
            Some(UPGRADE_USAGE));
    }
    if let Some(e) = keep_served_older_pin(keep_served, env!("CARGO_PKG_VERSION"), pin.as_deref()) {
        fail(g.json, ExitCode::Usage, "usage", &e, Some(UPGRADE_USAGE));
    }
    if seats_only && no_seats {
        fail(g.json, ExitCode::Usage, "usage", "--seats and --no-seats contradict each other", Some(UPGRADE_USAGE));
    }
    let seats = seats_only || (nodes && !no_seats);
    if allow_downgrade && !stack {
        fail(g.json, ExitCode::Usage, "usage", "--allow-downgrade applies to the stack roll only (--stack or --all)",
            Some(UPGRADE_USAGE));
    }
    if recreate && !stack {
        fail(g.json, ExitCode::Usage, "usage", "--recreate applies to the stack roll only (--stack or --all)",
            Some(UPGRADE_USAGE));
    }

    // i1149: before the CLI self-update, the channel step and the `# Stack`
    // work: a hung data-root mount refuses here, in one line. `--check`
    // only reads, so it is left alone.
    if (stack || nodes) && !check_only {
        refuse_when_storage_hangs(g);
    }
    // Before the channel step, which writes `.env`, and in both stages.
    if !check_only {
        crate::env_reading::refuse_if_it_differs(g);
        crate::folder_preflight::refuse_if_an_entry_is_refused(g);
        crate::folder_preflight::warn_of_folders_outside_the_list();
    }

    // Stage 2: we ARE the freshly-installed binary; run the stack/node
    // stages with THIS build's paired tag + embedded assets.
    if stage2 {
        // The fresh binary corrects what an older one could not know about
        // (the parent of a self-update is the previous release).
        super::channel::migrate_legacy_base_registry(g, false);
        return run_fleet_stages(g, stack, nodes, seats, tag_override.as_deref(), force, skip_gw_key_check, allow_downgrade, allow_unserved, keep_served, recreate);
    }

    let current = env!("CARGO_PKG_VERSION").to_string();
    // The channel step runs first, so the rest of this run
    // (self-update, --stack, --nodes) reads the new channel from `~/.noo/.env`.
    match super::channel::request(&chan) {
        Err(e) => fail(g.json, ExitCode::Usage, "usage", &e, Some(UPGRADE_USAGE)),
        Ok(Some(req)) => {
            if let Some(code) = super::channel::run(g, req, yes, check_only, &current) {
                return Ok(code);
            }
            // The operator chose these values just now (a rollback restores
            // them as recorded): the stage-2 re-exec must not "correct" them.
            std::env::set_var(super::channel::CHANNEL_SET_THIS_RUN, "1");
        }
        // No channel asked: an install still carrying the base registry
        // 0.6.0/0.6.1 wrote on the public channel is corrected, once.
        Ok(None) => super::channel::migrate_legacy_base_registry(g, check_only),
    }
    let target = match target_triple() {
        Some(t) => t,
        None => fail(g.json, ExitCode::Generic, "unsupported_platform",
            &format!("no published noo binary for {}/{} — releases carry Linux x86_64/aarch64 and Apple Silicon",
                std::env::consts::OS, std::env::consts::ARCH),
            Some("build from source, or install via noo-cli/install.sh")),
    };

    // Resolve the target version: an explicit pin, else the latest noo-cli-v*
    // release tag. A mirror (NOO_CLI_BASE_URL) with no version is treated as
    // "whatever the mirror serves" — we cannot enumerate it, so require a pin
    // or just fetch (the mirror decides).
    let mut base_url = std::env::var("NOO_CLI_BASE_URL").ok().filter(|s| !s.trim().is_empty());
    // A node asks its controller first: the
    // controller serves the assets `noo upgrade --nodes` uploaded, so a node
    // with no GitHub access — private repo, or no internet — still updates.
    // Only when the controller has nothing does the GitHub path run.
    let role = crate::role::detect();
    if base_url.is_none() && pin.is_none() {
        if let Some(n) = role.node_only() {
            if let Some(ctl) = &n.controller_url {
                let mirror = format!("{}/bootstrap/cli", ctl.trim_end_matches('/'));
                if let Some(t) = target_triple() {
                    if controller_has_asset(&mirror, &format!("noo-{t}")) {
                        if !g.json { ui::step(&format!("update source: controller ({mirror})")); }
                        base_url = Some(mirror);
                    }
                }
            }
        }
    }
    let version = match (&pin, &base_url) {
        (Some(v), _) => v.clone(),
        (None, Some(_)) => current.clone(), // mirror mode: no enumeration; label as current
        (None, None) => match resolve_latest(g) {
            Ok(v) => v,
            Err(e) => fail(g.json, ExitCode::Generic, "resolve_failed",
                &format!("could not resolve the latest release: {e}"),
                Some("pin one with --version X.Y.Z, or check network/auth")),
        },
    };

    let mut action = decide_cli_action(&current, &version, pin.is_some());
    // A mirror serves "whatever it has" and cannot be enumerated, so the
    // same version number proves nothing there. Only the mirror's SIGNED
    // manifest may say the running binary is already what it serves (F17:
    // a node re-downloaded the whole binary on every run). Short of that,
    // fetch as before, through the download path's own verification.
    if action == CliAction::Noop {
        if let Some(base) = base_url.as_deref() {
            let asset = format!("noo-{target}");
            let manifest = fetch_signed_manifest(g, &version, Some(base)).map_err(|e| e.summary());
            match mirror_verdict(manifest, &crate::release_sig::verify, &current, &asset, running_exe_sha().as_deref()) {
                MirrorVerdict::Current => {
                    if !g.json {
                        ui::step(&format!("the mirror's signed {} verifies and lists this {asset}: nothing to download",
                            crate::release_sig::MANIFEST));
                    }
                }
                MirrorVerdict::Download(why) => {
                    if !g.json { ui::step(&format!("{why} — downloading from the mirror")); }
                    action = CliAction::Upgrade;
                }
            }
        }
    }

    if check_only {
        let up_to_date = matches!(action, CliAction::Noop | CliAction::KeepNewer);
        // `--check --stack`: is a newer stack published, and does an add-on
        // that is on hold this controller back (no lock for it yet)?
        let stack_check = if stack { stack_hold_check(g) } else { None };
        // This box's data directories against the list the roll will use
        // (i458: a check only; nothing is created here).
        let root = crate::envfile::repo_root();
        let storage = (stack || root.join(".env").is_file()).then(|| {
            // The running CLI's compiled list is the roll's list unless an
            // upgrade is pending (KeepNewer: this CLI does the roll). Then
            // the target's own lists come from its signed stack lock (i467),
            // and only when that cannot be read does this CLI's list stand in.
            let list_target = if action == CliAction::KeepNewer { current.as_str() } else { version.as_str() };
            let check_target = storage_check_target(list_target, tag_override.as_deref());
            let tag = norm_stack_tag(&check_target);
            let (lists, from, source, caveat) = storage_list_choice(&current, &check_target, || target_storage_lists(g, &tag));
            let seen = storage_dirs_seen(&root, lists.as_ref());
            storage_check_report(seen.as_ref(), &from, source, &check_target, caveat)
        });
        if g.json {
            let mut o = serde_json::json!({
                "current": current, "latest": version, "up_to_date": up_to_date, "target": target,
                "action": action.as_str(),
            });
            if let Some((cur, newest, holds)) = &stack_check {
                o["stack"] = serde_json::json!({
                    "current": cur, "newest": newest,
                    "holds": holds.iter().map(|(a, w)| serde_json::json!({"addon": a, "why": w})).collect::<Vec<_>>(),
                });
            }
            if let Some((j, _, _)) = &storage {
                o["storage"] = j.clone();
            }
            println!("{o}");
        } else if action == CliAction::KeepNewer {
            println!("{}", ui::status_line(Glyph::Ok, &format!(
                "noo {current} is newer than the latest release {version}")));
        } else if up_to_date {
            println!("{}", ui::status_line(Glyph::Ok, &format!("noo {current} is {}", ui::state("up to date"))));
        } else {
            println!("{}", ui::status_line(Glyph::Warn, &format!("noo {current} installed; {version} available")));
            ui::guide(&[
                ("noo upgrade", "replaces this binary in place and refreshes shell completion"),
                ("noo upgrade --all", "also rolls the stack to the paired images and restages the nodes"),
            ]);
        }
        if !g.json {
            if let Some((cur, newest, holds)) = &stack_check {
                let glyph = if holds.is_empty() { Glyph::Ok } else { Glyph::Warn };
                println!("{}", ui::status_line(glyph, &hold_line(cur, newest, holds)));
                for (a, why) in holds {
                    println!("{}", ui::note(&format!("{a}: {why}")));
                }
            }
            if let Some((_, c, caveat)) = &storage {
                let glyph = if c.verdict == crate::commands::cluster_verify::Verdict::Ok { Glyph::Ok } else { Glyph::Warn };
                println!("{}", ui::status_line(glyph, &format!("{}: {}", c.name, c.detail)));
                if let Some(r) = &c.remedy {
                    println!("{}", ui::note(&format!("fix before the roll: {r}")));
                }
                if let Some(cv) = caveat {
                    println!("{}", ui::note(cv));
                }
            }
        }
        return Ok(0);
    }

    // Phases (guide §5 Rhythm): only a multi-phase run (--stack/--nodes/
    // --all) gets `◆ CLI`; a plain self-upgrade is one unit of work.
    let phased = stack || nodes;
    if phased && !g.json {
        println!("{}", ui::phase("CLI"));
    }

    if action == CliAction::Unparsable && !g.json {
        ui::warned(&format!("cannot compare {current} and {version}; treating as different"));
    }
    if action == CliAction::DowngradePinned && !g.json {
        ui::step(&format!("installing the older release {version} over {current}"));
    }

    if matches!(action, CliAction::Noop | CliAction::KeepNewer) {
        if action == CliAction::KeepNewer {
            if !g.json {
                ui::done(&format!(
                    "noo {current} is newer than the latest release {version} — keeping it (use --version {version} to install the release)"));
            } else {
                println!("{}", serde_json::json!({"status":"noop","version":current,"latest":version,"action":action.as_str()}));
            }
        } else if !g.json {
            ui::done(&noop_message(&current, pin.is_some()));
        } else {
            println!("{}", serde_json::json!({"status":"noop","version":current,"action":action.as_str()}));
        }
        // No swap, but a box can still be missing its completion (one
        // installed by enroll before 0.3.27, or a failed refresh) — install
        // when absent, never rewrite here.
        if let Some(p) = crate::shell_completion::ensure_installed(false) {
            if !g.json {
                println!("{}", ui::note(&format!("installed tab completion: {}", p.display())));
            }
        }
        if stack || nodes || seats {
            // No swap happened — this process IS the current build, so its
            // paired tag and assets are already the right ones.
            return run_fleet_stages(g, stack, nodes, seats, tag_override.as_deref(), force, skip_gw_key_check, allow_downgrade, allow_unserved, keep_served, recreate);
        }
        return Ok(0);
    }

    let asset = format!("noo-{target}");
    if !g.json { ui::step(&format!("downloading {asset} @ {version}")); }

    // Fetch the binary + its sha256 sidecar.
    let (bin, sha_line) = match download_asset(g, &version, &asset, base_url.as_deref()) {
        Ok(pair) => pair,
        // The class-specific cause and next step, not a
        // blanket "private repo" guess over whatever went wrong.
        Err(e) => fail(g.json, ExitCode::Generic, "download_failed", &e.summary(), Some(&e.hint())),
    };

    // Verify: the SIGNED manifest is the trust. The
    // sidecar is only a fallback for pre-signing releases, and only when the
    // operator says so — a mirror that serves a matching asset+sidecar pair
    // proves nothing about where the bytes came from.
    let expected = match fetch_signed_manifest(g, &version, base_url.as_deref()) {
        Ok(Some((manifest, sig))) => {
            if let Err(e) = crate::release_sig::verify(manifest.as_bytes(), &sig) {
                fail(g.json, ExitCode::Generic, "release_signature_invalid",
                    &format!("{} for {version}: {e} — refusing to install", crate::release_sig::MANIFEST),
                    Some("the release or the mirror serving it was altered; do not retry with --allow-unsigned"));
            }
            match crate::release_sig::manifest_sha_for(&manifest, &asset) {
                Some(h) => h,
                None => fail(g.json, ExitCode::Generic, "asset_not_in_manifest",
                    &format!("{asset} is not listed in the signed {} for {version} — refusing", crate::release_sig::MANIFEST), None),
            }
        }
        Ok(None) if allow_unsigned => {
            if !g.json { ui::warned(&format!("{version} carries no signed manifest — installing on the sidecar only (--allow-unsigned)")); }
            sha_line.split_whitespace().next().unwrap_or("").to_lowercase()
        }
        Ok(None) => fail(g.json, ExitCode::Generic, "unsigned_release",
            &format!("{version} publishes no signed {} — refusing to install", crate::release_sig::MANIFEST),
            Some("releases before 0.3.70 are unsigned: pass --allow-unsigned to pin one deliberately")),
        Err(e) => fail(g.json, ExitCode::Generic, "manifest_fetch_failed", &e.summary(), Some(&e.hint())),
    };
    let got = {
        let mut h = Sha256::new();
        h.update(&bin);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    if expected.is_empty() || expected != got {
        fail(g.json, ExitCode::Generic, "checksum_mismatch",
            &format!("sha256 mismatch (expected {expected}, got {got}) — refusing to install"),
            Some("the download may be corrupt or tampered; retry"));
    }

    // Atomically swap the running binary: write a temp in the SAME dir, chmod
    // 755, rename over the current exe. A failed download must never leave a
    // half-written binary — hence temp-then-rename, never truncate-in-place.
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => fail(g.json, ExitCode::Generic, "no_current_exe",
            &format!("cannot locate the running binary: {e}"), None),
    };
    match swap_binary(&exe, &bin) {
        Ok(()) => {}
        Err(e) => fail(g.json, ExitCode::Generic, "install_failed", &e,
            Some("if the install dir is root-owned, re-run with sudo or set NOO_INSTALL_DIR")),
    }

    if g.json {
        println!("{}", serde_json::json!({
            "status":"upgraded","from":current,"to":version,"path":exe.display().to_string(),
        }));
    } else {
        // Closing line of the CLI unit: blank line first (guide §5).
        ui::close_done(&format!("noo upgraded {current} → {version}"));
        // The installed path is the value a script captures.
        ui::value(&exe.display().to_string());
    }

    // #14: a standalone install's deploy slice (scripts, compose, templates)
    // rides the binary and is MATERIALISED into ~/.noo — swapping the binary
    // alone leaves the slice at the old version, so a script the new binary
    // invokes may simply not exist yet ("script not found" after every
    // upgrade until an onboard run happened to re-materialise; host8 hit it
    // twice on 2026-09-01). NOTE: this run still EXECUTES as the old binary;
    // re-exec the NEW one to materialise ITS assets, not ours.
    let sh = crate::onboard::standalone::default_home();
    if sh.join(".noo-standalone").is_file() {
        // `--json` so the NEW binary says whether it wrote the slice or left
        // it for the stack stage (i458 b: the slice moves with the pin).
        let out = Command::new(&exe)
            .args(["--json", "stack", "sync-assets"])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success());
        let status = out.as_ref().map(|o| sync_assets_status(&String::from_utf8_lossy(&o.stdout)));
        if let Some(status) = status {
            if !g.json {
                println!("{}", ui::note(&match status.as_deref() {
                    Some("deferred") => format!(
                        "deploy slice under {} stays at the stack's release until the stack stage moves it", sh.display()),
                    _ => format!("deploy slice refreshed under {}", sh.display()),
                }));
            }
        } else if !g.json {
            ui::warned("could not refresh the deploy slice");
            ui::guide(&[("noo onboard --only prereqs", "re-extracts the standalone deploy slice from this binary")]);
        }
    }

    // Refresh the installed shell completion from the NEW binary (finding
    // #55): install.sh drops the file once; upgrades left it frozen at the
    // install-day verb list (onboard/offboard invisible to tab on a box
    // installed at 0.2.16). Best-effort, silent on failure.
    // Both completion refreshes collapse into ONE note (at most three
    // notes hang under a ✓ — guide §5).
    let mut completion: Vec<String> = Vec::new();
    let legacy = std::path::PathBuf::from("/etc/bash_completion.d/pai");
    if legacy.exists() {
        if let Ok(out) = std::process::Command::new(&exe).args(["completions", "bash"]).output() {
            if out.status.success() && std::fs::write(&legacy, &out.stdout).is_ok() {
                completion.push(legacy.display().to_string());
            }
        }
    }
    // Install when MISSING, not only refresh when present: a box that got
    // its binary through enroll (not onboard) had no completion to refresh
    // (HOST3, 2026-09-01). shell_completion.rs is the one installer.
    if let Some(p) = crate::shell_completion::ensure_installed_with(&exe, true) {
        completion.push(p.display().to_string());
    }
    if !completion.is_empty() && !g.json {
        println!("{}", ui::note(&format!("tab completion refreshed: {}", completion.join(", "))));

    // A second `noo` earlier on PATH silently wins from here on. The
    // divergence is durable and self-deepening: on a Mac node the rail writes
    // /usr/local/bin/noo (node_fetch.rs hardcodes it) while a leftover
    // ~/.local/bin/noo keeps answering the shell — so the fleet reports the new
    // version, the terminal runs the old one, and the NEXT `noo upgrade`
    // upgrades the shadow rather than the copy the rail maintains. Seen on
    // host6 2026-09-05.
    if let Some(shadow) = shadowing_noo(&exe) {
        if !g.json {
            ui::warned(&format!(
                "another noo earlier on PATH will be used instead of the one just upgraded: \
                 {} runs, {} was upgraded",
                shadow.display(), exe.display()));
            ui::guide(&[("rm -f <the shadowing noo> && hash -r",
                "removes the stale copy so `noo` is the one this upgraded")]);
        }
    }
    }

    if stack || nodes || seats {
        // The running process is still the OLD build — its baked stack tag
        // and embedded assets are stale. Re-exec the binary we just
        // installed so the fleet stages use the NEW release's pairing.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let mut cmd = std::process::Command::new(&exe);
            // The token rides the environment ($NOO_TOKEN), never argv: a
            // command line is readable through /proc/<pid>/cmdline.
            if let Some(t) = &g.token { cmd.env("NOO_TOKEN", t); }
            cmd.args(stage2_args(g, &Stage2 {
                stack, nodes, seats_only, no_seats, tag: tag_override.as_deref(),
                force, skip_gw_key_check, allow_downgrade, allow_unserved, keep_served, recreate,
            }));
            let err = cmd.exec(); // only returns on failure
            fail(g.json, ExitCode::Generic, "reexec_failed",
                &format!("could not re-exec the new binary: {err}"),
                Some("run `noo upgrade --stage2 --stack`/`--nodes` manually"));
        }
        #[cfg(not(unix))]
        {
            fail(g.json, ExitCode::Generic, "unsupported_platform",
                "--stack/--nodes need unix re-exec", None);
        }
    }
    if !g.json {
        println!("{}", ui::note("stack images pair with this release"));
        ui::guide(&[
            ("noo upgrade --stack", "rolls the running stack to the paired images"),
            ("noo upgrade --nodes", "then restages every pull-capable node on the new bundle"),
        ]);
    }
    Ok(0)
}

// ── Controller self-upgrade ────────────────
//
// The upgrade family managed everything except the machine it runs on:
// --stack refuses repo checkouts, upgrade-agents excludes the controller
// (it IS the rail), and nothing touched the controller's own
// /usr/local/bin/{noo-node-agent,noo-hostd,noo-apply} — which drifted to
// three vintages on the very host that builds everyone else's bundles
// (2026-08-27). This is the manual recipe that fixed it, as a command.
//
// ATTENDED on purpose: installs go through `sudo install`, which prompts
// on the operator's terminal — the controller has no NOPASSWD and this
// command must never need one. Traps encoded from the live session:
//   - noo-hostd is a USER unit (`systemctl --user`; so was the retired
//     noo-host-watcher;
//     `sudo systemctl` answers "Unit not found", which reads like they
//     don't exist);
//   - the agent binary has no --version flag — probing it STARTS a second
//     agent; version truth is the hostd log stamp + the DB app_version;
//   - build-cross.sh selects the binary via BINARY= env, not argv.

fn sh(cmd: &str, dir: Option<&str>, envs: &[(&str, &str)]) -> Result<(), String> {
    let mut c = std::process::Command::new("bash");
    c.arg("-c").arg(cmd);
    if let Some(d) = dir {
        c.current_dir(d);
    }
    for (k, v) in envs {
        c.env(k, v);
    }
    let st = c.status().map_err(|e| format!("{cmd}: {e}"))?;
    if st.success() { Ok(()) } else { Err(format!("`{cmd}` exited {st}")) }
}

fn file_sha(path: &str) -> Option<String> {
    let out = std::process::Command::new("sha256sum").arg(path).output().ok()?;
    if !out.status.success() { return None; }
    String::from_utf8_lossy(&out.stdout).split_whitespace().next().map(String::from)
}

fn upgrade_controller(g: &Globals) -> Result<i32, Unhandled> {
    // Must run from a noomesh checkout — the builds and the applier
    // source live here.
    if !std::path::Path::new("node-agent-go/build-cross.sh").exists()
        || !std::path::Path::new("scripts/noo-apply.sh").exists()
    {
        fail(g.json, ExitCode::Usage, "not_checkout",
            "`noo upgrade --controller` must run from the checkout root \
             (node-agent-go/build-cross.sh and scripts/noo-apply.sh not found here)",
            None);
    }
    let arch = match std::process::Command::new("uname").arg("-m").output() {
        Ok(o) => match String::from_utf8_lossy(&o.stdout).trim() {
            "x86_64" => "amd64",
            "aarch64" | "arm64" => "arm64",
            other => {
                fail(g.json, ExitCode::Generic, "arch",
                    &format!("unsupported controller arch: {other}"), None);
            }
        },
        Err(e) => fail(g.json, ExitCode::Generic, "arch", &format!("uname failed: {e}"), None),
    };

    ui::step(&format!("building the controller daemons for {arch}"));
    if let Err(e) = sh(&format!("./build-cross.sh {arch}"), Some("node-agent-go"), &[]) {
        fail(g.json, ExitCode::Generic, "build", &e, None);
    }
    if let Err(e) = sh(&format!("./build-cross.sh {arch}"), Some("node-agent-go"),
        &[("BINARY", "noo-hostd")])
    {
        fail(g.json, ExitCode::Generic, "build", &e, None);
    }

    // Install what changed (sudo prompts on the operator's tty). sha-compare
    // first so a no-op upgrade needs no password at all.
    let installs: [(&str, String); 3] = [
        ("/usr/local/bin/noo-node-agent", format!("node-agent-go/noo-node-agent-{arch}")),
        ("/usr/local/bin/noo-hostd", format!("node-agent-go/noo-hostd-{arch}")),
        ("/usr/local/bin/noo-apply", "scripts/noo-apply.sh".to_string()),
    ];
    let mut changed: Vec<&str> = Vec::new();
    for (dst, src) in &installs {
        if file_sha(src).is_some() && file_sha(src) == file_sha(dst) {
            println!("{}", ui::note(&format!("{dst}: already current")));
            continue;
        }
        ui::step(&format!("installing {src} → {dst} (sudo may prompt)"));
        if let Err(e) = sh(&format!("sudo install -m 0755 {src} {dst}"), None, &[]) {
            fail(g.json, ExitCode::Generic, "install", &e, None);
        }
        changed.push(dst);
    }

    if changed.is_empty() {
        ui::done("no change: controller daemons already current, no restarts");
        return Ok(0);
    }

    // Restarts: the agent is a SYSTEM unit; hostd is a USER unit (it runs
    // as the operator, driving docker/compose on their behalf).
    if changed.contains(&"/usr/local/bin/noo-node-agent") {
        ui::step("restarting noo-node-agent (system unit, sudo)");
        if let Err(e) = sh("sudo systemctl restart noo-node-agent", None, &[]) {
            fail(g.json, ExitCode::Generic, "restart", &e, None);
        }
    }
    if changed.contains(&"/usr/local/bin/noo-hostd") {
        ui::step("restarting noo-hostd (user unit)");
        if let Err(e) = sh("systemctl --user restart noo-hostd", None, &[]) {
            fail(g.json, ExitCode::Generic, "restart", &e, None);
        }
    }
    // The bash host watcher is RETIRED and no longer shipped (noo-hostd
    // took its spool). This used to `systemctl --user restart
    // noo-host-watcher` unconditionally — and restart STARTS a stopped
    // unit, so every controller self-upgrade put a second executor on
    // noo-hostd's spool, the one thing onboard's stop_watcher exists to
    // prevent. A watcher still running now is a leftover: say so and how
    // to stop it, never restart it.
    if sh("systemctl --user is-active --quiet noo-host-watcher", None, &[]).is_ok() {
        ui::warned(
            "the retired noo-host-watcher is still running beside noo-hostd — two executors claim from one spool; \
             stop it: systemctl --user disable --now noo-host-watcher",
        );
    }

    // Verify what can be verified locally; the fleet view is one command away.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let units = [("noo-node-agent", false), ("noo-hostd", true)];
    for (unit, user) in units {
        let cmd = if user {
            format!("systemctl --user is-active {unit}")
        } else {
            format!("systemctl is-active {unit}")
        };
        let ok = sh(&format!("{cmd} >/dev/null"), None, &[]).is_ok();
        if ok {
            ui::done(&format!("{unit} {}", ui::state("running")));
        } else {
            ui::failed(&format!("{unit} is not active — check its journal"), None);
        }
    }
    if let Some(line) = super::mesh::hostd_start_line(std::path::Path::new(crate::host_spool::DIR)) {
        println!("{}", ui::note(&line));
    }
    ui::done("controller daemons upgraded");
    ui::guide(&[
        ("noo cluster status", "verify the agent re-registered: bus connected, fresh heartbeat"),
        ("noo cluster logs <node>", "if it did not, the agent log on that node names the cause"),
    ]);
    Ok(0)
}

// ── Fleet stages ──────

/// Refuse to push a node bundle NEWER than the running gateway.
///
/// Node agents publish job completions on `events.job.<kind>.<node_id>`
/// A gateway from before that filters
/// `events.job.*`, and `*` matches exactly ONE token — so it does not match
/// the node-scoped subject at all. A node upgraded ahead of the gateway has
/// every completion silently ignored and every job reaped as a timeout:
/// jobs run, the node's own log shows them completing, and the controller
/// calls them failed. Nothing names the cause, and the symptom appears on
/// the node just touched while the fault is on the machine that was not.
///
/// The check is DELIBERATELY ASYMMETRIC. Gateway NEWER than nodes is the
/// safe direction and is not refused: the new gateway filters
/// `events.job.>`, which matches both subject shapes, precisely so a fleet
/// can sit mixed while the nodes are walked. A symmetric "versions must
/// match" guard would block the staged rollout it exists to protect.
///
/// Unknown on either side (a dev build, a hand-rolled container) skips the
/// check rather than guessing — this refuses a known-bad ordering, it does
/// not assert a known-good one.
fn gateway_older_than_bundle(force: bool) -> Option<String> {
    let bundle = std::env::var("NOO_IMAGE_TAG").unwrap_or_default();
    let bundle = bundle.trim();
    if bundle.is_empty() {
        return None;
    }
    bundle_gate(bundle, running_gateway_tag(), force)
}

/// [`gateway_older_than_bundle`] over what docker said about the gateway.
fn bundle_gate(bundle: &str, gateway: GatewayTag, force: bool) -> Option<String> {
    let running = match gateway {
        GatewayTag::Tag(t) => t,
        GatewayTag::Unknown => return None,
        // A hung mount under the gateway is not "unknown": nodes are not
        // touched until the storage answers (i1149). --force overrides the
        // version ordering, not a mount that does not answer.
        GatewayTag::TimedOut { secs } => return Some(gateway_hung_message(secs)),
    };
    if !version_less_than(&running, bundle) {
        return None;
    }
    if force {
        ui::warned(&format!(
            "gateway is {running} but the node bundle carries {bundle} — proceeding on --force; \
             completions from upgraded nodes will be dropped until the gateway is rolled"
        ));
        return None;
    }
    Some(format!(
        "the gateway is running {running} but the node bundle carries {bundle}. Upgrading nodes \
         first makes the gateway drop their job completions — the jobs run, the node logs them \
         complete, and the controller reaps them as timeouts. Roll the stack first, then nodes \
         (`noo upgrade --all` does both in that order); --force overrides"
    ))
}

/// What asking docker for the running gateway's image came to.
#[derive(Debug, PartialEq, Eq)]
enum GatewayTag {
    /// The tag of the image the container was created from.
    Tag(String),
    /// Docker is unreachable, the container is absent, or the ref carries no
    /// recognisable tag: nothing to judge.
    Unknown,
    /// `docker inspect` did not answer within the bound: a mount the
    /// container binds may be hung (i1149). Never folded into `Unknown`.
    TimedOut { secs: u64 },
}

/// The tag of the image the running gateway container was created from,
/// asked with a bounded `docker inspect`.
fn running_gateway_tag() -> GatewayTag {
    let name = crate::envfile::container("gateway");
    let limit = Duration::from_secs(crate::bounded::INSPECT_SECS);
    gateway_tag_from(&crate::bounded::docker(&["inspect", &name, "--format", "{{.Config.Image}}"], limit))
}

/// What a bounded `docker inspect --format {{.Config.Image}}` of the gateway said.
fn gateway_tag_from(b: &crate::bounded::Bounded) -> GatewayTag {
    use crate::bounded::Bounded;
    match b {
        Bounded::TimedOut { secs } => GatewayTag::TimedOut { secs: *secs },
        Bounded::SpawnFailed(_) => GatewayTag::Unknown,
        Bounded::Answered(out) if !out.status.success() => GatewayTag::Unknown,
        Bounded::Answered(out) => match image_tag(String::from_utf8_lossy(&out.stdout).trim()) {
            Some(t) => GatewayTag::Tag(t),
            None => GatewayTag::Unknown,
        },
    }
}

/// The one line when the gateway's `docker inspect` did not answer: the bind
/// sources are the data roots from the environment (`NOO_DATA_ROOT`,
/// `MODELS_DIR`, `HF_CACHE_DIR`), because inspect is the call that hung.
fn gateway_hung_message(secs: u64) -> String {
    crate::bounded::inspect_hung_message(&crate::envfile::container("gateway"), secs, &crate::bounded::env_roots())
}

/// `ghcr.io/…/gateway:v0.2.21@sha256:…` → `v0.2.21`; `None` for a ref with
/// no version-shaped tag.
fn image_tag(image: &str) -> Option<String> {
    let no_digest = image.split('@').next()?;
    let tag = no_digest.rsplit_once(':').map(|(_, t)| t.to_string())?;
    (tag.starts_with('v') && tag.chars().nth(1).is_some_and(|c| c.is_ascii_digit())).then_some(tag)
}

/// i1149: refuse BEFORE touching anything when the storage the stack binds
/// does not answer. Two bounded asks, neither able to hang the upgrade: a
/// child `stat` (5 s) of every network mount under the data roots
/// (`NOO_DATA_ROOT`, `MODELS_DIR`, `HF_CACHE_DIR`), then `docker inspect` of
/// the gateway (30 s), whose container binds those roots. A hard NFS mount
/// that lost its server blocks both in D state; before this the upgrade
/// printed `# Stack` and sat silent for hours.
fn refuse_when_storage_hangs(g: &Globals) {
    if let Some(msg) = storage_refusal(&crate::bounded::probe_data_roots(), running_gateway_tag) {
        fail(g.json, ExitCode::Generic, "hung_mount", &msg, None);
    }
}

/// The refusal, or `None`: a hung mount first (the gateway is not asked
/// then, so a refusal never costs a second wait), else a gateway whose
/// inspect did not answer.
fn storage_refusal(mounts: &[(crate::bounded::Mount, bool)], gateway: impl FnOnce() -> GatewayTag) -> Option<String> {
    if let Some(msg) = crate::bounded::hung_mount_refusal(mounts) {
        return Some(msg);
    }
    match gateway() {
        GatewayTag::TimedOut { secs } => Some(gateway_hung_message(secs)),
        GatewayTag::Tag(_) | GatewayTag::Unknown => None,
    }
}

/// `v0.2.19 < v0.2.21`. Compares numeric components; a component that does
/// not parse makes the comparison give up (returns false — do not refuse on
/// something we cannot read).
fn version_less_than(a: &str, b: &str) -> bool {
    let parse = |s: &str| -> Option<Vec<u64>> {
        s.trim_start_matches('v').split('.').map(|p| p.parse::<u64>().ok()).collect()
    };
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => x < y,
        _ => false,
    }
}

/// The stack is up and healthy: have the gateway that is serving now hash
/// every tar this roll staged, waiting for it (a 20 minute budget; never
/// fails the roll). The in-process hash of the gateway the roll replaced is
/// gone, and a node's pinned start refuses on "still hashing" (i1167a).
fn warm_release_digests(g: &Globals) {
    crate::commands::image_stage::warm_release_tars(g, &crate::commands::image_stage::staged_release_tag());
}

/// Run the requested fleet stages from a binary whose paired tag/assets are
/// current (either freshly re-exec'd, or already-current with no swap).
fn run_fleet_stages(g: &Globals, stack: bool, nodes: bool, seats: bool, tag_override: Option<&str>, force: bool, skip_gw_key_check: bool, allow_downgrade: bool, allow_unserved: bool, keep_served: bool, recreate: bool)
    -> Result<i32, Unhandled>
{
    // i1521a: before anything is staged (the stack too), the nodes to be
    // rolled that are the only server of a model class or embedding space are
    // named; with --keep-served they refuse the roll, and so do a view that
    // cannot be read and views that show nobody serving. Who serves what is
    // kept for the node phase, which starts on a gateway that has just
    // restarted. `--nodes` alone names them from the stagger's own read,
    // which every roll makes, and which refuses too before a node is staged.
    let mut notice = super::roll_stagger::Notice::new(stack, keep_served);
    if nodes {
        // The node phase's waits, read once and before the stack stage: a
        // value that is refused stops the roll with nothing changed.
        match notice.read_timing(&crate::commands::addons::config_path(), g.json) {
            Ok(Some(row)) if g.json => println!("{row}"),
            Ok(Some(line)) => ui::say(&ui::note(&line)),
            Ok(None) => {}
            Err(why) => fail(g.json, ExitCode::Generic, "invalid_value", &why,
                Some("correct it in noomesh.yaml, or take the section out to roll with the default waits")),
        }
    }
    if nodes && (stack || keep_served) {
        let rail = crate::http::get_json_opt(g, "/api/security/bootstrap-tokens", true, 15)
            .and_then(|doc| doc.get("tokens").and_then(|t| t.as_array()).map(|toks| rail_names_of(toks)));
        let me = rail.as_deref().and_then(local_agent_node);
        let seen = notice.read_before(g, rail.as_deref(), me.as_deref());
        if let Some(r) = notice.refusal(&seen, false) {
            r.print(g);
            return Ok(super::roll_stagger::REFUSED);
        }
        if let Some(r) = notice.refusal_none_before() {
            r.print(g);
            return Ok(super::roll_stagger::REFUSED);
        }
        notice.say(g, &seen);
    }
    let mut rc = 0;
    let mut failed_stage = "";
    let mut roll_started: Option<i64> = None;
    // How the roll left the stack: said when it is up, and once more when the
    // whole run ends.
    let mut rolled = RollVerdict::default();
    let mut roll_baseline = crate::commands::cluster_verify::restart_loops::Baseline::default();
    // The node-image staging started inside upgrade_stack (overlapping the
    // launcher). It is joined AFTER the gateway health wait below, so the
    // 20-40 s wait overlaps the last exports; every path that leaves this
    // function with it still live joins it first (StageRun also joins on drop).
    let mut staging: Option<crate::commands::image_stage::StageRun> = None;
    // `--stack` alone is one unit of work; anything with `--nodes` has at
    // least Gateway · CLI Assets · Nodes, so every stage gets its phase.
    let phased = nodes || seats;
    // i277f: the doors' tool catalogue before the roll (None from a gateway
    // that does not report it, or none running).
    let catalogue_before = if stack { mcp_catalogue(g) } else { None };
    if stack {
        if phased && !g.json { println!("{}", ui::phase("Stack")); }
        roll_started = Some(crate::commands::cluster_verify::now_unix());
        // What each stack container's restart count was when the roll
        // started: the post-roll gate judges only the restarts made during it.
        roll_baseline = crate::commands::cluster_verify::restart_loops::snapshot(
            &crate::commands::cluster_verify::restart_loops::real_docker, &crate::envfile::container_prefix());
        // The containers the launcher stops on purpose are recorded here, so
        // the gate never reads one as a crash of the roll.
        let stops = launcher_stops_file(g);
        let (stack_rc, run, gpu) = upgrade_stack(g, tag_override, force, skip_gw_key_check, allow_downgrade, recreate, stops.as_ref().map(|(_, f)| f.as_path()))?;
        if let Some((dir, file)) = stops {
            match crate::commands::cluster_verify::restart_loops::read_intended(&file) {
                Ok(s) => roll_baseline.1 = s,
                Err(e) => if !g.json {
                    eprintln!("{}", ui::status_line(Glyph::Warn, &format!(
                        "the launcher's record of the containers it stopped could not be read ({e}); \
                         each is judged by its state alone")));
                },
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
        // A container the GPU holds is down for that reason, not a crash.
        roll_baseline.1.0.extend(gpu.held().iter().map(|h| {
            (h.id.clone(), crate::commands::cluster_verify::restart_loops::HELD_BY_GPU.to_string())
        }));
        rolled = gpu;
        rc = stack_rc;
        staging = run;
        if rc != 0 {
            // upgrade_stack joins on its failure paths, so this is normally
            // None; a live run is joined here rather than dropped.
            if let Some(st) = staging.take() { st.finish(g); }
            failed_stage = "stack";
        }
        else if !nodes && !seats {
            // The roll returns the moment compose is up; the gateway reports
            // healthy 20-40 s later. `noo upgrade --stack` used to return
            // inside that window, so the very next command — `noo cluster
            // provision host8 --wait`, 2026-09-18 — met "connection refused"
            // and failed. With `--nodes` the Gateway phase below already
            // waits; without it, wait here, so "Stack now on" means serving.
            if phased && !g.json { println!("{}", ui::phase("Gateway")); }
            let waited = wait_for_gateway(g, 180);
            if let Some(st) = staging.take() { st.finish(g); }
            if let Err((why, remedy)) = waited {
                ui::close_failed(
                    &format!("{why} within 180s after the stack roll"),
                    Some(remedy),
                );
                rc = 1;
                failed_stage = "stack";
            } else if !post_roll_restart_loops_clear(g, roll_started, &roll_baseline) {
                rc = 1;
                failed_stage = "stack";
            } else {
                // Nodes pick up the new pins on their own from here.
                warm_release_digests(g);
            }
        }
    }
    if (nodes || seats) && rc == 0 {
        // The stack stage just recreated the gateway; it reports healthy
        // ~20-40 s later. Running the nodes stage the same instant hit
        // "cannot reach gateway: unexpected end of file" (host8,
        // 2026-09-03) and exited before any resume hint could print. A
        // bare `--nodes` typed right after a start meets the same thing:
        // one Gateway phase covers both, with a longer budget after a roll.
        if !g.json { println!("{}", ui::phase("Gateway")); }
        let budget = if stack { 180 } else { 60 };
        let waited = wait_for_gateway(g, budget);
        // Joined whether or not the gateway came up, and BEFORE the stage
        // record (lock_stage_failures) is read below: it is written when the
        // staging pass ends.
        if let Some(st) = staging.take() { st.finish(g); }
        if let Err((why, remedy)) = waited {
            ui::close_failed(
                &format!("{why} within {budget}s{}", if stack { " after the stack roll" } else { " — is the stack running?" }),
                Some(remedy),
            );
            rc = 1;
            failed_stage = "nodes";
        } else if !post_roll_restart_loops_clear(g, roll_started, &roll_baseline) {
            // The node phase never starts on a stack whose core container
            // restart-loops (0.6.4 redis AOF, 2026-10-16).
            rc = 1;
            failed_stage = "stack";
        } else if let Some(err) = gateway_older_than_bundle(force) {
            ui::close_failed(&err, Some("noo upgrade --stack"));
            rc = 1;
            failed_stage = "nodes";
        } else if let Some(err) = if !nodes { None } else { lock_stage_blocker(
            g,
            &crate::commands::image_stage::lock_stage_failures(&crate::commands::provision::release_var("NOO_IMAGE_TAG")),
            force,
        ) } {
            // Nodes on the rail pull their images from the controller's
            // store; rolling them on top of a failed stage strands them.
            ui::close_failed(&err, Some("noo cluster sync-images --stage-only --lock"));
            rc = 1;
            failed_stage = "nodes";
        } else {
            // The new gateway has hashed nothing: the pre-launch pre-warm hit
            // the gateway this roll replaced. Wait for the digests BEFORE the
            // node phase, so a node's first pinned start gets a 200 (i1167a).
            warm_release_digests(g);
            let mut early_seats = None;
            if nodes {
                rc = upgrade_nodes(g, allow_unserved, if seats { Some(&mut early_seats) } else { None }, &mut notice)?;
                if rc != 0 { failed_stage = "nodes"; }
            }
            // Kiosk seats AFTER the nodes (i77), whatever the nodes did: a
            // node that failed to apply is no reason to leave a display on
            // the old CLI. With no seat enrolled this stages nothing.
            if seats {
                let seats_rc = crate::commands::kiosk_seat::upgrade_seats(g, early_seats);
                if seats_rc != 0 && rc == 0 {
                    rc = seats_rc;
                    failed_stage = "seats";
                }
            }
        }
    }
    if rc != 0 && !g.json {
        // Every stage is idempotent, so the honest hint is the SAME verb
        // again: the CLI stays current, the stack re-pulls on the moved pin
        // (the lock is re-verified), nodes that already applied re-register
        // in seconds. Pointing at `noo stack start` (the old hint) dropped
        // the operator out of the flow and skipped the nodes stage.
        let stages = if stack && nodes { "--all" } else if nodes { "--nodes" } else if stack && seats { "--stack --seats" } else if seats { "--seats" } else { "--stack" };
        let mut resume = super::roll_stagger::roll_command(stages, keep_served);
        if let Some(t) = tag_override { resume.push_str(&format!(" --tag {t}")); }
        ui::close_failed(&format!("upgrade stopped at the {failed_stage} stage — fix the cause above, then resume"), Some(&resume));
        eprintln!("{}", ui::note("stages are idempotent — the CLI stays current, the stack re-pulls on the moved pin, nodes restage"));
    }
    // i10a: a hint, never an action. A controller whose state is not on an
    // encrypted volume is told how to move it (or to record the opt-out);
    // `upgrade` itself never migrates.
    if rc == 0 && stack && !g.json {
        if let Some(h) = crate::commands::at_rest_migrate::upgrade_hint() {
            println!("{}", ui::note(&h));
        }
        if let Some(h) = catalogue_hint(catalogue_before.as_deref(), mcp_catalogue(g).as_deref()) {
            println!("{}", ui::note(h));
        }
    }
    match closing(rc, &rolled, g.json, phased || ui::quiet()) {
        Closing::Nothing => {}
        Closing::Json(v) => println!("{v}"),
        // --quiet drops every other line of a roll that worked, not this one.
        Closing::Warn { line, .. } if ui::quiet() => ui::say_err(&ui::status_line(Glyph::Warn, &line)),
        Closing::Warn { line, next } => {
            ui::close_warned(&line);
            if next {
                ui::guide(&rolled.next_steps());
            }
        }
    }
    Ok(rc)
}

/// How the launcher left the stack.
#[derive(Debug, Default, PartialEq, Eq)]
enum RollVerdict {
    #[default]
    Clean,
    /// Up, with these services without the GPU; `held` are the containers that
    /// are down for it.
    Degraded { services: Vec<gpu_recover::NoGpu>, held: Vec<gpu_recover::Hold> },
    /// Up, but the launcher's record cannot be read: which services run
    /// without the GPU is not known, beyond the held ones.
    Unknown { why: String, held: Vec<gpu_recover::Hold> },
    /// Not up: the roll stops here.
    Stop { message: String, hint: &'static str },
}

/// The roll's decision, from the launcher's exit, its report of what it left
/// out and its record of the services without the GPU. Pure.
fn roll_verdict(code: Option<i32>, report: &str, record: Result<Vec<gpu_recover::NoGpu>, String>, tag: &str) -> RollVerdict {
    let Some(held) = gpu_recover::launcher_settled(code, report) else {
        return if code == Some(LAUNCHER_EXIT_STACK_PARTIAL) {
            RollVerdict::Stop { message: stuck_stack_message(report, tag), hint: "noo upgrade --stack   # after the reboot" }
        } else {
            let message = format!("launcher exited with {} twice; the pin IS moved to {tag}", code.unwrap_or(-1));
            RollVerdict::Stop { message, hint: "noo stack logs" }
        };
    };
    match record {
        Err(why) => RollVerdict::Unknown { why, held },
        Ok(r) => {
            let services = gpu_recover::degraded_after(r, &held);
            if services.is_empty() { RollVerdict::Clean } else { RollVerdict::Degraded { services, held } }
        }
    }
}

impl RollVerdict {
    fn held(&self) -> &[gpu_recover::Hold] {
        match self {
            RollVerdict::Degraded { held, .. } | RollVerdict::Unknown { held, .. } => held,
            RollVerdict::Clean | RollVerdict::Stop { .. } => &[],
        }
    }

    /// The services known to run without the GPU.
    fn services(&self) -> Vec<gpu_recover::NoGpu> {
        match self {
            RollVerdict::Degraded { services, .. } => services.clone(),
            RollVerdict::Unknown { held, .. } => gpu_recover::degraded_after(Vec::new(), held),
            RollVerdict::Clean | RollVerdict::Stop { .. } => Vec::new(),
        }
    }

    /// What a stack that is up lacks, to follow "stack now on <tag>, "; `None`
    /// when it lacks nothing.
    fn lacks(&self) -> Option<String> {
        let known = gpu_recover::words(&self.services());
        match self {
            RollVerdict::Clean | RollVerdict::Stop { .. } => None,
            RollVerdict::Degraded { .. } => Some(format!("without the GPU: {known}")),
            RollVerdict::Unknown { why, .. } => {
                let known = if known.is_empty() { known } else { format!("; {known}") };
                Some(format!("but it cannot be told which services run without the GPU ({why}){known}"))
            }
        }
    }

    /// The `--json` line of a run whose stack is up and lacks something.
    /// `unknown`: why the services are not all known, else null.
    fn json(&self, line: &str) -> serde_json::Value {
        let unknown = if let RollVerdict::Unknown { why, .. } = self { Some(why) } else { None };
        serde_json::json!({"gpu_degraded": {
            "services": self.services().iter().map(gpu_recover::NoGpu::json).collect::<Vec<_>>(),
            "unknown": unknown,
            "warnings": [line],
            "next": self.next_steps().iter().map(|(cmd, _)| crate::output::next_cmd(cmd, &[])).collect::<Vec<_>>(),
        }})
    }

    /// What to run once the GPU answers again. `noo stack gpu-recover` moves
    /// two services only, so it is offered when one of them is known to be
    /// without the GPU.
    fn next_steps(&self) -> Vec<(&'static str, &'static str)> {
        let mut next = vec![("noo stack start", gpu_recover::REBOOTED)];
        if gpu_recover::any_recoverable(&self.services()) {
            next.insert(0, ("noo stack gpu-recover", "once the GPU answers: puts the embedder and the GPU exporter back on it"));
        }
        next
    }
}

/// How a whole run ends when its stack lacks something.
#[derive(Debug, PartialEq)]
enum Closing {
    Nothing,
    Json(serde_json::Value),
    /// `next`: with the commands to run. A run that stopped has its own.
    Warn { line: String, next: bool },
}

/// The last word of a run on its stack. `said_again`: the run had more to say
/// after "stack now on <tag>", or that line was not shown. Pure.
fn closing(rc: i32, rolled: &RollVerdict, json: bool, said_again: bool) -> Closing {
    let Some(lacks) = rolled.lacks() else { return Closing::Nothing };
    let line = format!("the stack is up, {lacks}");
    if json {
        Closing::Json(rolled.json(&line))
    } else if said_again {
        Closing::Warn { line, next: rc == 0 }
    } else {
        Closing::Nothing
    }
}

/// The gateway's MCP tool-catalogue digest (`/health`, authenticated).
fn mcp_catalogue(g: &Globals) -> Option<String> {
    crate::http::get_json_opt(g, "/health", true, 5)?
        .get("mcp_catalogue")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Connected MCP clients keep the tool list they fetched at connect. The
/// doors can tell only a client that holds a legacy MCP session
/// (`mcp_session::with_list_changed`), and Claude Code speaks the sessionless
/// revision (every door call of 2026-11-15 was `2026-07-28`), so after the
/// 0.6.24 roll no client was told and each called the mailbox tools with the
/// old schema. Every client must reconnect. Said only when both readings
/// exist and differ: a gateway too old to report one says nothing.
fn catalogue_hint(before: Option<&str>, after: Option<&str>) -> Option<&'static str> {
    match (before, after) {
        (Some(b), Some(a)) if a != b => Some(
            "the MCP tool list changed: every MCP client must reconnect, or it keeps the old list (Claude Code: /mcp → reconnect each noomesh server; Codex: restart it)",
        ),
        _ => None,
    }
}

/// Normalize a stack tag: `stack-v0.1.74` / `v0.1.74` / `0.1.74` → `v0.1.74`.
fn norm_stack_tag(t: &str) -> String {
    let t = t.trim().trim_start_matches("stack-");
    if t.starts_with('v') { t.to_string() } else { format!("v{t}") }
}

/// Bump the standalone install to this build's paired stack release:
/// refresh embedded assets, upsert the NOO_IMAGE_TAG pin, re-run the
/// launcher (compose recreates the containers that are out of line: a moved
/// config hash, which a new image ref, env or label moves, or a changed
/// `noo.inputs` label, which a changed secret or mounted config file moves;
/// `noo upgrade --recreate` recreates every one. On a standalone box compose
/// owns every container, so this is the blessed path, unlike repo/reconciler
/// installs).
/// Step 0.5 of `upgrade --stack` — see the call site. Refuses the roll (before
/// anything has moved) when users.conf names a variable and cannot be
/// re-rendered without minting; says nothing when the file is already clean.
fn rerender_nats_users_for_roll(g: &Globals, root: &std::path::Path) {
    use crate::commands::nats_users as nu;
    match nu::rerender_for_roll(g, root) {
        Ok(None) => {}
        Ok(Some(out)) => {
            let reloaded = out.reloaded;
            if !g.json {
                ui::done(&format!(
                    "users.conf re-rendered without the retired shared NATS user ({} principals, none re-minted){}",
                    out.users,
                    if reloaded { "; noo-nats reloaded" } else { "" }
                ));
            }
        }
        Err(e) => fail(
            g.json,
            ExitCode::Generic,
            "nats_users_rerender",
            &format!(
                "{} still names the retired shared NATS user, and it could not be re-rendered: {e} — \
                 nothing was rolled (the new compose no longer hands nats that variable, and NATS \
                 would refuse the file). Render it, then re-run noo upgrade --stack",
                nu::USERS_CONF
            ),
            Some("noo cluster nats-users render"),
        ),
    }
}

/// Step 2.65 of `upgrade --stack` — see the call site. Best-effort: an add-on
/// without its own principal presents the worker for one more release (the
/// fallback), so a failure here warns with the verb and never stops the roll.
fn reconcile_addon_nats_principals(g: &Globals, root: &std::path::Path) {
    use crate::commands::nats_users as nu;
    match nu::reconcile_addon_principals(g, root) {
        Ok(None) => {}
        Ok(Some(out)) => {
            let reloaded = out.reloaded;
            if !g.json {
                ui::done(&format!(
                    "add-on NATS principals rendered ({} principals{}){}",
                    out.users,
                    if out.minted.is_empty() { String::new() } else { format!("; minted {}", out.minted.join(", ")) },
                    if reloaded { "; noo-nats reloaded" } else { "" }
                ));
            }
        }
        Err(e) => if !g.json {
            ui::warned(&format!(
                "could not give the add-ons their own NATS principals ({e}) — they present the worker \
                 principal for this release; run: noo cluster nats-users render"
            ));
        },
    }
}

/// `noo upgrade --stack` as a LITERAL, ORDERED list of phases. Read this
/// function for the order; each phase owns its own behaviour, messages and
/// exit codes (all unchanged from when this was one 560-line body).
///
/// The invariants the order encodes (each is pinned by a source-reading test
/// that reads THIS body, so reordering a line here fails it):
///
/// 1. Nothing moves before every refusal has run. Everything above the mint
///    block (`mint_audit_key`) only reads, refuses, or pulls images by digest;
///    the first phase that writes is `mint_audit_key`.
/// 2. The rollback/DB preflight (`preflight_db_compat`) is the FIRST refusal
///    that needs the network, ahead of the service-key check, so a downed
///    gateway after a failed roll does not hide it. No flag bypasses it.
/// 3. The missing-lock refusal precedes the add-on preflight, and the add-on
///    pins land in the same step as stack.lock (`move_pin`).
/// 4. Everything that mints (audit key, bus keys, system credentials, Postgres
///    role leaves) runs before the slice refresh, the pin and the launcher.
/// 5. Node images are staged from the verified lock after the last refusal
///    that could abort the roll and BEFORE the launcher, overlapping it; the
///    run is handed back to the caller (`run_fleet_stages`) to join.
/// 6. The launcher is last. A failure after the pin moved says so.
///
/// Why the un-wrapped steps sit where they do (comments kept from the body):
///
/// - migrate_retired_yaml_gates (0.)
///   0. Move any RETIRED gate key out of noomesh.yaml BEFORE the roll,
///   while the old gateway is still up to accept the write.
/// - rerender_nats_users_for_roll (0.5)
///   0.5 Re-render users.conf WITHOUT the retired shared NATS user, before
///   anything moves. The compose this
///   binary materialises hands nats no NATS_USER/NATS_PASSWORD; a
///   users.conf an older CLI rendered still names them, and NATS refuses
///   to parse it — the stack-v0.2.78 outage. Store-first, idempotent,
///   mints nothing; the HUP makes the RUNNING server drop the shared
///   user now, which is safe because nothing may present it (verify
///   with /connz?auth=1 first — the runbook's step). The launcher's
///   pre-`up` check refuses the start if this did not happen.
/// - reconcile_storage_dirs (1.9)
///   1.9. Create every data directory THIS release's compose binds that an
///   upgraded install never made (0.6.16: `tempo`; onboarding's storage
///   step made the rest). Before the pin moves, so a directory that cannot
///   be created refuses with nothing moved; the launcher's bind check would
///   otherwise refuse after the pin, naming `noo onboard --only storage`.
///   THIS release = this CLI's compiled list plus, from the verified lock,
///   any directory the target stack names that this CLI does not (a
///   `--tag` roll to another stack, i467). A lock-only name is checked here
///   (name, nesting, beneath its root, no symlink) and refuses before
///   anything is created when it fails; it is created with its root's owner.
/// - reconcile_service_certs (2.5)
///   2.5. Reconcile service certs a NEW release's compose expects but an
///   upgraded (not freshly onboarded) install never issued — see
///   reconcile_service_certs. Before the launcher, so the leaf exists
///   before Docker can create the bind-mount source as root.
/// - reconcile_grafana_door (2.55)
///   2.55. Grafana single sign-on and its door: an install
///   onboarded before this has no GRAFANA_ROOT_URL, so SSO is off. Before
///   2.6, so a re-issued grafana leaf reaches pki/public/ in this roll.
/// - sync_gateway_pki_view (2.6)
///   2.6. The gateway's certificate-only view. A release
///   with this compose mounts `pki/public/{nodes,services}` and
///   `pki/sso` into the gateway instead of the PKI root; an upgraded
///   install has never had `public/`. Laid down HERE, as the operator,
///   before the launcher: its bind-source check refuses a missing
///   source, and Docker would otherwise create it as root.
/// - voice_models::stage_if_on (2.65)
///   2.65. The voice add-on's models, while voice is on (i105): the
///   containers mount them read-only and run offline, so the controller
///   stages them here, before the launcher (whose bind check needs the
///   mount sources). Best effort: a failure is printed with its
///   `noo models pull` line and never aborts the roll.
/// - reconcile_addon_nats_principals (2.66)
///   2.66. Each declared add-on its own NATS principal (i70 residue). After
///   step 1 (this release's trellion overlay) and step 2 (the add-on
///   pins, so a licensed add-on's bundle is the one being rolled to),
///   before the launcher recreates the add-ons with their password.
/// - host_spool::settle_env (2.67)
///   2.67. `NOO_HOST_GID`, the group the gateway writes the host spool with.
///   The launcher's bind check then gives the directory that group.
/// - start_stage_release_images (2.7)
///   2.7. Stage the release's node images on the artifact rail, while the
///   old gateway still serves: it is controller-only work (registry pull +
///   docker save) and used to sit AFTER the roll, ahead of the nodes
///   phase. It uses the lock bytes verified above for `tag` (not .env,
///   which still names the running release). Best-effort: a failure
///   warns per image and is recorded for the nodes stage's
///   lock_stage_blocker; it never aborts the roll. The prune below keeps
///   `tag`, so it cannot delete what was just staged.
///   It runs on a thread OVERLAPPING the launcher's compose pull/recreate
///   and the caller's gateway health wait; it is handed back to
///   run_fleet_stages to join. The failure paths below join it here.
///
/// The phase functions follow, in list order.
fn upgrade_stack(g: &Globals, tag_override: Option<&str>, force: bool, skip_gw_key_check: bool, allow_downgrade: bool,
    recreate: bool, stops: Option<&std::path::Path>)
    -> Result<(i32, Option<crate::commands::image_stage::StageRun>, RollVerdict), Unhandled>
{
    // What and whether: nothing below writes anything.
    let root = standalone_root(g);
    let tag = resolve_target_tag(g, tag_override);
    refuse_below_secrets_floor(g, &tag);
    refuse_install_without_core_secrets(g, &root);
    refuse_plaintext_install(g, &root);
    refuse_unusable_host_gid(g, &root);
    let prev = pinned_tag(&root);
    let force_recreate = roll_forces_recreate(recreate, &prev, &tag);
    let roll = Roll { prev, root, tag, force_recreate };
    refuse_unrequested_downgrade(g, &roll, tag_override, force);
    announce_roll(&roll);
    let target_stack_lock = preflight_db_compat(g, &roll);
    preflight_service_keys(g, &roll, skip_gw_key_check);
    refuse_unlocked_dist_roll(g, &roll, target_stack_lock.as_deref());
    let addon_prep = addon_preflight(g, &roll.root, &roll.tag, target_stack_lock.as_deref(), allow_downgrade);

    // Mint what this release needs, before anything moves.
    mint_audit_key(g, &roll);
    mint_integration_key(g, &roll);
    mint_bus_keys(g, &roll);
    mint_system_credentials(g, &roll);
    issue_pg_role_leaves(g);
    retire_legacy_addon_leaves(g);
    warn_door_node_id(g, &roll);

    // Prepare the install, then move the pin.
    migrate_retired_yaml_gates(g, &roll.root);
    rerender_nats_users_for_roll(g, &roll.root);
    // The last refusal before the pin. Its names come from this binary's
    // compiled STORAGE_SUBDIRS, not from the slice.
    reconcile_storage_dirs(g, &roll.root, &roll.tag, target_stack_lock.as_deref());
    // i458 (b): the deploy slice moves WITH the pin. Written after every
    // refusal above, so a refused roll leaves the old release's compose and
    // scripts over the old images (ctrl, 0.6.16: CLI and slice 0.6.16 over
    // 0.6.15 images after the storage refusal).
    refresh_deploy_slice(g, &roll);
    move_pin(g, &roll, target_stack_lock.as_deref(), &addon_prep);

    // Everything the launcher's bind checks and the new compose expect.
    reconcile_service_certs(g);
    reconcile_grafana_door(g, &roll.root);
    reconcile_netns_unit(g, &roll.root);
    sync_gateway_pki_view(g);
    crate::commands::voice_models::stage_if_on(g);
    reconcile_addon_nats_principals(g, &roll.root);
    crate::host_spool::settle_env(&roll.root);

    reconcile_cpu_only_slots(g, &roll.root);

    // Stage node images BEFORE the stack moves: the new gateway hands every
    // node the new lock's backend refs as soon as it is up, and a rail node
    // refuses one whose arch tar is not staged yet (0.6.26 roll, node-pi:
    // `node.reconcile_refused` until the arm64 tar landed, 2 min later).
    let staging = crate::commands::image_stage::start_stage_release_images(g, target_stack_lock.clone(), &roll.tag)
        .finish_before_launch(g);
    launch_stack(g, &roll, staging, stops)
}


/// After a successful roll: the configured embedder, created in the embed
/// container when that container runs and the model is not there.
///
/// Only onboard and `noo migrate import` created it, so a box onboarded on a
/// release whose embedder step failed (an outside tester's 0.6.16 box, i545
/// finding 53; the rc.3 rehearsal) stayed without one through every later
/// upgrade, and `noo cluster verify` failed "the default space has no live
/// node". A container that is down (a GPU host without the NVIDIA toolkit)
/// is said once and left alone: there is nothing to create the model in.
/// Never fails the roll.
fn ensure_embedder_after_roll(g: &Globals) {
    let embed = crate::envfile::container("ollama-embed");
    let state = embed_state(&crate::bounded::docker(
        &["inspect", "-f", "{{.State.Running}}", &embed],
        Duration::from_secs(crate::bounded::INSPECT_SECS),
    ));
    let model = crate::commands::provision::release_var("PAGEINDEX_EMBEDDING_MODEL");
    let model = if model.is_empty() { "harrier".to_string() } else { model };
    match state {
        EmbedState::Running => {}
        EmbedState::NotRunning => {
            if !g.json {
                ui::warned(&format!(
                    "{embed} is not running, so the embedder ({model}) was not checked; \
                     once it runs: noo models pull {model}"));
            }
            return;
        }
        EmbedState::Unknown(why) => {
            if !g.json {
                ui::warned(&format!(
                    "could not inspect {embed} ({why}), so the embedder ({model}) was not checked; \
                     once docker answers: noo models pull {model}"));
            }
            return;
        }
    }
    for line in crate::onboard::steps::ensure_embed_model_core(&model) {
        if g.json {
            continue;
        }
        match line.chars().next() {
            Some('+') => ui::done(&line[1..]),
            Some('!') => ui::warned(&line[1..]),
            Some('.') => ui::step(&line[1..]),
            _ => eprintln!("{line}"),
        }
    }
}

/// What a bounded `docker inspect -f {{.State.Running}}` said about the
/// embed container.
#[derive(Debug, PartialEq, Eq)]
enum EmbedState {
    Running,
    /// A clean `false`, or no such container.
    NotRunning,
    /// No answer: the reason (timed out, could not be started, docker erred).
    Unknown(String),
}

fn embed_state(b: &crate::bounded::Bounded) -> EmbedState {
    use crate::bounded::Bounded;
    match b {
        Bounded::TimedOut { secs } => EmbedState::Unknown(format!("did not answer in {secs} s")),
        Bounded::SpawnFailed(e) => EmbedState::Unknown(format!("docker could not be run: {e}")),
        Bounded::Answered(o) => {
            let out = String::from_utf8_lossy(&o.stdout);
            let err = String::from_utf8_lossy(&o.stderr);
            if o.status.success() {
                match out.trim() {
                    "true" => EmbedState::Running,
                    "false" => EmbedState::NotRunning,
                    other => EmbedState::Unknown(format!("docker said {other:?}")),
                }
            } else if err.contains("No such") {
                EmbedState::NotRunning
            } else {
                let first = err.lines().next().unwrap_or("").trim();
                EmbedState::Unknown(format!("docker inspect failed: {first}"))
            }
        }
    }
}

/// What one `noo upgrade --stack` roll is working on, resolved once and
/// Handed to every phase that needs it (instead of four loose locals).
struct Roll {
    /// The standalone install being rolled.
    root: std::path::PathBuf,
    /// The stack tag being rolled TO (normalised).
    tag: String,
    /// The tag `.env` pins now ("" when unpinned).
    prev: String,
    /// The launcher is told `--recreate` (every container): only when the
    /// operator asked, or on a same-tag re-apply when
    /// [`SAME_TAG_FORCES_RECREATE`] says so. See [`roll_forces_recreate`].
    force_recreate: bool,
}

/// THE one place that decides what a same-tag re-apply (`noo upgrade --stack
/// --tag <the pinned tag>`) means. `false` (the 0.6.30 decision): it is
/// label-driven like every roll, so it recreates only the containers that
/// are out of line (compose's config hash plus the `noo.inputs` label) and
/// says how many it kept; `noo upgrade --recreate` restarts everything.
/// `true` restores the pre-0.6.30 meaning, "a re-apply recreates every
/// container". The operator may flip it: nothing else reads the choice.
const SAME_TAG_FORCES_RECREATE: bool = false;

/// Whether the roll's launcher gets `--recreate` (compose `--force-recreate`,
/// every container). `asked` is `noo upgrade --recreate`; `prev` and `tag`
/// are the pinned tag and the target. Without either, the roll runs the same
/// label-driven start a plain `noo stack start` runs. Pure.
fn roll_forces_recreate(asked: bool, prev: &str, tag: &str) -> bool {
    if asked {
        return true;
    }
    SAME_TAG_FORCES_RECREATE && prev.trim() == tag.trim()
}

/// The launcher's arguments for a roll: the dist start, plus `--recreate`
/// only when [`roll_forces_recreate`] said so. Pure.
fn launcher_args(force_recreate: bool) -> Vec<&'static str> {
    if force_recreate {
        vec!["--dist", "--recreate"]
    } else {
        vec!["--dist"]
    }
}

/// Which install is rolled.
/// Repo_root() ranks a python-venv-derived root above the standalone
/// Home, so a STALE clone (e.g. ~/pai-assistant left from an early
/// Manual attempt) shadowed a healthy ~/.noo and --stack refused a
/// Machine that IS standalone (live on host1, 2026-08-23). For
/// This command the standalone home is authoritative whenever the
/// Ranked root isn't one.
fn standalone_root(g: &Globals) -> std::path::PathBuf {
    let mut root = crate::envfile::repo_root();
    if !root.join(".noo-standalone").is_file() {
        if let Some(sh) = crate::envfile::standalone_home() {
            ui::warned(&format!("{} is not standalone — using the standalone install at {}",
                root.display(), sh.display()));
            root = sh;
        } else {
            fail(g.json, ExitCode::Generic, "not_standalone",
                &format!("{} is not a standalone install — `noo upgrade --stack` \
                          manages standalone controllers only", root.display()),
                Some("repo checkouts: git pull + scripts/noomesh-start.sh --dist; \
                      reconciler-owned gateways: see the split-recipe runbook"));
        }
    }
    root
}

/// Which tag is rolled to (explicit, or the newest COMPLETE published stack).
fn resolve_target_tag(g: &Globals, tag_override: Option<&str>) -> String {
    match tag_override {
        Some(t) => norm_stack_tag(t),
        None => {
            let baked = crate::onboard::standalone::STANDALONE_STACK_TAG;
            if baked.is_empty() {
                fail(g.json, ExitCode::Generic, "no_paired_tag",
                    "this noo binary carries no paired stack tag",
                    Some("pass one explicitly: noo upgrade --stack --tag vX.Y.Z"));
            }
            // The baked pairing is a floor, not the answer: a stack tag cut
            // AFTER this CLI (stack-v0.2.8 after 0.3.67, 2026-09-03) would
            // otherwise be invisible and `--stack` rolls vX → vX. The CLI
            // itself was upgraded a moment ago in this same verb, so the
            // newest published stack is what this binary is meant to run.
            let paired = norm_stack_tag(baked);
            let complete = newest_published_stack_tag();
            // A release can be TAGGED before every image carries the tag: the
            // stack was cut at 13:12Z on 2026-09-22 and a roll minutes later
            // found v0.2.69 published but not yet complete on GHCR, chose the
            // newest complete v0.2.68, and said nothing — so the operator
            // watched "rolling v0.2.69 → v0.2.68" with no idea why.
            if let Some(newer) = newer_published_but_incomplete(&published_stack_tags(), complete.as_deref()) {
                ui::warned(&format!(
                    "{newer} is published but not yet on every image at ghcr.io — \
                     rolling to the newest COMPLETE stack instead; re-run in a few \
                     minutes, or pass --tag {newer} once `docker pull` succeeds"));
            }
            match complete {
                Some(newest) if newer_than_pairing(&newest, &paired) => {
                    println!("{}", ui::note(&format!("newest published stack is {newest} (this noo was paired with {paired})")));
                    newest
                }
                Some(_) => paired,
                None => {
                    ui::warned(&format!("could not list published stack tags — using the paired {paired} (pass --tag to override)"));
                    paired
                }
            }
        }
    }
}

/// Refusal: the tag must be at or above the secrets floor.
/// The compose file this binary is about to materialise delivers the
/// Gateway's and worker's secrets as FILES; images below its
/// `x-noo-secrets-floor` do not read them and would boot with no
/// Credentials. Refused BEFORE anything moves — slice, pin, lock — and
/// Regardless of --tag or --force: a rollback below the floor needs the CLI
/// That shipped that release. The launcher refuses the same pairing again
/// (scripts/lib-dist.sh require_secrets_floor); this is the early word.
fn refuse_below_secrets_floor(g: &Globals, tag: &str) {
    if let Some(floor) = embedded_secrets_floor() {
        if !tag_meets_floor(tag, &floor) {
            fail(g.json, ExitCode::Generic, "below_secrets_floor",
                &format!("{tag} is below {floor}, the oldest stack whose images read the secret \
                          files this CLI's compose file delivers — refusing to pair them"),
                Some(&secrets_floor_remedy(&floor)));
        }
    }
}

/// Refusal: an install with no core secrets is not rolled.
/// Finding #99: an offboard-residue ~/.noo (env pin survives, secrets
/// Gone) sailed into a blank-password deploy. Refuse the stub HERE,
/// Before any pull — the launcher's require_core_secrets is the deep
/// Guard; this is the early, cheaper message.
fn refuse_install_without_core_secrets(g: &Globals, root: &std::path::Path) {
    {
        let env_text = std::fs::read_to_string(root.join(".env")).unwrap_or_default();
        let backend = env_text.lines()
            .find_map(|l| l.trim().strip_prefix("NOO_SECRETS_BACKEND=").map(str::trim).map(str::to_string))
            .unwrap_or_default();
        let has_plain_pg = env_text.lines()
            .any(|l| l.trim().strip_prefix("POSTGRES_PASSWORD=").is_some_and(|v| !v.trim().is_empty()));
        let sops_ok = backend == "sops" && root.join("secrets/env.sops").is_file();
        if !sops_ok && !has_plain_pg {
            fail(g.json, ExitCode::Generic, "install_incomplete",
                "this install has NO core secrets (offboard residue, or never onboarded) — \
                 refusing to deploy a stack with blank credentials",
                Some("fresh setup: noo onboard · restore a controller: noo migrate import <archive> · \
                      audit: noo offboard --check"));
        }
    }
}

/// Refusal: the retired plaintext `.env` backend is not rolled.
/// The plaintext .env backend is retired. An install still
/// On it (or holding a secret in .env beside the store) is refused BEFORE
/// Anything moves, with the verbs that fix it — never auto-migrated here.
fn refuse_plaintext_install(g: &Globals, root: &std::path::Path) {
    if let Some(why) = crate::commands::plaintext_env::AtRest::read(root).controller_problem() {
        fail(g.json, ExitCode::Generic, "plaintext_secrets",
            &format!("{why} — refusing to roll a stack whose secrets are not all encrypted at rest; nothing was changed"),
            Some(crate::commands::plaintext_env::REMEDY));
    }
}

/// Refusal: a `NOO_HOST_GID` the gateway cannot be given. The launcher refuses
/// it as well, but only once the slice and the pin have moved.
fn refuse_unusable_host_gid(g: &Globals, root: &std::path::Path) {
    if let Some(why) = crate::host_spool::refused_here(root) {
        // The CLI itself may be the new one already.
        fail(g.json, ExitCode::Generic, "host_gid_invalid", &format!("{why} — the stack was not changed"), None);
    }
}

/// i458 (b): does `noo stack sync-assets` leave the deploy slice for the
/// stack stage? Some((pin, paired)) when this binary's slice belongs to a
/// stack the install does not run yet: the pin is older than (or another rc
/// of) the release this binary pairs with. Writing it then would put the new
/// compose and scripts over the old images (the slice/tag skew), and a
/// refused stack stage would leave them there. A pin at or past the pairing,
/// no pin (a fresh install) or no pairing (a dev build) refreshes as before.
pub(crate) fn slice_waits_for_stack(root: &std::path::Path) -> Option<(String, String)> {
    slice_defer(&pinned_tag(root), crate::onboard::standalone::STANDALONE_STACK_TAG)
}

fn slice_defer(pin: &str, baked: &str) -> Option<(String, String)> {
    if pin.trim().is_empty() || baked.trim().is_empty() {
        return None;
    }
    let (pin, paired) = (norm_stack_tag(pin), norm_stack_tag(baked));
    let behind = pin != paired && stack_semver(&rc_core(&pin)) <= stack_semver(&rc_core(&paired));
    behind.then_some((pin, paired))
}

/// The `status` of `noo --json stack sync-assets` ("ok", "deferred"), from
/// its stdout; None when it printed no JSON status (an older binary's
/// human output, or nothing).
fn sync_assets_status(stdout: &str) -> Option<String> {
    stdout.lines().rev()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
        .find_map(|v| v.get("status").and_then(|s| s.as_str()).map(str::to_string))
}

/// The tag `.env` pins now (empty when unpinned).
fn pinned_tag(root: &std::path::Path) -> String {
    std::fs::read_to_string(root.join(".env")).unwrap_or_default()
        .lines().find_map(|l| l.trim().strip_prefix("NOO_IMAGE_TAG=").map(str::to_string))
        .unwrap_or_default()
}

/// `--stack` with no arguments never rolls BACKWARDS.
/// A roll BACKWARDS is never what `--stack` with no arguments means. The
/// Pin says where the controller is; the resolved tag can be older when
/// The newest published stack is not yet complete on GHCR (see `resolve_target_tag`) or
/// When a stale binary's paired tag wins. Either way, silently downgrading
/// A controller that is ahead — and pruning the newer images afterwards —
/// Is an outage with a green tick. An explicit --tag is a decision and is
/// Honoured with a loud word; --force overrides the rest.
fn refuse_unrequested_downgrade(g: &Globals, roll: &Roll, tag_override: Option<&str>, force: bool) {
    let tag = &roll.tag;
    let prev = &roll.prev;
    if is_downgrade(prev, tag) && tag_override.is_none() && !force {
        fail(g.json, ExitCode::Generic, "stack_downgrade_refused",
            &format!("the controller is on {prev}; resolving `--stack` would roll it BACK to {tag}"),
            Some(&format!("that usually means {prev} is published but not yet complete on ghcr.io — \
                           wait a few minutes and re-run, or `noo upgrade --stack --tag {prev}` to \
                           re-apply it, or --force to downgrade on purpose")));
    }
}

/// Say what is about to happen.
/// "rolling v0.2.43 → v0.2.43" is not a roll, it is a re-apply, and printing
/// It as an arrow reads as a typo in the operator's own command (2026-09-13).
/// Re-applying the same tag is a legitimate and common act, so it gets its
/// own sentence. Since 0.6.30 it is label-driven like every roll (unless
/// [`SAME_TAG_FORCES_RECREATE`] is flipped): new env or a changed file
/// recreates its service through compose's config hash or the `noo.inputs`
/// label, and the rest is kept; `--recreate` restarts everything.
fn announce_roll(roll: &Roll) {
    let root = &roll.root;
    let tag = &roll.tag;
    let prev = &roll.prev;
    if prev == tag {
        ui::step(&format!("re-applying {tag}  (install {}) — same tag, {}",
            root.display(), reapply_meaning(roll.force_recreate)));
    } else if is_downgrade(prev, tag) {
        ui::warned(&format!("rolling BACK {prev} → {tag}  (install {}) — an explicit downgrade",
            root.display()));
    } else {
        ui::step(&format!("rolling {} → {tag}  (install {})",
            if prev.is_empty() { "unpinned".into() } else { prev.clone() }, root.display()));
    }
}

/// Refusal: the target must be able to run on the database it will meet. Returns the target's signed lock (None when the release predates locks).
/// A rollback must be able to run on the database it will meet. The
///    target's signed lock (or this CLI's table, for releases that predate
///    the lock line) says which mesh migrations that release knows; a DB
///    stamped beyond them makes its gateway refuse to start. Refused HERE,
///    before any other stage, with nothing changed (rehearsal 0.6.7-rc.1
///    F2). The lock is fetched and verified first (read-only) because it
///    carries the head. No override: restoring a backup is what clears it.
fn preflight_db_compat(g: &Globals, roll: &Roll) -> Option<String> {
    let tag = &roll.tag;
    let prev = &roll.prev;
    let target_stack_lock = fetch_stack_lock(g, tag);
    if let Err((code, msg, fix)) = crate::commands::stack_db_compat::preflight(prev, tag, target_stack_lock.as_deref(), &|| {
        crate::commands::db::mesh_stamp_from_postgres()
            .or_else(|| {
                crate::http::get_json_try(g, "/api/db/migrations", true, 10).ok()
                    .and_then(|v| v["mesh"]["current"].as_str().filter(|s| !s.is_empty()).map(str::to_string))
            })
            .ok_or_else(|| "neither postgres nor the gateway reported the mesh stamp".to_string())
    }) {
        fail(g.json, ExitCode::Generic, code, &msg, Some(fix));
    }
    target_stack_lock
}

/// Refusal: every controller service holds its own gateway key.
/// Every controller service must hold its own gateway key BEFORE the
///    roll: this release's gateway refuses the
///    controller-secret HMAC a keyless worker used to fall back to, and the
///    fallback itself is gone. FIRST, before any stage below mints or
///    moves anything, so its refusal can truly say "nothing was changed".
///    Two sources, both required: the store must hold each required
///    NOO_SVC_KEY_* (what compose delivers), and the running gateway must
///    list an active key for each consumer (what it will accept). A
///    gateway that ANSWERS but cannot be read fails CLOSED: refused unless
///    --skip-gateway-key-check, which skips only that listing — the store
///    check stays. A gateway that does NOT ANSWER (down) takes the same
///    store-only path automatically, with the warning. (The listing exposes no key prefix or fingerprint, so
///    the store's key cannot be compared with the row; an active row per
///    consumer is what can be shown.)
fn preflight_service_keys(g: &Globals, roll: &Roll, skip_gw_key_check: bool) {
    let root = &roll.root;
    let required = required_consumers();
    let store_short = keyless_in_store(root, &required);
    let (db_short, gw_down) = read_gateway_key_shortfall(g, &required);
    match pre_roll_key_verdict(&store_short, db_short.as_deref(), skip_gw_key_check, gw_down) {
        PreRollKeys::Go => {}
        PreRollKeys::GoUnverified => if !g.json {
            ui::warned(&unverified_keys_warning(skip_gw_key_check));
        },
        PreRollKeys::Missing(names) => fail(g.json, ExitCode::Generic, "service_keys_missing",
            &format!("{} hold(s) no gateway key of its own — this release refuses the shared-secret fallback \
                      they would use, so rolling now would cut them off. Nothing was changed",
                names.join(", ")),
            Some(&format!("noo security service-key provision {}   # then re-run: noo upgrade --stack", names[0]))),
        PreRollKeys::Unverifiable => fail(g.json, ExitCode::Generic, "service_keys_unverifiable",
            "could not read the service-key list from the running gateway, so it cannot be shown that every \
             consumer holds a key this release accepts. Nothing was changed",
            Some("noo auth login   # then re-run: noo upgrade --stack (or add --skip-gateway-key-check to roll on the store check alone)")),
    }
}

/// Refusal: a dist roll to a tag with no signed lock. Ahead of the add-on preflight.
/// Licensed add-ons release from their own repositories with their
///    own signed lock. Before anything below mints or moves, every add-on
///    declared on must have a lock for the TARGET tag that verifies
///    against the entitlement's trust anchor, lists the tag, matches the
///    target stack lock's base row, and is not a downgrade; its images are
///    pulled by digest here (pulls change nothing that runs). One that
///    cannot is a hold: the roll is refused naming it, with nothing
///    changed. The pins are written beside stack.lock in step 2.
/// I57c: a dist install is pull-only and digest-pinned. A release with no
/// Signed lock has nothing to check its images against, so the roll is
/// Refused HERE, on its own, ahead of the add-on preflight (which used to
/// Be the only thing that happened to stop it).
/// (Add-on preflight, which follows in the phase list, is step -1z: see `addon_preflight`.)
fn refuse_unlocked_dist_roll(g: &Globals, roll: &Roll, target_stack_lock: Option<&str>) {
    let root = &roll.root;
    let tag = &roll.tag;
    if target_stack_lock.is_none() {
        let mode = install_mode(root);
        if let Some(why) = no_lock_refusal(&mode, tag) {
            fail(g.json, ExitCode::Generic, "stack_lock_missing", &why,
                Some("pick a published release: noo upgrade --check --stack"));
        }
        warn_pulled_by_tag(g, tag);
    }
}

/// Mint the audit log signing key.
/// The audit log's signing key. A release whose
///    gateway signs audit rows ONLY with NOO_AUDIT_HMAC_KEY refuses every
///    row on an install that never had one — every install before it.
///    Minted here, before anything else moves, so a store that cannot be
///    written stops the roll with the slice, pin and stack untouched. Mint
///    only if absent: an existing key is never rotated (the gateway's
///    checkpoint hands the old rows over on its first boot with it).
fn mint_audit_key(g: &Globals, roll: &Roll) {
    let root = &roll.root;
    match reconcile_audit_key(root) {
        Ok(AuditKeyStage::AlreadyPresent) => {}
        Ok(AuditKeyStage::Minted) => if !g.json {
            ui::done("minted NOO_AUDIT_HMAC_KEY into the encrypted store (new in this release: the audit log's own signing key)");
        },
        Err(AuditKeyRefusal::NoStore) => {
            fail(g.json, ExitCode::Generic, "audit_key_no_store",
                &format!("{} does not exist, so there is no encrypted store to mint NOO_AUDIT_HMAC_KEY \
                          into — and it is never written to plaintext .env. Nothing was changed",
                    root.join("secrets/env.sops").display()),
                // Moves a plaintext-.env install onto the encrypted store:
                // the wizard's secrets section mints what is absent (this key
                // included) and runs the SOPS+age init, which encrypts .env
                // and blanks the plaintext copies. A literal, so the hint
                // lint checks it against usage.rs.
                Some("noo onboard --reconfigure --only secrets --secrets-backend sops   # then re-run: noo upgrade --stack"));
        }
        Err(AuditKeyRefusal::Store(e)) => {
            fail(g.json, ExitCode::Generic, "audit_key_mint_failed",
                &format!("could not mint NOO_AUDIT_HMAC_KEY into the encrypted store: {e} — nothing was changed"),
                Some("noo security secrets audit   # then re-run: noo upgrade --stack"));
        }
    }
}

/// Provision the private-corpus encryption key before the new gateway starts.
/// Existing keys protect user data and must never be replaced during a roll.
fn mint_integration_key(g: &Globals, roll: &Roll) {
    match reconcile_integration_key(&roll.root) {
        Ok(AuditKeyStage::AlreadyPresent) => {}
        Ok(AuditKeyStage::Minted) => if !g.json {
            ui::done("minted NOO_INTEGRATIONS_KEY into the encrypted store (private connected-account data)");
        },
        Err(AuditKeyRefusal::NoStore) => fail(g.json, ExitCode::Generic, "integration_key_no_store",
            "No encrypted secrets/env.sops store for NOO_INTEGRATIONS_KEY; the key is never written to plaintext .env",
            Some("noo onboard --reconfigure --only secrets --secrets-backend sops   # then re-run: noo upgrade --stack")),
        Err(AuditKeyRefusal::Store(e)) => fail(g.json, ExitCode::Generic, "integration_key_mint_failed",
            &format!("could not provision NOO_INTEGRATIONS_KEY in the encrypted store: {e}"),
            Some("noo security secrets audit   # then re-run: noo upgrade --stack")),
    }
}

/// Mint the bus-principal keys.
/// The bus-principal keys. This release's gateway
///    signs worker.* messages per audience and its workers verify only
///    their own key — a store without them is a bus on which every
///    message is refused. Minted HERE, before anything moves, by the same
///    mint-only-if-absent writer as the audit key; the launcher below then
///    recreates the gateway and every verifier with them in one `up`: each
///    reads its key from a secret file, so its `noo.inputs` label moves.
fn mint_bus_keys(g: &Globals, roll: &Roll) {
    let root = &roll.root;
    match reconcile_bus_keys(root) {
        Ok(minted) if minted.is_empty() => {}
        Ok(minted) => if !g.json {
            ui::done(&format!("minted {} into the encrypted store (new in this release: one key per service, so no controller service holds a shared secret)", minted.join(", ")));
        },
        Err(AuditKeyRefusal::NoStore) => {
            fail(g.json, ExitCode::Generic, "bus_keys_no_store",
                &format!("{} does not exist, so there is no encrypted store to mint the bus keys into — and they \
                          are never written to plaintext .env. Nothing was changed",
                    root.join("secrets/env.sops").display()),
                Some("noo onboard --reconfigure --only secrets --secrets-backend sops   # then re-run: noo upgrade --stack"));
        }
        Err(AuditKeyRefusal::Store(e)) => {
            fail(g.json, ExitCode::Generic, "bus_keys_mint_failed",
                &format!("could not mint the bus keys into the encrypted store: {e} — nothing was changed"),
                Some("noo security secrets audit   # then re-run: noo upgrade --stack"));
        }
    }
}

/// Mint enabled systems' credentials.
/// Enabled systems' credentials: mint what is absent
///    — never rotate — before anything moves, so the launcher's refusal is
///    a backstop and never a manual pre-roll step.
fn mint_system_credentials(g: &Globals, roll: &Roll) {
    let root = &roll.root;
    match crate::commands::systems::reconcile_credentials(root) {
        Ok(minted) => for (name, keys) in minted.iter().filter(|(_, k)| !k.is_empty()) {
            if !g.json { ui::done(&format!("minted {} into the encrypted store ({name} is enabled)", keys.join(", "))); }
        },
        Err(crate::commands::systems::CredRefusal::NoStore(missing)) => fail(g.json, ExitCode::Generic, "system_credentials_no_store",
            &format!("{} does not exist, so there is no encrypted store to mint {} into — and it is never written \
                      to plaintext .env. Nothing was changed", root.join("secrets/env.sops").display(),
                missing.iter().flat_map(|(_, k)| k.iter().cloned()).collect::<Vec<_>>().join(", ")),
            Some("noo onboard --reconfigure --only secrets --secrets-backend sops   # then re-run: noo upgrade --stack")),
        Err(crate::commands::systems::CredRefusal::Store(e)) => fail(g.json, ExitCode::Generic, "system_credentials_mint_failed",
            &format!("could not mint an enabled system's credentials: {e} — nothing was changed"),
            Some("noo systems status   # then re-run: noo upgrade --stack")),
    }
}

/// Issue the Postgres role leaves.
/// The Postgres role leaves (i132). This release's pg_hba requires a
///    client certificate whose CN is the role being asked for
///    (`clientcert=verify-full`) for noo, noo_app, noo_trellion and
///    noo_trellion_ddl, and its compose DSNs name `gateway/pg/<role>.*` or
///    `<leaf dir>/pg/<role>.*` inside what each container already mounts.
///    An install upgraded from before has only the shared leaves, so the
///    role leaves are
///    minted HERE, before anything moves: a leaf that cannot be issued
///    stops the roll with the slice, pin and running stack untouched,
///    because a Postgres that enforces the new rule in front of clients
///    that cannot present it is a database nobody can reach.
fn issue_pg_role_leaves(g: &Globals) {
    match reconcile_pg_leaves(&crate::pki::ClusterCa::new(crate::pki::pki_dir())) {
        Ok(minted) => if !g.json && !minted.is_empty() {
            ui::done(&format!("issued {} Postgres client certificate(s) ({}) — new in this release: pg_hba now requires the certificate's CN to be the role", minted.len(), minted.join(", ")));
        },
        Err(failures) => {
            let (leaf, why) = &failures[0];
            let dir = crate::pki::pki_dir().join(leaf.dir_rel());
            let why = super::pki::permission_denied_hint(why, &dir).unwrap_or_else(|| why.clone());
            fail(g.json, ExitCode::Generic, "pg_role_leaf_failed",
                &format!("could not issue the Postgres client certificate for role {} ({}): {why}{} — nothing was changed; \
                          without it this release's Postgres would refuse that container's logins",
                    leaf.role, leaf.cert_rel(),
                    if failures.len() > 1 { format!(" ({} more leaf(s) failed too)", failures.len() - 1) } else { String::new() }),
                Some("noo security pki fix-modes   # then re-run: noo upgrade --stack"));
        }
    }
}

/// Add-on client leaves (0.6.13). `noo addons enable --provision-only`
///    used to issue `pki/services/<addon>` with `CN=<addon>`, the namespace
///    core's service grants are keyed on, and with a key the reader table
///    did not name (so 0644). Every add-on this box knows (a materialised
///    bundle under `addons/`, or a provisioned marker) whose old leaf is still
///    there gets its `pki/addons/<addon>/db-client` leaf (`CN=addon:<addon>/
///    db-client`, key 0600), the runner's files refreshed, and the old leaf
///    removed. Never fatal: the old leaf holds no grant (its name is no core
///    service), so this is hygiene the roll reports, not a gate.
fn retire_legacy_addon_leaves(g: &Globals) {
    let root = crate::envfile::repo_root();
    let mut names: std::collections::BTreeSet<String> = crate::addons::provisioned::read_all(&root).into_keys().collect();
    if let Ok(rd) = std::fs::read_dir(root.join("addons")) {
        names.extend(rd.flatten().filter(|e| e.path().is_dir()).filter_map(|e| e.file_name().to_str().map(str::to_string)));
    }
    for addon in names.iter().filter(|n| crate::addons::trust::name_ok(n)) {
        match super::addon_provision::retire_legacy_leaf_here(addon) {
            Some(Ok(said)) if !g.json => ui::done(&said),
            Some(Err(e)) if !g.json => ui::warned(&format!("{e} — then: noo addons enable {addon} --provision-only")),
            _ => {}
        }
    }
}

/// Warning: the stunnel doors need a usable NODE_ID.
/// The four stunnel doors the controller's own node-agent dials
///    (ollama, ollama-embed, ollama-embed-cpu, llamacpp) now pin that agent
///    by this controller's node id (`checkHost = $NODE_ID`, appended at
///    start by compose) and REFUSE to start without a usable one, rather
///    than accept any cluster certificate again. An install whose .env has
///    no NODE_ID would come up with those doors down: say so now, with the
///    fix, while the old stack is still serving. Not a refusal of the roll:
///    most controllers run none of the four.
fn warn_door_node_id(g: &Globals, roll: &Roll) {
    let root = &roll.root;
    if !g.json {
        // The CLI loaded .env into its environment at startup, and the
        // launcher exports noomesh.yaml `compose_env:` the same way: the
        // process environment is what compose will see.
        let node_id = std::env::var("NODE_ID")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| crate::onboard::env::read_env_key(&root.join(".env"), "NODE_ID"));
        if let Some(why) = door_node_id_problem(&node_id) {
            ui::warned(&format!(
                "{why} — the ollama, ollama-embed, ollama-embed-cpu and llamacpp stunnel doors pin this controller's own node-agent by that id and will refuse to start without it. Set NODE_ID in .env to this controller's node id, then: noo stack restart --force"
            ));
        }
    }
}

/// Refresh the deploy slice to this binary's assets.
/// Refresh the deploy slice to THIS binary's assets (compose/scripts
///    track the release; secrets/PKI/noomesh.yaml are never embedded so
///    never touched). materialize() is idempotent by design, and also
///    retires a file a PAST release shipped that this one does not
///     — print whatever it has to say, never fail the
///    roll over it.
fn refresh_deploy_slice(g: &Globals, roll: &Roll) {
    let root = &roll.root;
    match crate::onboard::standalone::materialize(root) {
        Ok(report) => {
            if !g.json {
                for line in report.retired.iter().chain(&report.moved_aside).chain(&report.skipped) {
                    println!("{}", ui::note(line));
                }
            }
        }
        Err(e) => {
            fail(g.json, ExitCode::Generic, "assets_failed",
                &format!("could not refresh embedded assets: {e}"), None);
        }
    }
}

/// Move the pin: stack.lock, the add-on pins, then NOO_IMAGE_TAG.
/// Move the pin.
/// The signed digest lock for this tag, or an
/// Explicit "unpinned" when the release predates locks; and, in the same
/// Step, the add-on pins resolved for this tag in -1z.
fn move_pin(g: &Globals, roll: &Roll, target_stack_lock: Option<&str>, addon_prep: &[crate::addons::Prepared]) {
    let root = &roll.root;
    let tag = &roll.tag;
    // Image retention: across a tag change, the outgoing locks stay as
    // `.prev` so the previous release's images are kept for a rollback.
    if roll.prev.trim() != tag.as_str() {
        crate::commands::image_retention::keep_previous_file(&root.join(crate::commands::image_retention::STACK_LOCK));
        crate::commands::image_retention::keep_previous_file(&crate::addons::pins::pins_path(root));
    }
    write_stack_lock(g, tag, root, target_stack_lock);
    commit_addon_pins(g, root, tag, addon_prep);
    if let Err(e) = crate::onboard::standalone::upsert_env(root, "NOO_IMAGE_TAG", tag) {
        fail(g.json, ExitCode::Generic, "pin_failed",
            &format!("could not update NOO_IMAGE_TAG in .env: {e}"), None);
    }
}

/// The roll's one line per stack apply: `N recreated (names), M kept
/// (names)`, plus what was created, and how to restart everything when the
/// apply was label-driven. From the container listings around the launcher
/// (onboard's `recreated_by` / `kept_by`); None when docker could not list
/// either side, so nothing is invented. Pure.
fn roll_apply_line(before: &str, after: &str, forced: bool) -> Option<String> {
    if before.trim().is_empty() || after.trim().is_empty() {
        return None;
    }
    let (recreated, created) = crate::onboard::steps::recreated_by(before, after);
    let kept = crate::onboard::steps::kept_by(before, after);
    let named = |n: &[String], what: &str| {
        if n.is_empty() { format!("0 {what}") } else { format!("{} {what} ({})", n.len(), n.join(", ")) }
    };
    let mut line = format!("{}, {}", named(&recreated, "recreated"), named(&kept, "kept"));
    if !created.is_empty() {
        line.push_str(&format!(", {}", named(&created, "created")));
    }
    line.push_str(if forced { " — --recreate: every container" } else { "; --recreate restarts everything" });
    Some(line)
}

/// What a same-tag re-apply does, for `announce_roll`. Pure.
fn reapply_meaning(force_recreate: bool) -> &'static str {
    if force_recreate {
        "every container recreated"
    } else {
        "only the containers out of line are recreated (--recreate restarts everything)"
    }
}

/// Run the launcher (one retry, never for the partial-stack exit), then settle.
/// Hands the node-image staging run back on success; joins it on the failure paths.
/// A stack that is up except services the GPU holds is a success with a
/// warning ([`gpu_recover::launcher_settled`]); the services left without the
/// GPU are handed back too.
///
/// Relaunch. The tag is passed EXPLICITLY in the child environment:
/// The CLI loads .env into its own process env at startup
/// (ensure_repo_env), so the launcher child inherits the OLD
/// NOO_IMAGE_TAG — which outranks the freshly-updated .env in the
/// Launcher's resolution order. Live 2026-08-23 (finding #30): the
/// Pin moved to v0.1.76, the launcher deployed v0.1.75, and the
/// Command printed "✓ stack now on v0.1.76" — a false success on the
/// Exact hotfix the operator was waiting for.
fn launch_stack(g: &Globals, roll: &Roll, staging: crate::commands::image_stage::StageRun, stops: Option<&std::path::Path>)
    -> Result<(i32, Option<crate::commands::image_stage::StageRun>, RollVerdict), Unhandled>
{
    let root = &roll.root;
    let tag = &roll.tag;
    // The launcher's own output (compose pull/up progress) follows this
    // line; it is the one child whose stdout is shown as-is (guide §5).
    if !g.json { ui::step("starting the stack (launcher)"); }
    // Same binary as this process — see mesh.rs::run_script for why
    // (`NOO_CLI_BIN`, resolved by the launcher's `noo_bin` helper).
    let cli_bin = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    // The launcher names a container it could not stop in this file
    // (lib-stuck-container.sh), see LAUNCHER_EXIT_STACK_PARTIAL.
    // i689: in a fresh 0700 dir (removed when this returns): a planted
    // symlink at a predictable name would have the launcher write through it.
    let stuck_dir = crate::private_tmp::Dir::new("noo-launch-stuck")
        .unwrap_or_else(|e| crate::output::fail(g.json, crate::output::ExitCode::Generic, "stage_failed", &e, None));
    let stuck_report = stuck_dir.path().join("stuck");
    // The containers before the launcher, to say after it which it recreated
    // and which it kept (the same listing onboard's converge_stack reads).
    let project = crate::commands::secrets_delivery::stack_project().unwrap_or_else(crate::envfile::compose_project);
    let before = crate::onboard::steps::project_container_ids(&project);
    let build_launch = || {
        let mut c = std::process::Command::new("bash");
        // The same label-driven start a plain `noo stack start` runs: compose
        // recreates a service whose config hash moved (a new image ref, env,
        // ports, labels) and the `noo.inputs` label recreates one whose
        // secret or mounted config file changed (scripts/lib-start-inputs.sh).
        // A container an older noo started carries no `noo.inputs`, so its
        // hash differs and it is recreated once. `--recreate` (every
        // container) only when roll_forces_recreate said so. Always this
        // binary's own launcher: refresh_deploy_slice materialised it just
        // before (upgrade_stack), so it knows the flag.
        c.arg(root.join("scripts/noomesh-start.sh")).args(launcher_args(roll.force_recreate))
            .env("NOO_IMAGE_TAG", tag)
            .env("NOO_STUCK_REPORT", &stuck_report)
            .env("NOO_CLI_BIN", &cli_bin)
            .current_dir(root);
        // A handoff, not a behaviour switch: where the launcher records the
        // containers it stops on purpose (lib-addons.sh addons_note_intended_stop).
        if let Some(p) = stops {
            c.env("NOO_LAUNCHER_STOPS", p);
        }
        c
    };
    // Default: the launcher's per-container compose lines collapse into one
    // summary line (errors pass through verbatim). --verbose and --json keep
    // the live stream.
    let launch = || -> std::io::Result<std::process::ExitStatus> {
        // The launcher appends: each launch is judged by its own report.
        let _ = std::fs::remove_file(&stuck_report);
        let mut c = build_launch();
        if g.verbose || g.json {
            return c.status();
        }
        let (status, tally, tail) = crate::onboard::sh::run_summarised(c)?;
        // A launcher that failed is never silent: its last lines, unfiltered,
        // even the ones the summary absorbed. A stack that is up except what
        // the GPU holds is not one: the close names what it lacks.
        let said = std::fs::read_to_string(&stuck_report).unwrap_or_default();
        let (mark, lines) = crate::onboard::sh::run_words(status.code(), &said, tally.failed(), &tail, "noo upgrade --stack --verbose");
        for s in [tally.pull_summary(), tally.summary()].into_iter().flatten() {
            match mark {
                Glyph::Ok => ui::done(&s),
                Glyph::Warn => ui::warned(&s),
                _ => ui::failed(&s, None),
            }
        }
        if let Some((head, rest)) = lines.split_first() {
            ui::failed(&format!("the launcher exited {}: {head}", status.code().map_or("by a signal".to_string(), |c| c.to_string())), None);
            for l in rest {
                eprintln!("{l}");
            }
        }
        Ok(status)
    };
    let mut status = launch();
    // One automatic retry: the first rail walk died on a GHCR blob timeout
    // over IPv6 (host8, 2026-09-03) — a transient the second attempt sails
    // through, and compose resumes the pull rather than restarting it.
    // Not for the partial-stack exit: a stuck container needs a reboot, and
    // a second `up` cannot help.
    if matches!(&status, Ok(s) if !s.success() && s.code() != Some(LAUNCHER_EXIT_STACK_PARTIAL)) {
        ui::warned("launcher failed — retrying once in 5s (transient registry errors are common)");
        std::thread::sleep(Duration::from_secs(5));
        status = launch();
    }
    // On success the live run is returned to the caller, which joins it after
    // the gateway health wait (nothing here depends on it). The two failure
    // arms below join it themselves: a detached thread could be killed
    // mid-export by the process exit, and fail() exits.
    let mut staging = Some(staging);
    let report = std::fs::read_to_string(&stuck_report).unwrap_or_default();
    // A stack that is up, all of it or all but services the GPU holds, is a
    // roll that went through: the rest of the roll goes on (with a warning).
    match status.map(|s| roll_verdict(s.code(), &report, gpu_recover::read_record(root), tag)) {
        Ok(RollVerdict::Stop { message, hint }) => {
            ui::close_failed(&message, Some(hint));
            if let Some(st) = staging.take() { st.finish(g); }
            Ok((1, None, RollVerdict::default()))
        }
        Ok(rolled) => {
            // The process's idea of NOO_IMAGE_TAG is now STALE, and the
            // nodes stage runs next in this same process.
            //
            // ensure_repo_env() loads .env into the process environment at CLI
            // startup, so NOO_IMAGE_TAG there is the tag from BEFORE this roll.
            // The launcher has just rewritten .env to `tag`, but release_var()
            // reads the process environment FIRST and only falls back to the
            // file — so every later reader still sees the old value.
            //
            // That is how the bundle shipped the PREVIOUS release's node-agent
            // twice: first through a raw std::env::var (#1181), and then again
            // through image_tag(), because moving to image_tag() changed which
            // function was consulted but not which value it preferred. The
            // second attempt also defeated its own guard — the extracted binary
            // was compared against the tag it had ASKED for, and both were the
            // stale one, so a consistent-but-wrong pair passed (2026-09-06:
            // stack rolled to v0.2.24, three linux nodes stayed on v0.2.23).
            //
            // Correcting it at the source rather than at each reader: the tag
            // just deployed is the truth, so say so once, here, where it
            // changes.
            std::env::set_var("NOO_IMAGE_TAG", tag);
            record_roll();
            if !g.json {
                let after = crate::onboard::steps::project_container_ids(&project);
                if let Some(line) = roll_apply_line(&before, &after, roll.force_recreate) {
                    ui::done(&line);
                }
                let verify = ("noo cluster verify --wait", "checks the stack, every node and the PKI once the rolled services settle");
                if let Some(lacks) = rolled.lacks() {
                    ui::close_warned(&format!("stack now on {tag}, {lacks}"));
                    if rolled.held().iter().any(|h| h.service == gpu_recover::EMBEDDER) {
                        if let Some(n) = held_embedder_note() {
                            println!("{}", ui::note(n));
                        }
                    }
                    let mut next = rolled.next_steps();
                    next.push(verify);
                    ui::guide(&next);
                } else {
                    ui::close_done(&format!("stack now on {tag}"));
                    ui::guide(&[verify]);
                }
            }
            // Image retention: after a verified roll, the superseded images
            // that are provably ours go (the first roll only previews).
            crate::commands::image_retention::post_roll(g, root, tag);
            // A roll recreates the gateway (its image ref carries the stack
            // tag, so every tag move moves it); the tailnet front door in front
            // of it is written by onboard and promote and by nothing else, so
            // a controller that lost it stays lost while every line above
            // says success. Idempotent and silent when the mapping is already
            // correct; never fails the roll.
            // A named instance mounts under /<instance> on an offset port
            // The same resolution onboard uses — writing the
            // default shape here would claim `/` from another stack.
            if !g.json {
                crate::tailnet_serve::ensure_fronted(
                    8080 + crate::envfile::port_offset(),
                    &crate::envfile::instance(),
                );
                crate::tailnet_serve::print_front_door(
                    8080 + crate::envfile::port_offset(),
                    &crate::envfile::instance(),
                );
            }
            // The rolled gateway may allocate add-on UI origins it did not
            // before (a newly enabled add-on with a `ui`): front them with
            // tailscale serve now, as `noo stack start|restart` do, so
            // `noo upgrade --all` needs no manual restart. Never fails the roll.
            super::mesh::front_addon_uis(g);
            ensure_embedder_after_roll(g);
            // Superseded images are image retention's alone (the call above):
            // the pruner that ran here on every roll (finding #93) ignored
            // `cluster.image_retention`, never previewed, and removed the
            // previous release's untagged images; retired for 0.6.25.
            // Node images were staged BEFORE the launcher (see the call above
            // it): nothing the roll does changes what the signed lock says, so
            // there is no second pass here. The run is joined by the caller.
            Ok((0, staging.take(), rolled))
        }
        Err(e) => {
            // fail() exits the process: join first.
            if let Some(st) = staging.take() { st.finish(g); }
            fail(g.json, ExitCode::Generic, "launch_failed",
            &format!("could not run the launcher: {e}"), None)
        }
    }
}

/// Who embeds while the embedder is held; nothing when docker does not say.
fn held_embedder_note() -> Option<&'static str> {
    use crate::commands::cluster_verify::{gpu_held, restart_loops};
    gpu_held::scan(&restart_loops::real_docker, &crate::envfile::container_prefix())
        .ok()
        .map(|(_, cpu_embed)| gpu_held::embed_note(cpu_embed))
}


/// The key the audit log signs with. Minted by `noo onboard` on a fresh
/// install and by [`reconcile_audit_key`] on an upgraded one.
pub(crate) const AUDIT_KEY: &str = "NOO_AUDIT_HMAC_KEY";

#[cfg(all(test, unix))]
#[path = "upgrade_integration_key_tests.rs"]
mod integration_key_tests;

/// What the stage did — the one line it prints. Never carries the value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AuditKeyStage {
    AlreadyPresent,
    Minted,
}

/// Why the stage stopped the roll.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AuditKeyRefusal {
    /// No `secrets/env.sops`: an install that predates the encrypted store
    /// (or opted out with `--secrets-backend env`, or whose SOPS init
    /// failed). "Always sops, never plaintext" — the key is not written to
    /// `.env`; the install is moved onto the store first.
    NoStore,
    /// The store exists but could not be read or written.
    Store(String),
}

/// The decision, with the store behind two closures so the "present → never
/// touched" half is tested without sops.
fn audit_key_stage(
    present: impl FnOnce() -> Result<bool, String>,
    mint: impl FnOnce() -> Result<(), String>,
) -> Result<AuditKeyStage, String> {
    if present()? {
        return Ok(AuditKeyStage::AlreadyPresent);
    }
    mint()?;
    Ok(AuditKeyStage::Minted)
}

/// Stage: mint `NOO_AUDIT_HMAC_KEY` into this install's ENCRYPTED store when
/// it is absent. Runs before anything else in the roll moves; an `Err` stops
/// it. There is no plaintext branch: an install without `secrets/env.sops`
/// is refused with the command that moves it onto the store.
fn reconcile_audit_key(root: &std::path::Path) -> Result<AuditKeyStage, AuditKeyRefusal> {
    let sops = root.join("secrets/env.sops");
    if !sops.is_file() {
        return Err(AuditKeyRefusal::NoStore);
    }
    // mint_missing re-reads the store, mints only absent keys, commits
    // atomically and proves the round trip — and refuses on a failed
    // decrypt rather than writing over an unreadable store.
    audit_key_stage(
        || crate::commands::secrets::SecretStore::load_sops(&sops).map(|s| s.contains(AUDIT_KEY)),
        || crate::commands::secrets::mint_missing(&[AUDIT_KEY], &sops).map(|_| ()),
    )
    .map_err(AuditKeyRefusal::Store)
}

fn reconcile_integration_key(root: &std::path::Path) -> Result<AuditKeyStage, AuditKeyRefusal> {
    let path = root.join("secrets/env.sops");
    if !path.is_file() {
        return Err(AuditKeyRefusal::NoStore);
    }
    const KEY: &str = "NOO_INTEGRATIONS_KEY";
    let store = crate::commands::secrets::SecretStore::load_sops(&path)
        .map_err(AuditKeyRefusal::Store)?;
    match store.state(KEY) {
        crate::commands::secrets::State::Set => Ok(AuditKeyStage::AlreadyPresent),
        // A blank existing key is a broken configuration, not permission to
        // rotate away the key that might protect existing ciphertext.
        crate::commands::secrets::State::Blank => Err(AuditKeyRefusal::Store(
            "NOO_INTEGRATIONS_KEY is blank; restore the original encryption key before upgrading".into())),
        crate::commands::secrets::State::Missing => {
            crate::commands::secrets::mint_missing(&[KEY], &path)
                .map_err(AuditKeyRefusal::Store)?;
            Ok(AuditKeyStage::Minted)
        }
    }
}

/// Before `noo stack start|restart|rebuild` hands the stack to the launcher:
/// make sure the encrypted store holds a NON-BLANK audit key, because the
/// gateway refuses to boot without one. `noo upgrade --stack` already mints
/// it (stage -1); this covers the other ways a gateway gets (re)created on an
/// install that never had it (a restore, a `--skip-security` onboard, a store
/// edited by hand), so the refusal never strands a working install.
///
/// `Ok(true)` = minted now, `Ok(false)` = nothing to do (present, or no
/// encrypted store: the launcher's `require_audit_key` then explains).
/// Never rotates an existing key.
pub(crate) fn ensure_audit_key_for_launch(root: &std::path::Path) -> Result<bool, String> {
    let sops = root.join("secrets/env.sops");
    if !sops.is_file() {
        return Ok(false);
    }
    audit_key_stage(
        || {
            crate::commands::secrets::SecretStore::load_sops(&sops)
                .map(|s| matches!(s.state(AUDIT_KEY), crate::commands::secrets::State::Set))
        },
        || crate::commands::secrets::mint_unset(&[AUDIT_KEY], &sops).map(|_| ()),
    )
    .map(|stage| stage == AuditKeyStage::Minted)
}

/// Every consumer that must hold its own gateway key, as `(provision name,
/// consumer)` (`cluster_verify::required_service_keys`: the worker always,
/// each add-on that is on).
fn required_consumers() -> Vec<(String, String)> {
    let addon_on = |name: &str| {
        crate::commands::addons::effective(name)
            .unwrap_or_else(|| crate::commands::addons::row(name).map(|r| r.default_on).unwrap_or(false))
    };
    crate::commands::cluster_verify::required_service_keys(&addon_on)
}

/// The provision names whose store key (`NOO_SVC_KEY_*`) is missing or
/// BLANK in this install's encrypted store. An unreadable store answers
/// "all of them": it cannot be shown otherwise.
fn keyless_in_store(root: &std::path::Path, required: &[(String, String)]) -> Vec<String> {
    let store = crate::commands::secrets::SecretStore::load_sops(&root.join("secrets/env.sops")).ok();
    keyless_in_store_of(required, &|key: &str| {
        store.as_ref().is_some_and(|s| matches!(s.state(key), crate::commands::secrets::State::Set))
    })
}

/// Pure half of [`keyless_in_store`].
fn keyless_in_store_of(required: &[(String, String)], set: &dyn Fn(&str) -> bool) -> Vec<String> {
    required
        .iter()
        .filter(|(name, _)| match crate::commands::secrets::provision_targets(name) {
            Some(t) => !set(&t.secret_key),
            None => true,
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// The launcher's "stack is up except one stuck service" exit
/// (`NOO_EXIT_STACK_PARTIAL` in scripts/lib-stuck-container.sh).
pub(crate) const LAUNCHER_EXIT_STACK_PARTIAL: i32 = 75;

/// The failure line for [`LAUNCHER_EXIT_STACK_PARTIAL`]. `report` is the
/// launcher's `NOO_STUCK_REPORT` file: service name, container id, per line;
/// the id line of a service held because the GPU did not answer ends in
/// " gpu" (i277e).
fn stuck_stack_message(report: &str, tag: &str) -> String {
    const STUCK: &str = "its container will not exit";
    const GPU: &str = "the GPU did not answer when it started (a GPU driver fault)";
    let lines: Vec<&str> = report.lines().map(str::trim).collect();
    let (mut stuck, mut gpu): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    for pair in lines.chunks(2) {
        let of = if pair.get(1).is_some_and(|id| id.ends_with(" gpu")) { &mut gpu } else { &mut stuck };
        if !pair[0].is_empty() && !of.contains(&pair[0]) {
            of.push(pair[0]);
        }
    }
    let except = match (stuck.is_empty(), gpu.is_empty()) {
        (true, true) => format!("one service; {STUCK}"),
        (false, true) => format!("{}; {STUCK}", stuck.join(", ")),
        (true, false) => format!("{}; {GPU}", gpu.join(", ")),
        (false, false) => format!("{}; {STUCK}; and {}; {GPU}", stuck.join(", "), gpu.join(", ")),
    };
    format!("stack up except {except}, so reboot this host to clear it, then `noo upgrade --stack` \
             (the pin IS moved to {tag})")
}

/// Ask the running gateway which consumers lack an active key. Returns
/// `(shortfall, gateway_down)`: `(Some(_), false)` when the list was read;
/// `(None, true)` when NOTHING answered (see [`crate::http::ProbeFail::Down`]);
/// `(None, false)` when something answered and the list is unusable.
fn read_gateway_key_shortfall(g: &Globals, required: &[(String, String)]) -> (Option<Vec<String>>, bool) {
    match crate::http::get_json_probe(g, "/api/security/service-keys", true, 10) {
        Ok(listing) if listing["keys"].as_array().is_some() => (Some(keyless_of(required, &listing)), false),
        Ok(_) => (None, false),
        Err(crate::http::ProbeFail::Down(_)) => (None, true),
        Err(crate::http::ProbeFail::Unreadable(_)) => (None, false),
    }
}

/// The `!` line printed when the roll proceeds on the store check alone.
fn unverified_keys_warning(by_flag: bool) -> String {
    format!("{}: could not read the service-key list from the running gateway, so only the \
             store was checked — after the roll, `noo cluster verify --controller` (row `service keys`) \
             must show every consumer on its own key",
        if by_flag { "--skip-gateway-key-check" } else { "the gateway is down" })
}

/// The pre-roll decision.
#[derive(Debug, PartialEq, Eq)]
enum PreRollKeys {
    Go,
    /// `--skip-gateway-key-check`, or nothing answered at all (the stack is
    /// down, so there is no list to read): the store check passed.
    GoUnverified,
    Missing(Vec<String>),
    /// The gateway ANSWERED but its list could not be read (401/403, 5xx, bad
    /// body, a certificate this CLI refuses) and there is no
    /// `--skip-gateway-key-check`.
    Unverifiable,
}

/// `gw_down`: nothing answered (refused, no route, reset or timed out before
/// any HTTP response: [`crate::http::ProbeFail::Down`]), which is not
/// the same as a gateway that answered and could not be read: a down stack
/// has no list to show, and the refusal's fix (`noo auth login`) cannot
/// work against it, so it falls back to the store check as the flag does.
fn pre_roll_key_verdict(store_short: &[String], db_short: Option<&[String]>, skip_gw_key_check: bool, gw_down: bool) -> PreRollKeys {
    let mut missing: Vec<String> = store_short.to_vec();
    for n in db_short.unwrap_or_default() {
        if !missing.contains(n) {
            missing.push(n.clone());
        }
    }
    if !missing.is_empty() {
        return PreRollKeys::Missing(missing);
    }
    match (db_short, skip_gw_key_check) {
        (Some(_), _) => PreRollKeys::Go,
        (None, true) => PreRollKeys::GoUnverified,
        (None, false) if gw_down => PreRollKeys::GoUnverified,
        (None, false) => PreRollKeys::Unverifiable,
    }
}

/// The provision names in `required` with no active key in the gateway's `listing`.
fn keyless_of(required: &[(String, String)], listing: &serde_json::Value) -> Vec<String> {
    crate::onboard::steps::consumers_to_mint(required, listing).into_iter().map(|(n, _)| n.clone()).collect()
}

/// The per-service keys added since 0.2.x, all controller-local: the
/// bus-principal keys, one per audience (`gateway-rust/src/bus_principal.rs`
/// AUDIENCES), and the browser door's key. Minted on onboard and by
/// [`reconcile_bus_keys`] on an upgraded install; the launcher's
/// `require_bus_keys` refuses a start without any of them.
pub(crate) const PER_SERVICE_KEYS: &[&str] =
    &["NOO_BUS_KEY_WORKER", "NOO_BUS_KEY_TRELLION", "NOO_BUS_KEY_TRELLION_INTEL", "NOO_BROWSER_KEY"];

/// Stage: mint every [`PER_SERVICE_KEYS`] entry the ENCRYPTED store lacks or holds
/// BLANK (review L2: an empty value is no key). Never rotates one that is
/// set; refuses (like the audit key) when there is no store, rather than
/// writing plaintext. Returns the keys minted.
fn reconcile_bus_keys(root: &std::path::Path) -> Result<Vec<String>, AuditKeyRefusal> {
    let sops = root.join("secrets/env.sops");
    if !sops.is_file() {
        return Err(AuditKeyRefusal::NoStore);
    }
    crate::commands::secrets::mint_unset(PER_SERVICE_KEYS, &sops)
        .map(|(minted, _)| minted)
        .map_err(AuditKeyRefusal::Store)
}

/// Why `NODE_ID` (as `.env` holds it) cannot be pinned by the stunnel doors:
/// unset, `auto`, or not a plain node name. The same predicate the doors'
/// entrypoint applies (`x-stunnel-self-pin` in docker-compose.cluster.yml:
/// `""|auto|*[!A-Za-z0-9._-]*`); `None` = usable.
fn door_node_id_problem(raw: &str) -> Option<String> {
    let id = raw.trim().trim_matches(|c: char| c == '"' || c == '\'');
    if id.is_empty() {
        return Some("NODE_ID is not set (.env, or compose_env: in noomesh.yaml)".to_string());
    }
    if id == "auto" || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Some(format!("NODE_ID is '{id}', which is not a plain node name"));
    }
    None
}

/// Issue the Postgres role leaves an upgraded install does not have yet.
/// `Ok` lists the leaves issued as `role@owner` (empty when every leaf was
/// already right, and when there is no CA: `upgrade_stack` refuses an
/// install with no PKI before it reaches here). `Err` lists every leaf that
/// could not be issued with the reason, so the caller refuses the roll
/// rather than starting a Postgres that enforces `verify-full` in front of
/// clients with no leaf.
fn reconcile_pg_leaves(ca: &crate::pki::ClusterCa) -> Result<Vec<String>, Vec<(&'static crate::pki::PgLeaf, String)>> {
    if !ca.ca_exists() {
        return Ok(Vec::new());
    }
    let mut minted = Vec::new();
    let mut failed = Vec::new();
    for (leaf, res) in ca.ensure_pg_leaves(crate::pki::DEFAULT_DAYS) {
        match res {
            Ok(true) => minted.push(format!("{}@{}", leaf.role, leaf.owner)),
            Ok(false) => {}
            Err(e) => failed.push((leaf, e)),
        }
    }
    if failed.is_empty() { Ok(minted) } else { Err(failed) }
}

/// `SVC_LIST` names the mounted service certs the CURRENT release's compose
/// expects; `existing` is whichever of those this install has already
/// issued (a `service.crt` file on disk). Pure so the decision is tested
/// without a CA or a filesystem walk — the newcomer-upgrade rehearsal
/// (2026-09-29) needs exactly one thing right: which services in a release's
/// list an OLD install has never seen.
fn missing_service_certs<'a>(
    all: &[&'a str],
    existing: &std::collections::HashSet<&str>,
) -> Vec<&'a str> {
    all.iter().copied().filter(|s| !existing.contains(s)).collect()
}

/// A release can add a data directory its compose binds (0.6.16: `tempo`,
/// under the state root). Onboarding's storage step creates the tree, but an
/// UPGRADED install never runs it again, so the launcher's bind-source check
/// refused the 0.6.15 -> 0.6.16 move on every existing controller
/// (`tempo: … missing (Docker would create it root-owned)`), after the pin
/// had moved. This creates each missing directory through onboarding's own
/// code (`storage_targets_in` over `onboard::STORAGE_SUBDIRS`, `create_storage_dir`
/// with its owner), before the pin moves, and refuses loudly when one cannot
/// be made. Existing directories are never touched.
fn reconcile_storage_dirs(g: &Globals, root: &std::path::Path, tag: &str, lock: Option<&str>) {
    // The target stack's own list (i467), when its verified lock carries
    // one: a `--tag` roll to a stack this CLI was not built with can bind a
    // directory this CLI does not know. Lines that cannot be read refuse.
    let lock_lists = match lock.map(lock_storage_lists) {
        Some(Err(e)) => fail(g.json, ExitCode::Generic, "stack_lock_storage_unreadable",
            &format!("stack-{tag}.lock: {e} — nothing was changed"),
            Some("the release was not produced by the release workflow; do not work around this")),
        Some(Ok(l)) => l,
        None => None,
    };
    // No NOO_DATA_ROOT: compose requires it; the launcher refuses with its own remedy.
    let Some(compiled) = storage_dir_targets_in_env(root) else { return };
    let from_lock = lock_lists.as_ref().and_then(|l| storage_dir_targets_in_env_with(root, Some(l))).unwrap_or_default();
    let planned = match plan_storage_dirs(compiled, from_lock) {
        Ok(p) => p,
        Err(bad) => fail(g.json, ExitCode::Generic, "stack_lock_storage_name",
            &format!("stack-{tag}.lock names data director{} this CLI will not create: {} — nothing was changed",
                if bad.len() == 1 { "y" } else { "ies" }, bad.join("; ")),
            Some("the release was not produced by the release workflow; do not work around this")),
    };
    let mut failed: Vec<String> = Vec::new();
    let mut lock_only_failed = false;
    for d in planned.iter().filter(|d| !d.path.exists()) {
        // Created with its intended owner (onboarding's one rule: a service
        // uid, else the owner of the root it sits under), or refused with
        // what it got and the chown.
        let made = crate::onboard::steps::create_storage_dir(&d.name, &d.path);
        match made {
            Ok(()) => if !g.json {
                let why = if d.lock_only { format!("named by stack-{tag}.lock") } else { "new in this release".to_string() };
                ui::done(&format!("created {} ({why})", d.path.display()));
            },
            Err(e) => {
                lock_only_failed |= d.lock_only;
                failed.push(format!("{} ({e})", d.path.display()));
            }
        }
    }
    if !failed.is_empty() {
        fail(g.json, ExitCode::Generic, "storage_dir_failed",
            &format!("could not create this release's data director{} {} — nothing was changed; \
                      the new stack would refuse to start without {}",
                if failed.len() == 1 { "y" } else { "ies" }, failed.join(", "),
                if failed.len() == 1 { "it" } else { "them" }),
            Some(storage_dir_failure_remedy(lock_only_failed)));
    }
}

/// The remedy when the roll could not create a data directory. Onboarding
/// creates this CLI's compiled list and nothing else, so for a directory only
/// the target's lock names it is never the fix: run again it leaves that
/// directory missing and the roll refuses again, a loop (harness 0.6.17
/// review, c4). The create error above names what it found and the chown.
pub(crate) fn storage_dir_failure_remedy(lock_only_failed: bool) -> &'static str {
    if lock_only_failed {
        "fix each directory as the line above says (its owner, or create it), then re-run: noo upgrade --stack"
    } else {
        "noo onboard --only storage   # then re-run: noo upgrade --stack"
    }
}

/// One data directory the roll makes sure of: `base` is the data or state
/// root it sits under; `lock_only` = named by the target's lock and not by
/// this CLI's compiled list.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlannedDir {
    pub(crate) name: String,
    pub(crate) path: std::path::PathBuf,
    pub(crate) base: std::path::PathBuf,
    pub(crate) lock_only: bool,
}

/// The compiled targets plus the lock's targets this CLI does not have,
/// each lock-only one checked HERE (the release lane's check is not
/// trusted): a name of plain segments, nested only beneath a directory this
/// CLI already places (`models/...`), and a path under its root with no
/// symlink on the way. `Err` names every name refused; nothing is created.
pub(crate) fn plan_storage_dirs(
    compiled: Vec<(String, std::path::PathBuf)>,
    from_lock: Vec<(String, std::path::PathBuf)>,
) -> Result<Vec<PlannedDir>, Vec<String>> {
    let base_of = crate::onboard::steps::storage_base;
    let known: std::collections::HashSet<std::path::PathBuf> = compiled.iter().map(|(_, p)| p.clone()).collect();
    let mut out: Vec<PlannedDir> = compiled.iter()
        .map(|(n, p)| PlannedDir { name: n.clone(), path: p.clone(), base: base_of(n, p), lock_only: false })
        .collect();
    let mut bad: Vec<String> = Vec::new();
    for (n, p) in from_lock.into_iter().filter(|(_, p)| !known.contains(p)) {
        let base = base_of(&n, &p);
        match lock_only_dir_ok(&n, &p, &base) {
            Ok(()) => out.push(PlannedDir { name: n, path: p, base, lock_only: true }),
            Err(e) => bad.push(format!("{n:?}: {e}")),
        }
    }
    if bad.is_empty() { Ok(out) } else { Err(bad) }
}

/// A storage directory name: lowercase, digits, `-` and `_` segments, no
/// empty, `.` or `..` segment, never absolute.
pub(crate) fn storage_name_ok(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('/')
        && n.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != ".."
            && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'))
}

/// The checks for one lock-only directory (see [`plan_storage_dirs`]).
fn lock_only_dir_ok(name: &str, path: &std::path::Path, base: &std::path::Path) -> Result<(), String> {
    if !storage_name_ok(name) {
        return Err("not a directory name under the data root".into());
    }
    if let Some((first, _)) = name.split_once('/') {
        if !crate::onboard::STORAGE_SUBDIRS.contains(&first) {
            return Err(format!("nested under {first:?}, which this CLI does not place"));
        }
    }
    if path.parent().is_none() || !path.starts_with(base) || path == base {
        return Err("does not resolve beneath its root".into());
    }
    // Every component that exists below the root must be a real directory:
    // a symlink would send the create (and the stack's bind) elsewhere.
    let mut cur = base.to_path_buf();
    for seg in name.split('/') {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("{} is a symlink", cur.display())),
            Ok(m) if !m.is_dir() => return Err(format!("{} exists and is not a directory", cur.display())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(())
}


/// Every storage directory this binary's release expects, placed under the
/// data and state roots (onboarding's own `storage_targets_in`).
pub(crate) fn storage_dir_targets(data: &std::path::Path, state: &std::path::Path, pg_data: &str) -> Vec<(String, std::path::PathBuf)> {
    let names: Vec<String> = crate::onboard::STORAGE_SUBDIRS.iter().map(|s| s.to_string()).collect();
    crate::onboard::steps::storage_targets_in(&names, data, state, pg_data)
}

/// [`storage_dir_targets`] for the install at `root`, from its `.env`
/// (`NOO_DATA_ROOT`, `NOO_STATE_ROOT`, `NOO_PG_DATA`). `None` when
/// `NOO_DATA_ROOT` is unset.
pub(crate) fn storage_dir_targets_in_env(root: &std::path::Path) -> Option<Vec<(String, std::path::PathBuf)>> {
    storage_dir_targets_in_env_with(root, None)
}

/// A release's (storage, state) directory lists, as its signed lock states them.
pub(crate) type StorageLists = (Vec<String>, Vec<String>);

/// [`storage_dir_targets_in_env`] for another release's `lists` (`None`: this build's).
fn storage_dir_targets_in_env_with(root: &std::path::Path, lists: Option<&StorageLists>) -> Option<Vec<(String, std::path::PathBuf)>> {
    let env = root.join(".env");
    let read = |k: &str| crate::onboard::env::read_env_key(&env, k);
    let data = read("NOO_DATA_ROOT");
    let data = data.trim();
    if data.is_empty() {
        return None;
    }
    let state = crate::commands::data_root::state_root_of(Some(read("NOO_STATE_ROOT").as_str()), data);
    let (data, state, pg) = (std::path::Path::new(data), std::path::Path::new(&state), read("NOO_PG_DATA"));
    Some(match lists {
        None => storage_dir_targets(data, state, &pg),
        Some((names, state_names)) => crate::onboard::steps::storage_targets_with(names, state_names, data, state, &pg),
    })
}

/// The storage and state directory lists a stack lock carries
/// (`# storage-subdirs a,b,...` and `# state-subdirs ...`, written by the
/// release lane from `onboard/storage-dirs.lock-lines` before signing).
/// `Ok(None)`: the lock carries neither line (a release before i467). `Err`:
/// only one of them, two that disagree, or a name that is not a relative
/// directory under the root. Signed bytes that cannot be read are never
/// guessed around.
pub(crate) fn lock_storage_lists(text: &str) -> Result<Option<StorageLists>, String> {
    let one = |key: &str| -> Result<Option<Vec<String>>, String> {
        let found: Vec<&str> = text.lines().filter_map(|l| l.trim().strip_prefix(key)).map(str::trim).collect();
        let Some(first) = found.first() else { return Ok(None) };
        if found.iter().any(|f| f != first) {
            return Err(format!("the lock carries two different `{}` lines", key.trim()));
        }
        let names: Vec<String> = first.split(',').map(|n| n.trim().to_string()).collect();
        for n in &names {
            if !storage_name_ok(n) {
                return Err(format!("the lock's `{}` names {n:?}, not a directory under the data root", key.trim()));
            }
        }
        Ok(Some(names))
    };
    match (one("# storage-subdirs ")?, one("# state-subdirs ")?) {
        (None, None) => Ok(None),
        (Some(st), Some(sa)) => match sa.iter().find(|n| !st.contains(n)) {
            Some(n) => Err(format!("the lock's state list names {n:?}, which its storage list does not")),
            None => Ok(Some((st, sa))),
        },
        _ => Err("the lock carries one of `# storage-subdirs` / `# state-subdirs` without the other".into()),
    }
}

/// Which list `--check` holds this box to: this CLI's when it is the target
/// (no fetch), else the target's from its lock (`fetch`), else this CLI's
/// with the caveat naming why. Returns (lists, list_from, source, caveat).
pub(crate) fn storage_list_choice(
    current: &str,
    target: &str,
    fetch: impl FnOnce() -> Result<StorageLists, String>,
) -> (Option<StorageLists>, String, &'static str, Option<String>) {
    if target == current {
        return (None, current.to_string(), "cli", None);
    }
    match fetch() {
        Ok(l) => (Some(l), format!("the {target} stack lock"), "lock", None),
        Err(why) => (None, current.to_string(), "cli", Some(format!(
            "checked against noo {current}'s list ({why}); {target} may add directories: \
             run `noo upgrade` first, then `noo upgrade --all --check` to check its list"))),
    }
}

/// The target release's lists from its signed stack lock (fetched and
/// verified exactly as the roll does), or why they cannot be had.
fn target_storage_lists(g: &Globals, tag: &str) -> Result<StorageLists, String> {
    match try_stack_lock(g, tag) {
        Ok(Some(text)) => match lock_storage_lists(&text) {
            Ok(Some(l)) => Ok(l),
            Ok(None) => Err(format!("stack-{tag}.lock carries no storage list")),
            Err(e) => Err(format!("stack-{tag}.lock: {e}")),
        },
        Ok(None) => Err(format!("stack-{tag} publishes no signed lock")),
        Err((_, msg, _)) => Err(msg),
    }
}

/// What `--check` found: each of the roll's data directories for the
/// install, whether it is there, and which of them only the target's lock
/// names (onboarding cannot create those; the roll does).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SeenDirs {
    pub(crate) dirs: Vec<(String, std::path::PathBuf, crate::commands::cluster_verify::DirSeen)>,
    pub(crate) lock_only: Vec<std::path::PathBuf>,
}

/// The release `--check` holds this box's directories to: the `--tag`
/// release when one is given (the roll reads that stack's lock), else
/// `list_target` (harness 0.6.17 review, c2: with `--tag` the check used
/// `list_target`, so it read another release's list than the roll would).
pub(crate) fn storage_check_target(list_target: &str, tag_override: Option<&str>) -> String {
    match tag_override {
        Some(t) => norm_stack_tag(t).trim_start_matches('v').to_string(),
        None => list_target.to_string(),
    }
}

/// The roll's data directories for the install at `root`, the set
/// reconcile_storage_dirs makes: this CLI's compiled list plus each directory
/// `lists` (the target's lock) names that it does not. A lock-only name the
/// roll would refuse (lock_only_dir_ok, the roll's own check) is "not
/// checked", naming why. `None`: no `NOO_DATA_ROOT` in its `.env`. Reads
/// only; never creates.
fn storage_dirs_seen(root: &std::path::Path, lists: Option<&StorageLists>) -> Option<SeenDirs> {
    use crate::commands::cluster_verify::{dir_seen, DirSeen};
    let compiled = storage_dir_targets_in_env(root)?;
    let from_lock = lists.and_then(|l| storage_dir_targets_in_env_with(root, Some(l))).unwrap_or_default();
    let known: std::collections::HashSet<std::path::PathBuf> = compiled.iter().map(|(_, p)| p.clone()).collect();
    let mut dirs: Vec<(String, std::path::PathBuf, DirSeen)> = compiled.into_iter().map(|(n, p)| {
        let seen = dir_seen(&p);
        (n, p, seen)
    }).collect();
    let mut lock_only = Vec::new();
    for (n, p) in from_lock.into_iter().filter(|(_, p)| !known.contains(p)) {
        let base = crate::onboard::steps::storage_base(&n, &p);
        let seen = match lock_only_dir_ok(&n, &p, &base) {
            Ok(()) => dir_seen(&p),
            Err(e) => DirSeen::Unchecked(format!("the roll refuses this name: {e}")),
        };
        lock_only.push(p.clone());
        dirs.push((n, p, seen));
    }
    Some(SeenDirs { dirs, lock_only })
}

/// The `--check` storage row: verify's `data directories` judgement, its
/// `--json` object, and the caveat (`caveat`, when the list checked is not
/// the target release's own). `list_from` names the list: this CLI's version
/// (`source` "cli") or the target's signed lock (`source` "lock").
pub(crate) fn storage_check_report(
    seen: Option<&SeenDirs>,
    list_from: &str,
    source: &str,
    target: &str,
    caveat: Option<String>,
) -> (serde_json::Value, crate::commands::cluster_verify::Check, Option<String>) {
    use crate::commands::cluster_verify::{storage_dirs_check_with, DirSeen, Verdict};
    let dirs = seen.map(|s| s.dirs.as_slice());
    let c = storage_dirs_check_with(dirs, seen.map_or(&[][..], |s| s.lock_only.as_slice()));
    let paths = |want: fn(&DirSeen) -> bool| -> Vec<String> {
        dirs.unwrap_or_default().iter().filter(|(_, _, s)| want(s)).map(|(_, p, _)| p.display().to_string()).collect()
    };
    let missing = paths(|s| *s == DirSeen::Missing);
    let unchecked = paths(|s| matches!(s, DirSeen::Unchecked(_)));
    let j = serde_json::json!({
        "list_from": list_from,
        "list_source": source,
        "target": target,
        "checked": dirs.is_some(),
        "verdict": if c.verdict == Verdict::Ok { "ok" } else { "warn" },
        "detail": c.detail,
        "missing": missing,
        "unchecked": unchecked,
        "remedy": c.remedy,
        "caveat": caveat,
    });
    (j, c, caveat)
}

/// A release can add a service whose compose mounts
/// `${NOO_PKI_DIR}/services/<svc>` before that service ever had a
/// certificate — onboarding's `ensure_pki` loop issues one for every name
/// in `onboard::steps::SVC_LIST`, but an UPGRADED install never runs that
/// loop. Left alone, the launcher starts the new stack, Docker creates the
/// missing bind-mount source as ROOT, and the service dies on its own
/// missing certificate (v0.2.76 → v0.2.77, `model-cache`, newcomer-upgrade
/// rehearsal 2026-09-29) — `noo cluster verify` then names the remedy, but
/// the remedy itself fails with EACCES against the root-owned directory it
/// just diagnosed (see `pki_issue_service`'s permission hint).
///
/// Runs BEFORE the launcher so the certificate exists before Docker can
/// create the mount point as root. Best-effort: a failure to issue is a
/// warn with the remedy, never an abort of the roll.
fn reconcile_service_certs(g: &Globals) {
    let pki_dir = crate::pki::pki_dir();
    let existing: std::collections::HashSet<&str> = crate::onboard::steps::SVC_LIST
        .iter()
        .copied()
        .filter(|svc| pki_dir.join("services").join(svc).join("service.crt").is_file())
        .collect();
    let missing = missing_service_certs(crate::onboard::steps::SVC_LIST, &existing);
    let ca = crate::pki::ClusterCa::new(pki_dir);
    if !ca.ca_exists() {
        // No CA means onboarding never completed on this box — the
        // install_incomplete guard earlier in upgrade_stack already
        // refuses that case, so this is unreachable in practice.
        return;
    }
    reconcile_grafana_sso_key(g, &ca);
    // Every key, directory and certificate mode this CLI owns: an older install had 0644 leaf keys.
    let _ = super::pki::reconcile_key_modes(g, &ca);
    let (hostname, node_ip, ts_dnsname) = crate::onboard::steps::local_cert_identity();
    // Leaves that EXIST but fall short of today's derived names
    // 1342: model-cache issued before it joined EXTERNALLY_REACHABLE was
    // kept forever, and every remote node's fetch failed hostname
    // verification). The launcher below recreates each consumer of a
    // re-issued leaf, which is what makes it load the new leaf: every
    // consumer mounts its leaf directory read-only under the PKI dir (and
    // ca.crt as a file), so the leaf is in its `noo.inputs` label.
    reconcile_short_service_certs(g, &ca, &existing, &hostname, &node_ip, &ts_dnsname);
    if missing.is_empty() {
        return;
    }
    for svc in missing {
        let (extra, extra_ips) =
            crate::onboard::steps::service_cert_sans(svc, &hostname, &node_ip, &ts_dnsname);
        match ca.issue_service_cert(svc, &extra, &extra_ips, crate::pki::DEFAULT_DAYS) {
            Ok(_) => {
                if !g.json {
                    ui::done(&format!("issued the {svc} service certificate (new in this release)"));
                }
            }
            Err(e) => {
                if !g.json {
                    let dir = crate::pki::pki_dir().join("services").join(svc);
                    // A root-owned dir (Docker created the bind source on an
                    // earlier start) is the actionable fact: name the chown.
                    let why = super::pki::permission_denied_hint(&e, &dir).unwrap_or(e);
                    ui::warned(&format!(
                        "{svc} service certificate: {why} — then: noo security pki issue-service {svc}, then: noo stack restart --force"
                    ));
                }
            }
        }
    }
}

/// Re-issue every existing service leaf whose SANs miss the derived set,
/// one line each. Best-effort like the rest of the pass: a failure is a warn
/// naming the exact remedy, never an abort of the roll.
fn reconcile_short_service_certs(
    g: &Globals,
    ca: &crate::pki::ClusterCa,
    existing: &std::collections::HashSet<&str>,
    hostname: &str,
    node_ip: &str,
    ts_dnsname: &str,
) {
    use crate::onboard::steps::NamesOutcome;
    for svc in crate::onboard::steps::SVC_LIST.iter().filter(|s| existing.contains(*s)) {
        let outcome = crate::onboard::steps::ensure_service_cert_names(ca, svc, hostname, node_ip, ts_dnsname);
        if g.json {
            continue;
        }
        match outcome {
            Ok(NamesOutcome::NoLeaf | NamesOutcome::Covered) => {}
            Ok(NamesOutcome::Reissued { missing, unreadable }) => match unreadable {
                Some(why) => ui::warned(&format!(
                    "the {svc} service certificate could not be read ({why}) — re-issued it"
                )),
                None => ui::done(&format!(
                    "re-issued the {svc} service certificate to add {}",
                    missing.join(", ")
                )),
            },
            Err(e) => {
                let dir = ca.dir.join("services").join(svc);
                let why = super::pki::permission_denied_hint(&e, &dir).unwrap_or(e);
                ui::warned(&format!(
                    "{svc} service certificate is missing names and could not be re-issued: {why} — then: noo security pki issue-service {svc}, then: noo stack restart --force {svc}"
                ));
            }
        }
    }
}

/// Fill `GRAFANA_ROOT_URL` + `NOO_GRAFANA_BIND_ADDR` from the install's
/// declared door when SSO is off, put a published address wider than that
/// door back on it, and give Grafana's leaf the tailnet name the URL uses —
/// before the launcher, so the roll recreates the gateway and Grafana with
/// them (the values are interpolated into their compose config, so their
/// config hash moves, and a re-issued leaf moves Grafana's `noo.inputs`).
/// One line per change; silent when there is none. Never fails the roll:
/// `noo cluster verify` FAILs the `grafana door` row instead.
/// Whether the stack stage should (re)install noo-netns-restore.service. Pure.
pub(crate) fn netns_unit_needs_install(systemd: bool, state: crate::netns_unit::State) -> bool {
    systemd && state != crate::netns_unit::State::Current
}

/// The stack stage (`noo upgrade --stack` and `--all`), on the controller this
/// command runs on, never a remote node: install or refresh
/// noo-netns-restore.service, which installs onboarded before rc.3 lack.
/// i907 step 1b: the controller's self-node applier installs it (the
/// `netns-unit` kind, staged here, no sudo). An applier that predates the
/// kind is named, never sudo'd around. Only a controller with no applier
/// keeps the one stated sudo, under `root_step`'s rule (a terminal, or
/// already root; never unattended). Never fails the roll; `noo cluster
/// verify` shows the `netns restore` row.
fn reconcile_netns_unit(g: &Globals, root: &std::path::Path) {
    use crate::netns_unit as nu;
    let systemd = nu::systemd_here();
    if !systemd {
        return;
    }
    let root_s = root.display().to_string();
    let unit = match nu::render_here(&root_s) {
        Ok(u) => u,
        Err(e) => {
            if !g.json { ui::warned(&format!("{} not installed: {e}", nu::UNIT_NAME)); }
            return;
        }
    };
    if !netns_unit_needs_install(systemd, nu::state(&unit)) {
        return;
    }
    // SAFETY: isatty has no preconditions.
    let tty = !g.json && unsafe { libc::isatty(0) } == 1;
    let owner = nu::owner();
    let node = crate::commands::provision::self_node_name();
    let lose = "after a reboot or a dockerd restart, a container that joins another's network (noo-ollama-embed) can stay down";
    match nu::route(owner == "root", nu::applier_here(), node.is_some(), tty, false) {
        nu::Route::Stage => {
            let node = node.unwrap_or_default();
            if !g.json {
                ui::step(&format!("installing {}: staged to the self-node {node}, whose applier installs it (no sudo)", nu::UNIT_NAME));
            }
            match nu::stage_to_self_node(g, &node, &owner, &root_s) {
                Ok(()) if nu::state(&unit) == nu::State::Current => {
                    if !g.json { ui::done(&format!("{} installed and enabled by the self-node's applier", nu::UNIT_NAME)); }
                }
                Ok(()) => {
                    if !g.json { ui::warned(&format!("{} applied by the self-node but not current here: {lose}", nu::UNIT_NAME)); }
                }
                Err(e) => {
                    if !g.json { ui::warned(&format!("{} not installed ({e}): {lose}", nu::UNIT_NAME)); }
                }
            }
        }
        nu::Route::OldApplier(generation) => {
            if !g.json {
                ui::warned(&format!(
                    "{} not installed: the self-node's applier (generation {generation}) predates the netns-unit kind, so no sudo is run for it: {lose}",
                    nu::UNIT_NAME));
                ui::guide(&[(nu::OLD_APPLIER_REMEDY, "the self-node's applier installs it, nothing asks for a password")]);
            }
        }
        nu::Route::Sudo => {
            if tty {
                ui::step(&format!("installing {}: it starts the containers that join another's network after every dockerd start (this controller has no self-node applier; sudo may ask)", nu::UNIT_NAME));
            }
            match nu::install(tty, &unit) {
                Ok(()) => { if !g.json { ui::done(&format!("{} installed and enabled", nu::UNIT_NAME)); } }
                Err(e) => {
                    if !g.json {
                        ui::warned(&format!("{} not installed ({e}): {lose}", nu::UNIT_NAME));
                        ui::guide(&[(nu::SUDO_REMEDY, "sudo asks once and the stack stage installs the unit")]);
                    }
                }
            }
        }
        nu::Route::Stated(why) => {
            if !g.json { ui::warned(&format!("{why}: {lose}")); }
        }
    }
}

fn reconcile_grafana_door(g: &Globals, root: &std::path::Path) {
    use super::grafana_door as gd;
    // Grafana is off on a lean install (cluster.monitoring): no tailnet
    // serve entry for a port nothing listens on, and no certificate for a
    // service that is not there. Unset or full: today's door, unchanged.
    if super::stack_monitoring::effective_lean_live(root) {
        if !g.json {
            ui::say(&grafana_door_skipped_line());
        }
        return;
    }
    let env_path = root.join(".env");
    let declared = gd::declared_door(&env_path);
    // The tailnet door: `tailscale serve` on Grafana's own port, so the
    // browser gets the tailnet's certificate (tailnet_serve.rs). ADDITIVE:
    // only that port's handler is written, never over an entry already
    // there. Grafana moves to loopback only once the entry is CONFIRMED; a
    // failed write (no tailscale, tailscaled down) keeps today's tailnet-IP
    // publish and never fails the roll. `-n` sudo only, never a prompt.
    // Before the launcher: serve config is static and proxies the moment
    // the loopback Grafana the launcher recreates answers.
    // Plus `/login` on that port → the console's Open Grafana, so a bookmark
    // of Grafana is not a dead end (tailnet_serve.rs); only once `/` is ours.
    let report = gd::reconcile_door(
        &env_path,
        &declared,
        &crate::envfile::instance(),
        &|port| crate::tailnet_serve::ensure_grafana_fronted(port, true),
        &|port| crate::tailnet_serve::ensure_grafana_login(port, true),
    );
    let door = report.door.clone();
    let ca = crate::pki::ClusterCa::new(crate::pki::pki_dir());
    let hostname = Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let leaf = gd::ensure_leaf_names_door(&ca, &door, &hostname, &crate::onboard::util::detect_ip());
    if g.json {
        return;
    }
    if let Some((port, Ok(crate::tailnet_serve::Fronting::Written))) = &report.front {
        ui::done(&format!("tailscale serve now fronts Grafana on :{port} ({})", door.root_url));
    }
    if let Some(w) = report.warning() {
        ui::warned(&w);
    }
    if let Some(Ok(crate::tailnet_serve::Fronting::Written)) = &report.login {
        ui::done(&format!("a bookmark of {} now leads to the console's Open Grafana", door.root_url));
    }
    if let Some(w) = report.login_warning() {
        ui::warned(&w);
    }
    match &report.said {
        Ok(lines) => lines.iter().for_each(|l| ui::done(l)),
        Err(e) => ui::warned(&format!("Grafana single sign-on stays off: {e}")),
    }
    match leaf {
        Ok(true) => ui::done(&format!("re-issued the grafana service certificate to name {}", door.host())),
        Ok(false) => {}
        Err(e) => ui::warned(&format!("grafana service certificate: {e} — then: noo security pki issue-service grafana --san {}", door.host())),
    }
}

/// What the roll says instead of setting up Grafana's door on a lean install.
fn grafana_door_skipped_line() -> String {
    "Grafana door: skipped, Grafana is off on this install (cluster.monitoring: lean). \
     After `noo stack monitoring on`, the next `noo upgrade --stack` sets it up"
        .to_string()
}

/// Create and fill `pki/public/` (the gateway's certificate-only view,
// Before the launcher runs. Best-effort like the cert
/// reconcile: a failure is a warn naming the fix, and the launcher's own
/// bind-source check then refuses loudly, naming the directory.
fn sync_gateway_pki_view(g: &Globals) {
    let ca = crate::pki::ClusterCa::new(crate::pki::pki_dir());
    if !ca.ca_cert_path().is_file() {
        return;
    }
    let view = ca.sync_public_view();
    if g.json {
        return;
    }
    if view.errors.is_empty() {
        if !view.copied.is_empty() || !view.removed.is_empty() {
            ui::done(&format!(
                "gateway certificate view (pki/public/): {} certificate(s), {} written",
                view.total,
                view.copied.len()
            ));
        }
        return;
    }
    for e in &view.errors {
        let why = super::pki::public_view_hint(&ca, e).unwrap_or_else(|| e.clone());
        ui::warned(&format!("gateway certificate view (pki/public/): {why} — then: noo security pki fix-modes"));
    }
}

/// The Grafana SSO key pair arrived with the monitoring
/// set, and like a new service certificate an UPGRADED install never ran
/// the onboarding step that mints it. Left alone, compose bind-mounts the
/// missing `sso/grafana.pub`, Docker creates it as a root-owned DIRECTORY,
/// and Grafana dies on `read /app/pki/sso/grafana.pub: is a directory`
/// (v0.2.77 → v0.2.78 on the controller, 2026-09-29). Minted here, before
/// the launcher, for the same reason the service certificates are.
/// Best-effort: a failure is a warn naming the exact remedy.
fn reconcile_grafana_sso_key(g: &Globals, ca: &crate::pki::ClusterCa) {
    if ca.grafana_sso_key_exists() {
        return;
    }
    // An earlier roll already let Docker invent the directory: we cannot
    // remove a root-owned dir, so name the one command that can.
    if let Some(fix) = sso_pub_blocker(&ca.grafana_sso_pub_path()) {
        if !g.json {
            ui::warned(&format!(
                "Grafana SSO key: {} is a directory Docker created — fix: {fix}, then: noo security pki issue-sso-key, then: noo stack restart --force",
                ca.grafana_sso_pub_path().display()
            ));
        }
        return;
    }
    match ca.ensure_grafana_sso_key() {
        Ok(_) => {
            if !g.json {
                ui::done("issued the Grafana SSO key pair (new in this release)");
            }
            if let Err(cmd) = ca.grafana_sso_key_grant_gateway_read() {
                if !g.json {
                    ui::warned(&format!("Grafana SSO key: the gateway cannot read it yet — fix: {cmd}"));
                }
            }
        }
        Err(e) => {
            if !g.json {
                let dir = ca.grafana_sso_key_path().parent().map(|p| p.to_path_buf()).unwrap_or_default();
                let why = super::pki::permission_denied_hint(&e, &dir).unwrap_or(e);
                ui::warned(&format!("Grafana SSO key: {why} — then: noo security pki issue-sso-key"));
            }
        }
    }
}

/// A bind-mount source Docker created because the file did not exist yet
/// is a root-owned directory where a file belongs. `Some(remedy)` when
/// `path` is such a directory.
///
/// Docker creates the PARENT (`sso/`) as root too, so removing the pub
/// alone still leaves `issue-sso-key` with EACCES — the upgrade sandbox
/// walked exactly that loop (2026-09-29). One line hands both back.
fn sso_pub_blocker(path: &std::path::Path) -> Option<String> {
    let dir = path.parent().unwrap_or(path);
    path.is_dir().then(|| {
        format!("sudo rm -r {} && sudo chown \"$(id -un):$(id -gn)\" {}", path.display(), dir.display())
    })
}


/// The nodes `upgrade --nodes` restages over the rail: every live
/// enrollment, minus the controller's own node when this box is the
/// controller (it is restaged by name at the end of the phase, from this
/// machine's own facts — i11a, i67), with any self node that remains last
/// so its restage lands after every remote one.
/// The rail a node phase rolls, from the gateway's enrollment records: the
/// live enrollments' node names, sorted, each once. i11a: on a controller,
/// its own node is never restaged from an enrollment record: one under its
/// name may be another machine that announced the same name. It is restaged
/// at the end of the phase by name, and `cluster provision` builds it from
/// this machine's facts. The pre-roll check reads the same rail.
fn rail_names_of(toks: &[serde_json::Value]) -> Vec<String> {
    let mut names: Vec<String> = toks.iter()
        .filter(|t| super::provision::is_live_enrollment(t))
        .filter_map(|t| t.get("node_name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    names.sort();
    names.dedup();
    rail_names(names, crate::role::is_self_node, crate::role::detect().controller.is_some())
}

fn rail_names(mut names: Vec<String>, is_self: impl Fn(&str) -> bool, on_controller: bool) -> Vec<String> {
    if on_controller {
        names.retain(|n| !is_self(n));
    }
    names.sort_by_key(|n| is_self(n));
    names
}

/// Restage a provision bundle for every pull-capable node on record (has a
/// redeemed enrollment WITH a birth cert). Nodes collect + apply on their
/// own noo-fetch timer — no SSH, no waiting here. The controller's own node
/// rides the same rail, last (i67): no sudo, and a refusal with the remedy
/// when its pull units are missing.
fn upgrade_nodes(g: &Globals, allow_unserved: bool, early_seats: Option<&mut Option<crate::commands::kiosk_seat::EarlySeats>>, notice: &mut super::roll_stagger::Notice) -> Result<i32, Unhandled> {
    // A node agent's stop during THIS roll is reported (drain_bound_hits).
    let roll_started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // How long the staged nodes have to report applying, for every wait below.
    let report_wait = notice.timing.report_wait_secs;
    // The gateway wait is the caller's Gateway phase (run_fleet_stages).
    let doc = crate::http::get_json(g, "/api/security/bootstrap-tokens", true, 15);
    let Some(toks) = doc.get("tokens").and_then(|t| t.as_array()) else {
        fail(g.json, ExitCode::Generic, "gateway_unreachable",
            "could not list enrollments from the gateway",
            Some("is the controller stack running? (noo stack status)"));
    };
    let names = rail_names_of(toks);
    // Put this controller's CLI release assets where the fleet can reach
    // them: the cache (bundles carry them) and the gateway (/bootstrap/cli
    // serves them to a node-side `noo upgrade`). This always covers this
    // controller's own platform plus linux/x86_64 and linux/aarch64 — not
    // only what's already enrolled — so a fresh controller with zero or one
    // node still stages hostd and the harness for the platforms a first
    // node is likely to be. Deriving the set from enrolled facts alone left
    // a zero-node fleet with an empty cache, and the first provision bundle
    // with neither (newcomer rehearsal, 2026-09-28). Run this BEFORE the
    // no-nodes check below, not after it.
    if !g.json { println!("{}", ui::phase("CLI Assets")); }
    upload_cli_assets(g, toks);
    // The seats are staged here, after the stack stage and the assets upload
    // (a seat's bundle carries the CLI from the cache and is judged against
    // the new console build) and before any node is staged: a seat fetches
    // on its own 60 s timer, so it applies while the nodes roll. Nothing is
    // printed; the Seats stage reports each seat after the nodes.
    if let Some(slot) = early_seats {
        *slot = crate::commands::kiosk_seat::stage_seats_early(g);
    }

    let mut reads = EnrollmentReads::new(notice.keep_served);
    if names.is_empty() {
        let platforms = asset_platforms(toks, std::env::consts::OS, std::env::consts::ARCH);
        let list = platforms.iter()
            .map(|(os, arch)| format!("{os}/{arch}"))
            .collect::<Vec<_>>()
            .join(", ");
        ui::done(&format!("no nodes yet — staged assets for {list} so the first provision bundle carries hostd and the harness"));
        // The controller's own node still rides the rail.
        if let Some(me) = local_agent_node(&names) {
            if !g.json { println!("{}", ui::phase("Nodes")); }
            let mut failed: Vec<String> = Vec::new();
            let mut pending: Vec<super::provision::PendingApply> = Vec::new();
            // No other node to wait for: the stagger only names what this
            // node serves alone, and times it.
            let Some(mut stagger) = super::roll_stagger::Stagger::start(g, &names, Some(&me), &[], allow_unserved, notice) else {
                return Ok(super::roll_stagger::REFUSED);
            };
            ui::blank();
            let before = [(me.clone(), super::provision::live_node_record(g, &me))];
            stagger.note_probe(&me, before[0].1.as_ref());
            upgrade_self_node(g, &me, &mut failed, &mut pending, &mut reads);
            if let Some(p) = pending.iter().find(|p| p.node == me) {
                stagger.staged(p);
            }
            let waited = if pending.is_empty() { Vec::new() } else { wait_and_settle_nodes(g, &pending, Some(&me), &mut failed, report_wait) };
            stagger.finish(g);
            print_node_outcomes(g, &node_outcome_rows(std::slice::from_ref(&me), &[], &waited, &failed));
            print_stagger(g, &stagger);
            print_node_reports(g, std::slice::from_ref(&me), roll_started, &before);
            return Ok(if failed.is_empty() { 0 } else { 1 });
        }
        ui::guide(&[("noo cluster bootstrap-token create --node <name>", "mints the paste that enrolls a first node")]);
        return Ok(0);
    }
    // Macs whose applier predates the svc-* kinds get this pass's bundle
    // WITHOUT their backend door leaves (the child decides on the same
    // records, `provision::redemption_record` + `live_node_record`). Read
    // BEFORE staging: the reported version is what the child will see.
    let leaf_budget = mac_leaves_budget(std::env::var(MAC_LEAVES_WAIT_ENV).ok().as_deref());
    let leafless: Vec<String> = leafless_macs(&names.iter().map(|n| {
        let darwin = super::provision::enrolled_os(super::provision::redemption_record(g, n).as_ref()) == "macos";
        let version = super::provision::live_app_version(super::provision::live_node_record(g, n).as_ref());
        (n.clone(), darwin, version)
    }).collect::<Vec<_>>());
    if !leafless.is_empty() && leaf_budget > 0 {
        // The child's "leaves withheld" note then says this run restages
        // the node, instead of asking the operator to (node_leaves.rs).
        std::env::set_var(super::node_leaves::UPGRADE_RESTAGES_LEAVES_ENV, "1");
    }
    if !g.json { println!("{}", ui::phase("Nodes")); }
    ui::say(&ui::note(&format!("restaging provision bundles for {} node(s): {}", names.len(), names.join(", "))));
    // Nodes already offline BEFORE the roll cannot fetch anything: staging
    // for them only burns the wait window and fails the whole stage
    // (host8-ma, v0.2.93 roll). Skip them loudly, with the one command that
    // catches them up. Judged once, up front, from the registry.
    let now = crate::host_exec::now_unix();
    let read_records = || -> Vec<(String, Option<serde_json::Value>)> {
        names.iter().map(|n| (n.clone(), super::provision::live_node_record(g, n))).collect()
    };
    let records = read_records();
    // What each node reported before the roll, for the GPU line at the end.
    let mut before = records.clone();
    // Right after the gateway (re)starts every node's record is stale, so a
    // stale heartbeat only means "offline" once the gateway has been up long
    // enough to have heard one (v0.2.95 roll: host6 skipped, online a minute
    // later). Same `last_heartbeat` that `noo cluster verify` trusts.
    let uptime = crate::http::get_raw_opt(g, "/metrics", true, 10)
        .filter(|(status, _)| (200..300).contains(status))
        .and_then(|(_, text)| super::cluster_verify::parse_legacy_lane_metrics(&text).start_unix)
        .map(|start| now - start);
    let mut drew_wait = false;
    let skipped = judge_offline_after_grace(
        records, uptime, now,
        &mut |_| read_records(),
        &mut |secs| std::thread::sleep(std::time::Duration::from_secs(secs)),
        &mut || crate::host_exec::now_unix(),
        &mut |line| match (g.json, ui::stderr_is_tty()) {
            (true, _) => {}
            // One line counting down, not a new line every 5 s.
            (false, true) => {
                ui::rewrite_line(&ui::note(line));
                drew_wait = true;
            }
            (false, false) => ui::say(&ui::note(line)),
        },
    );
    if drew_wait {
        ui::clear_line();
    }
    // i949: two nodes callers fail over between (a model class, an embedding
    // space) are never restarting together. The groups are read once, before
    // anything is staged; the rail is staged in an order that keeps a pair
    // apart, and each staging first waits (bounded) for every earlier-staged
    // node sharing a group with it to apply and SERVE again. A bound that is
    // hit is said and the node is staged; only with --keep-served does it
    // stop the phase here: this node and every later one are held, the staged
    // ones are waited for as usual. No node waits for one skipped as offline,
    // nor for a missing one whose staging failed.
    let skipped_names: Vec<String> = skipped.iter().map(|(n, _)| n.clone()).collect();
    let me = local_agent_node(&names);
    if let Some(me) = &me {
        before.push((me.clone(), super::provision::live_node_record(g, me)));
    }
    let Some(mut stagger) = super::roll_stagger::Stagger::start(g, &names, me.as_deref(), &skipped_names, allow_unserved, notice) else {
        return Ok(super::roll_stagger::REFUSED);
    };
    let rail_order: Vec<String> = stagger.order.iter().filter(|n| Some(n.as_str()) != me.as_deref()).cloned().collect();
    let RailOutcome { mut failed, mut pending, mut held, mut stopped } = stage_rail(
        &rail_order, &skipped, &mut stagger, &mut reads,
        &mut |n: &str| {
            // Whether this node ever reported an apply is read BEFORE the
            // staging replaces its row; the combined wait needs it for the
            // legacy fallback (the child judged the same fact for its own steps).
            let legacy = super::provision::node_never_reported_apply(g, n);
            // A node that needs the applier first gets ONLY that bundle now;
            // the combined wait restages the full one when it is in.
            let read = super::provision::applier_first_for(g, n);
            read.map(|applier_first| (legacy, applier_first))
        },
        &mut |stagger: &mut super::roll_stagger::Stagger, n: &str, (legacy, applier_first): (bool, bool)| {
            if let super::roll_stagger::Release::Stop(line) = stagger.before(g, n) {
                return RailStep::Stop(line);
            }
            // `--stage-only`: stage and poke, return at once. The apply is
            // waited for below, for every node together, so one slow node no
            // longer holds up staging the rest.
            if !matches!(provision_one(g, n, &["--stage-only"]), Ok(0)) {
                return RailStep::Failed;
            }
            // The staged sha is read back from the status route rather than
            // parsed from the child's `--json` output: the child's stdout is
            // inherited (its step lines stream to the operator live), and the
            // route is the same record the wait judges against. If the route
            // has no sha the node cannot be waited on and is reported failed
            // here instead of silently counted as staged.
            match super::provision::staged_sha_of(g, n) {
                Some(sha) => RailStep::Staged(super::provision::PendingApply { node: n.to_string(), sha, legacy, applier_first }),
                None => {
                    ui::say_err(&ui::sub(&ui::status_line(Glyph::Err,
                        &format!("{n}: staged, but the gateway reports no staged bundle to wait on"))));
                    RailStep::Failed
                }
            }
        },
        &mut |n: &str, line: &str| {
            ui::say(&ui::item(n));
            ui::say_err(&ui::sub(&ui::status_line(Glyph::Err, line)));
        },
    );
    // The controller's OWN node, last, over the same rail (i67): staged after
    // the remote nodes have been STAGED (not applied). It is staged with
    // --stage-only like the rest and waited for in the combined wait below,
    // where its own post-apply steps (lane record, controller hostd restart)
    // run through `after_self_applied`.
    if let Some(me) = &me {
        // The child prints its own `ui::item` label, as the rail nodes do.
        ui::blank();
        if stopped.is_some() {
            held.push(me.clone());
        } else if let super::roll_stagger::Release::Stop(line) = stagger.before(g, me) {
            held.push(me.clone());
            stopped = Some(line);
        } else {
            upgrade_self_node(g, me, &mut failed, &mut pending, &mut reads);
            if let Some(p) = pending.iter().find(|p| p.node == *me) {
                stagger.staged(p);
            }
            stopped = reads.stop_line();
        }
    }
    let waited = if pending.is_empty() { Vec::new() } else { wait_and_settle_nodes(g, &pending, me.as_deref(), &mut failed, report_wait) };
    // A group's only server staged last: say how long the group had none.
    stagger.finish(g);
    // One line per node, whatever the others did (0.6.21: "stopped at the
    // nodes stage" hid that ctrl upgraded fine beside a failed node).
    let order: Vec<String> = rail_order.iter().cloned().chain(me.clone()).collect();
    print_node_outcomes(g, &node_outcome_rows(&order, &skipped, &waited, &failed));
    print_held_nodes(g, &held);
    print_stagger(g, &stagger);
    print_node_reports(g, &order, roll_started, &before);
    // A node whose first staging failed is already in `failed`; waiting
    // for it to apply a bundle it never got would only burn the budget.
    let waiting: Vec<String> = leafless.into_iter()
        .filter(|n| !failed.contains(n) && !held.contains(n) && !skipped.iter().any(|(s, _)| s == n)).collect();
    let mut remaining: Vec<String> = Vec::new();
    if !waiting.is_empty() {
        let outcomes = mac_leaves_pass(g, &waiting, leaf_budget, report_wait);
        if g.json {
            println!("{}", serde_json::json!({
                "mac_leaves": outcomes.iter().map(|(n, o)| serde_json::json!({"node": n, "outcome": o.word()})).collect::<Vec<_>>(),
            }));
        }
        for (n, o) in outcomes {
            if o != MacLeaves::Restaged {
                failed.push(n.clone());
                remaining.push(n);
            }
        }
    }
    if g.json && !skipped.is_empty() {
        println!("{}", serde_json::json!({
            "skipped_offline": skipped.iter().map(|(n, why)| serde_json::json!({"node": n, "reason": why})).collect::<Vec<_>>(),
        }));
    }
    let staged_failed: Vec<String> = failed.iter().filter(|n| !remaining.contains(n)).cloned().collect();
    let (rc, msg) = match &stopped {
        // The stagger's own line (who does not serve what) or the refused
        // sign-in's, each with how to resume.
        Some(line) => (1, line.clone()),
        None => nodes_outcome(names.len(), &skipped_names, &staged_failed, &remaining),
    };
    if !waited.is_empty() || !pending.is_empty() {
        record_roll();
    }
    if !skipped.is_empty() && !g.json {
        let cmds: Vec<String> = skipped_names.iter().map(|n| format!("noo cluster provision {n} --wait")).collect();
        let why = "once the node is back online, catches it up";
        if rc == 0 {
            ui::close_warned(&msg);
        } else {
            ui::close_failed(&msg, None);
        }
        ui::guide(&cmds.iter().map(|c| (c.as_str(), why)).collect::<Vec<_>>());
    } else if rc == 0 {
        ui::close_done(&msg);
        if !g.json {
            ui::guide(&[(VERIFY_AFTER_ROLL, VERIFY_AFTER_ROLL_WHY)]);
        }
    } else {
        ui::close_failed(&msg, None);
    }
    if rc != 0 && !remaining.is_empty() && !g.json {
        // A Mac that never reported the new CLI is reported like a staging
        // failure — its leaves are not on it — with the one command left.
        let cmds: Vec<String> = remaining.iter().map(|n| format!("noo cluster provision {n}")).collect();
        let why = "stages the backend door leaves once the Mac reports the new CLI";
        ui::guide(&cmds.iter().map(|c| (c.as_str(), why)).collect::<Vec<_>>());
    }
    if reads.stop_line().is_some() {
        // To stderr under --quiet/--json, like the failure it belongs to.
        let hint = crate::auth::source(g).fix_hint();
        if ui::quiet() {
            ui::say_err(&ui::note(hint));
        } else {
            ui::guide(&[(crate::http::SIGN_IN_STEP, hint), (reads.resume.as_str(), "resumes once signed in: restages every node")]);
        }
    } else if stopped.is_some() && !g.json {
        let guide = super::roll_stagger::stop_guide();
        ui::guide(&guide.iter().map(|(c, why)| (c.as_str(), *why)).collect::<Vec<_>>());
    }
    Ok(rc)
}

/// How the staging of one rail node ended.
enum RailStep {
    /// Staged: what the combined wait waits on.
    Staged(super::provision::PendingApply),
    /// Not staged (said by the step); the roll goes on.
    Failed,
    /// The stagger stopped the node phase before this node.
    Stop(String),
}

/// What [`stage_rail`] leaves for the rest of the nodes stage.
#[derive(Default)]
struct RailOutcome {
    failed: Vec<String>,
    /// Nodes staged with --stage-only, waiting for their apply report.
    pending: Vec<super::provision::PendingApply>,
    /// Nodes not touched because the staging stopped before them.
    held: Vec<String>,
    /// Why the staging stopped, and how to resume.
    stopped: Option<String>,
}

/// Stage the rail nodes in the order `rail`, one after the other. `read` is
/// made before each staging: one that fails costs its node only (`say_unread`
/// gets the node and the reason), and two sign-ins refused in a row stop the
/// staging; the staged nodes are still waited for. `stage` stages one node
/// with what `read` returned.
fn stage_rail<R>(
    rail: &[String],
    skipped: &[(String, String)],
    stagger: &mut super::roll_stagger::Stagger,
    reads: &mut EnrollmentReads,
    read: &mut dyn FnMut(&str) -> Result<R, super::provision::EnrollmentUnread>,
    stage: &mut dyn FnMut(&mut super::roll_stagger::Stagger, &str, R) -> RailStep,
    say_unread: &mut dyn FnMut(&str, &str),
) -> RailOutcome {
    let mut out = RailOutcome::default();
    for n in rail {
        if let Some((_, why)) = skipped.iter().find(|(s, _)| s == n) {
            ui::blank();
            ui::say(&ui::item(n));
            ui::say(&ui::sub(&ui::status_line(Glyph::Warn,
                &format!("{n}: skipped — offline before the roll ({why}); nothing to wait for"))));
            continue;
        }
        if out.stopped.is_some() {
            out.held.push(n.clone());
            continue;
        }
        // Each node is an item; cluster provision prints the `ui::item`
        // label and its indented steps. A blank line separates nodes.
        ui::blank();
        let facts = match reads.take(n, read(n)) {
            Ok(facts) => facts,
            Err(line) => {
                say_unread(n, &line);
                out.failed.push(n.clone());
                stagger.staging_failed(n);
                out.stopped = reads.stop_line();
                continue;
            }
        };
        match stage(stagger, n, facts) {
            RailStep::Staged(p) => {
                stagger.staged(&p);
                out.pending.push(p);
            }
            RailStep::Failed => {
                out.failed.push(n.clone());
                stagger.staging_failed(n);
            }
            RailStep::Stop(line) => {
                out.held.push(n.clone());
                out.stopped = Some(line);
            }
        }
    }
    out
}

/// The enrollment read before each staging of a roll. A read that fails
/// fails its node, and the roll goes on; [`EnrollmentReads::REFUSALS`]
/// sign-ins refused in a row stop the staging, since every later node would
/// meet the same.
struct EnrollmentReads {
    /// The command that resumes the roll.
    resume: String,
    /// Sign-ins refused since the last read that ended otherwise.
    refused: u32,
    /// A refused sign-in was said in full.
    said: bool,
}

impl EnrollmentReads {
    const REFUSALS: u32 = 2;

    fn new(keep_served: bool) -> EnrollmentReads {
        EnrollmentReads { resume: super::roll_stagger::roll_command("--nodes", keep_served), refused: 0, said: false }
    }

    /// The read's value, or the line that says why `node` is not staged. A
    /// refused sign-in is explained once.
    fn take<T>(&mut self, node: &str, read: Result<T, super::provision::EnrollmentUnread>) -> Result<T, String> {
        use super::provision::EnrollmentUnread;
        let resume = self.resume.as_str();
        match read {
            Ok(v) => {
                self.refused = 0;
                Ok(v)
            }
            Err(EnrollmentUnread::Other(why)) => {
                self.refused = 0;
                Err(format!("{node}: not staged: its enrollment could not be read from the gateway ({why}); `{resume}` resumes"))
            }
            Err(EnrollmentUnread::SignIn(why)) => {
                self.refused += 1;
                if !std::mem::replace(&mut self.said, true) {
                    return Err(format!("{node}: not staged: its enrollment could not be read, the sign-in was refused ({why}); after `{}`, `{resume}` resumes",
                        crate::http::SIGN_IN_STEP));
                }
                let then = if self.refused >= Self::REFUSALS { "; no further node is staged" } else { "" };
                Err(format!("{node}: not staged: the sign-in was refused again{then}"))
            }
        }
    }

    /// The closing line once the staging stopped for the sign-in.
    fn stop_line(&self) -> Option<String> {
        (self.refused >= Self::REFUSALS).then(|| format!(
            "the gateway refused the sign-in for {} nodes in a row, so no further node was staged; after `{}`, `{}` resumes",
            Self::REFUSALS, crate::http::SIGN_IN_STEP, self.resume))
    }
}

/// What the stagger recorded, after the table: its rows with --json, and one
/// line per bound hit or group that had no candidate.
fn print_stagger(g: &Globals, stagger: &super::roll_stagger::Stagger) {
    if g.json && !stagger.json.is_empty() {
        println!("{}", serde_json::json!({"stagger": stagger.json}));
    }
    for line in &stagger.notes {
        ui::say(&ui::status_line(Glyph::Warn, line));
    }
}

/// The nodes the stagger held (the node phase stopped before them): one
/// line each after the table, or one `held` row with --json.
fn print_held_nodes(g: &Globals, held: &[String]) {
    if held.is_empty() {
        return;
    }
    if g.json {
        println!("{}", serde_json::json!({"held": held}));
        return;
    }
    for n in held {
        ui::say(&ui::status_line(Glyph::Warn, &format!("{n}: not rolled — the node phase stopped before it (see above)")));
    }
}

/// The closing line of a clean nodes stage: restarted agents read as
/// offline for a minute or two, and verify says so (i663 §2.3).
const VERIFY_AFTER_ROLL: &str = "noo cluster verify --wait";
const VERIFY_AFTER_ROLL_WHY: &str =
    "the agents restart after applying and read offline for a minute or two; this waits for them";

/// Where the time of the last roll is kept: `$XDG_STATE_HOME/noo/last-roll`
/// (else `~/.local/state/noo/last-roll`), one unix timestamp.
fn roll_marker() -> std::path::PathBuf {
    crate::commands::addon_after_boot::state_dir_from(std::env::var("XDG_STATE_HOME").ok(), std::env::var("HOME").ok())
        .join("last-roll")
}

/// Note that the stack or the nodes were just rolled, so `cluster verify`
/// can tell a restarting node from a broken one. Best effort: a marker that
/// cannot be written only means verify words a restart as a failure.
pub(crate) fn record_roll() {
    let p = roll_marker();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&p, format!("{now}\n"));
}

/// When the last roll happened (unix seconds), if one was recorded here.
pub(crate) fn last_roll() -> Option<i64> {
    parse_roll(&std::fs::read_to_string(roll_marker()).ok()?)
}

fn parse_roll(text: &str) -> Option<i64> {
    text.trim().parse::<i64>().ok().filter(|t| *t > 0)
}

/// One cheap SELECT per node per round (the status route), so five seconds
/// costs nothing and a node's verdict shows up that much sooner.
const NODES_APPLY_POLL_SECS: u64 = 5;

/// How one node's restage ended: the nodes stage's table, and the data
/// i613's wave loop reads (it calls [`wait_and_settle_nodes`] once per
/// wave, on that wave's nodes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Applied,
    /// Applied by a fetcher that cannot report (legacy): not confirmed.
    Unconfirmed,
    Refused,
    NotFetched,
    NotReported,
    /// Staging itself failed (the child's error is above the table).
    NotStaged,
    SkippedOffline,
}

impl Outcome {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Outcome::Applied => "applied",
            Outcome::Unconfirmed => "unconfirmed",
            Outcome::Refused => "refused",
            Outcome::NotFetched => "not fetched",
            Outcome::NotReported => "no report",
            Outcome::NotStaged => "not staged",
            Outcome::SkippedOffline => "skipped",
        }
    }
}

/// One node's line in the table.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NodeOutcome {
    pub node: String,
    pub outcome: Outcome,
    pub why: String,
    pub elapsed_secs: u64,
}

/// The outcome an end of the combined wait means, and why, in words.
fn outcome_of(end: &super::provision::ApplyEnd) -> (Outcome, String) {
    use super::provision::ApplyEnd;
    match end {
        ApplyEnd::Applied { rc: 0, .. } => (Outcome::Applied, "applied (exit 0)".into()),
        ApplyEnd::Applied { rc, refusal, .. } => (Outcome::Refused, format!("the applier refused the bundle (exit {rc}): {}", super::provision::apply_refusal_for(*rc, refusal.as_deref()).why)),
        ApplyEnd::LegacyUnconfirmed => (Outcome::Unconfirmed, "applied without confirmation (legacy fetcher)".into()),
        ApplyEnd::NotReported { fetched: true } => (Outcome::NotReported, "fetched, but no apply report".into()),
        ApplyEnd::NotReported { fetched: false } => (Outcome::NotFetched, "never fetched the bundle".into()),
    }
}

/// After a node's applier-only bundle ended this way, is its full bundle
/// staged next? Yes unless the node never fetched at all: the old blocking
/// handshake also went on after a refused applier or a missing report
/// (with a warning), and failed only on "never fetched".
fn full_bundle_follows(end: &super::provision::ApplyEnd) -> bool {
    !matches!(end, super::provision::ApplyEnd::NotReported { fetched: false })
}

/// Restage `n`'s FULL bundle after its applier (`FULL_BUNDLE_ENV` set for
/// that one child), and return what to wait on.
fn restage_full_bundle(g: &Globals, n: &str, legacy: bool) -> Option<super::provision::PendingApply> {
    std::env::set_var(super::provision::FULL_BUNDLE_ENV, "1");
    let rc = provision_one(g, n, &["--stage-only"]);
    std::env::remove_var(super::provision::FULL_BUNDLE_ENV);
    if !matches!(rc, Ok(0)) {
        return None;
    }
    super::provision::staged_sha_of(g, n)
        .map(|sha| super::provision::PendingApply { node: n.to_string(), sha, legacy, applier_first: false })
}

/// Wait for every staged node together, then settle each: a node that
/// applied runs the post-apply steps `cluster provision` runs; one that
/// refused or never reported goes into `failed` with its remedy. A skipped
/// or unreported step is printed as such, never counted as applied.
/// `self_node` is the controller's own node when it is among `pending`: it
/// gets the self-node post-apply steps and is named "(self node)" in `failed`.
///
/// A node staged `applier_first` waits in the same round as every other
/// node; once its applier is in, its full bundle is staged and waited for
/// in a second round. No node's handshake holds up another's (0.6.21).
/// Works on any subset of nodes, and returns one [`NodeOutcome`] per node
/// in `pending`, in order. `report_wait` (`roll_timing.report_wait_secs`) is
/// the longest each round gives the nodes to pull, apply and report, measured
/// from when the last of them was staged.
fn wait_and_settle_nodes(g: &Globals, pending: &[super::provision::PendingApply], self_node: Option<&str>, failed: &mut Vec<String>, report_wait: u64) -> Vec<NodeOutcome> {
    ui::blank();
    let first = super::provision::wait_nodes_applied_timed(g, pending, report_wait, NODES_APPLY_POLL_SECS);
    let mut settled: Vec<Option<(super::provision::ApplyEnd, u64)>> = Vec::new();
    let mut second: Vec<super::provision::PendingApply> = Vec::new();
    let mut second_at: Vec<(usize, u64)> = Vec::new();
    let mut not_staged: Vec<usize> = Vec::new();
    for (i, ((n, end, took), p)) in first.into_iter().zip(pending).enumerate() {
        if p.applier_first && full_bundle_follows(&end) {
            match &end {
                super::provision::ApplyEnd::Applied { rc, .. } if *rc != 0 => ui::say(&ui::sub(&ui::status_line(Glyph::Warn,
                    &format!("{n}: the applier-only bundle reported exit {rc} — staging the full bundle anyway")))),
                super::provision::ApplyEnd::Applied { .. } => ui::say(&ui::sub(&ui::status_line(Glyph::Step,
                    &format!("{n}: installed the applier — staging the full bundle")))),
                _ => ui::say(&ui::sub(&ui::status_line(Glyph::Warn,
                    &format!("{n}: no report for the applier — staging the full bundle without confirmation")))),
            }
            match restage_full_bundle(g, &n, p.legacy) {
                Some(next) => { second_at.push((i, took)); second.push(next); }
                None => not_staged.push(i),
            }
            settled.push(None);
            continue;
        }
        settled.push(Some((end, took)));
    }
    if !second.is_empty() {
        ui::blank();
        for ((i, before), (_, end, took)) in second_at.into_iter().zip(super::provision::wait_nodes_applied_timed(g, &second, report_wait, NODES_APPLY_POLL_SECS)) {
            settled[i] = Some((end, before + took));
        }
    }
    // The heartbeat waits of every node that applied run together, silently,
    // before any of them is printed: each is judged from the instant ITS
    // apply was reported, so one that heartbeated while the others were being
    // waited for is accepted at once. The controller's own node keeps its
    // place: its steps (hostd restart) run in the print loop below, and its
    // record is read after them.
    let mut seen = prefetch_post_apply_records(&settled, pending, self_node, &|node, since| super::cluster_verify::await_node_record(g, node, since));
    let mut applied = 0usize;
    let mut unconfirmed = 0usize;
    let mut json_rows: Vec<serde_json::Value> = Vec::new();
    let mut out: Vec<NodeOutcome> = Vec::new();
    for (i, p) in pending.iter().enumerate() {
        let n = p.node.clone();
        let is_self = self_node == Some(n.as_str());
        let Some((end, took)) = settled[i].take() else {
            // The applier went in but the full bundle could not be staged.
            debug_assert!(not_staged.contains(&i));
            failed.push(if is_self { format!("{n} (self node)") } else { n.clone() });
            out.push(NodeOutcome { node: n, outcome: Outcome::NotStaged, why: "the applier went in; staging the full bundle failed (see above)".into(), elapsed_secs: 0 });
            continue;
        };
        let (outcome, why) = outcome_of(&end);
        let (row, s) = settle_end(g, &n, end, is_self, seen[i].take(), report_wait);
        json_rows.push(row);
        match s {
            Settled::Applied => applied += 1,
            Settled::Unconfirmed => unconfirmed += 1,
            Settled::Failed => failed.push(if is_self { format!("{n} (self node)") } else { n.clone() }),
        }
        out.push(NodeOutcome { node: n, outcome, why, elapsed_secs: took });
    }
    if g.json {
        println!("{}", serde_json::json!({"nodes_apply": json_rows}));
    } else {
        ui::blank();
        ui::say(&ui::note(&format!(
            "{} of {} staged node(s) applied{}",
            applied, pending.len(),
            if unconfirmed > 0 { format!(", {unconfirmed} unconfirmed (legacy fetcher)") } else { String::new() })));
    }
    out
}

/// For every node whose apply was reported with exit 0 (not the controller's
/// own node, whose steps run in order), its record from a heartbeat sent at or
/// after the instant its apply was reported: `check(node, since)` for all of
/// them together, [`super::cluster_verify::par_map`]-bounded, nothing
/// printed. One slot per `pending` node, in `pending` order; `None` where no
/// early wait applies.
fn prefetch_post_apply_records(
    settled: &[Option<(super::provision::ApplyEnd, u64)>],
    pending: &[super::provision::PendingApply],
    self_node: Option<&str>,
    check: &(dyn Fn(&str, i64) -> super::cluster_verify::RecordSeen + Sync),
) -> Vec<Option<super::cluster_verify::RecordSeen>> {
    let mut out: Vec<Option<super::cluster_verify::RecordSeen>> = pending.iter().map(|_| None).collect();
    let work: Vec<(usize, &str, i64)> = settled.iter().enumerate().filter_map(|(i, s)| match s {
        Some((super::provision::ApplyEnd::Applied { rc: 0, at, .. }, _)) if self_node != Some(pending[i].node.as_str()) =>
            Some((i, pending[i].node.as_str(), at.unwrap_or_else(super::cluster_verify::now_unix))),
        _ => None,
    }).collect();
    let results = super::cluster_verify::par_map(&work, |(_, node, since)| check(node, *since));
    for ((i, _, _), r) in work.iter().zip(results) {
        out[*i] = Some(r);
    }
    out
}

/// The nodes stage's rows, one per node in `order` that this stage touched:
/// skipped offline, waited on (the combined wait's outcome), or failed to
/// stage. Pure, so the table is testable without a gateway.
fn node_outcome_rows(order: &[String], skipped: &[(String, String)], waited: &[NodeOutcome], failed: &[String]) -> Vec<NodeOutcome> {
    let mut rows = Vec::new();
    for n in order {
        if let Some((_, why)) = skipped.iter().find(|(s, _)| s == n) {
            rows.push(NodeOutcome { node: n.clone(), outcome: Outcome::SkippedOffline, why: format!("offline before the roll ({why})"), elapsed_secs: 0 });
        } else if let Some(o) = waited.iter().find(|o| &o.node == n) {
            rows.push(o.clone());
        } else if failed.iter().any(|f| f == n || *f == format!("{n} (self node)")) {
            rows.push(NodeOutcome { node: n.clone(), outcome: Outcome::NotStaged, why: "staging failed (see above)".into(), elapsed_secs: 0 });
        }
    }
    rows
}

/// One line per node: name, outcome, seconds, why. Knows nothing about
/// waves: i613's loop prints it once per wave.
pub(crate) fn print_node_outcomes(g: &Globals, rows: &[NodeOutcome]) {
    if rows.is_empty() {
        return;
    }
    if g.json {
        println!("{}", serde_json::json!({"node_outcomes": rows.iter().map(|r| serde_json::json!({
            "node": r.node, "outcome": r.outcome.word(), "why": r.why, "elapsed_secs": r.elapsed_secs,
        })).collect::<Vec<_>>()}));
        return;
    }
    ui::blank();
    for line in node_outcome_lines(rows) {
        ui::say(&line);
    }
}

/// What the nodes of this roll reported, after the table: a stop that hit its
/// drain bound, a GPU the driver lost. One read of the gateway's node records
/// serves both; when it fails, the records read `before` the roll still count.
fn print_node_reports(g: &Globals, order: &[String], since_unix: u64, before: &[(String, Option<serde_json::Value>)]) {
    let after = crate::http::get_json_try(g, "/api/cluster/nodes", true, 10).unwrap_or(serde_json::Value::Null);
    print_drain_bound_hits(g, &after, order, since_unix);
    print_gpu_lost_nodes(g, &gpu_lost_nodes(before, &after, order, since_unix));
}

/// A node agent whose stop during this roll hit its drain bound cut answers
/// a caller was still reading (node-agent-go stopdrain, 30 s): one line per
/// such node, after the table. Read from the gateway's node records
/// (`last_stop`, kept from the agent's first beat after its restart); a
/// node whose beat has not arrived yet, or an older agent, says nothing.
fn print_drain_bound_hits(g: &Globals, nodes: &serde_json::Value, order: &[String], since_unix: u64) {
    let lines = drain_bound_hits(nodes, order, since_unix);
    if lines.is_empty() {
        return;
    }
    if g.json {
        println!("{}", serde_json::json!({ "drain_bound_hits": lines }));
        return;
    }
    for line in lines {
        ui::say(&ui::sub(&ui::status_line(Glyph::Warn, &line)));
    }
}

/// The lines [`print_drain_bound_hits`] prints, pure.
pub(crate) fn drain_bound_hits(nodes: &serde_json::Value, order: &[String], since_unix: u64) -> Vec<String> {
    let list = nodes.get("nodes").unwrap_or(nodes).as_array().cloned().unwrap_or_default();
    order
        .iter()
        .filter_map(|name| {
            let n = list.iter().find(|n| n.get("id").and_then(|v| v.as_str()) == Some(name.as_str()))?;
            let s = n.get("last_stop")?;
            let during = s.get("at_unix").and_then(|v| v.as_u64()).is_some_and(|t| t >= since_unix);
            if !during || s.get("bound_hit").and_then(|v| v.as_bool()) != Some(true) {
                return None;
            }
            let cut = s.get("cut_at_bound").and_then(|v| v.as_u64()).unwrap_or(0);
            let oldest = s.get("oldest_age_secs").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(format!(
                "{name}: its agent's stop cut {cut} streaming answer(s) at the 30 s drain bound (oldest {oldest} s old); those callers saw the answer end early"
            ))
        })
        .collect()
}

/// A node of the roll whose agent reported that the NVIDIA driver lost the GPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GpuLost {
    node: String,
    /// What nvidia-smi said.
    detail: String,
    /// The report is from before the roll, and none since the roll began says it.
    before_roll: bool,
}

impl GpuLost {
    fn line(&self) -> String {
        let GpuLost { node, detail, .. } = self;
        if self.before_roll {
            format!("{node}: before this roll it reported that the NVIDIA driver had lost the GPU (nvidia-smi: {detail}); check it: noo cluster verify {node}")
        } else {
            format!("{node}: the NVIDIA driver lost the GPU (nvidia-smi: {detail}); its GPU backends cannot start until {node} is rebooted")
        }
    }
}

/// One line per node of [`gpu_lost_nodes`]. It does not change the roll's exit
/// code.
fn print_gpu_lost_nodes(g: &Globals, lost: &[GpuLost]) {
    if lost.is_empty() {
        return;
    }
    if g.json {
        println!("{}", serde_json::json!({
            "gpu_lost_nodes": lost.iter()
                .map(|l| serde_json::json!({"node": l.node, "detail": l.detail, "before_roll": l.before_roll}))
                .collect::<Vec<_>>(),
        }));
        return;
    }
    for l in lost {
        ui::say(&ui::sub(&ui::status_line(Glyph::Warn, &l.line())));
    }
}

/// The nodes whose driver lost the GPU, by the `gpu_contention` of their
/// heartbeats, pure. `after` is /api/cluster/nodes at the end of the roll and
/// counts for a node heard since `since_unix`. A restarted agent's first beat
/// can come before its first look at the GPU and says nothing of it, so a node
/// is named for its record from `before` the roll as well, and as such.
pub(crate) fn gpu_lost_nodes(
    before: &[(String, Option<serde_json::Value>)],
    after: &serde_json::Value,
    order: &[String],
    since_unix: u64,
) -> Vec<GpuLost> {
    let lost = |n: &serde_json::Value| -> Option<String> {
        let gc = &n["gpu_contention"];
        if gc["unmeasured"].as_str() != Some("driver-lost") {
            return None;
        }
        Some(gc["unmeasured_detail"].as_str().filter(|d| !d.is_empty()).unwrap_or("no detail").to_string())
    };
    let list = after.get("nodes").unwrap_or(after).as_array().cloned().unwrap_or_default();
    order
        .iter()
        .filter_map(|name| {
            let since = list.iter()
                .find(|n| n["id"].as_str() == Some(name.as_str()))
                .filter(|n| super::cluster_verify::heard_since(n, since_unix as i64))
                .and_then(lost);
            if let Some(detail) = since {
                return Some(GpuLost { node: name.clone(), detail, before_roll: false });
            }
            let old = before.iter().find(|(n, _)| n == name).and_then(|(_, r)| r.as_ref())?;
            lost(old).map(|detail| GpuLost { node: name.clone(), detail, before_roll: true })
        })
        .collect()
}

/// The table's text lines (no colour decisions beyond the glyph).
fn node_outcome_lines(rows: &[NodeOutcome]) -> Vec<String> {
    let w = rows.iter().map(|r| r.node.chars().count()).max().unwrap_or(0);
    rows.iter().map(|r| {
        let glyph = match r.outcome {
            Outcome::Applied => Glyph::Ok,
            Outcome::Unconfirmed | Outcome::SkippedOffline => Glyph::Warn,
            _ => Glyph::Err,
        };
        let secs = if r.elapsed_secs > 0 { format!("{:>4}s", r.elapsed_secs) } else { "     ".to_string() };
        ui::sub(&ui::status_line(glyph, &format!("{:<w$}  {:<11} {secs}  {}", r.node, r.outcome.word(), r.why)))
    }).collect()
}

/// The line for a node that did not report within `report_wait` seconds.
fn not_reported_line(n: &str, fetched: bool, report_wait: u64) -> String {
    let within = super::roll_timing::wait_short(report_wait);
    if fetched {
        format!("{n}: fetched the bundle but reported no apply outcome within {within}")
    } else {
        format!("{n}: bundle staged but the node never fetched it within {within}")
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Settled {
    Applied,
    Unconfirmed,
    Failed,
}

/// Print one node's end of the combined wait (and run its post-apply steps
/// when it applied). Shared by the nodes stage and the Mac leaves pass so a
/// verdict reads the same in both. Returns the JSON row and how it settled.
///
/// `seen` is the node's record when its heartbeat wait already ran (see
/// `wait_and_settle_nodes`); `None` waits here, judged from the same instant.
/// `report_wait` is how long the node was given to report.
fn settle_end(g: &Globals, n: &str, end: super::provision::ApplyEnd, is_self: bool, seen: Option<super::cluster_verify::RecordSeen>, report_wait: u64) -> (serde_json::Value, Settled) {
    use super::provision::ApplyEnd;
    match end {
        ApplyEnd::Applied { rc: 0, msg, at, .. } => {
            ui::blank();
            ui::say(&ui::item(n));
            let post = super::cluster_verify::PostApply { since: at.unwrap_or_else(super::cluster_verify::now_unix), seen };
            if is_self {
                super::provision::after_self_applied_at(g, n, &msg, &post);
            } else {
                super::provision::after_remote_applied_at(g, n, &msg, &post);
            }
            (serde_json::json!({"node": n, "outcome": "applied", "rc": 0}), Settled::Applied)
        }
        ApplyEnd::Applied { rc, msg, refusal, .. } => {
            let tail: String = msg.chars().rev().take(400).collect::<Vec<_>>().into_iter().rev().collect();
            ui::blank();
            ui::say(&ui::item(n));
            ui::capture("applier output", tail.trim());
            // One row renders both: the line and guide here, the JSON row below.
            let r = super::provision::apply_refusal_for(rc, refusal.as_deref());
            ui::say_err(&ui::sub(&ui::status_line(Glyph::Err,
                &format!("{}; the node kept its previous state", r.headline(n, rc)))));
            if !g.json {
                ui::guide(&[(&r.next_command(n), r.guide_why())]);
            }
            let mut row = r.json(n, rc);
            row["node"] = serde_json::json!(n);
            row["outcome"] = serde_json::json!("refused");
            (row, Settled::Failed)
        }
        ApplyEnd::LegacyUnconfirmed => {
            (serde_json::json!({"node": n, "outcome": "unconfirmed"}), Settled::Unconfirmed)
        }
        ApplyEnd::NotReported { fetched } => {
            ui::blank();
            ui::say(&ui::item(n));
            ui::say_err(&ui::sub(&ui::status_line(Glyph::Err, &not_reported_line(n, fetched, report_wait))));
            if !g.json {
                ui::guide(&[(&format!("noo cluster provision {n} --wait"),
                    if fetched { "re-stage once the apply error is fixed (on the node: journalctl -u noo-fetch -n 20)" }
                    else { "re-stage once the node's poll reaches the controller (on the node: systemctl status noo-fetch.timer)" })]);
            }
            (serde_json::json!({"node": n, "outcome": if fetched { "not_reported_after_fetch" } else { "not_fetched" }}), Settled::Failed)
        }
    }
}

/// A gateway younger than this has not had time to hear every node's
/// heartbeat (two intervals plus margin), so a stale record proves nothing.
const GATEWAY_SETTLE_SECS: i64 = 300;
/// The most the nodes stage waits for heartbeats to land.
const HEARTBEAT_GRACE_SECS: u64 = 90;
const HEARTBEAT_GRACE_POLL_SECS: u64 = 5;

/// `offline_nodes`, but while the gateway is too young (or its age unknown)
/// to trust stale heartbeats, wait (bounded) and re-read before judging. A
/// node is offline before the roll only if it is STILL stale after the grace.
fn judge_offline_after_grace(
    mut records: Vec<(String, Option<serde_json::Value>)>,
    gateway_uptime: Option<i64>,
    now_unix: i64,
    reread: &mut dyn FnMut(u64) -> Vec<(String, Option<serde_json::Value>)>,
    sleep: &mut dyn FnMut(u64),
    clock: &mut dyn FnMut() -> i64,
    progress: &mut dyn FnMut(&str),
) -> Vec<(String, String)> {
    let mut now = now_unix;
    let skipped = offline_nodes(&records, now);
    let young = gateway_uptime.is_none_or(|u| u < GATEWAY_SETTLE_SECS);
    if skipped.is_empty() || !young {
        return skipped;
    }
    // Only a node the restart could explain is worth the wait. One already
    // silent for LONG_GONE_SECS when the gateway started (host2, 21 h, on
    // the v0.2.97 roll) was offline before the roll whatever the gateway's
    // age: it is judged at once, not after 90 s of "waiting for heartbeats".
    let started_ago = gateway_uptime.unwrap_or(GATEWAY_SETTLE_SECS);
    let (gone, mut pending): (Vec<_>, Vec<_>) = skipped.into_iter().partition(|(n, _)| {
        let rec = records.iter().find(|(r, _)| r == n).and_then(|(_, r)| r.as_ref());
        match rec.and_then(|r| heartbeat_age(r, now)) {
            Some(age) => age - started_ago > LONG_GONE_SECS,
            None => true, // offline with no heartbeat on record: nothing to wait for
        }
    });
    let mut waited = 0;
    while !pending.is_empty() && waited < HEARTBEAT_GRACE_SECS {
        let names: Vec<&str> = pending.iter().map(|(n, _)| n.as_str()).collect();
        progress(&format!("the gateway just started — waiting for heartbeats from {} (up to {}s)",
            names.join(", "), HEARTBEAT_GRACE_SECS - waited));
        sleep(HEARTBEAT_GRACE_POLL_SECS);
        waited += HEARTBEAT_GRACE_POLL_SECS;
        records = reread(waited);
        now = clock();
        let still = offline_nodes(&records, now);
        pending.retain(|(n, _)| still.iter().any(|(s, _)| s == n));
        for (n, why) in still {
            if let Some(p) = pending.iter_mut().find(|(s, _)| *s == n) {
                p.1 = why;
            }
        }
    }
    let mut out = gone;
    out.extend(pending);
    out.sort_by_key(|(n, _)| records.iter().position(|(r, _)| r == n).unwrap_or(usize::MAX));
    out
}

/// A node silent this long before the gateway started was offline before the
/// roll; no restart explains it. Generous: a roll's own downtime has left a
/// record 28 min stale (host6, v0.2.95) and that node still came back.
const LONG_GONE_SECS: i64 = 3600;

/// Seconds since the record's last heartbeat, if it carries one.
fn heartbeat_age(rec: &serde_json::Value, now_unix: i64) -> Option<i64> {
    use super::cluster_verify::parse_rfc3339_unix;
    rec["last_heartbeat"].as_str().and_then(parse_rfc3339_unix).map(|t| now_unix - t)
}

/// Nodes that were offline before the roll started: `(name, why)` for a
/// registry record whose status is "offline" or whose last heartbeat is older
/// than the offline threshold. A node with no record, or no heartbeat stamp
/// yet (freshly provisioned), is NOT skipped — absent evidence is not
/// evidence of absence, and staging it is the old behaviour.
fn offline_nodes(records: &[(String, Option<serde_json::Value>)], now_unix: i64) -> Vec<(String, String)> {
    use super::cluster_verify::{parse_rfc3339_unix, HEARTBEAT_MAX_AGE_SECS};
    let mut out = Vec::new();
    for (name, rec) in records {
        let Some(rec) = rec else { continue };
        let age = rec["last_heartbeat"].as_str().and_then(parse_rfc3339_unix).map(|t| now_unix - t);
        let status = rec["status"].as_str().unwrap_or("");
        let why = match (status, age) {
            (_, Some(a)) if a > HEARTBEAT_MAX_AGE_SECS => Some(format!("last heartbeat {} ago", age_words(a))),
            ("offline", Some(a)) => Some(format!("status offline, last heartbeat {} ago", age_words(a))),
            ("offline", None) => Some("status offline".to_string()),
            _ => None,
        };
        if let Some(w) = why {
            out.push((name.clone(), w));
        }
    }
    out
}

fn age_words(secs: i64) -> String {
    match secs {
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 86_400 => format!("{} h", s / 3600),
        s => format!("{} d", s / 86_400),
    }
}

/// The nodes stage's verdict. Skipped-offline nodes warn but do not fail
/// (exit 0: the CLI has no partial-success code, and nothing the operator
/// must fix is blocking the roll); any node that was online and did not take
/// its bundle still fails the stage.
fn nodes_outcome(total: usize, skipped: &[String], staged_failed: &[String], remaining: &[String]) -> (i32, String) {
    let mut parts: Vec<String> = Vec::new();
    if !staged_failed.is_empty() { parts.push(format!("staging failed for: {}", staged_failed.join(", "))); }
    if !remaining.is_empty() { parts.push(format!("backend door leaves not staged for: {}", remaining.join(", "))); }
    if !parts.is_empty() {
        if !skipped.is_empty() { parts.push(format!("skipped offline: {}", skipped.join(", "))); }
        return (1, parts.join("; "));
    }
    if skipped.is_empty() {
        return (0, format!("bundles staged for all {total} node(s) — each applies on its next fetch tick"));
    }
    (0, format!("bundles staged for {} of {total} node(s); skipped offline: {} — each online node applies on its next fetch tick",
        total - skipped.len(), skipped.join(", ")))
}

/// Env override for how long `noo upgrade --nodes` waits for a leafless Mac
/// to report the new CLI before restaging it (seconds; 0 = do not wait).
const MAC_LEAVES_WAIT_ENV: &str = "NOO_UPGRADE_MAC_LEAVES_WAIT_SECS";
/// Default: ten minutes — a Mac collects on a 60 s LaunchDaemon tick
/// (`node_fetch::fetch_daemon_plist`), then its agent restarts and
/// heartbeats; a healthy Mac is back well inside this.
const MAC_LEAVES_WAIT_DEFAULT: u64 = 600;
const MAC_LEAVES_POLL_SECS: u64 = 15;

fn mac_leaves_budget(env: Option<&str>) -> u64 {
    env.and_then(|v| v.trim().parse().ok()).unwrap_or(MAC_LEAVES_WAIT_DEFAULT)
}

/// Would `cluster provision` withhold this node's backend door leaves? The
/// SAME predicate the child stages by (`node_leaves::applier_knows_leaf_kinds`):
/// only a Mac, only on a known version below the floor.
fn needs_leaf_restage(darwin: bool, app_version: &str) -> bool {
    darwin && !super::node_leaves::applier_knows_leaf_kinds(darwin, app_version)
}

/// `(node, darwin, reported app_version)` → the nodes this pass stages
/// without leaves, which need a second pass once they report the new CLI.
fn leafless_macs(nodes: &[(String, bool, String)]) -> Vec<String> {
    nodes.iter().filter(|(_, d, v)| needs_leaf_restage(*d, v)).map(|(n, _, _)| n.clone()).collect()
}

/// Has the node reported a CLI whose applier installs the svc-* kinds?
/// Stricter than the stager: an empty or unparseable version (offline, not
/// yet heartbeated) is NOT there yet — this is a wait, not a staging guess.
fn reached_leaf_floor(app_version: &str) -> bool {
    super::node_leaves::cli_version_triple(app_version)
        .is_some_and(|v| v >= super::node_leaves::LEAF_KINDS_MAC_FLOOR)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacLeaves {
    /// Reported the new CLI; restaged with its leaves.
    Restaged,
    /// Reported the new CLI, but the second staging failed.
    RestageFailed,
    /// Never reported the new CLI within the budget.
    TimedOut,
}

impl MacLeaves {
    fn word(self) -> &'static str {
        match self {
            MacLeaves::Restaged => "restaged",
            MacLeaves::RestageFailed => "restage_failed",
            MacLeaves::TimedOut => "timed_out",
        }
    }
}

fn floor_str() -> String {
    let (a, b, c) = super::node_leaves::LEAF_KINDS_MAC_FLOOR;
    format!("{a}.{b}.{c}")
}

/// How a restaged Mac's end of the combined wait maps onto `MacLeaves`.
/// Pure. A refused bundle, or one never fetched or never reported, is a
/// failed restage. A legacy fetcher that fetched but cannot report is
/// `Restaged`: the single-node verb exits 0 for it too (it prints "applied
/// without confirmation"), and a Mac that reached the leaf floor reports
/// anyway, so this is the fallback and not the expected path.
fn mac_leaves_outcome(end: &super::provision::ApplyEnd) -> MacLeaves {
    use super::provision::ApplyEnd;
    match end {
        ApplyEnd::Applied { rc: 0, .. } | ApplyEnd::LegacyUnconfirmed => MacLeaves::Restaged,
        ApplyEnd::Applied { .. } | ApplyEnd::NotReported { .. } => MacLeaves::RestageFailed,
    }
}

/// The "Mac leaves" phase: wait (one shared budget) for each leafless Mac
/// to report the new CLI, stage it as soon as it has (`--stage-only`, this
/// bundle carries the leaves), then wait for every staged Mac's apply
/// together. The apply wait is `report_wait`, the one every staged node gets,
/// not the leaf-floor budget: that one is how
/// long a Mac may take to report a new CLI, and `0` means "do not wait", which
/// must not also mean "do not wait for the apply of a Mac that already
/// reports the new CLI".
/// Not unit-tested (network loop); its decisions are the pure fns above.
fn mac_leaves_pass(g: &Globals, nodes: &[String], budget: u64, report_wait: u64) -> Vec<(String, MacLeaves)> {
    if !g.json { println!("{}", ui::phase("Mac Leaves")); }
    let floor = floor_str();
    if !g.json {
        ui::say(&ui::note(&format!(
            "{} staged without backend door leaves (applier below noo-cli {floor}); \
             restaging once each reports the new CLI", nodes.join(", "))));
    }
    let start = std::time::Instant::now();
    let mut out: Vec<(String, MacLeaves)> = Vec::new();
    let mut pending: Vec<super::provision::PendingApply> = Vec::new();
    for n in nodes {
        if !g.json { println!(); println!("{}", ui::item(n)); }
        let mut poll: Option<ui::Poll> = None;
        let reached = loop {
            let v = super::provision::live_app_version(super::provision::live_node_record(g, n).as_ref());
            if reached_leaf_floor(&v) {
                if !g.json {
                    let msg = format!("{n} reports {v}");
                    match poll.take() { Some(p) => p.done(&msg), None => ui::say(&ui::sub(&ui::status_line(Glyph::Ok, &msg))) }
                }
                break true;
            }
            let elapsed = start.elapsed().as_secs();
            if elapsed >= budget {
                drop(poll);
                break false;
            }
            if !g.json {
                let p = poll.get_or_insert_with(|| ui::Poll::start_under(&format!(
                    "waiting for {n} to report noo-cli {floor} or later (up to {}m)", budget.div_ceil(60))));
                p.tick(elapsed);
            }
            std::thread::sleep(Duration::from_secs(MAC_LEAVES_POLL_SECS.min(budget - elapsed)));
        };
        if !reached {
            if !g.json {
                ui::say(&ui::sub(&ui::status_line(Glyph::Warn, &format!(
                    "{n} did not report noo-cli {floor} within {}s — its leaves are not staged", budget))));
            }
            out.push((n.clone(), MacLeaves::TimedOut));
            continue;
        }
        // The child prints its own item label and steps. Read BEFORE the
        // staging replaces the row (see the nodes loop).
        if !g.json { println!(); }
        let legacy = super::provision::node_never_reported_apply(g, n);
        if !matches!(provision_one(g, n, &["--stage-only"]), Ok(0)) {
            out.push((n.clone(), MacLeaves::RestageFailed));
            continue;
        }
        // No staged sha on the route means there is nothing to wait on:
        // reported as a failed restage, never counted as staged.
        match super::provision::staged_sha_of(g, n) {
            Some(sha) => pending.push(super::provision::PendingApply { node: n.clone(), sha, legacy, applier_first: false }),
            None => {
                ui::say_err(&ui::sub(&ui::status_line(Glyph::Err,
                    &format!("{n}: staged, but the gateway reports no staged bundle to wait on"))));
                out.push((n.clone(), MacLeaves::RestageFailed));
            }
        }
    }
    if !pending.is_empty() {
        ui::blank();
        for (n, end) in super::provision::wait_nodes_applied(g, &pending, report_wait, NODES_APPLY_POLL_SECS) {
            let outcome = mac_leaves_outcome(&end);
            settle_end(g, &n, end, false, None, report_wait);
            out.push((n, outcome));
        }
    }
    // Back in the order the Macs were given.
    out.sort_by_key(|(n, _)| nodes.iter().position(|m| m == n));
    out
}

/// This host's own node name, when it runs a node agent that is not already
/// in the rail list.
///
/// A standalone controller runs `noo-node-agent` as a host systemd service
/// exactly like every worker — the agents are not different. `upgrade_nodes`
/// lists nodes from enrollment records, which made the controller invisible
/// to `--all`: on 2026-09-05 it was the one machine in the fleet on a stale
/// agent and nothing said so. Since i67 it is restaged over the same rail as
/// every node, last; only the name comes from here.
///
/// `None` when there is no local agent, or when this host IS in the rail
/// list (a worker running `noo upgrade` for itself is restaged once).
fn local_agent_node(rail: &[String]) -> Option<String> {
    let present = std::path::Path::new(LOCAL_AGENT_BIN).is_file();
    let me = super::provision::self_node_name().unwrap_or_default();
    local_agent_name(present, &me, rail)
}

/// The decision itself, with the machine's two facts passed in so it can be
/// tested without a node-agent installed or a particular hostname.
fn local_agent_name(agent_present: bool, hostname: &str, rail: &[String]) -> Option<String> {
    if !agent_present {
        return None;
    }
    let me = hostname.trim();
    if me.is_empty() || rail.iter().any(|n| n == me) {
        return None;
    }
    Some(me.to_string())
}

const LOCAL_AGENT_BIN: &str = "/usr/local/bin/noo-node-agent";

/// Stage the controller's own node over the rail (i67), like any node:
/// `--stage-only`, and the node joins `pending` for the combined wait, where
/// `after_self_applied` runs its own post-apply steps. No sudo — except ONCE
/// on a controller installed before 0.6.3, whose node identity (birth key,
/// pull units) does not
/// exist yet: the child creates it ("sudo once, never again") through the
/// same prep path onboard uses, then rides the rail. When that sudo would
/// prompt with nobody at a terminal the child refuses with the remedy
/// (`noo onboard --only services`). There is no sudo agent install here.
fn upgrade_self_node(g: &Globals, me: &str, failed: &mut Vec<String>, pending: &mut Vec<super::provision::PendingApply>, reads: &mut EnrollmentReads) {
    // Same child-process isolation as the rail nodes: `cluster provision`
    // reports its failures through `fail`, and an exit here would drop the
    // summary line for every node staged before it. Read BEFORE the staging
    // replaces the row (see the nodes loop).
    let legacy = super::provision::node_never_reported_apply(g, me);
    let applier_first = match reads.take(me, super::provision::applier_first_for(g, me)) {
        Ok(first) => first,
        Err(line) => {
            ui::say(&ui::item(me));
            ui::say_err(&ui::sub(&ui::status_line(Glyph::Err, &line)));
            failed.push(format!("{me} (self node)"));
            return;
        }
    };
    if !matches!(provision_one(g, me, &["--stage-only"]), Ok(0)) {
        failed.push(format!("{me} (self node)"));
        return;
    }
    // No staged sha on the route means there is nothing to wait on: failed
    // here, never counted as staged.
    match super::provision::staged_sha_of(g, me) {
        Some(sha) => pending.push(super::provision::PendingApply { node: me.to_string(), sha, legacy, applier_first }),
        None => {
            ui::say_err(&ui::sub(&ui::status_line(Glyph::Err,
                &format!("{me}: staged, but the gateway reports no staged bundle to wait on"))));
            failed.push(format!("{me} (self node)"));
        }
    }
}

/// Restage ONE node, in a child process.
///
/// `cluster_provision` reports every runtime failure through `fail`/
/// `fail_guided`, which are `-> !` and call `std::process::exit`. Called
/// in-process from the loop above, the FIRST node that failed took the whole
/// `noo upgrade --all` with it: the remaining nodes were never staged and the
/// `staging failed for: …` summary below was unreachable code.
///
/// That is not hypothetical. host6's applier predates bundle format 2, so it
/// refuses every bundle and cannot self-heal (the bundle carries the CLI that
/// would fix it). Nodes are staged in sorted order — host3, host6, host9 —
/// so host9 could never be reached, and sat three stack releases behind while
/// the operator saw no mention of it (2026-09-05).
///
/// A child process contains the exit. This also holds for the 26th `fail` site
/// and any added later, which a return-type refactor would not: the guarantee
/// is structural rather than by convention. The binary re-execs itself the
/// same way `--stage2` does above.
/// The path to re-exec THIS binary by, or None to run in-process. On Linux
/// `current_exe` is `/proc/self/exe`, and once the file has been replaced
/// underneath a running process it reads `…/noo (deleted)` — a name that
/// exists nowhere. That happened mid-`noo upgrade --nodes` on 2026-09-11:
/// the controller's own self-node bundle installed the CLI over
/// `~/.local/bin/noo`, and every node after it failed with "No such file or
/// directory". The new file at the original path is the right binary to
/// run (it is this release's); when even that is gone, run in-process.
pub(crate) fn reexec_path(current: &std::path::Path) -> Option<std::path::PathBuf> {
    let shown = current.to_string_lossy();
    let path = match shown.strip_suffix(" (deleted)") {
        Some(orig) => std::path::PathBuf::from(orig),
        None => current.to_path_buf(),
    };
    if path.is_file() { Some(path) } else { None }
}

pub(crate) fn provision_one(g: &Globals, node: &str, extra: &[&str]) -> Result<i32, Unhandled> {
    let exe = match std::env::current_exe().map(|p| reexec_path(&p)) {
        Ok(Some(p)) => p,
        // No path to ourselves: fall back to in-process, which is exactly the
        // old behaviour. Losing isolation beats not staging the node at all.
        _ => {
            let mut args = vec![node.to_string()];
            args.extend(extra.iter().map(|s| s.to_string()));
            return crate::commands::provision::cluster_provision(g, &args);
        }
    };
    let mut cmd = std::process::Command::new(&exe);
    // Globals FIRST, then the command: the parser accepts them interleaved,
    // but leading is the documented form. --quiet is deliberately NOT
    // forwarded — the per-node steps are this phase's output.
    if g.json { cmd.arg("--json"); }
    if g.verbose { cmd.arg("--verbose"); }
    if let Some(u) = &g.gateway_override { cmd.arg("--gateway").arg(u); }
    // The token goes in the child's environment ($NOO_TOKEN, which
    // auth::resolve reads), never its argv: a command line is readable by
    // every local user through /proc/<pid>/cmdline.
    if let Some(t) = &g.token { cmd.env("NOO_TOKEN", t); }
    if let Some(t) = g.timeout_secs { cmd.arg("--timeout").arg(t.to_string()); }
    cmd.arg("cluster").arg("provision").arg(node);
    cmd.args(extra);
    match cmd.status() {
        Ok(s) => Ok(s.code().unwrap_or(1)),
        Err(e) => {
            ui::warned(&format!("{node}: could not run `cluster provision`: {e}"));
            Ok(1)
        }
    }
}

/// The `noo` PATH would run, when that is NOT `exe`.
///
/// `None` when we are first on PATH, or not on it at all — being absent from
/// PATH is a different problem and the installer already reports it.
fn shadowing_noo(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let path = std::env::var("PATH").ok()?;
    let first = first_noo_on_path(&path, &|p| p.is_file())?;
    if first == exe {
        return None;
    }
    // Compare RESOLVED paths too: /usr/local/bin/noo reached through a
    // symlinked directory is the same binary, not a shadow, and warning about
    // it would be noise the operator cannot act on. Only a resolution that
    // actually succeeded proves sameness — two failures are not a match.
    match (std::fs::canonicalize(&first), std::fs::canonicalize(exe)) {
        (Ok(a), Ok(b)) if a == b => None,
        _ => Some(first),
    }
}

/// First `noo` on a PATH string, in order. Existence is injected so the
/// ordering rule can be tested without touching the filesystem.
fn first_noo_on_path(
    path_var: &str,
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> Option<std::path::PathBuf> {
    path_var
        .split(':')
        // An empty PATH entry means "the current directory" to the shell. We
        // deliberately do NOT honour that: resolving a tool from cwd is a
        // footgun, and reporting `./noo` as the winner would be misleading.
        .filter(|d| !d.is_empty())
        .map(|d| std::path::Path::new(d).join("noo"))
        .find(|c| exists(c))
}

/// Musl target triple for this host — matches what install.sh selects and what
/// noo-cli-release.yml publishes. `None` = unsupported platform.
/// HEAD-ish probe: does the controller serve this asset's sha256 sidecar?
fn controller_has_asset(mirror: &str, asset: &str) -> bool {
    let has = |n: &str| mirror_get_bytes(&format!("{mirror}/{n}")).map(|b| !b.is_empty()).unwrap_or(false);
    // A mirror without the signed manifest is an old controller: fall
    // through to GitHub, where the release IS signed.
    has(&format!("{asset}.sha256")) && has(&format!("{}.sig", crate::release_sig::MANIFEST))
}

/// `sha256sums.txt` + `.sig` for `version` from the same source the asset
/// comes from. Ok(None) when the release publishes no signature (pre-0.3.70).
///
/// Only a genuine not-found means "unsigned release": a
/// network or auth failure used to surface as a 404 here, which turned a
/// GitHub blip into "this release publishes no signature".
fn fetch_signed_manifest(g: &Globals, version: &str, base_url: Option<&str>) -> Result<Option<(String, String)>, FetchError> {
    let m = crate::release_sig::MANIFEST;
    let sig_name = format!("{m}.sig");
    let manifest = match fetch_release_file(g, version, m, base_url) {
        Ok(b) => String::from_utf8_lossy(&b).to_string(),
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(e),
    };
    let sig = match fetch_release_file(g, version, &sig_name, base_url) {
        Ok(b) => String::from_utf8_lossy(&b).to_string(),
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Some((manifest, sig)))
}

/// One small release file (manifest, signature) via the same three lanes as
/// `download_asset`: mirror, gh, direct.
pub(crate) fn fetch_release_file(g: &Globals, version: &str, name: &str, base_url: Option<&str>) -> Result<Vec<u8>, FetchError> {
    if let Some(base) = base_url {
        return mirror_get_bytes(&format!("{}/{name}", base.trim_end_matches('/')));
    }
    fetch_tag_file(g, &format!("{TAG_PREFIX}{version}"), name)
}

/// One asset of the GitHub release on `tag`: the direct `releases/download`
/// GET, then gh only where it can help ([`release_fetch::direct_then_gh`]:
/// a public asset never goes through the rate-limited API). Transient failures
/// are retried with backoff on each lane; the error names the real cause
/// The bytes are unverified here — every caller checks
/// them against a signed manifest or signed lock, as before.
pub(crate) fn fetch_tag_file(g: &Globals, tag: &str, name: &str) -> Result<Vec<u8>, FetchError> {
    let repo = repo();
    let gh = which("gh");
    let mut sleep = release_fetch::real_sleep;
    release_fetch::direct_then_gh(
        gh.as_deref(),
        &mut |gh| {
            let r = release_fetch::gh_download_with_retry(gh, &repo, tag, name, &release_fetch::DEFAULT_RETRY, &mut sleep);
            if let (Err(e), true) = (&r, g.verbose) {
                eprintln!("{}", e.summary());
            }
            r
        },
        &mut || http_get_bytes(&format!("{}/{tag}/{name}", dl_base()), gh_token().as_deref()),
    )
}

/// The (os, arch) platforms to stage assets for: this controller's own
/// platform, the two common linux platforms (so a zero-node fleet still
/// stages what a typical first node needs), and every platform already on
/// record in the fleet's bootstrap-token facts.
///
/// Pure, so the derivation can be tested without a gateway or a fleet.
/// `own_os`/`own_arch` take `std::env::consts::OS`/`ARCH` at the call site —
/// those already speak the same "linux"/"macos", "x86_64"/"aarch64" strings
/// `cli_asset_for`/`gateway_asset_for`/`hostd_asset_for` expect.
fn asset_platforms(toks: &[serde_json::Value], own_os: &str, own_arch: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = vec![
        (own_os.to_string(), own_arch.to_string()),
        ("linux".to_string(), "x86_64".to_string()),
        ("linux".to_string(), "aarch64".to_string()),
    ];
    v.extend(toks.iter().filter_map(|t| t.get("facts")).map(|f| {
        let (os, arch, _) = crate::commands::provision::platform_from_facts(Some(f));
        (os, arch)
    }));
    v.sort();
    v.dedup();
    v
}

/// Does a `/bootstrap/cli/<name>.sha256` answer (`<hex>  <name>`) say the
/// gateway already holds `name` with exactly `sha`? The hash must match;
/// size or presence alone never counts. The gateway verified the hash
/// against the bytes when it stored them.
fn cli_asset_sha_line_matches(body: &str, name: &str, sha: &str) -> bool {
    let mut it = body.split_whitespace();
    matches!((it.next(), it.next(), it.next()), (Some(h), Some(n), None) if n == name && h.eq_ignore_ascii_case(sha))
}

/// True only when the gateway positively says it holds `name` at `sha`.
/// ABSENT route (an older gateway), 404 (never uploaded), a different hash,
/// or any transport error all answer false, and the caller uploads as it
/// always did.
fn gateway_holds_cli_asset(g: &Globals, name: &str, sha: &str) -> bool {
    match crate::http::get_raw_opt(g, &format!("/bootstrap/cli/{name}.sha256"), false, 10) {
        Some((200, body)) => cli_asset_sha_line_matches(&body, name, sha),
        _ => false,
    }
}

/// For every platform in the fleet (plus the always-staged set above): fetch
/// the CLI asset of THIS version into the controller's cache (if missing)
/// and upload it to the gateway.
fn upload_cli_assets(g: &Globals, toks: &[serde_json::Value]) {
    let root = crate::envfile::repo_root();
    let version = env!("CARGO_PKG_VERSION").to_string();
    let platforms = asset_platforms(toks, std::env::consts::OS, std::env::consts::ARCH);
    let mut assets: Vec<String> = platforms
        .iter()
        .filter_map(|(os, arch)| crate::commands::provision::cli_asset_for(os, arch))
        .collect();
    assets.sort();
    assets.dedup();
    // The gateway binary per platform rides the same release:
    // it is what a node runs as its harness, and it goes to the
    // controller's cache so the next bundle can carry it as
    // `harness-binary`. Not mirrored to the gateway — no fresh node needs
    // it before it is a node. Missing on an old release is a note, not a
    // failure: bundles simply carry no harness until a release has it.
    let gateway_assets: Vec<String> = {
        let mut v: Vec<String> = platforms
            .iter()
            .filter_map(|(os, arch)| crate::commands::provision::gateway_asset_for(os, arch))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    // hostd rides the same cache for the same reason: the harness lifecycle
    // is a hostd op, so a node without the helper cannot start a harness.
    // Linux only — darwin's hostsvc drives launchctl as the enrolling user
    // and needs no privileged helper.
    let hostd_assets: Vec<String> = {
        let mut v: Vec<String> = platforms
            .iter()
            .filter_map(|(os, arch)| crate::commands::provision::hostd_asset_for(os, arch))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    // Every fill goes through the provision gate (i688): a cached copy is
    // kept only if its sha256 is in the signed manifest, a download is cached
    // only after it matches. "Not in release" is said only when the signed
    // manifest does not list the asset.
    let manifest = crate::commands::provision::verified_release_manifest(g, &root);
    if let Err(e) = &manifest {
        ui::warned(&format!("release assets not cached or uploaded: {e}"));
    }
    let release_assets: &[String] = if manifest.is_ok() { &assets } else { &[] };
    let listed = |name: &str| manifest.as_ref().ok()
        .and_then(|(m, _)| crate::release_sig::manifest_sha_for(m, name)).is_some();
    for name in gateway_assets.iter().chain(hostd_assets.iter()).filter(|_| manifest.is_ok()) {
        if !listed(name) {
            if !g.json { println!("{}", ui::note(&format!("{name}: not in release {version} — bundles carry no harness or helper for that platform"))); }
            continue;
        }
        if let Err(e) = crate::commands::provision::cached_release_asset(g, &root, name) {
            ui::warned(&format!("{name}: not fetched ({e}) — bundles carry no harness or helper for that platform until a re-run fetches it"));
        }
    }
    // Assets the gateway already holds at the same sha256: not re-sent, and
    // said so below (a skip is never counted as an upload).
    let mut already_held: Vec<String> = Vec::new();
    // The signed manifest rides along: without it a node treats this mirror
    // as an old controller and goes to GitHub instead.
    let m = crate::release_sig::MANIFEST;
    let signed: Vec<(String, Vec<u8>)> = match &manifest {
        Ok((man, sig)) => vec![(m.to_string(), man.clone().into_bytes()), (format!("{m}.sig"), sig.clone().into_bytes())],
        Err(_) => Vec::new(),
    };
    for (name, bytes) in signed {
        let sha = { use sha2::{Digest, Sha256}; hex::encode(Sha256::digest(&bytes)) };
        if gateway_holds_cli_asset(g, &name, &sha) {
            already_held.push(name.clone());
            continue;
        }
        if let Err(e) = crate::commands::provision::put_bytes(
            g, &format!("/api/cluster/cli-asset/{name}?sha256={sha}&version={version}"), &bytes) {
            ui::warned(&format!("{name}: upload failed ({e})"));
        }
    }
    // The installer rides too, so a fresh node's Step 1 is served by the
    // controller (no GitHub, no scp): curl …/bootstrap/cli/install.sh.
    {
        let bytes = INSTALLER.as_bytes();
        let sha = { use sha2::{Digest, Sha256}; hex::encode(Sha256::digest(bytes)) };
        if gateway_holds_cli_asset(g, "install.sh", &sha) {
            already_held.push("install.sh".to_string());
        } else if let Err(e) = crate::commands::provision::put_bytes(
            g, &format!("/api/cluster/cli-asset/install.sh?sha256={sha}&version={version}"), bytes) {
            ui::warned(&format!("install.sh: upload failed ({e}) — new nodes fall back to the GitHub installer line"));
        }
    }
    let mut uploaded: Vec<String> = Vec::new();
    for asset in release_assets {
        let asset = asset.clone();
        let bytes = match crate::commands::provision::cached_release_asset(g, &root, &asset) {
            Ok(b) => b,
            Err(e) => {
                ui::warned(&format!("{asset}: not fetched ({e}) — nodes on that platform keep their CLI"));
                continue;
            }
        };
        let sha = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&bytes))
        };
        if gateway_holds_cli_asset(g, &asset, &sha) {
            already_held.push(asset.clone());
            continue;
        }
        match crate::commands::provision::put_bytes(
            g,
            &format!("/api/cluster/cli-asset/{asset}?sha256={sha}&version={version}"),
            &bytes,
        ) {
            Ok(_) => uploaded.push(asset.clone()),
            Err(e) => ui::warned(&format!("{asset}: upload failed ({e}) — bundles still carry it from the cache")),
        }
    }
    // One summary line, the names as its single note (guide §5: summarise
    // per-item work; details hang under the closing line).
    if !uploaded.is_empty() {
        ui::done(&format!("{} CLI asset(s) uploaded to the controller ({version})", uploaded.len()));
        ui::say(&ui::note(&uploaded.join(", ")));
    }
    if !already_held.is_empty() {
        ui::done(&format!("{} CLI asset(s) already on the gateway (sha256 matches, not re-uploaded)", already_held.len()));
        ui::say(&ui::note(&already_held.join(", ")));
    }
}

fn target_triple() -> Option<String> {
    target_triple_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// Release asset triple for an (os, arch), or `None` when the release
/// publishes no binary for it.
///
/// Darwin was refused outright until 2026-09-05, which was stale rather than
/// deliberate: `noo-aarch64-apple-darwin` IS published, `install.sh:313` maps
/// `Darwin/arm64` to it, `cli_asset_for` hands it to Mac nodes, and
/// `upload_cli_assets` puts it on the controller mirror. Every lane in the
/// pipeline carried a darwin build except the one a Mac would run for itself —
/// so a Mac node could be given a new CLI but could not go and get one.
///
/// Everything after the swap is darwin-safe: the deploy slice is gated on
/// `.noo-standalone` (a Mac node has none), completion install is best-effort,
/// and the stage-2 re-exec is `cfg(unix)`. A root-owned `/usr/local/bin/noo`
/// still fails honestly in `swap_binary`, telling the operator to use sudo.
///
/// Intel Macs stay `None` on purpose: no `x86_64-apple-darwin` asset is
/// published, and inventing a triple would trade a clear refusal for a 404.
fn target_triple_for(os: &str, arch: &str) -> Option<String> {
    match (os, arch) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-musl".into()),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-musl".into()),
        ("macos", "aarch64") => Some("aarch64-apple-darwin".into()),
        _ => None,
    }
}

/// A plain external HTTPS agent (verification ON via platform-verifier — the
/// gateway agent disables it for the self-signed controller; GitHub is public
/// PKI and must be verified).
fn ext_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .http_status_as_error(false)
        .build()
        .into()
}

pub(crate) fn gh_token() -> Option<String> {
    for k in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if let Ok(v) = std::env::var(k) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// What the CLI phase of `noo upgrade` does with the running binary
/// Decided on semver ORDER, not string equality: a build
/// newer than the latest release must never be replaced by the older one.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum CliAction {
    /// Same version: nothing to do.
    Noop,
    /// Target is newer (or, unpinned/unparsable, simply different): install it.
    Upgrade,
    /// Running build is newer than the latest release and no pin was given.
    KeepNewer,
    /// An explicit `--version` older than the running build: install it.
    DowngradePinned,
    /// A version did not parse as semver and the two differ: treated as
    /// different (today's behaviour), with a warning.
    Unparsable,
}

impl CliAction {
    fn as_str(self) -> &'static str {
        match self {
            CliAction::Noop => "noop",
            // An unparsable difference installs the target, like an upgrade.
            CliAction::Upgrade | CliAction::Unparsable => "upgrade",
            CliAction::KeepNewer => "keep_newer",
            CliAction::DowngradePinned => "downgrade_pinned",
        }
    }
}

/// `MAJOR.MINOR.PATCH[-pre][+build]` (optional leading `v`) -> comparable parts.
pub(crate) fn parse_cli_semver(v: &str) -> Option<((u64, u64, u64), Vec<String>)> {
    let v = v.trim().trim_start_matches('v');
    let v = v.split('+').next()?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 {
        return None;
    }
    let n = |i: usize| nums[i].parse::<u64>().ok();
    let pre: Vec<String> = match pre {
        Some("") => return None,
        Some(p) => p.split('.').map(str::to_string).collect(),
        None => Vec::new(),
    };
    if pre.iter().any(|x| x.is_empty()) {
        return None;
    }
    Some(((n(0)?, n(1)?, n(2)?), pre))
}

/// Semver precedence (a release outranks its own pre-releases).
pub(crate) fn cmp_cli_semver(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    let ((ac, ap), (bc, bp)) = (parse_cli_semver(a)?, parse_cli_semver(b)?);
    if ac != bc {
        return Some(ac.cmp(&bc));
    }
    Some(match (ap.is_empty(), bp.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (x, y) in ap.iter().zip(bp.iter()) {
                let o = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if o != Ordering::Equal {
                    return Some(o);
                }
            }
            ap.len().cmp(&bp.len())
        }
    })
}

/// The decision, pure: running version, resolved target, was it pinned?
fn decide_cli_action(current: &str, target: &str, pinned: bool) -> CliAction {
    use std::cmp::Ordering;
    match cmp_cli_semver(current, target) {
        None if current == target => CliAction::Noop,
        None => CliAction::Unparsable,
        Some(Ordering::Equal) => CliAction::Noop,
        Some(Ordering::Less) => CliAction::Upgrade,
        Some(Ordering::Greater) if pinned => CliAction::DowngradePinned,
        Some(Ordering::Greater) => CliAction::KeepNewer,
    }
}

/// What a mirror's signed manifest says about the running binary.
#[derive(Debug, PartialEq, Eq)]
enum MirrorVerdict {
    /// The manifest verifies, names the running version, and lists the
    /// running binary's sha256 for this platform: nothing to download.
    Current,
    /// Anything else, with the reason: download as before (the download
    /// path fetches and verifies the manifest again on its own).
    Download(String),
}

/// The pure decision behind skipping a mirror download (F17). The mirror is
/// untrusted transport: nothing it serves may say "current" until the
/// signature verifies against the release key, the signed bytes name the
/// running version, and they list the running binary's digest. Every other
/// outcome downloads; none of them assumes the binary is current.
fn mirror_verdict(
    manifest: Result<Option<(String, String)>, String>,
    verify: &SigVerify<'_>,
    current: &str,
    asset: &str,
    running_sha: Option<&str>,
) -> MirrorVerdict {
    let m = crate::release_sig::MANIFEST;
    let (manifest, sig) = match manifest {
        Ok(Some(pair)) => pair,
        Ok(None) => return MirrorVerdict::Download(format!("the mirror serves no signed {m}")),
        Err(e) => return MirrorVerdict::Download(format!("could not read the mirror's signed {m}: {e}")),
    };
    if let Err(e) = verify(manifest.as_bytes(), &sig) {
        return MirrorVerdict::Download(format!("the mirror's {m} does not verify against the release key ({e})"));
    }
    if !crate::release_sig::manifest_names_version(&manifest, current) {
        return MirrorVerdict::Download(format!("the mirror's signed {m} is not the one for {current}"));
    }
    let want = match crate::release_sig::manifest_sha_for(&manifest, asset) {
        Some(h) => h,
        None => return MirrorVerdict::Download(format!("the mirror's signed {m} lists no {asset}")),
    };
    match running_sha {
        Some(got) if got == want => MirrorVerdict::Current,
        Some(_) => MirrorVerdict::Download(format!("the mirror's {asset} differs from the running binary")),
        None => MirrorVerdict::Download("could not read the running binary to compare it".into()),
    }
}

/// sha256 (hex) of the running executable; None when it cannot be read.
fn running_exe_sha() -> Option<String> {
    let bytes = std::fs::read(std::env::current_exe().ok()?).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

/// The newest FINAL CLI release among `(tag, is_prerelease)` pairs, as a bare
/// version. A release candidate (`noo-cli-vA.B.C-rc.N`, published from
/// staging as a GitHub prerelease so a rehearsal can fetch its node binaries)
/// is never "latest": it is skipped when GitHub marks it a prerelease AND when
/// its version carries any pre-release suffix, so a mislabelled release
/// cannot slip through either way. The highest version wins, not the first
/// listed — list order is creation order, and an rc can be created after the
/// final it precedes.
fn pick_latest_cli(releases: &[(String, bool)]) -> Option<String> {
    releases
        .iter()
        .filter(|(_, pre)| !pre)
        .filter_map(|(tag, _)| tag.trim().strip_prefix(TAG_PREFIX))
        .filter(|v| !v.contains('-') && parse_cli_semver(v).is_some())
        .max_by(|a, b| cmp_cli_semver(a, b).unwrap_or(std::cmp::Ordering::Equal))
        .map(str::to_string)
}

/// Latest final `noo-cli-v*` release → bare version (e.g. "0.2.14"). Prefers
/// `gh` (auth), falls back to the token'd releases API. Never a prerelease
/// ([`pick_latest_cli`]).
pub(crate) fn resolve_latest(g: &Globals) -> Result<String, String> {
    // No API first: github.com's `releases/latest` redirect names the newest
    // final noo-cli release (only those are ever marked Latest). Behind a
    // shared address the API's unauthenticated limit refused plain `noo
    // upgrade` (rc.2 matrix found the same limit on the install path).
    if let Some(v) = latest_via_redirect() {
        if g.verbose { eprintln!("latest release: {TAG_PREFIX}{v} (releases/latest)"); }
        return Ok(v);
    }
    let mut gh_err: Option<FetchError> = None;
    if which("gh").is_some() {
        let out = std::process::Command::new("gh")
            .args(["release", "list", "--repo", &repo(), "--limit", "50",
                   "--json", "tagName,isPrerelease", "-q",
                   ".[] | select(.tagName | startswith(\"noo-cli-v\")) | \"\\(.tagName) \\(.isPrerelease)\""])
            .output()
            .map_err(|e| format!("gh: {e}"))?;
        if out.status.success() {
            let rels: Vec<(String, bool)> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.trim().split_once(' ').map(|(t, p)| (t.to_string(), p == "true")))
                .collect();
            if let Some(v) = pick_latest_cli(&rels) {
                if g.verbose { eprintln!("latest release: {TAG_PREFIX}{v}"); }
                return Ok(v);
            }
        } else {
            gh_err = Some(gh_list_error(&out));
        }
        // fall through to the API on gh failure
    }
    let body = releases_api_body(&releases_api(), gh_err)?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("parse: {e}"))?;
    let rels: Vec<(String, bool)> = v
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|rel| {
                    let tag = rel.get("tag_name")?.as_str()?.to_string();
                    let pre = rel.get("prerelease").and_then(|p| p.as_bool()).unwrap_or(false);
                    Some((tag, pre))
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(v) = pick_latest_cli(&rels) {
        if g.verbose { eprintln!("latest release: {TAG_PREFIX}{v}"); }
        return Ok(v);
    }
    Err("no final noo-cli-v* release found".into())
}

/// The newest FINAL noo-cli release from github.com's `releases/latest`
/// redirect, which is not the API and has no API rate limit. Only noo-cli
/// finals are ever marked Latest: noo-cli-release.yml creates them with
/// `--latest`, every rc with `--prerelease --latest=false`, and
/// images-release.yml every stack release with `--latest=false` (the README's
/// install line, releases/latest/download/install.sh, rests on the same
/// rule). None (and the API lanes run) when the redirect is missing, does not
/// name a final noo-cli tag, or the repo is private (github.com answers 404).
fn latest_via_redirect() -> Option<String> {
    latest_final_at(&format!("https://github.com/{}/releases/latest", repo()), Duration::from_secs(20))
}

/// The same redirect lane `--check` uses, bounded to `within` for connect and
/// read together: the unprompted update notice's one request. Nothing but a
/// bare HEAD of the public URL is sent.
/// The one User-Agent the "newer release" check sends: generic and versionless
/// (the library's default would name its own version).
pub(crate) const NOTICE_USER_AGENT: &str = "noo";

pub(crate) fn latest_final_within(within: Duration) -> Option<String> {
    // Nothing else about this install or user is sent.
    redirect_head(&format!("https://github.com/{}/releases/latest", repo()), within, Some(NOTICE_USER_AGENT))
}

pub(crate) fn latest_final_at(url: &str, within: Duration) -> Option<String> {
    redirect_head(url, within, None)
}

#[cfg(test)]
pub(crate) fn latest_final_at_as(url: &str, within: Duration, user_agent: Option<&str>) -> Option<String> {
    redirect_head(url, within, user_agent)
}

fn redirect_head(url: &str, within: Duration, user_agent: Option<&str>) -> Option<String> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(within))
        .http_status_as_error(false)
        .max_redirects(0);
    if let Some(ua) = user_agent {
        cfg = cfg.user_agent(ua);
    }
    let agent: ureq::Agent = cfg.build().into();
    let r = agent.head(url).call().ok()?;
    if !r.status().is_redirection() {
        return None;
    }
    latest_cli_from_location(r.headers().get("location")?.to_str().ok()?)
}

/// `…/releases/tag/noo-cli-v0.6.23` → "0.6.23". Only a final noo-cli tag:
/// anything else (a stack tag, an rc, a malformed path) is None. Pure.
pub(crate) fn latest_cli_from_location(loc: &str) -> Option<String> {
    let tag = loc.trim().rsplit_once("/releases/tag/")?.1.trim_end_matches('/');
    let v = tag.strip_prefix(TAG_PREFIX)?;
    let parts: Vec<&str> = v.split('.').collect();
    (parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))).then(|| v.to_string())
}

/// gh's `release list` failure, classified — kept so that if
/// the API lane fails too, gh's cause is the one reported.
fn gh_list_error(out: &std::process::Output) -> FetchError {
    let err = String::from_utf8_lossy(&out.stderr);
    FetchError::new(
        release_fetch::classify_gh_stderr(&err),
        format!("gh release list --repo {}: {}", repo(), release_fetch::gh_reason(&err)),
    )
}

/// The releases API listing, classified and retried. When gh failed
/// first, gh's cause leads and the API's follows: an unauthenticated API
/// 404 is what a private repo answers to anyone.
fn releases_api_body(url: &str, gh_err: Option<FetchError>) -> Result<String, String> {
    let tok = gh_token();
    match release_fetch::get_with_retry(&ext_agent(), url, tok.as_deref(), &release_fetch::DEFAULT_RETRY, &mut release_fetch::real_sleep) {
        Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
        Err(api) => Err(match gh_err {
            Some(ge) => ge.with_also(format!("the releases API also failed ({})", api.summary())).to_string(),
            None => format!("{} ({})", api, repo()),
        }),
    }
}

/// `stack-vA.B.C` finals among `(tag, is_prerelease)` pairs, newest first
/// pick, as the bare `A.B.C`. Same rules as [`pick_latest_cli`]: a prerelease
/// or a suffixed version is never "latest".
fn pick_latest_stack(releases: &[(String, bool)]) -> Option<String> {
    releases
        .iter()
        .filter(|(_, pre)| !pre)
        .filter_map(|(tag, _)| tag.trim().strip_prefix("stack-v"))
        .filter(|v| !v.contains('-') && parse_cli_semver(v).is_some())
        .max_by(|a, b| cmp_cli_semver(a, b).unwrap_or(std::cmp::Ordering::Equal))
        .map(str::to_string)
}

/// `(tag, is_prerelease)` for the releases of [`repo`] whose tag starts with
/// `prefix`: gh first, then the token'd API. Kept apart from
/// [`resolve_latest`] on purpose, which every upgrade runs.
fn release_pairs(g: &Globals, prefix: &str) -> Result<Vec<(String, bool)>, String> {
    let mut gh_err: Option<FetchError> = None;
    if which("gh").is_some() {
        let jq = format!(".[] | select(.tagName | startswith(\"{prefix}\")) | \"\\(.tagName) \\(.isPrerelease)\"");
        let out = std::process::Command::new("gh")
            .args(["release", "list", "--repo", &repo(), "--limit", "100", "--json", "tagName,isPrerelease", "-q", &jq])
            .output()
            .map_err(|e| format!("gh: {e}"))?;
        if out.status.success() {
            let rels: Vec<(String, bool)> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.trim().split_once(' ').map(|(t, p)| (t.to_string(), p == "true")))
                .collect();
            if !rels.is_empty() {
                return Ok(rels);
            }
        } else {
            gh_err = Some(gh_list_error(&out));
        }
    }
    let body = releases_api_body(&format!("{}?per_page=100", releases_api()), gh_err)?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("parse: {e}"))?;
    let _ = g;
    Ok(v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|rel| {
                    let tag = rel.get("tag_name")?.as_str()?.to_string();
                    if !tag.starts_with(prefix) { return None; }
                    Some((tag, rel.get("prerelease").and_then(|p| p.as_bool()).unwrap_or(false)))
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Rule 2: before an install is pointed at a channel, that
/// channel must be able to serve a roll — not just have a CLI release. Reads
/// the channel in force (`NOO_CLI_REPO`, `NOO_IMAGE_PREFIX` in the process
/// env, as the other readers in this file do) and checks that its newest final
/// stack release (1) publishes a digest lock whose signature verifies against
/// the baked release key, (2) names a gateway image, and (3) has that image
/// published at the image prefix. Returns the stack tag. Read-only.
pub(crate) fn probe_channel_stack(g: &Globals) -> Result<String, String> {
    let pairs = release_pairs(g, "stack-v")?;
    let ver = pick_latest_stack(&pairs).ok_or_else(|| format!("{} has no final stack-v* release", repo()))?;
    let tag = format!("v{ver}");
    let rel = format!("stack-{tag}");
    let name = format!("{rel}.lock");
    let lock = fetch_tag_file(g, &rel, &name).map_err(|e| format!("{name}: {e}"))?;
    let sig = fetch_tag_file(g, &rel, &format!("{name}.sig")).map_err(|e| format!("{name}.sig: {e}"))?;
    crate::release_sig::verify(&lock, &String::from_utf8_lossy(&sig))
        .map_err(|e| format!("{name}: the signature does not verify ({e})"))?;
    let rows = super::image_stage::parse_lock(&String::from_utf8_lossy(&lock));
    if !rows.iter().any(|r| r.name == "gateway") {
        return Err(format!("{name} is signed but names no gateway image"));
    }
    let basic = docker_registry_basic("ghcr.io");
    match ghcr_image_tags(&ext_agent(), basic.as_deref(), "gateway") {
        Some(tags) if tags.iter().any(|t| t == &tag || t == &rel) => Ok(tag),
        Some(_) => Err(format!("{rel} is released but its gateway image is not published at {}", ghcr_repo_path())),
        None => Err(format!(
            "the registry did not list the gateway image at {} (not published yet, or private: `docker login ghcr.io`)",
            ghcr_repo_path())),
    }
}

/// Returns (binary bytes, sha256 sidecar line).
fn download_asset(
    g: &Globals, version: &str, asset: &str, base_url: Option<&str>,
) -> Result<(Vec<u8>, String), FetchError> {
    // 1. Mirror: <base>/<asset> and <base>/<asset>.sha256, no auth.
    if let Some(base) = base_url {
        let base = base.trim_end_matches('/');
        let bin = mirror_get_bytes(&format!("{base}/{asset}"))?;
        let sha = String::from_utf8_lossy(
            &mirror_get_bytes(&format!("{base}/{asset}.sha256"))?).to_string();
        return Ok((bin, sha));
    }
    // 2./3. gh, then the direct token'd fetch where it can help — one lane
    // per file, each classified and retried.
    let tag = format!("{TAG_PREFIX}{version}");
    let bin = fetch_tag_file(g, &tag, asset)?;
    let sha = String::from_utf8_lossy(&fetch_tag_file(g, &tag, &format!("{asset}.sha256"))?).to_string();
    Ok((bin, sha))
}

/// A direct HTTPS GET of a release file (TLS verified, token in a header
/// only), classified and retried on transient failures.
pub(crate) fn http_get_bytes(url: &str, token: Option<&str>) -> Result<Vec<u8>, FetchError> {
    release_fetch::get_with_retry(&ext_agent(), url, token, &release_fetch::DEFAULT_RETRY, &mut release_fetch::real_sleep)
}

/// Write `bytes` to a temp file beside `exe`, mark it 0755, and rename over
/// `exe`. Replacing the file of a running process is fine on Linux — the
/// inode stays open for this process; the new name resolves on next exec.
fn swap_binary(exe: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let dir = exe.parent().ok_or_else(|| "binary has no parent dir".to_string())?;
    let tmp = dir.join(format!(".noo-upgrade.{}.tmp", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot write to {} ({e})", dir.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("chmod failed: {e}"));
        }
    }
    std::fs::rename(&tmp, exe).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace {} ({e})", exe.display())
    })?;
    Ok(())
}

/// Would rolling from `prev` (the .env pin) to `tag` move the controller
/// BACKWARDS? Only a decision when both are real stack versions: an unpinned
/// or malformed pin is not "ahead" of anything.
/// The `x-noo-secrets-floor` stack tag declared by the compose file this
/// binary embeds (`stack-vX.Y.Z`), or None for a crate-only build (no
/// embedded slice — the launcher still enforces the floor from the file on
/// disk).
pub(crate) fn embedded_secrets_floor() -> Option<String> {
    crate::onboard::standalone::STANDALONE_ASSETS
        .iter()
        .find(|(rel, _, _)| *rel == "docker-compose.cluster.yml")
        .and_then(|(_, bytes, _)| secrets_floor_in(&String::from_utf8_lossy(bytes)))
}

/// `x-noo-secrets-floor: <tag>` from a compose file's text.
pub(crate) fn secrets_floor_in(compose: &str) -> Option<String> {
    compose.lines().find_map(|l| {
        l.strip_prefix("x-noo-secrets-floor:")
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
    })
}

/// Does `tag` sort at or above `floor`? A tag that is not `vX.Y.Z` cannot be
/// shown to meet it and does not — the same rule as the launcher's
/// `require_secrets_floor`.
pub(crate) fn tag_meets_floor(tag: &str, floor: &str) -> bool {
    let t = rc_core(&norm_stack_tag(tag));
    is_stack_version(&t) && stack_semver(&t) >= stack_semver(&norm_stack_tag(floor))
}

/// A release candidate `vX.Y.Z-rc.N` (promotion model: cut on staging and
/// rehearsed before `vX.Y.Z` is cut on main) is built from the code `vX.Y.Z`
/// ships, so the floor and downgrade checks judge it as `vX.Y.Z`. Default
/// discovery never sees one: `is_stack_version` stays strict, so only an
/// explicit `--tag` reaches a candidate. Any other suffix is left alone and
/// still fails `is_stack_version`.
fn rc_core(t: &str) -> String {
    match t.split_once("-rc.") {
        Some((core, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => core.to_string(),
        _ => t.to_string(),
    }
}

/// The refusal every compose-recreating verb gives when THIS install would
/// pair its compose file with images below `x-noo-secrets-floor` — the same
/// rule as the launcher's `require_secrets_floor`, which only applies it on
/// a dist install (dev builds the images from this very tree). `None` = go.
/// `floor` None = the compose file declares none.
pub(crate) fn secrets_floor_refusal(install_mode: &str, tag: &str, floor: Option<&str>) -> Option<String> {
    let floor = floor?;
    if install_mode.trim() != "dist" || tag_meets_floor(tag, floor) {
        return None;
    }
    Some(format!(
        "the stack is pinned to {} and this install's compose file needs images at or above {floor} \
         (it delivers the gateway's and worker's secrets as files) — the recreate would be refused",
        if tag.is_empty() { "<no tag>" } else { tag }
    ))
}

/// [`secrets_floor_refusal`] for the install at the repo root: its
/// NOO_INSTALL_MODE and pinned NOO_IMAGE_TAG (process env first, then .env —
/// the launcher's order), against the floor the compose file ON DISK
/// declares (what `noomesh-restart.sh` will run), else the embedded one.
pub(crate) fn install_secrets_floor_refusal() -> Option<(String, String)> {
    let root = crate::envfile::repo_root();
    let dotenv = std::fs::read_to_string(root.join(".env")).unwrap_or_default();
    let from = |k: &str| {
        std::env::var(k).ok().filter(|v| !v.trim().is_empty()).or_else(|| {
            dotenv.lines().rev().find_map(|l| l.trim().strip_prefix(&format!("{k}=")).map(|v| v.trim().trim_matches('"').to_string()))
        }).unwrap_or_default()
    };
    let floor = std::fs::read_to_string(root.join("docker-compose.cluster.yml"))
        .ok()
        .and_then(|c| secrets_floor_in(&c))
        .or_else(embedded_secrets_floor);
    let floor = floor?;
    secrets_floor_refusal(&from("NOO_INSTALL_MODE"), &from("NOO_IMAGE_TAG"), Some(&floor)).map(|why| (why, floor))
}

/// The remedy that goes with a [`secrets_floor_refusal`] — one text for
/// `upgrade --stack`, `secrets rotate` and the launcher.
pub(crate) fn secrets_floor_remedy(floor: &str) -> String {
    format!(
        "noo upgrade --stack (no --tag) rolls to the newest stack; or pass --tag {} or newer. \
         To run an older stack, use the noo CLI that shipped it.",
        floor.trim_start_matches("stack-")
    )
}

fn is_downgrade(prev: &str, tag: &str) -> bool {
    let (p, t) = (rc_core(&norm_stack_tag(prev)), rc_core(&norm_stack_tag(tag)));
    is_stack_version(&p) && is_stack_version(&t) && stack_semver(&t) < stack_semver(&p)
}

/// The newest tag that is PUBLISHED as a release but not yet on every stack
/// image at ghcr.io — the state a controller sees in the minutes after a cut,
/// and the one that made `--stack` pick an older tag without saying why.
/// `complete` is the newest tag present on every image (None = unknown).
fn newer_published_but_incomplete(published: &[String], complete: Option<&str>) -> Option<String> {
    let newest_pub = published.iter().filter(|t| is_stack_version(t)).max_by_key(|t| stack_semver(t))?;
    match complete {
        Some(c) if stack_semver(newest_pub) > stack_semver(c) => Some(newest_pub.clone()),
        None => Some(newest_pub.clone()),
        _ => None,
    }
}

/// Every `stack-v*` release tag GitHub knows about — published, whether or
/// not its images have all landed. Empty when `gh` is unavailable; the caller
/// then simply cannot name an incomplete tag, which is the prior behaviour.
fn published_stack_tags() -> Vec<String> {
    Command::new("gh")
        .args(["release", "list", "--repo", &repo(), "--limit", "80",
               "--json", "tagName", "--jq", ".[].tagName"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).lines()
            .filter_map(|l| l.trim().strip_prefix("stack-").map(str::to_string))
            .filter(|t| is_stack_version(t))
            .collect())
        .unwrap_or_default()
}

/// Whether the newest published FINAL stack tag should replace this binary's
/// baked pairing. A candidate CLI (`noo-cli-vA.B.C-rc.N`) is paired with a
/// candidate stack (`vX.Y.Z-rc.N`): compare its RELEASE core, or
/// `stack_semver` reads `89-rc` as 0 and every final above `vX.Y.0` would
/// win — an rc rehearsal would silently roll to the previous release.
fn newer_than_pairing(newest: &str, paired: &str) -> bool {
    stack_semver(newest) > stack_semver(&rc_core(paired))
}

fn stack_semver(t: &str) -> (u64, u64, u64) {
    let v = t.trim().trim_start_matches("stack-").trim_start_matches('v');
    let mut it = v.split('.').map(|x| x.parse::<u64>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

fn is_stack_version(t: &str) -> bool {
    let v = t.trim_start_matches('v');
    v.split('.').count() == 3 && v.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// The newest published stack tag (`vX.Y.Z`), or None when nothing can
/// be listed. Sources in order: the GHCR tag list of the gateway image
/// (the same registry the pull uses, authenticated with the docker login
/// already on this host, so it works on a customer box with no gh), then
/// `gh release list` on the install repo. Silent on failure — a hint at
/// the call site, never a gate.
fn newest_published_stack_tag() -> Option<String> {
    let mut tags: Vec<String> = ghcr_complete_stack_tags().unwrap_or_default();
    if tags.is_empty() {
        if let Ok(out) = Command::new("gh")
            .args(["release", "list", "--repo", &repo(), "--limit", "80",
                   "--json", "tagName", "--jq", ".[].tagName"])
            .output()
        {
            if out.status.success() {
                tags = String::from_utf8_lossy(&out.stdout).lines()
                    .filter_map(|l| l.trim().strip_prefix("stack-").map(str::to_string))
                    .collect();
            }
        }
    }
    tags.retain(|t| is_stack_version(t));
    tags.into_iter().max_by_key(|t| stack_semver(t))
}

/// Every image a standalone start pulls. A stack tag is "published" only
/// when ALL of them carry it: the gateway image is also pushed by the
/// per-commit Gateway workflow and lands minutes before the rest, so
/// gateway alone reported v0.2.11 while the images run was still queued
/// and `noo upgrade --stack` walked into "not found" for four services
/// (host8, 2026-09-03). The intersection is the honest signal.
///
/// CORE images only. The stack release is core-only: the licensed add-ons
/// (trellion-intel, evolve) are released from their own repositories with
/// their own lock, so a stack tag never carries them. Listing one here made
/// every core-only tag look unpublished and `--stack` could never roll to it.
const STACK_IMAGES: &[&str] = &[
    "gateway", "worker", "trellion", "node-agent",
    "sandbox", "postgres-pgvector",
];

/// Tags present on every image in `STACK_IMAGES` (registry token flow; the
/// Basic credential comes from ~/.docker/config.json — inline `auth` or a
/// credential helper; anonymous is attempted too for the public-image day).
fn ghcr_complete_stack_tags() -> Option<Vec<String>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .build()
        .into();
    let basic = docker_registry_basic("ghcr.io");
    complete_stack_tags(|image| ghcr_image_tags(&agent, basic.as_deref(), image))
}

/// The tags every `STACK_IMAGES` image carries, given a per-image tag lister.
/// None when any image cannot be listed (unknown, not "no tags").
fn complete_stack_tags(mut list: impl FnMut(&str) -> Option<Vec<String>>) -> Option<Vec<String>> {
    let mut common: Option<std::collections::BTreeSet<String>> = None;
    for image in STACK_IMAGES {
        let set: std::collections::BTreeSet<String> = list(image)?.into_iter().collect();
        common = Some(match common {
            None => set,
            Some(c) => c.intersection(&set).cloned().collect(),
        });
    }
    Some(common.unwrap_or_default().into_iter().collect())
}

/// The GHCR repository PATH (owner + any nesting) the stack images actually
/// live under, without the `ghcr.io/` host. This must be derived from the same
/// prefix the pull uses, never written out again: a probe that asks a different
/// path than the pull does can answer 200 from stale packages and silently pin
/// the CLI's own baked pairing instead of the newest stack (host8, v0.2.72).
fn ghcr_repo_path() -> String {
    repo_path_from_prefix(&std::env::var("NOO_IMAGE_PREFIX").unwrap_or_default())
}

/// `ghcr.io/noomesh` → `noomesh`; empty → the
/// same default `scripts/lib-dist.sh` and `cluster_provision_subprocess` use.
fn repo_path_from_prefix(prefix: &str) -> String {
    let prefix = prefix.trim().trim_end_matches('/');
    if prefix.is_empty() {
        return crate::registry::image_repo_path().to_string();
    }
    prefix.strip_prefix("ghcr.io/").unwrap_or(prefix).to_string()
}


fn ghcr_image_tags(agent: &ureq::Agent, basic: Option<&str>, image: &str) -> Option<Vec<String>> {
    let repo = ghcr_repo_path();
    let mut req = agent.get(&format!("https://ghcr.io/token?service=ghcr.io&scope=repository:{repo}/{image}:pull"));
    if let Some(b) = basic { req = req.header("Authorization", &format!("Basic {b}")); }
    let tok: serde_json::Value = req.call().ok()?.body_mut().read_json().ok()?;
    let token = tok.get("token").and_then(|t| t.as_str())?.to_string();
    let v: serde_json::Value = agent
        .get(&format!("https://ghcr.io/v2/{repo}/{image}/tags/list?n=1000"))
        .header("Authorization", &format!("Bearer {token}"))
        .call().ok()?.body_mut().read_json().ok()?;
    Some(v.get("tags")?.as_array()?.iter()
        .filter_map(|t| t.as_str().map(str::to_string)).collect())
}

/// The base64 `user:secret` docker would send to `registry`, from
/// ~/.docker/config.json — inline `auths[registry].auth`, else the
/// credential helper named by `credHelpers[registry]` / `credsStore`.
pub(crate) fn docker_registry_basic(registry: &str) -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(std::path::Path::new(&home).join(".docker/config.json")).ok()?).ok()?;
    if let Some(a) = cfg.pointer(&format!("/auths/{registry}/auth")).and_then(|a| a.as_str()) {
        if !a.is_empty() { return Some(a.to_string()); }
    }
    let helper = cfg.pointer(&format!("/credHelpers/{registry}")).and_then(|h| h.as_str())
        .or_else(|| cfg.get("credsStore").and_then(|h| h.as_str()))?;
    let mut child = Command::new(format!("docker-credential-{helper}"))
        .arg("get")
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn().ok()?;
    crate::child_stdin::write_child_stdin(&mut child.stdin.take()?, registry.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    if !out.status.success() { return None; }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let (u, p) = (v.get("Username")?.as_str()?, v.get("Secret")?.as_str()?);
    use base64::Engine as _;
    Some(base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")))
}



/// Fetch + verify `stack-<tag>.lock` for the stack release: the verified
/// text, or `None` when the release publishes no lock (the caller says so,
/// after any refusal; the pull is then by tag). A lock that fails verification is fatal: that is
/// exactly the tamper this exists to catch.
fn fetch_stack_lock(g: &Globals, tag: &str) -> Option<String> {
    match try_stack_lock(g, tag) {
        Ok(Some(text)) => Some(text),
        Ok(None) => {
            // The "pulled by tag" advisory is the caller's: a dist install
            // refuses this roll, and a refusal pulls nothing.
            None
        }
        Err((code, msg, fix)) => fail(g.json, ExitCode::Generic, code, &msg, fix),
    }
}

/// The "nothing to do" line for the CLI step. The `--version` hint is only
/// offered when `--version` was not passed; when it was, say the pinned build
/// is what is installed.
pub(crate) fn noop_message(current: &str, pinned: bool) -> String {
    if pinned {
        format!("no change: noo {current} is already the requested version")
    } else {
        format!("no change: noo {current} is already current (use --version to force a specific build)")
    }
}

/// The advisory for a release with no digest lock, printed only on a path
/// that goes on to pull by tag (never after a refusal).
fn warn_pulled_by_tag(g: &Globals, tag: &str) {
    if !g.json {
        ui::warned(&format!("stack-{tag} publishes no digest lock — images pulled by tag (locks start at v0.2.11)"));
    }
}

/// i57c: the refusal for a roll whose target publishes no signed stack lock.
/// Only a dist install (pull-only, digest-pinned) refuses; a dev install may
/// still pull a pre-v0.2.11 tag by tag, with the warning.
pub(crate) fn no_lock_refusal(install_mode: &str, tag: &str) -> Option<String> {
    if install_mode.trim() != "dist" {
        return None;
    }
    Some(format!(
        "stack-{tag} publishes no signed digest lock, and this install pulls only digest-pinned images — \
         refusing to roll to a release that cannot be verified. Nothing was changed"))
}

/// `NOO_INSTALL_MODE` from this process's environment, else the install's
/// `.env` (`dist` = pull-only, digest-pinned; anything else is a dev install).
pub(crate) fn install_mode(root: &std::path::Path) -> String {
    let dotenv = std::fs::read_to_string(root.join(".env")).unwrap_or_default();
    std::env::var("NOO_INSTALL_MODE").ok().filter(|v| !v.trim().is_empty())
        .or_else(|| dotenv.lines().rev().find_map(|l| l.trim().strip_prefix("NOO_INSTALL_MODE=").map(|v| v.trim().trim_matches('"').to_string())))
        .unwrap_or_default()
}

/// The release-signed stack lock of `tag`, fetched and verified (signature
/// and tag binding, as `noo upgrade --stack` does), once per process and
/// tag. `Ok(None)`: the release publishes no lock. i689(b): what provision
/// takes the node agent from, by digest.
pub(crate) fn verified_stack_lock(g: &Globals, tag: &str) -> Result<Option<String>, String> {
    type Memo = std::sync::Mutex<std::collections::BTreeMap<String, Result<Option<String>, String>>>;
    static MEMO: std::sync::OnceLock<Memo> = std::sync::OnceLock::new();
    let memo = MEMO.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));
    if let Some(r) = memo.lock().ok().and_then(|m| m.get(tag).cloned()) {
        return r;
    }
    let r = try_stack_lock(g, tag).map_err(|(_, msg, _)| msg);
    if let Ok(mut m) = memo.lock() {
        m.insert(tag.to_string(), r.clone());
    }
    r
}

/// The release-signed stack lock of `tag` AND its signature text (i908: a
/// bundle that carries the Linux agent carries both, and the node verifies
/// them itself). The lock is [`verified_stack_lock`]'s; the signature is
/// fetched from the same release and verified over those exact bytes.
/// `Ok(None)`: the release publishes no lock.
pub(crate) fn verified_stack_lock_signed(g: &Globals, tag: &str) -> Result<Option<(String, String)>, String> {
    let Some(text) = verified_stack_lock(g, tag)? else { return Ok(None) };
    let rel = format!("stack-{tag}");
    let name = format!("{rel}.lock.sig");
    let sig = fetch_tag_file(g, &rel, &name).map_err(|e| format!("{name}: {}", e.summary()))?;
    let sig = String::from_utf8_lossy(&sig).to_string();
    crate::release_sig::verify(text.as_bytes(), &sig).map_err(|e| format!("{name}: {e}"))?;
    Ok(Some((text, sig)))
}

/// [`fetch_stack_lock`] without the exit: `Err((code, message, remedy))`.
pub(crate) type StackLockErr = (&'static str, String, Option<&'static str>);
fn try_stack_lock(g: &Globals, tag: &str) -> Result<Option<String>, StackLockErr> {
    stack_lock_with(tag, &mut |rel, name| fetch_tag_file(g, rel, name), &crate::release_sig::verify)
}

/// A release-file fetcher: `(release tag, file name)` -> bytes.
pub(crate) type ReleaseFileFetch<'a> = dyn FnMut(&str, &str) -> Result<Vec<u8>, FetchError> + 'a;
/// A detached-signature check: `(data, sig text)` -> index of the matching key.
pub(crate) type SigVerify<'a> = dyn Fn(&[u8], &str) -> Result<usize, String> + 'a;

/// The fetch-and-verify behind [`try_stack_lock`], over an injected
/// fetcher (`fetch(release tag, file name)`) and signature check, so the
/// onboard dist start runs the SAME rules as `noo upgrade --stack` and a
/// test can drive both with a fake release. `Ok(None)` = the release
/// publishes no lock (a genuine not-found only).
pub(crate) fn stack_lock_with(
    tag: &str,
    fetch: &mut ReleaseFileFetch<'_>,
    verify: &SigVerify<'_>,
) -> Result<Option<String>, StackLockErr> {
    let rel = format!("stack-{tag}");
    let name = format!("{rel}.lock");
    let lock = match fetch(&rel, &name) {
        Ok(b) => b,
        // Only a genuine not-found means "no lock published"
        // i11b): a network or auth failure must not quietly downgrade the
        // roll to by-tag pulls.
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(("stack_lock_fetch_failed", format!("{name}: {e}"),
            Some("retry; or NOO_ALLOW_UNSIGNED=1 to deploy by tag only"))),
    };
    let sig = match fetch(&rel, &format!("{name}.sig")) {
        Ok(b) => String::from_utf8_lossy(&b).to_string(),
        Err(e) => return Err(("stack_lock_unsigned",
            format!("{name} is published without a signature ({e}) — refusing"), None)),
    };
    if let Err(e) = verify(&lock, &sig) {
        return Err(("stack_lock_invalid", format!("{name}: {e} — refusing to deploy"),
            Some("the release was altered after signing; do not work around this")));
    }
    let text = String::from_utf8_lossy(&lock).to_string();
    if !text.lines().any(|l| l.contains("@sha256:")) {
        return Err(("stack_lock_empty", format!("{name} names no images"), None));
    }
    match lock_tag_binding(tag, &text) {
        Ok(LockBinding::Bound) => {}
        Ok(LockBinding::Legacy) => eprintln!(
            "warning: {name} predates the signed `# stack <tag>` line: its tag is not bound by the signature (only releases before {LOCK_BINDS_TAG_FROM} are accepted this way)"),
        Err(e) => return Err(e),
    }
    Ok(Some(text))
}

/// The first stack release whose lock carries the signed `# stack <tag>` line
/// (images-release.yml writes it into the bytes it signs). Locks of tags
/// before it never had the line and are accepted without it, with a warning;
/// from this tag on a lock without the line is refused.
// The first stack release whose lock job signs the line. 0.6.6 was cut
// before this change, so its lock has no `# stack` line and must keep
// loading (with the warning) when an install moves from it.
pub(crate) const LOCK_BINDS_TAG_FROM: &str = "v0.6.7";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LockBinding {
    /// The signed bytes name this very tag.
    Bound,
    /// A pre-binding release's lock: no line, accepted for old tags only.
    Legacy,
}

/// Does the SIGNED lock text name the tag it was fetched for? A validly
/// signed lock of another release served under this tag (a mirror replaying
/// an older, possibly vulnerable, release) fails here. The tag is compared
/// exactly (rc suffix included), after `stack-` / `v` normalisation.
pub(crate) fn lock_tag_binding(tag: &str, text: &str) -> Result<LockBinding, StackLockErr> {
    let want = norm_stack_tag(tag);
    let named: Vec<String> = text.lines()
        .filter_map(|l| l.trim().strip_prefix("# stack ").map(norm_stack_tag))
        .collect();
    if !named.is_empty() {
        if named.iter().all(|t| *t == want) {
            return Ok(LockBinding::Bound);
        }
        return Err(("stack_lock_tag_mismatch",
            format!("stack-{want}.lock is signed for {} — a lock of another release served under this tag; refusing", named.join(", ")),
            Some("the release channel replayed another release's lock; do not work around this")));
    }
    // No line: only a release cut before the binding existed may lack it.
    let core = rc_core(&want);
    if is_stack_version(&core) && stack_semver(&core) < stack_semver(LOCK_BINDS_TAG_FROM) {
        return Ok(LockBinding::Legacy);
    }
    Err(("stack_lock_tag_unbound",
        format!("stack-{want}.lock carries no signed `# stack <tag>` line (every release from {LOCK_BINDS_TAG_FROM} on has one, so {want} cannot be tied to its lock) — refusing"),
        Some("the lock was not produced by the release workflow for this tag; do not work around this")))
}

/// Write verified lock text as `<root>/stack.lock` (header `# tag <tag>`)
/// atomically: a temp file beside it, then a rename, so the launcher never
/// reads a half-written lock. A lock from a release that signs `# stack <tag>`
/// carries that line inside `text`; the launcher trusts it over the unsigned
/// `# tag` header, which only a pre-binding lock is read by. Returns the number of image rows pinned.
pub(crate) fn write_stack_lock_file(root: &std::path::Path, tag: &str, text: &str) -> std::io::Result<usize> {
    let dst = root.join("stack.lock");
    let tmp = root.join(".stack.lock.tmp");
    std::fs::write(&tmp, format!("# tag {tag}\n{text}"))?;
    if let Err(e) = std::fs::rename(&tmp, &dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(text.lines().filter(|l| l.contains("@sha256:")).count())
}

/// Write the verified lock as `<root>/stack.lock` (header `# tag <tag>`),
/// which the launcher turns into per-image digest pins; remove it when the
/// release publishes none.
fn write_stack_lock(g: &Globals, tag: &str, root: &std::path::Path, lock: Option<&str>) {
    let dst = root.join("stack.lock");
    let Some(text) = lock else {
        let _ = std::fs::remove_file(&dst);
        return;
    };
    let n = match write_stack_lock_file(root, tag, text) {
        Ok(n) => n,
        Err(e) => fail(g.json, ExitCode::Generic, "stack_lock_write_failed", &format!("{}: {e}", dst.display()), None),
    };
    if !g.json { ui::done(&format!("digest lock verified: {n} image(s) pinned from stack-{tag} (release-signed)")); }
}

/// The licensed add-ons declared on in `root`'s noomesh.yaml. An unreadable
/// or unparseable file refuses (it would otherwise read as "no add-on on" and
/// skip every hold).
fn addons_on(g: &Globals, root: &std::path::Path) -> Vec<&'static str> {
    match crate::addons::licensed_on(root) {
        Ok(l) => l,
        Err(e) => fail(g.json, ExitCode::Generic, "config",
            &format!("{e} — refusing to roll without knowing which add-ons are on. Nothing was changed"),
            Some("noo addons list")),
    }
}

/// The add-on lock client with its credentials, or a refusal: an
/// unreadable store is never "no token".
fn addon_client(g: &Globals) -> crate::addons::lock_fetch::Client {
    match crate::addons::installed_client() {
        Ok(c) => c,
        Err(e) => fail(g.json, ExitCode::Generic, "store_unreadable", &format!("{e}. Nothing was changed"),
            Some("noo security secrets audit")),
    }
}

/// Remedy for an add-on that holds a stack roll.
fn addon_hold_fix(addon: &str, r: &crate::addons::resolve::Refusal, tag: &str) -> String {
    if let Some(fix) = r.registry_login_fix(addon) {
        return fix;
    }
    if r.is_auth() {
        return r.auth_fix().to_string();
    }
    if crate::addons::resolve::is_not_published(r) {
        return format!("noo addons upgrade {addon} --check   # retry shortly; the vendor signs the lock minutes after a stack release");
    }
    if matches!(r, crate::addons::resolve::Refusal::Downgrade { .. }) {
        return "noo upgrade --stack --allow-downgrade   # an explicit rollback of the add-on with the stack".to_string();
    }
    // Path (b), proven by the rc.4 rehearsal (B-reenable.enable/.on): disable,
    // roll, then enable it again from a lock signed for the new stack. The
    // way out for an add-on enabled from a file (a developer's own lock),
    // whose registry the roll cannot fetch a lock from.
    format!("noo addons disable {addon}   # roll without it, then turn it back on with a lock signed for {tag}: noo addons enable {addon} --lock <bundle.json>. Or wait for its release for this stack, or roll to an older one: noo upgrade --stack --tag <vX.Y.Z> (add --allow-downgrade to take the add-on back with it)")
}

/// Step -1z of `upgrade_stack`: resolve, verify and pull every add-on that
/// is on for the TARGET tag, or refuse the roll naming the add-on and why.
fn addon_preflight(
    g: &Globals,
    root: &std::path::Path,
    tag: &str,
    stack_lock: Option<&str>,
    allow_downgrade: bool,
) -> Vec<crate::addons::Prepared> {
    let on = addons_on(g, root);
    if on.is_empty() {
        return Vec::new();
    }
    let client = addon_client(g);
    let images_dir = crate::commands::image_stage::images_store_dir();
    let ctx = crate::addons::Ctx {
        root,
        tag,
        stack_lock,
        allow_downgrade,
        client: &client,
        images_dir: &images_dir,
    };
    let mut out = Vec::new();
    for addon in on {
        if !g.json { ui::step(&format!("{addon}: resolving its signed lock for {tag}")); }
        match crate::addons::prepare(&ctx, addon, &mut crate::addons::resolve::LiveDocker::new(root)) {
            Ok(p) => out.push(p),
            Err(r) => {
                // A lock the vendor has not published yet is not a fault of
                // the add-on or the credential: say so in its own words.
                let why = if crate::addons::resolve::is_not_published(&r) {
                    format!("{addon}: {}", r.why(addon))
                } else {
                    format!("the {addon} add-on is on and {}", lowercase_first(&r.why(addon)))
                };
                fail(g.json, ExitCode::Generic, "addon_hold",
                    &format!("refusing to roll to {tag}: {why}. Nothing was changed"),
                    Some(&addon_hold_fix(addon, &r, tag)))
            }
        }
    }
    out
}

fn lowercase_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Write the add-on pins resolved in the preflight, beside `stack.lock`.
fn commit_addon_pins(g: &Globals, root: &std::path::Path, tag: &str, prepared: &[crate::addons::Prepared]) {
    let images_dir = crate::commands::image_stage::images_store_dir();
    for p in prepared {
        match crate::addons::commit(root, p, tag) {
            Ok(pin) => {
                // The new lock is current: tars of its node-workload images
                // that it no longer names leave the rail.
                if let Err(e) = crate::addons::node_images::prune_for(&images_dir, p) {
                    if !g.json {
                        ui::warned(&format!("{}: stale node-workload images stay on the rail ({e})", p.addon));
                    }
                }
                if !g.json {
                    ui::done(&format!("{} {} pinned for {tag} (add-on key #{}; {} image(s) pulled by digest {})",
                        p.addon, pin.version, pin.key_index, p.pulled, p.via));
                }
                // A new version's bundle can declare a secret the old one did
                // not (a `shared_secret` resource): mint it now, as the
                // enable does, so the launch below does not refuse it (i570 2c).
                crate::commands::addon_enable::mint_repin_secrets(g, root, &p.addon);
            }
            Err(r) => fail(g.json, ExitCode::Generic, "addon_pin_write_failed",
                &format!("{} — stack.lock is already written for {tag}; the launcher refuses {} until it is pinned",
                    r.why(&p.addon), p.addon),
                Some("noo addons upgrade")),
        }
    }
}

/// The add-ons that hold a roll to `target`: `(addon, why)` for each one on
/// that has no lock for it that verifies. Read-only (no pull, no pin).
fn addon_holds(g: &Globals, root: &std::path::Path, target: &str) -> Vec<(String, String)> {
    let on = addons_on(g, root);
    if on.is_empty() {
        return Vec::new();
    }
    let stack_lock = match try_stack_lock(g, target) {
        Ok(t) => t,
        Err((_, msg, _)) => return on.iter().map(|a| (a.to_string(), format!("the stack lock for {target} did not verify ({msg})"))).collect(),
    };
    let client = addon_client(g);
    let pins = match crate::addons::pins::read(root) {
        Ok(p) => p,
        Err(e) => fail(g.json, ExitCode::Generic, "pins_unreadable", &e, Some("noo addons verify")),
    };
    on.into_iter()
        .filter_map(|addon| {
            let pinned = pins.get(addon).map(|p| p.version.clone());
            let want = crate::addons::resolve::Want {
                addon, stack_tag: target, stack_lock: stack_lock.as_deref(), pinned: pinned.as_deref(), pin: pins.get(addon), allow_downgrade: false,
            };
            crate::addons::resolve::installed_anchor(addon)
                .and_then(|a| crate::addons::resolve::fetch_and_check(&client, &a, &want))
                .and_then(|(v, f)| crate::addons::resolve::require_bundle(&v, target).map(|()| (v, f)))
                .err()
                .map(|r| (addon.to_string(), r.why(addon)))
        })
        .collect()
}

/// `(current, newest, holds)` when a stack newer than this controller's is
/// published; `None` when it is current or nothing could be listed.
type StackHold = (String, String, Vec<(String, String)>);
fn stack_hold_check(g: &Globals) -> Option<StackHold> {
    let root = crate::envfile::repo_root();
    let current = crate::addons::current_tag(&root)?;
    let newest = newest_published_stack_tag()?;
    if !newer_than_pairing(&newest, &norm_stack_tag(&current)) {
        return None;
    }
    let holds = addon_holds(g, &root, &newest);
    Some((current, newest, holds))
}

/// The `--check --stack` line: the newest published stack, and whether an
/// add-on holds this controller at its current one.
pub(crate) fn hold_line(current: &str, newest: &str, holds: &[(String, String)]) -> String {
    if holds.is_empty() {
        return format!("stack {newest} published (this controller runs {current}); every add-on that is on has a lock for it");
    }
    let names: Vec<&str> = holds.iter().map(|(a, _)| a.as_str()).collect();
    format!("{newest} published; held at {current} by {}", names.join(", "))
}

/// What a failed lock stage means for the node roll.
#[derive(Debug, PartialEq, Eq)]
enum LockStageVerdict {
    /// Staged clean (or never staged): roll.
    Clean,
    /// Failures, but nothing depends on them yet (no online Linux node), or the operator passed --force: roll,
    /// and say so loudly with the images and the remedy.
    Warn(String),
    /// Failures and at least one online rail node: refuse unless --force.
    Refuse(String),
}

/// The pure decision. `rail_nodes` are the online nodes that pull from the
/// rail after this roll (see [`rail_node_ids`]); the rail is the only image
/// source, so a failed stage strands every one of them. It only warns when
/// there is no online Linux node at all.
fn lock_stage_verdict(failed: &[String], rail_nodes: &[String], force: bool) -> LockStageVerdict {
    if failed.is_empty() {
        return LockStageVerdict::Clean;
    }
    let what = format!(
        "{} image(s) of this release failed to stage on the artifact rail: {}. Retry: `noo cluster sync-images --stage-only --lock`",
        failed.len(),
        failed.join("; "),
    );
    if rail_nodes.is_empty() {
        return LockStageVerdict::Warn(format!(
            "{what} — no online Linux node pulls images from the rail, so nothing is waiting on them; rolling nodes"));
    }
    let who = format!("online rail node(s) {} cannot pull them", rail_nodes.join(", "));
    if force {
        return LockStageVerdict::Warn(format!("{what} — {who}; rolling nodes anyway (--force)"));
    }
    LockStageVerdict::Refuse(format!("{what} — {who}. Stage them first, or pass --force"))
}

/// The online (or busy) nodes that take images from the rail once this roll
/// has run: every non-darwin, non-companion node. The rail is the only image
/// source, so whatever mode an older agent reports today (`legacy` before this
/// release), it is rail after the roll. Darwin nodes and companions start no
/// containers and never count. A node that reports no OS is counted (refuse,
/// not skip).
fn rail_node_ids(nodes: &[serde_json::Value]) -> Vec<String> {
    nodes
        .iter()
        .filter(|n| matches!(n["status"].as_str(), Some("online") | Some("busy")))
        .filter(|n| !super::cluster_provision::is_companion(n))
        .filter(|n| {
            let os = n["capabilities"]["os"].as_str().or_else(|| n["os"].as_str()).unwrap_or("");
            !matches!(os.trim().to_ascii_lowercase().as_str(), "darwin" | "macos" | "osx")
        })
        .filter_map(|n| n["id"].as_str().or_else(|| n["node_id"].as_str()).map(str::to_string))
        .collect()
}

/// The online nodes that will run the rail after this roll. A gateway that
/// cannot be asked yields none (the gateway wait above already passed).
fn online_rail_nodes(g: &Globals) -> Vec<String> {
    let nodes = crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10)
        .and_then(|b| b["nodes"].as_array().cloned())
        .unwrap_or_default();
    rail_node_ids(&nodes)
}

/// Applies the verdict: None to roll (after a loud warning when there is
/// one), Some(refusal) to stop.
fn lock_stage_blocker(g: &Globals, failed: &[String], force: bool) -> Option<String> {
    if failed.is_empty() {
        return None;
    }
    match lock_stage_verdict(failed, &online_rail_nodes(g), force) {
        LockStageVerdict::Clean => None,
        LockStageVerdict::Warn(m) => {
            ui::warned(&m);
            None
        }
        LockStageVerdict::Refuse(m) => Some(m),
    }
}

/// A fresh, private file for the launcher's record of the containers it
/// stops on purpose during this roll (`NOO_LAUNCHER_STOPS`, read by the
/// post-roll gate: restart_loops::IntendedStops). A 0700 directory with an
/// unguessable name (migrate::private_stage) holding one 0600 file created
/// new, so no earlier roll's record and no other user's file is ever read.
/// `None`, said, when either cannot be made: the gate then judges every
/// stopped container by its state, never excusing one.
fn launcher_stops_file(g: &Globals) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let made = crate::commands::migrate::private_stage("noo-launch-stops").and_then(|dir| {
        let file = dir.join("stops");
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file) {
            Ok(_) => Ok((dir, file)),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                Err(format!("cannot create {}: {e}", file.display()))
            }
        }
    });
    match made {
        Ok(p) => Some(p),
        Err(e) => {
            if !g.json {
                eprintln!("{}", ui::status_line(Glyph::Warn, &format!(
                    "{e}; a container the launcher stops on purpose is judged by its state alone")));
            }
            None
        }
    }
}

/// Post-roll gate: no stack container may be restart-looping. A healthy
/// `/health` is one instant; a redis that crashes on start reads "Up"
/// between restarts, and on 2026-10-16 (0.6.3 -> 0.6.4, a root-owned
/// `appendonly.aof.manifest`) it looped once a minute for three hours
/// behind a passing gate while the gateway ran with no Redis. Judged by
/// `cluster_verify::restart_loops` against the roll's start (it re-looks
/// for up to a minute while a container has restarted but not yet looped).
/// `None` (no roll this run): nothing to judge. A docker that cannot list
/// the stack warns and does not block.
fn post_roll_restart_loops_clear(g: &Globals, roll_started: Option<i64>, baseline: &crate::commands::cluster_verify::restart_loops::Baseline) -> bool {
    use crate::commands::cluster_verify::{now_unix, restart_loops as rl};
    let Some(since) = roll_started else { return true };
    let prefix = crate::envfile::container_prefix();
    match rl::gate_loops(&rl::real_docker, &prefix, since, baseline, &now_unix, &mut |s| std::thread::sleep(Duration::from_secs(s))) {
        Ok((v, notes)) if v.is_empty() => {
            if !g.json {
                for n in &notes {
                    println!("{}", ui::note(n));
                }
            }
            true
        }
        Ok((mut v, _)) => {
            // A node agent backend names its owner and cause (unplaced: stop
            // it; placed: its model or engine), not a stack service's logs.
            rl::resolve_from_gateway(g, &mut v);
            for l in &v {
                eprintln!("{}", ui::status_line(Glyph::Err, &l.line()));
            }
            ui::close_failed(
                &format!("{} stack container(s) restart-looping or crashed after the roll — the node phase does not start on a broken stack", v.len()),
                Some(&v[0].remedy(&prefix)),
            );
            false
        }
        Err(e) => {
            if !g.json {
                eprintln!("{}", ui::status_line(Glyph::Warn, &format!("restart loops not judged after the roll: {e}")));
            }
            true
        }
    }
}

/// One `/health` reading for the post-roll gate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GatewayGate {
    /// No 2xx yet.
    Down,
    /// Serving, but its Redis connection is not up (the state word).
    RedisPending(String),
    Ready,
}

/// `anon_ok`: the anonymous `/health` answered 2xx. `authed`: the
/// authenticated body, whose `dependencies.redis.state` says whether the
/// gateway's Redis is up. A gateway that booted before redis accepted
/// connections served WITHOUT Redis until restarted (0.6.4 controller,
/// 2026-10-15: `/api/jobs/*` → "Redis not connected" for an hour), so the
/// node phase must not start against it. No state at all (a gateway older
/// than the field, or no credential to read it with) falls back to liveness
/// — the gate this replaced.
pub(crate) fn gateway_gate(anon_ok: bool, authed: Option<&serde_json::Value>) -> GatewayGate {
    if !anon_ok {
        return GatewayGate::Down;
    }
    match crate::commands::cluster_verify::gateway_redis_state(authed) {
        None | Some("connected") => GatewayGate::Ready,
        Some(other) => GatewayGate::RedisPending(other.to_string()),
    }
}

/// Poll `/health` until the gateway answers AND reports its Redis connected,
/// up to `secs`. Quiet on the first try (the common case), one line when it
/// has to wait. `Err((what did not happen, remedy))` on timeout.
fn wait_for_gateway(g: &Globals, secs: u64) -> Result<(), (String, &'static str)> {
    let start = std::time::Instant::now();
    let mut poll: Option<ui::Poll> = None;
    loop {
        let anon_ok = crate::http::get_json_try(g, "/health", false, 5).is_ok();
        let authed = if anon_ok { crate::http::get_json_opt(g, "/health", true, 5) } else { None };
        let last = gateway_gate(anon_ok, authed.as_ref());
        if last == GatewayGate::Ready {
            if !g.json {
                match poll.take() {
                    Some(p) => p.done("gateway healthy"),
                    None => ui::done("gateway healthy"),
                }
            }
            return Ok(());
        }
        let elapsed = start.elapsed().as_secs();
        if elapsed >= secs {
            if !g.json {
                if let Some(p) = poll.as_mut() {
                    p.clear();
                }
                // From a minute before the wait: the roll that started it.
                if let Some(line) = crate::gateway_log::last_error(elapsed + 60) {
                    ui::capture("the gateway's last error", &line);
                }
            }
            return Err(match last {
                GatewayGate::RedisPending(state) => (
                    format!("the gateway answered but its Redis stayed {state}"),
                    "noo stack restart gateway",
                ),
                _ => ("the gateway did not report healthy".to_string(), "noo stack status"),
            });
        }
        if !g.json {
            // One live line on a TTY, one line per minute otherwise (§5).
            let p = poll.get_or_insert_with(|| ui::Poll::start(&format!("waiting for the gateway to report healthy (up to {secs}s)")));
            p.tick(elapsed);
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

#[cfg(test)]
mod gateway_gate_tests {
    use super::{gateway_gate, GatewayGate};
    use serde_json::json;

    #[test]
    fn a_redis_less_gateway_holds_the_gate() {
        let body = json!({"status": "degraded", "dependencies": {"redis": {"healthy": false, "state": "reconnecting"}}});
        assert_eq!(gateway_gate(true, Some(&body)), GatewayGate::RedisPending("reconnecting".into()));
    }

    #[test]
    fn connected_redis_opens_it_and_a_down_gateway_does_not() {
        let body = json!({"status": "healthy", "dependencies": {"redis": {"healthy": true, "state": "connected"}}});
        assert_eq!(gateway_gate(true, Some(&body)), GatewayGate::Ready);
        assert_eq!(gateway_gate(false, Some(&body)), GatewayGate::Down);
    }

    #[test]
    fn no_state_falls_back_to_liveness() {
        // An older gateway, or no credential (the anonymous body).
        assert_eq!(gateway_gate(true, None), GatewayGate::Ready);
        assert_eq!(gateway_gate(true, Some(&json!({"status": "healthy"}))), GatewayGate::Ready);
    }
}

/// GET from the controller mirror (or NOO_CLI_BASE_URL). The gateway's cert
/// is issued by the CLUSTER CA, which the platform verifier does not know —
/// so the probe silently failed and every node went to GitHub (HOST3,
/// 2026-09-03). Trust order: the CA anchor the node pinned at enroll
/// (~/noomesh/pki/ca.crt on the Mac lane), else the shared CLI trust
/// resolution (`http::resolve_trust`: /etc/noo/pki, $NOO_TLS_CA, the PKI
/// dir, WebPKI). Never an unverified transport: the release bytes are
/// Ed25519-verified against the signed manifest either way, but an
/// unverified channel is still a channel nobody authenticated.
fn mirror_get_bytes(url: &str) -> Result<Vec<u8>, FetchError> {
    // The Mac lane keeps its own anchor outside the two places
    // `http::resolve_trust` looks, so try it first; otherwise the shared
    // resolution applies, and its failure is returned rather than downgraded
    // (this used to fall back to `disable_verification(true)` on the grounds
    // that the payload is signature-checked anyway — true, and still no
    // reason to hand the mirror an unauthenticated channel).
    let home = std::env::var("HOME").unwrap_or_default();
    let mac_anchor = std::path::PathBuf::from(format!("{home}/noomesh/pki/ca.crt"));
    let agent: ureq::Agent = match std::fs::read(&mac_anchor)
        .ok()
        .and_then(|p| ureq::tls::Certificate::from_pem(&p).ok())
    {
        Some(cert) => ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .http_status_as_error(false)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::Specific(std::sync::Arc::new(vec![cert])))
                    .build(),
            )
            .build()
            .into(),
        // No anchor resolved is a trust problem, said as one — never an
        // unverified fallback.
        None => crate::http::agent_for(url, 120)
            .map_err(|e| FetchError::new(release_fetch::FetchClass::Tls, format!("GET {url}: {e}")))?,
    };
    release_fetch::get_with_retry(&agent, url, None, &release_fetch::DEFAULT_RETRY, &mut release_fetch::real_sleep)
}

/// Gate keys that used to live in `noomesh.yaml` and are now posture-only.
/// `(section, key, posture key)`, mirroring `RETIRED_YAML_GATES` in
/// gateway-rust/src/posture.rs — the two are pinned together by
/// tests/test_retired_yaml_gates_parity.py, because the crates share no
/// library and a list that drifts is worse than no list.
pub(crate) const RETIRED_YAML_GATES: &[(&str, &str, &str)] =
    &[("security", "exec_approval_mode", "NOO_EXEC_APPROVAL_MODE")];

/// Move retired gate keys from `noomesh.yaml` into the posture table, then
/// delete them from the file — before the stack rolls.
///
/// The gateway REFUSES TO START while one of these keys is present, and that
/// refusal is right: a gate the operator set in YAML and the gateway ignores
/// is a control that exists only in their head. But the refusal lands at the
/// worst possible moment if nothing migrates first. On host8 (2026-09-12)
/// `noo upgrade --stack` rolled onto a gateway that then exited 2 on the
/// leftover `security.exec_approval_mode`; the controller stayed down, and
/// `noo security posture set` — the documented fix — needs a gateway to talk
/// to. The operator had to hand-edit the file and restart a container to get
/// the API back. This runs one step earlier, while the OLD gateway is still
/// serving, which is the only moment both halves are possible.
///
/// The value is carried across, not dropped: the whole point of the refusal
/// is that a security decision must not change silently, and an unset gate
/// means `strict`.
///
/// Refuses the roll if a key is present and cannot be migrated. Rolling
/// anyway is the outage above, and an operator who has just been told the
/// exact command can act on it.
fn migrate_retired_yaml_gates(g: &Globals, root: &std::path::Path) {
    let path = root.join("noomesh.yaml");
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
        // An unparseable file is not this command's to fix, and guessing at
        // it with string edits is how a config gets truncated.
        ui::warned(&format!("{} does not parse as YAML — skipping the retired-gate check", path.display()));
        return;
    };
    for (section, key, posture_key, value) in retired_gates_present(&doc) {
        ui::step(&format!(
            "migrating {section}.{key} out of noomesh.yaml — it is posture-only now, and the new gateway refuses to start while it is there"
        ));
        let body = serde_json::json!({"key": posture_key, "value": value});
        match crate::http::post_json_operator_try(g, "/api/security/posture", &body, 15) {
            Ok(_) => {
                let stripped = strip_yaml_gate(&text, section, key);
                if std::fs::write(&path, &stripped).is_err() {
                    fail(g.json, ExitCode::Generic, "yaml_write_failed",
                        &format!("posture {posture_key} = {value} was written, but {} could not be updated", path.display()),
                        Some("remove the key by hand, then re-run: the gateway refuses to start while it is present"));
                }
                ui::done(&format!("posture {posture_key} = {value}; {section}.{key} removed from noomesh.yaml"));
            }
            Err(e) => {
                fail(g.json, ExitCode::Generic, "retired_gate_not_migrated",
                    &format!("{section}.{key} is in noomesh.yaml and the new gateway refuses to start while it is there, \
                              but the posture write failed ({e}) — refusing to roll into a controller that will not come up"),
                    Some(&format!("with the gateway up: noo security posture set {posture_key} {value} (your operator certificate — on the controller: noo security pki issue-client <you>), \
                                   remove {section}.{key} from noomesh.yaml, then re-run. \
                                   With the gateway already down, the host-level posture upsert is in docs/operating/runbooks/security-release-upgrade.md")));
            }
        }
    }
}

/// The retired gates a parsed config actually carries, with their values.
/// Pure so the decision is testable without a gateway or a filesystem.
fn retired_gates_present(doc: &serde_yaml::Value) -> Vec<(&'static str, &'static str, &'static str, String)> {
    let mut out = Vec::new();
    for (section, key, posture_key) in RETIRED_YAML_GATES {
        let Some(v) = doc.get(section).and_then(|s| s.get(key)) else { continue };
        let value = match v {
            serde_yaml::Value::String(s) => s.clone(),
            serde_yaml::Value::Bool(b) => b.to_string(),
            serde_yaml::Value::Number(n) => n.to_string(),
            _ => continue, // an explicit null, or a shape no gate has, sets nothing
        };
        if value.trim().is_empty() {
            continue;
        }
        out.push((*section, *key, *posture_key, value));
    }
    out
}

/// Remove `section.key` from a YAML document by LINE, keeping every comment
/// and every other key byte-for-byte.
///
/// A serde round-trip would drop the file's comments, and this file is one
/// an operator reads. The shape being removed is a scalar under a top-level
/// section, so the line-level rule is exact: inside the section's block,
/// drop the line whose key matches at that indent.
fn strip_yaml_gate(text: &str, section: &str, key: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut in_section = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            in_section = trimmed.starts_with(&format!("{section}:"));
        } else if in_section
            && indent > 0
            && (trimmed.starts_with(&format!("{key}:")) || trimmed.starts_with(&format!("{key} :")))
        {
            continue; // the retired gate
        }
        out.push(line);
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// What `noo upgrade` hands its stage-2 re-exec. Every flag the fleet stages
/// read is a field, so the call site cannot leave one out: `--force` used to
/// be dropped here, and `noo upgrade --all --force` then met the very
/// refusal it was passed to get past (909b).
struct Stage2<'a> {
    stack: bool,
    nodes: bool,
    seats_only: bool,
    no_seats: bool,
    tag: Option<&'a str>,
    force: bool,
    skip_gw_key_check: bool,
    allow_downgrade: bool,
    allow_unserved: bool,
    keep_served: bool,
    recreate: bool,
}

/// What `--allow-sole-server` prints: the roll it asked for is the default.
const SOLE_SERVER_RETIRED: &str =
    "--allow-sole-server is deprecated and does nothing: a roll takes the only server of a model class by default; a later release removes the flag";

/// Why these flags cannot be given together: `--keep-served` refuses the gap
/// the other two accept.
fn keep_served_conflict(keep_served: bool, allow_unserved: bool, sole_server_given: bool) -> Option<&'static str> {
    if !keep_served {
        None
    } else if allow_unserved {
        Some("--keep-served and --allow-unserved contradict each other")
    } else if sole_server_given {
        Some("--keep-served and --allow-sole-server contradict each other")
    } else {
        None
    }
}

/// Why `--keep-served` cannot go with this `--version`: a pin older than the
/// running CLI re-execs that version for the roll, and it may not know the
/// flag. A pin that is not a version is left to the self-update to judge.
fn keep_served_older_pin(keep_served: bool, current: &str, pin: Option<&str>) -> Option<String> {
    let p = pin.filter(|_| keep_served)?;
    (decide_cli_action(current, p, true) == CliAction::DowngradePinned).then(|| format!(
        "--keep-served cannot be given with a --version older than this CLI ({current}): {p} then runs the roll, and its own rules decide about the only server of a model class (a version that refuses one by default takes --allow-sole-server)"))
}

/// The re-exec's argv after the binary: the globals first (the stage-2 run is
/// this command's output, so `--json` and `--quiet` follow it; the token goes
/// in the environment, never here), then `upgrade --stage2` and the flags.
fn stage2_args(g: &Globals, s: &Stage2) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    if g.json { a.push("--json".into()); }
    if g.quiet { a.push("--quiet".into()); }
    if g.verbose { a.push("--verbose".into()); }
    if let Some(u) = &g.gateway_override { a.push("--gateway".into()); a.push(u.clone()); }
    if let Some(t) = g.timeout_secs { a.push("--timeout".into()); a.push(t.to_string()); }
    a.push("upgrade".into());
    a.push("--stage2".into());
    for (on, flag) in [
        (s.stack, "--stack"), (s.nodes, "--nodes"), (s.seats_only, "--seats"), (s.no_seats, "--no-seats"),
        (s.force, "--force"), (s.skip_gw_key_check, "--skip-gateway-key-check"),
        (s.allow_downgrade, "--allow-downgrade"), (s.allow_unserved, "--allow-unserved"),
        (s.keep_served, "--keep-served"), (s.recreate, "--recreate"),
    ] {
        if on { a.push(flag.into()); }
    }
    if let Some(t) = s.tag { a.push("--tag".into()); a.push(t.to_string()); }
    a
}

#[cfg(test)]
mod reexec_tests {
    use super::{reexec_path, stage2_args, Stage2};

    /// 909b: (flag, the variable its parser arm sets) for every flag the
    /// fleet stages read. Checked three ways below: each is a parser arm,
    /// each is forwarded, and nothing the stage-2 dispatch hands
    /// run_fleet_stages is missing from it.
    const FLEET_FLAGS: &[(&str, &str)] = &[
        ("--stack", "stack"), ("--nodes", "nodes"), ("--seats", "seats_only"), ("--no-seats", "no_seats"),
        ("--tag", "tag_override"), ("--force", "force"),
        ("--skip-gateway-key-check", "skip_gw_key_check"), ("--allow-downgrade", "allow_downgrade"),
        ("--allow-unserved", "allow_unserved"),
        ("--keep-served", "keep_served"),
        ("--recreate", "recreate"),
    ];

    fn all_set() -> Vec<String> {
        let g = crate::Globals {
            json: true, verbose: true, gateway_override: Some("https://ctl:8443".into()),
            timeout_secs: Some(30), token: Some("tok-secret".into()), quiet: true,
        };
        stage2_args(&g, &Stage2 {
            stack: true, nodes: true, seats_only: true, no_seats: true, tag: Some("v0.6.16"),
            force: true, skip_gw_key_check: true, allow_downgrade: true, allow_unserved: true, keep_served: true, recreate: true,
        })
    }

    /// `--allow-sole-server` is parsed, says it does nothing, and goes no
    /// further: the stage-2 argv and the usage line do not carry it.
    #[test]
    fn the_retired_sole_server_flag_is_parsed_said_and_not_forwarded() {
        let own = crate::test_src::own_code(include_str!("upgrade.rs"));
        let up = crate::test_src::fn_body(&own, "pub fn upgrade(");
        assert!(up.contains("\"--allow-sole-server\" => sole_server_given = true,"), "still accepted");
        assert!(up.contains("if sole_server_given {\n        ui::say(&ui::note(SOLE_SERVER_RETIRED));"), "and said");
        assert!(super::SOLE_SERVER_RETIRED.contains("does nothing") && super::SOLE_SERVER_RETIRED.contains("by default"));
        let args = all_set();
        assert!(!args.iter().any(|a| a == "--allow-sole-server"), "{args:?}");
        assert!(!super::UPGRADE_USAGE.contains("--allow-sole-server"));
        assert!(super::UPGRADE_USAGE.contains("--keep-served"));
    }

    #[test]
    fn keep_served_contradicts_both_flags_that_accept_the_gap() {
        use super::keep_served_conflict as c;
        assert!(c(true, true, false).is_some_and(|e| e.contains("--allow-unserved")));
        assert!(c(true, false, true).is_some_and(|e| e.contains("--allow-sole-server")));
        assert_eq!(c(true, false, false), None);
        assert_eq!(c(false, true, true), None, "without --keep-served nothing contradicts");
    }

    /// A pin older than the CLI hands the roll to that version, so the flag
    /// is refused with it; the same or a newer version knows the flag.
    #[test]
    fn keep_served_is_refused_with_an_older_pin() {
        let c = super::keep_served_older_pin;
        let e = c(true, "0.6.42", Some("0.6.40")).expect("refused");
        assert!(e.contains("0.6.40 then runs the roll") && e.contains("--allow-sole-server"), "{e}");
        for (keep, pin) in [(true, None), (true, Some("0.6.42")), (true, Some("0.6.43")), (true, Some("latest")), (false, Some("0.6.40"))] {
            assert_eq!(c(keep, "0.6.42", pin), None, "{keep} {pin:?}");
        }
    }

    /// `keep_served` reaches the fleet stages by each of its three ways:
    /// stage 2, a run with no swap, and the re-exec's flags.
    #[test]
    fn keep_served_reaches_every_way_into_the_fleet_stages() {
        let own = crate::test_src::own_code(include_str!("upgrade.rs"));
        let up = crate::test_src::fn_body(&own, "pub fn upgrade(");
        assert_eq!(up.matches("run_fleet_stages(").count(), 2);
        assert_eq!(up.matches("allow_downgrade, allow_unserved, keep_served, recreate);").count(), 2, "both direct calls");
        let lit = &up[up.find("stage2_args(g, &Stage2 {").expect("the re-exec")..];
        assert!(lit[..lit.find("}));").expect("its end")].contains("allow_unserved, keep_served, recreate,"), "the re-exec");
    }

    #[test]
    fn the_reexec_forwards_every_fleet_flag_and_the_globals() {
        let args = all_set();
        for (flag, _) in FLEET_FLAGS {
            assert_eq!(args.iter().filter(|a| a.as_str() == *flag).count(), 1, "{flag} is forwarded once: {args:?}");
        }
        let at = |s: &str| args.iter().position(|a| a.as_str() == s).unwrap_or_else(|| panic!("{s} missing: {args:?}"));
        assert_eq!(args[at("--tag") + 1], "v0.6.16");
        for global in ["--json", "--quiet", "--verbose", "--gateway", "--timeout"] {
            assert!(at(global) < at("upgrade"), "{global} must lead the command");
        }
        assert!(!args.iter().any(|a| a.contains("tok-secret")), "the token is never on argv");
    }

    #[test]
    fn every_fleet_stage_input_has_a_parsed_and_forwarded_flag() {
        let src = include_str!("upgrade.rs");
        for (flag, _) in FLEET_FLAGS {
            assert!(src.contains(&format!("\"{flag}\" =>")), "{flag} has no parser arm");
        }
        // The stage-2 dispatch's call: each argument is a table variable,
        // `g`, or `seats` (derived from --seats/--no-seats/--nodes).
        let stage2 = &src[src.find("    if stage2 \u{7b}").expect("stage-2 dispatch")..];
        let call = &stage2[stage2.find("run_fleet_stages(").expect("call") + "run_fleet_stages(".len()..];
        let call = &call[..call.find(");").expect("end of call")];
        let args: Vec<&str> = call.split(',').map(|a| a.trim().trim_end_matches(".as_deref()")).collect();
        assert!(args.len() >= 8, "parsed {args:?}: the call was not read whole");
        for arg in args {
            assert!(arg == "g" || arg == "seats" || FLEET_FLAGS.iter().any(|(_, v)| *v == arg),
                "run_fleet_stages takes `{arg}` but no forwarded flag sets it: add it to FLEET_FLAGS and Stage2");
        }
    }

    #[test]
    fn reexec_path_strips_the_deleted_marker_and_requires_a_file() {
        let dir = std::env::temp_dir().join(format!("noo-reexec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("noo");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let deleted = std::path::PathBuf::from(format!("{} (deleted)", bin.display()));
        assert_eq!(reexec_path(&deleted).as_deref(), Some(bin.as_path()), "the replacement at the original path is what runs");
        assert_eq!(reexec_path(&bin).as_deref(), Some(bin.as_path()));
        std::fs::remove_file(&bin).unwrap();
        assert!(reexec_path(&deleted).is_none(), "nothing at the path: run in-process");
        let _ = std::fs::remove_dir(&dir);
    }
}

#[cfg(test)]
mod tests {
    /// i277f: the reconnect hint only when both readings exist and differ.
    #[test]
    fn the_reconnect_hint_needs_two_differing_readings() {
        assert!(super::catalogue_hint(Some("a"), Some("b")).is_some_and(|h| h.contains("reconnect")));
        let h = super::catalogue_hint(Some("a"), Some("b")).unwrap();
        assert!(h.contains("every MCP client must reconnect") && h.contains("Claude Code: /mcp") && h.contains("Codex: restart"), "{h}");
        assert!(!h.contains("session"), "no client is told on its next call: {h}");
        assert!(super::catalogue_hint(Some("a"), Some("a")).is_none());
        assert!(super::catalogue_hint(None, Some("b")).is_none(), "an older gateway reports nothing: say nothing");
        assert!(super::catalogue_hint(Some("a"), None).is_none());
    }

    #[test]
    fn a_failed_lock_stage_only_warns_while_no_node_runs_the_rail() {
        use super::{lock_stage_verdict, LockStageVerdict};
        assert_eq!(lock_stage_verdict(&[], &[], false), LockStageVerdict::Clean);
        let f = vec!["reg/a/llamacpp:v1 (amd64): docker pull: timeout".to_string()];
        // No node will run the rail (all explicit legacy): warn, roll.
        match lock_stage_verdict(&f, &[], false) {
            LockStageVerdict::Warn(m) => {
                assert!(m.contains("reg/a/llamacpp:v1") && m.contains("noo cluster sync-images --stage-only --lock"), "{m}");
                assert!(m.contains("no online Linux node"), "{m}");
            }
            other => panic!("legacy fleet must warn, not refuse: {other:?}"),
        }
    }

    #[test]
    fn rail_nodes_are_every_online_linux_node_whatever_mode_it_reports() {
        use super::{lock_stage_verdict, rail_node_ids, LockStageVerdict};
        let nodes = vec![
            // An agent from before this release reporting legacy: rail after the roll.
            serde_json::json!({"id": "old-legacy", "status": "online", "image_source_mode": "legacy", "capabilities": {"os": "linux"}}),
            // No image_source_mode at all and no os: counted.
            serde_json::json!({"id": "oldest", "status": "online"}),
            serde_json::json!({"id": "busy-one", "status": "busy", "image_source_mode": "rail", "capabilities": {"os": "linux"}}),
            // Darwin never counts, however it reports.
            serde_json::json!({"id": "mac", "status": "online", "image_source_mode": "legacy", "capabilities": {"os": "darwin"}}),
            serde_json::json!({"id": "mac2", "status": "online", "os": "macos"}),
            // Offline never counts.
            serde_json::json!({"id": "off", "status": "offline", "image_source_mode": "rail", "capabilities": {"os": "linux"}}),
        ];
        assert_eq!(rail_node_ids(&nodes), vec!["old-legacy", "oldest", "busy-one"]);
        let f = vec!["reg/a/llamacpp:v1 (amd64): timeout".to_string()];
        assert!(matches!(lock_stage_verdict(&f, &rail_node_ids(&nodes[..1]), false), LockStageVerdict::Refuse(m) if m.contains("old-legacy")));
        // Only Mac nodes online: nothing pulls from the rail, so warn.
        assert!(matches!(lock_stage_verdict(&f, &rail_node_ids(&nodes[3..5]), false), LockStageVerdict::Warn(_)));
    }

    #[test]
    fn a_failed_lock_stage_blocks_the_roll_when_a_rail_node_is_online() {
        use super::{lock_stage_verdict, LockStageVerdict};
        let f = vec!["reg/a/llamacpp:v1 (amd64): no space left on device".to_string()];
        let rail = vec!["host8-ma".to_string()];
        match lock_stage_verdict(&f, &rail, false) {
            LockStageVerdict::Refuse(m) => {
                assert!(m.contains("host8-ma") && m.contains("--force") && m.contains("reg/a/llamacpp:v1"), "{m}");
            }
            other => panic!("a rail node must block the roll: {other:?}"),
        }
        assert!(matches!(lock_stage_verdict(&f, &rail, true), LockStageVerdict::Warn(m) if m.contains("--force")));
    }


    #[test]
    fn the_secrets_floor_is_read_from_the_compose_text_and_compared_as_a_version() {
        use super::{secrets_floor_in, tag_meets_floor};
        let compose = "name: noomesh\nx-noo-secrets-floor: stack-v0.2.79\nservices: {}\n";
        let floor = secrets_floor_in(compose).expect("floor");
        assert_eq!(floor, "stack-v0.2.79");
        assert!(secrets_floor_in("services: {}\n").is_none());
        for ok in ["v0.2.79", "stack-v0.2.79", "v0.2.80", "0.2.100", "v0.3.0", "v1.0.0"] {
            assert!(tag_meets_floor(ok, &floor), "{ok} should meet {floor}");
        }
        // --tag of an older stack, and anything that is not a version, is refused.
        for bad in ["v0.2.78", "v0.1.99", "latest", "", "v0.2", "dev-abc123"] {
            assert!(!tag_meets_floor(bad, &floor), "{bad} must NOT meet {floor}");
        }
    }

    #[test]
    fn rotate_refuses_below_the_floor_only_on_a_dist_install() {
        use super::secrets_floor_refusal;
        let f = Some("stack-v0.2.79");
        assert!(secrets_floor_refusal("dist", "v0.2.78", f).is_some());
        assert!(secrets_floor_refusal("dist", "", f).is_some(), "an unpinned dist install cannot be shown to meet it");
        assert!(secrets_floor_refusal("dist", "v0.2.79", f).is_none());
        assert!(secrets_floor_refusal("dev", "v0.2.78", f).is_none(), "dev builds its images from this tree");
        assert!(secrets_floor_refusal("dist", "v0.2.78", None).is_none());
    }

    /// The compose file this crate embeds declares the floor, and it is the
    /// same text the launcher's `secrets_floor` reads.
    #[test]
    fn the_shipped_compose_declares_a_secrets_floor() {
        let compose = include_str!("../../../docker-compose.cluster.yml");
        let floor = super::secrets_floor_in(compose).expect("x-noo-secrets-floor missing from the shipped compose");
        assert!(floor.starts_with("stack-v"), "{floor}");
    }


    /// The probe once asked a stale path that still answered 200, so `--stack`
    /// quietly pinned the CLI's baked pairing. The path must come from the
    /// same prefix the pull uses.
    #[test]
    fn the_tag_probe_asks_the_path_the_pull_uses() {
        assert_eq!(super::repo_path_from_prefix(""), "noomesh");
        assert_eq!(super::repo_path_from_prefix("ghcr.io/noomesh"), "noomesh");
        assert_eq!(super::repo_path_from_prefix("ghcr.io/noomesh/"), "noomesh",
                   "a trailing slash is the launcher's spelling");
        // An install pointed at its own mirror must probe THAT mirror.
        assert_eq!(super::repo_path_from_prefix("ghcr.io/acme/mesh"), "acme/mesh");
    }

    /// A release adds a service to the mounted-cert list; an install that
    /// upgraded rather than freshly onboarded has never issued one for it —
    /// exactly the `model-cache` gap from the newcomer-upgrade rehearsal
    /// (2026-09-29). The decision names only what's missing, and never
    /// re-flags a cert this install already has.
    /// `noo upgrade --all` is the whole instruction for a Mac below the
    /// leaf floor: it is staged leafless, so it needs a second pass. A Linux
    /// node on the same old version does not (its shell applier self-updates
    /// first), and neither does a Mac whose version is unknown (the stager
    /// assumes a capable applier and includes the leaves).
    #[test]
    fn only_a_mac_below_the_leaf_floor_needs_a_second_pass() {
        let rec = |n: &str, d: bool, v: &str| (n.to_string(), d, v.to_string());
        let nodes = vec![
            rec("host3", false, "noo-cli-v0.5.40+abc"),
            rec("host6", true, "noo-cli-v0.5.62+def"),
            rec("mcnew", true, "noo-cli-v0.5.63+aaa"),
            rec("mcdev", true, "dev"),
            rec("host9", false, "noo-cli-v0.5.62"),
        ];
        assert_eq!(super::leafless_macs(&nodes), vec!["host6".to_string()]);
        // Agrees with the stager, node by node.
        for (n, d, v) in &nodes {
            assert_eq!(super::needs_leaf_restage(*d, v),
                !crate::commands::node_leaves::applier_knows_leaf_kinds(*d, v), "{n}");
        }
    }

    /// The wait ends only on a PARSED version at or above the floor: an
    /// offline Mac (empty) or an unstamped one is not "there" yet.
    #[test]
    fn a_node_reaches_the_leaf_floor_only_on_a_reported_version_at_or_above_it() {
        assert!(super::reached_leaf_floor("noo-cli-v0.5.63+abc"));
        assert!(super::reached_leaf_floor("noo-cli-v0.6.0"));
        assert!(!super::reached_leaf_floor("noo-cli-v0.5.62+abc"));
        assert!(!super::reached_leaf_floor(""));
        assert!(!super::reached_leaf_floor("dev"));
    }

    /// The line names the wait the node was given. Mutation: a fixed `10m`.
    #[test]
    fn a_node_that_did_not_report_is_said_with_the_wait_it_was_given() {
        assert_eq!(super::not_reported_line("node_a", true, 600), "node_a: fetched the bundle but reported no apply outcome within 10m");
        assert_eq!(super::not_reported_line("node_a", false, 200), "node_a: bundle staged but the node never fetched it within 200s");
    }

    #[test]
    fn a_restaged_macs_end_maps_onto_the_existing_outcomes() {
        use super::super::provision::ApplyEnd;
        use super::{mac_leaves_outcome, MacLeaves};
        assert_eq!(mac_leaves_outcome(&ApplyEnd::Applied { rc: 0, msg: "applied: svc-x".into(), refusal: None, at: None }), MacLeaves::Restaged);
        assert_eq!(mac_leaves_outcome(&ApplyEnd::LegacyUnconfirmed), MacLeaves::Restaged);
        assert_eq!(mac_leaves_outcome(&ApplyEnd::Applied { rc: 76, msg: String::new(), refusal: None, at: None }), MacLeaves::RestageFailed);
        assert_eq!(mac_leaves_outcome(&ApplyEnd::NotReported { fetched: true }), MacLeaves::RestageFailed);
        assert_eq!(mac_leaves_outcome(&ApplyEnd::NotReported { fetched: false }), MacLeaves::RestageFailed);
    }

    #[test]
    fn the_mac_pass_stages_only_then_waits_once() {
        let src = include_str!("upgrade.rs");
        let src = crate::test_src::own_code(src);
        let f = crate::test_src::fn_body(&src, "fn mac_leaves_pass(");
        assert!(f.contains(r#"provision_one(g, n, &["--stage-only"])"#), "{f}");
        assert_eq!(f.matches("provision_one(").count(), 1, "no full serial provision left");
        assert_eq!(f.matches("wait_nodes_applied(").count(), 1, "one wait over every staged Mac");
        assert!(f.find("provision_one(").unwrap() < f.find("wait_nodes_applied(").unwrap());
    }

    #[test]
    fn the_mac_leaves_budget_defaults_to_ten_minutes_and_env_overrides() {
        assert_eq!(super::mac_leaves_budget(None), 600);
        assert_eq!(super::mac_leaves_budget(Some("120")), 120);
        assert_eq!(super::mac_leaves_budget(Some("0")), 0);
        assert_eq!(super::mac_leaves_budget(Some("soon")), 600);
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("noo-upgrade-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_docker_invented_sso_pub_dir_is_named_not_written_over() {
        let t = scratch_dir("sso-blocker");
        let pub_path = t.join("sso").join("grafana.pub");
        assert!(sso_pub_blocker(&pub_path).is_none(), "absent is mintable, not blocked");
        std::fs::create_dir_all(&pub_path).unwrap();
        let fix = sso_pub_blocker(&pub_path).unwrap();
        assert!(fix.starts_with(&format!("sudo rm -r {} && ", pub_path.display())), "{fix}");
        // the parent Docker also made root-owned is handed back in the same line
        assert!(fix.ends_with(&format!("sudo chown \"$(id -un):$(id -gn)\" {}", t.join("sso").display())), "{fix}");
    }

    #[test]
    fn an_upgrade_mints_a_missing_sso_pair() {
        let t = scratch_dir("sso-mint");
        let ca = crate::pki::ClusterCa::new(t.clone());
        assert!(!ca.grafana_sso_key_exists());
        assert!(sso_pub_blocker(&ca.grafana_sso_pub_path()).is_none());
        assert_eq!(ca.ensure_grafana_sso_key(), Ok(true));
        assert!(ca.grafana_sso_pub_path().is_file() && ca.grafana_sso_key_path().is_file());
        assert_eq!(ca.ensure_grafana_sso_key(), Ok(false), "idempotent: a second roll leaves it alone");
    }

    /// Enabled systems' credentials are minted inside
    /// `upgrade_stack` BEFORE anything moves (slice, pin, launcher), so no
    /// supported roll reaches the launcher's refusal.
    #[test]
    fn system_credentials_are_minted_before_anything_in_the_roll_moves() {
        let list = super::phase_src::list();
        let at = |needle: &str| list.find(needle).unwrap_or_else(|| panic!("{needle} not in the phase list"));
        let mint = at("mint_system_credentials(");
        for later in ["migrate_retired_yaml_gates(", "refresh_deploy_slice(", "move_pin(", "launch_stack("] {
            assert!(mint < at(later), "enabled systems' credentials must be minted before `{later}`");
        }
        assert!(super::phase_src::body("mint_system_credentials").contains("systems::reconcile_credentials(root)"),
            "the phase mints the enabled systems' credentials");
    }

    /// Node images are staged on a thread started from the verified lock
    /// BEFORE the launcher (overlapping it), after the last refusal that could
    /// abort the roll. `upgrade_stack` joins it only on its two failure paths
    /// and otherwise HANDS IT BACK; `run_fleet_stages` joins it after the
    /// gateway health wait (both branches) and before the stage record is read.
    #[test]
    fn upgrade_stack_stages_node_images_before_the_launcher_tests() {
        // ORDER: the phase list. CONTENT: the launch phase.
        let list = super::phase_src::list();
        let at = |needle: &str| list.find(needle).unwrap_or_else(|| panic!("{needle} not in the phase list"));
        let spawn = at("image_stage::start_stage_release_images(g, target_stack_lock.clone(), &roll.tag)");
        let db = super::phase_src::body("preflight_db_compat");
        assert!(db.find("fetch_stack_lock(g, tag)").expect("the lock is fetched") < db.find("stack_db_compat::preflight(").expect("and checked"),
            "the lock is fetched and verified in the phase that returns it");
        assert!(at("preflight_db_compat(") < spawn, "stage from a lock that has been fetched and verified");
        for before in ["addon_preflight(", "mint_audit_key(", "move_pin(", "sync_gateway_pki_view(g)"] {
            assert!(at(before) < spawn, "`{before}` can abort or shape the roll and must run before staging");
        }
        let launcher_phase = at("launch_stack(");
        assert!(spawn < launcher_phase, "staging must start before the launcher runs, to overlap it");
        let body = super::phase_src::body("launch_stack");
        let lat = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle} not in launch_stack"));
        let launcher = lat("let mut status = launch();");
        // Inside the launch phase only the two failure paths join (a verdict
        // that stops; spawn error, whose fail() exits the process), each after the launcher.
        assert_eq!(body.matches("st.finish(g)").count(), 2, "join only on a verdict that stops and spawn error");
        assert!(launcher < lat("st.finish(g)"), "joined after the launcher returns");
        let success = &body[lat("Ok(rolled) => {")..lat("Err(e) => {")];
        assert!(!success.contains("finish("), "the success arm hands the run back, it does not join");
        assert!(success.contains("Ok((0, staging.take(), rolled))"), "the live run is returned to the caller on success");
        assert!(!list.contains("stage_after_roll") && !body.contains("stage_after_roll")
            && !list.contains("image_stage::stage_release_images(") && !body.contains("image_stage::stage_release_images("), "no synchronous staging pass");

        // The caller joins after the gateway health wait, before the blocker read.
        let src = include_str!("upgrade.rs");
        let f = &src[src.find("fn run_fleet_stages(").expect("run_fleet_stages")..];
        let f = &f[..f.find("\n/// Normalize a stack tag").expect("end of run_fleet_stages")];
        let waits: Vec<usize> = f.match_indices("wait_for_gateway(g, ").map(|(i, _)| i).collect();
        let joins: Vec<usize> = f.match_indices("st.finish(g)").map(|(i, _)| i).collect();
        assert_eq!(waits.len(), 2, "stack-only and stack+nodes branches each wait for the gateway");
        for w in &waits {
            let j = joins.iter().find(|j| **j > *w).unwrap_or_else(|| panic!("no join after the gateway wait at {w}"));
            let next_branch = f[*w..].find("if let Err((why, remedy))").expect("wait verdict");
            assert!(*j < w + next_branch, "the join sits between the wait and its verdict");
        }
        let join_nodes = *joins.iter().find(|j| **j > waits[1]).unwrap();
        assert!(join_nodes < f.find("lock_stage_failures(").expect("blocker read"), "joined before lock_stage_failures is read");
        assert!(join_nodes < f.find("gateway_older_than_bundle(").expect("bundle gate"), "joined before the nodes-phase gates");
    }

    #[test]
    fn an_asset_is_skipped_only_when_the_gateway_names_the_same_hash() {
        use super::cli_asset_sha_line_matches as m;
        let h = "a".repeat(64);
        assert!(m(&format!("{h}  noo-x86_64-unknown-linux-gnu\n"), "noo-x86_64-unknown-linux-gnu", &h));
        assert!(m(&format!("{}  install.sh\n", h.to_uppercase()), "install.sh", &h));
        let other = "b".repeat(64);
        assert!(!m(&format!("{other}  install.sh\n"), "install.sh", &h), "a different hash uploads");
        assert!(!m(&format!("{h}  other-name\n"), "install.sh", &h), "a line for another asset uploads");
        assert!(!m("", "install.sh", &h) && !m("no such asset on this controller", "install.sh", &h));
    }

    /// Every upload in `upload_cli_assets` asks the gateway first.
    #[test]
    fn every_cli_asset_upload_checks_the_gateway_first() {
        let src = include_str!("upgrade.rs");
        let body = &src[src.find("fn upload_cli_assets(").expect("upload_cli_assets")..];
        let body = &body[..body.find("\nfn ").expect("end")];
        assert_eq!(body.matches("put_bytes(").count(), body.matches("gateway_holds_cli_asset(").count());
    }

    #[test]
    fn the_audit_key_stage_mints_only_when_absent() {
        use super::{audit_key_stage, AuditKeyStage};
        // Present: the mint is never called — an existing key is never rotated.
        let out = audit_key_stage(|| Ok(true), || panic!("minted over a present key"));
        assert_eq!(out, Ok(AuditKeyStage::AlreadyPresent));
        // Absent: minted, once.
        let mut calls = 0;
        let out = audit_key_stage(|| Ok(false), || { calls += 1; Ok(()) });
        assert_eq!((out, calls), (Ok(AuditKeyStage::Minted), 1));
        // An unreadable store is an error, never "absent, so mint".
        let out = audit_key_stage(|| Err("decrypt failed".into()), || panic!("minted into an unreadable store"));
        assert!(out.is_err());
        // A failed write is an error the roll stops on.
        assert!(audit_key_stage(|| Ok(false), || Err("EACCES".into())).is_err());
    }

    /// "Always sops, never plaintext": an install with no encrypted store is
    /// refused, and its `.env` is left byte-for-byte as it was — the key is
    /// never minted into plaintext.
    #[test]
    fn without_an_encrypted_store_the_audit_key_stage_refuses_and_writes_nothing() {
        let root = std::env::temp_dir().join(format!("noo-audit-key-nostore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let env_before = "NOO_SECRETS_BACKEND=env\nNOO_JWT_SECRET=plaintext-install\n";
        std::fs::write(root.join(".env"), env_before).unwrap();
        let out = super::reconcile_audit_key(&root);
        let env_after = std::fs::read_to_string(root.join(".env")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(out, Err(super::AuditKeyRefusal::NoStore));
        assert_eq!(env_after, env_before, ".env was written — the key must never go to plaintext");
    }

    /// The launch-time mint never writes plaintext: with no encrypted store it
    /// does nothing and leaves `.env` as it was (the launcher's
    /// `require_audit_key` then refuses with the remedy), and `run_script`
    /// calls it for start, restart and rebuild before the launcher runs.
    #[test]
    fn the_launch_time_mint_never_writes_plaintext_and_runs_before_the_launcher() {
        let root = std::env::temp_dir().join(format!("noo-audit-key-launch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let env_before = "NOO_SECRETS_BACKEND=env\n";
        std::fs::write(root.join(".env"), env_before).unwrap();
        let out = super::ensure_audit_key_for_launch(&root);
        let env_after = std::fs::read_to_string(root.join(".env")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(out, Ok(false));
        assert_eq!(env_after, env_before);
        let mesh = include_str!("mesh.rs");
        let mint = mesh.find("ensure_audit_key_for_launch(&root)").expect("run_script mints");
        let spawn = mesh.find("Command::new(\"bash\")").expect("run_script spawns the launcher");
        assert!(mint < spawn, "the mint must precede the launcher");
    }

    /// The stage runs inside `upgrade_stack` BEFORE anything moves — the
    /// slice refresh, the pin, and the launcher — so a store that cannot be
    /// written stops the roll with nothing changed, and the new gateway never
    /// boots without its key.
    #[test]
    fn the_audit_key_is_minted_before_anything_in_the_roll_moves() {
        let list = super::phase_src::list();
        let at = |needle: &str| list.find(needle).unwrap_or_else(|| panic!("{needle} not in the phase list"));
        let mint = at("mint_audit_key(");
        for later in ["migrate_retired_yaml_gates(", "refresh_deploy_slice(", "move_pin(", "launch_stack("] {
            assert!(mint < at(later), "the audit key must be minted before `{later}`");
        }
        assert!(super::phase_src::body("mint_audit_key").contains("reconcile_audit_key(root)"), "the phase mints the audit key");
    }

    /// The group is in `.env` before the launcher renders the compose config.
    #[test]
    fn the_host_spool_group_is_written_before_the_launch() {
        let list = super::phase_src::list();
        let at = |needle: &str| list.find(needle).unwrap_or_else(|| panic!("{needle} not in the phase list"));
        let settle = at("host_spool::settle_env(&roll.root)");
        assert!(at("move_pin(") < settle && settle < at("launch_stack("));
    }

    /// A `NOO_HOST_GID` that cannot be used stops the roll before its first
    /// write (`fail` ends the process, so the order is read, not run).
    #[test]
    fn an_unusable_host_gid_is_refused_before_anything_in_the_roll_moves() {
        let list = super::phase_src::list();
        let at = |needle: &str| list.find(needle).unwrap_or_else(|| panic!("{needle} not in the phase list"));
        let refusal = at("refuse_unusable_host_gid(g, &root)");
        for later in ["mint_audit_key(", "refresh_deploy_slice(", "move_pin(", "launch_stack("] {
            assert!(refusal < at(later), "the refusal must come before `{later}`");
        }
        let body = super::phase_src::body("refuse_unusable_host_gid");
        assert!(body.contains("host_spool::refused_here(root)") && body.contains("fail(") && body.contains("the stack was not changed"), "{body}");
    }

    #[test]
    fn integration_key_provisioning_precedes_the_new_gateway_and_pin() {
        let list = super::phase_src::list();
        let mint = list.find("mint_integration_key(")
            .expect("an upgrade must provision the new required integration key");
        for later in ["refresh_deploy_slice(", "move_pin(", "launch_stack("] {
            assert!(mint < list.find(later).unwrap(), "key provisioning must precede {later}");
        }
    }

    #[test]
    fn missing_service_certs_names_only_what_isnt_issued_yet() {
        let all = ["redis", "nats", "model-cache"];
        let mut existing = std::collections::HashSet::new();
        existing.insert("redis");
        existing.insert("nats");
        assert_eq!(super::missing_service_certs(&all, &existing), vec!["model-cache"]);
    }

    #[test]
    fn missing_service_certs_is_empty_when_every_service_is_covered() {
        let all = ["redis", "nats"];
        let mut existing = std::collections::HashSet::new();
        existing.insert("redis");
        existing.insert("nats");
        assert!(super::missing_service_certs(&all, &existing).is_empty());
    }

    #[test]
    fn missing_service_certs_names_everything_on_a_fresh_pki_dir() {
        let all = ["redis", "nats", "model-cache"];
        let existing = std::collections::HashSet::new();
        assert_eq!(
            super::missing_service_certs(&all, &existing),
            vec!["redis", "nats", "model-cache"]
        );
    }

    /// The exact event: the pin said v0.2.69, the resolver said v0.2.68, and
    /// the tool rolled backwards and pruned the newer images with a green tick.
    #[test]
    fn a_roll_to_an_older_tag_than_the_pin_is_a_downgrade() {
        assert!(super::is_downgrade("v0.2.69", "v0.2.68"));
        assert!(super::is_downgrade("stack-v0.2.69", "0.2.68"), "any spelling of both");
        assert!(!super::is_downgrade("v0.2.68", "v0.2.69"), "forward is not a downgrade");
        assert!(!super::is_downgrade("v0.2.68", "v0.2.68"), "re-apply is not a downgrade");
    }

    /// An unpinned or malformed pin is not "ahead" of anything — refusing
    /// there would block the very first roll of a fresh install.
    #[test]
    fn an_unpinned_controller_cannot_be_downgraded() {
        assert!(!super::is_downgrade("", "v0.2.68"));
        assert!(!super::is_downgrade("unpinned", "v0.2.68"));
        assert!(!super::is_downgrade("latest", "v0.2.68"));
    }

    /// Published-but-incomplete is the state a controller sees for the
    /// minutes after a stack is cut. It must be NAMED, not silently skipped.
    #[test]
    fn a_published_tag_missing_from_some_image_is_named() {
        let published = vec!["v0.2.68".to_string(), "v0.2.69".to_string()];
        assert_eq!(
            super::newer_published_but_incomplete(&published, Some("v0.2.68")).as_deref(),
            Some("v0.2.69")
        );
        assert_eq!(super::newer_published_but_incomplete(&published, Some("v0.2.69")), None,
            "complete == newest published: nothing to say");
        assert_eq!(super::newer_published_but_incomplete(&[], Some("v0.2.68")), None,
            "no release list: nothing to name");
        assert_eq!(
            super::newer_published_but_incomplete(&published, None).as_deref(),
            Some("v0.2.69"),
            "registry unknown: the newest published tag is the one to mention"
        );
    }
    /// A core-only stack tag (no add-on image carries it) counts as published
    /// once every core image has it; the add-ons are never asked about.
    #[test]
    fn a_core_only_tag_is_complete() {
        let mut asked: Vec<String> = Vec::new();
        let tags = super::complete_stack_tags(|image| {
            asked.push(image.to_string());
            Some(match image {
                // The per-commit gateway push lands ahead of the rest.
                "gateway" => vec!["v0.6.0".into(), "v0.6.1".into()],
                "trellion-intel" | "evolve" => vec!["v0.5.0".into()],
                _ => vec!["v0.5.9".into(), "v0.6.0".into()],
            })
        })
        .expect("every image listed");
        assert_eq!(tags, vec!["v0.6.0".to_string()]);
        for addon in ["trellion-intel", "trellion-evolve", "evolve"] {
            assert!(!asked.iter().any(|a| a == addon), "{addon} is an add-on, not a stack image");
            assert!(!super::STACK_IMAGES.contains(&addon));
        }
        assert!(asked.iter().any(|a| a == "trellion"), "trellion is a core image");
    }

    /// One image the registry cannot list makes the answer unknown, never an
    /// empty "nothing is published".
    #[test]
    fn an_unlistable_image_makes_completeness_unknown() {
        assert_eq!(super::complete_stack_tags(|i| (i != "worker").then(|| vec!["v0.6.0".into()])), None);
    }

    use super::{first_noo_on_path, local_agent_name, target_triple_for, version_less_than, running_gateway_tag, GatewayTag};

    /// One deleter of superseded images: image retention. The roll's own
    /// pruner (finding #93) removed images on every roll, ignoring
    /// `cluster.image_retention: off` and the previous release's images;
    /// it must not come back here.
    #[test]
    fn the_roll_runs_no_image_removal_of_its_own() {
        let src = include_str!("upgrade.rs");
        let body = src;
        for needle in [concat!("\"rm", "i\""), concat!("\"image\", \"r", "m\""), concat!("\"pru", "ne\"")] {
            assert!(!body.contains(needle), "upgrade.rs removes images itself again: {needle}");
        }
        assert!(body.contains("crate::commands::image_retention::post_roll(g, root, tag);"));
    }

    /// The controller is skipped by the enrollment-list filter, so the
    /// self-node step must pick it up (over the rail since i67) — and must
    /// NOT double-handle a node the list already has.
    ///
    /// This is the shape of the 2026-09-05 gap: host8 ran the same
    /// `noo-node-agent` as every worker, on a three-release-old build, and
    /// `noo upgrade --all` never mentioned it, because the stage filtered on
    /// the enrollment record rather than on "is there an agent here".
    #[test]
    fn the_controllers_own_agent_is_picked_up() {
        let rail = vec!["host3".to_string(), "host9".to_string()];
        assert_eq!(
            local_agent_name(true, "host8\n", &rail),
            Some("host8".to_string()),
            "the controller runs an agent and is not on the rail — it must be handled",
        );
    }

    /// A worker upgrading ITSELF is restaged once, from its enrollment, and
    /// not a second time by the controller-only self-node step.
    #[test]
    fn a_rail_node_is_not_also_a_local_one() {
        let rail = vec!["host3".to_string(), "host9".to_string()];
        assert_eq!(local_agent_name(true, "host3", &rail), None);
    }

    /// i11a, the live case: a second Pop!_OS machine enrolled under the
    /// controller's own node name `host8`. On the controller that name is
    /// dropped from the enrollment list, so the controller's node is
    /// restaged by name from this machine's own facts (which re-issues its
    /// cert WITH the controller names) instead of from the other machine's
    /// record.
    #[test]
    fn the_controllers_name_never_rides_the_rail_on_the_controller() {
        let is_self = |n: &str| n.eq_ignore_ascii_case("host8");
        let names = vec!["host3".to_string(), "host8".to_string(), "host8-ma".to_string()];
        let rail = rail_names(names.clone(), is_self, true);
        assert_eq!(rail, vec!["host3".to_string(), "host8-ma".to_string()]);
        assert_eq!(local_agent_name(true, "host8\n", &rail), Some("host8".to_string()));
        // Not a controller (a worker running `noo upgrade` for itself):
        // unchanged, its own name stays on the rail and goes last.
        let rail = rail_names(names, is_self, false);
        assert_eq!(rail, vec!["host3".to_string(), "host8-ma".to_string(), "host8".to_string()]);
        assert_eq!(local_agent_name(true, "host8", &rail), None);
    }

    /// No agent installed → no claim that there is one to upgrade.
    #[test]
    fn no_agent_means_no_local_lane() {
        assert_eq!(local_agent_name(false, "host8", &[]), None);
    }

    /// An unreadable /etc/hostname yields "", which must not become a node
    /// named "" that the child is then asked to provision.
    #[test]
    fn a_blank_hostname_is_not_a_node() {
        assert_eq!(local_agent_name(true, "  \n", &[]), None);
    }

    /// Every platform the release actually publishes must resolve, and the
    /// names must be the ones on the release — a triple that does not match
    /// an asset is a 404 at download time, not a refusal the operator can read.
    #[test]
    fn published_platforms_resolve_to_their_asset_names() {
        assert_eq!(target_triple_for("linux", "x86_64").unwrap(), "x86_64-unknown-linux-musl");
        assert_eq!(target_triple_for("linux", "aarch64").unwrap(), "aarch64-unknown-linux-musl");
        // The regression: a Mac node could be HANDED this asset by the rail
        // but could not fetch it for itself.
        assert_eq!(target_triple_for("macos", "aarch64").unwrap(), "aarch64-apple-darwin");
    }

    /// Absence must stay absence. Intel Macs and everything else publish no
    /// asset, and guessing a triple would turn a clear refusal into a 404.
    #[test]
    fn unpublished_platforms_still_refuse() {
        assert_eq!(target_triple_for("macos", "x86_64"), None);
        assert_eq!(target_triple_for("windows", "x86_64"), None);
        assert_eq!(target_triple_for("linux", "riscv64"), None);
    }

    /// The guard is asymmetric ON PURPOSE and the asymmetry is the whole
    /// point: gateway OLDER than the node bundle is the unsafe ordering;
    /// gateway NEWER is the normal staged rollout and must not be refused.
    /// A symmetric "versions must match" rule would block the very thing
    /// this protects — walking the nodes after rolling the controller.
    #[test]
    fn only_an_older_gateway_is_unsafe() {
        assert!(version_less_than("v0.2.19", "v0.2.21"), "older gateway → refuse");
        assert!(!version_less_than("v0.2.21", "v0.2.19"), "newer gateway → allow (staged rollout)");
        assert!(!version_less_than("v0.2.21", "v0.2.21"), "same → allow");
        assert!(version_less_than("v0.2.9", "v0.2.10"), "components are numeric, not lexical");
    }

    /// Unreadable versions must NOT refuse. This guard exists to stop one
    /// known-bad ordering, not to assert that every other state is good —
    /// refusing on a dev build or a hand-rolled tag would break installs
    /// that were never at risk.
    #[test]
    fn an_unreadable_version_never_refuses() {
        assert!(!version_less_than("dev-local-build", "v0.2.21"));
        assert!(!version_less_than("v0.2.21", "latest"));
        assert!(!version_less_than("", "v0.2.21"));
    }

    /// Absent docker / absent container is None, not a panic and not a
    /// refusal: the CLI runs on machines that are not the controller.
    #[test]
    fn a_missing_gateway_container_is_unknown_not_unsafe() {
        // Whatever this box has, the call must not panic and must return an
        // Option — a tag only when it could actually read one.
        if let GatewayTag::Tag(tag) = running_gateway_tag() {
            assert!(tag.starts_with('v'), "a returned tag is version-shaped: {tag}");
        }
    }

    fn answered(code: i32, so: &str) -> crate::bounded::Bounded {
        use std::os::unix::process::ExitStatusExt;
        crate::bounded::Bounded::Answered(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: so.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    /// i1149: the inspect that did not answer is its own state, and the
    /// answers keep their meaning.
    #[test]
    fn a_gateway_inspect_that_timed_out_is_not_an_unknown_tag() {
        use super::gateway_tag_from;
        assert_eq!(gateway_tag_from(&crate::bounded::Bounded::TimedOut { secs: 30 }), GatewayTag::TimedOut { secs: 30 });
        assert_eq!(gateway_tag_from(&answered(0, "ghcr.io/x/gateway:v0.6.29@sha256:ab\n")), GatewayTag::Tag("v0.6.29".into()));
        assert_eq!(gateway_tag_from(&answered(1, "")), GatewayTag::Unknown);
        assert_eq!(gateway_tag_from(&answered(0, "gateway:latest")), GatewayTag::Unknown);
        assert_eq!(
            gateway_tag_from(&crate::bounded::Bounded::SpawnFailed(std::io::Error::new(std::io::ErrorKind::NotFound, "x"))),
            GatewayTag::Unknown
        );
    }

    /// A gateway that does not answer holds the node phase even under
    /// --force; an older gateway is refused unless forced.
    #[test]
    fn the_node_phase_waits_for_a_gateway_that_does_not_answer() {
        use super::bundle_gate;
        let hung = bundle_gate("v0.6.30", GatewayTag::TimedOut { secs: 30 }, true).expect("refused");
        assert!(hung.contains("did not answer in 30 s") && hung.contains("Do not force-unmount"), "{hung}");
        assert!(bundle_gate("v0.6.30", GatewayTag::Unknown, false).is_none());
        assert!(bundle_gate("v0.6.30", GatewayTag::Tag("v0.6.30".into()), false).is_none());
        assert!(bundle_gate("v0.6.30", GatewayTag::Tag("v0.6.29".into()), false).is_some());
        assert!(bundle_gate("v0.6.30", GatewayTag::Tag("v0.6.29".into()), true).is_none());
    }

    #[test]
    fn the_upgrade_refuses_a_hung_mount_or_a_silent_gateway_before_touching_anything() {
        use super::storage_refusal;
        use crate::bounded::Mount;
        let nfs = Mount { point: "/srv/noo".into(), fstype: "nfs4".into(), source: "filer.example:/export/noo".into() };
        let msg = storage_refusal(&[(nfs.clone(), false)], || panic!("the gateway is not asked after a hung mount")).expect("refused");
        assert!(msg.starts_with("/srv/noo (nfs4 from filer.example:/export/noo) did not answer in 5 s"), "{msg}");
        let msg = storage_refusal(&[(nfs.clone(), true)], || GatewayTag::TimedOut { secs: 30 }).expect("refused");
        assert!(msg.contains("did not answer in 30 s: a mount the gateway uses may be hung"), "{msg}");
        assert_eq!(storage_refusal(&[(nfs, true)], || GatewayTag::Tag("v0.6.29".into())), None);
        assert_eq!(storage_refusal(&[], || GatewayTag::Unknown), None, "a fresh cell with no network mounts proceeds");
        // Where it sits: the top of `upgrade`, before the self-update, the
        // channel step and the stack work.
        let src = crate::test_src::own_code(include_str!("upgrade.rs"));
        let up = crate::test_src::fn_body(&src, "pub fn upgrade(");
        let call = up.find("if (stack || nodes) && !check_only {\n        refuse_when_storage_hangs(g);").expect("the storage check");
        for later in ["if stage2 {", "super::channel::request(&chan)", "resolve_latest(g)", "run_fleet_stages("] {
            assert!(call < up.find(later).expect(later), "the storage check comes before {later}");
        }
    }

    #[test]
    fn an_image_ref_reads_as_its_version_tag_or_nothing() {
        assert_eq!(super::image_tag("ghcr.io/x/gateway:v0.6.29@sha256:abc"), Some("v0.6.29".to_string()));
        assert_eq!(super::image_tag("ghcr.io/x/gateway:v0.6.29"), Some("v0.6.29".to_string()));
        assert_eq!(super::image_tag("ghcr.io/x/gateway:latest"), None);
        assert_eq!(super::image_tag("gateway"), None);
        assert_eq!(super::image_tag(""), None);
    }

    /// i1149: a docker that does not answer is its own state. It never
    /// reads as "not running" (embedder) or as an unknown tag (gateway).
    #[test]
    fn a_docker_that_did_not_answer_is_not_a_clean_false() {
        use super::{embed_state, EmbedState};
        use crate::bounded::Bounded;
        use std::os::unix::process::ExitStatusExt;
        let out = |code: i32, so: &str, se: &str| Bounded::Answered(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: so.as_bytes().to_vec(),
            stderr: se.as_bytes().to_vec(),
        });
        assert_eq!(embed_state(&out(0, "true\n", "")), EmbedState::Running);
        assert_eq!(embed_state(&out(0, "false\n", "")), EmbedState::NotRunning);
        assert_eq!(embed_state(&out(1, "", "Error: No such object: noo-ollama-embed")), EmbedState::NotRunning);
        assert_eq!(
            embed_state(&Bounded::TimedOut { secs: 30 }),
            EmbedState::Unknown("did not answer in 30 s".to_string())
        );
        assert!(matches!(embed_state(&out(1, "", "permission denied")), EmbedState::Unknown(_)));
        assert!(matches!(
            embed_state(&Bounded::SpawnFailed(std::io::Error::new(std::io::ErrorKind::NotFound, "no docker"))),
            EmbedState::Unknown(_)
        ));
    }

    use super::*;

    #[test]
    fn a_release_candidate_is_judged_as_its_release_but_never_discovered() {
        // Explicit `--tag v0.2.89-rc.1` must pass the secrets floor (a
        // rehearsal rolls exactly this), but default discovery must never pick it.
        assert!(tag_meets_floor("v0.2.89-rc.1", "v0.2.80"));
        assert!(tag_meets_floor("stack-v0.2.89-rc.12", "stack-v0.2.89"));
        assert!(!tag_meets_floor("v0.2.79-rc.1", "v0.2.80"));
        assert!(!tag_meets_floor("v0.2.89-beta", "v0.2.80"), "only -rc.N is understood");
        assert!(!is_downgrade("v0.2.88", "v0.2.89-rc.1"));
        assert!(is_downgrade("v0.2.89", "v0.2.88-rc.3"));
        assert!(!is_stack_version("v0.2.89-rc.1"), "discovery stays strict");
        let published = vec!["v0.2.88".to_string(), "v0.2.89-rc.1".to_string()];
        assert_eq!(newer_published_but_incomplete(&published, Some("v0.2.88")), None);
    }

    #[test]
    fn stack_tags_normalize() {
        for (input, want) in [
            ("stack-v0.1.74", "v0.1.74"),
            ("v0.1.74", "v0.1.74"),
            ("0.1.74", "v0.1.74"),
            ("  stack-v0.2.0 ", "v0.2.0"),
        ] {
            assert_eq!(norm_stack_tag(input), want, "input: {input:?}");
        }
    }

    #[test]
    fn upsert_env_replaces_moves_and_appends() {
        let home = std::env::temp_dir().join(format!("noo-upsert-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".env"),
            "NOO_INSTALL_MODE=dist\nNOO_IMAGE_TAG=v0.1.70\nNOO_IMAGE_TAG=v0.1.71\nOTHER=x\n").unwrap();
        crate::onboard::standalone::upsert_env(&home, "NOO_IMAGE_TAG", "v0.1.74").unwrap();
        crate::onboard::standalone::upsert_env(&home, "NEW_KEY", "y").unwrap();
        let got = std::fs::read_to_string(home.join(".env")).unwrap();
        assert_eq!(got.matches("NOO_IMAGE_TAG=").count(), 1, "dupes must collapse: {got}");
        assert!(got.contains("NOO_IMAGE_TAG=v0.1.74"));
        assert!(got.contains("OTHER=x"));
        assert!(got.contains("NEW_KEY=y"));
        let _ = std::fs::remove_dir_all(&home);
    }

    /// PATH ORDER decides which binary runs, so the check must return the
    /// FIRST match, not any match.
    ///
    /// host6, 2026-09-05: `~/.local/bin/noo` (0.3.92) sat ahead of
    /// `/usr/local/bin/noo` (0.3.95, just installed). `noo --version` reported
    /// the old one and the install looked like it had failed. On a Mac node
    /// this is durable — the rail only ever writes /usr/local/bin/noo — so the
    /// fleet reports one version while the operator's shell runs another.
    #[test]
    fn the_first_noo_on_path_is_the_one_that_runs() {
        let present = |p: &std::path::Path| {
            p == std::path::Path::new("/home/u/.local/bin/noo")
                || p == std::path::Path::new("/usr/local/bin/noo")
        };
        assert_eq!(
            first_noo_on_path("/home/u/.local/bin:/usr/bin:/usr/local/bin", &present).unwrap(),
            std::path::Path::new("/home/u/.local/bin/noo"),
        );
        // Reverse the order and the answer must reverse with it.
        assert_eq!(
            first_noo_on_path("/usr/local/bin:/home/u/.local/bin", &present).unwrap(),
            std::path::Path::new("/usr/local/bin/noo"),
        );
    }

    /// An empty PATH entry means cwd to the shell. Reporting `./noo` as the
    /// winner would name a path the operator cannot act on, so it is skipped.
    #[test]
    fn an_empty_path_entry_is_not_the_current_directory() {
        let any = |_: &std::path::Path| true;
        assert_eq!(
            first_noo_on_path(":/usr/local/bin", &any).unwrap(),
            std::path::Path::new("/usr/local/bin/noo"),
        );
    }

    /// No noo anywhere on PATH is not a shadow — the installer reports the
    /// separate "not on PATH" case, and this must not invent a second warning.
    #[test]
    fn no_noo_on_path_is_not_a_shadow() {
        let none = |_: &std::path::Path| false;
        assert_eq!(first_noo_on_path("/usr/bin:/bin", &none), None);
    }

    /// A ZERO-node fleet must still stage the platforms a first node is
    /// likely to be — own platform plus both linux arches — or the first
    /// provision bundle carries no hostd and no harness (newcomer rehearsal,
    /// 2026-09-28: deriving the set from enrolled facts alone left this
    /// empty on a fresh controller).
    #[test]
    fn zero_nodes_still_stages_own_platform_and_both_linux_arches() {
        let got = asset_platforms(&[], "linux", "x86_64");
        assert!(got.contains(&("linux".to_string(), "x86_64".to_string())));
        assert!(got.contains(&("linux".to_string(), "aarch64".to_string())));
        // No duplicate: the controller's own platform IS one of the two.
        assert_eq!(got.len(), 2, "{got:?}");
    }

    /// A darwin controller's own platform is included alongside the two
    /// linux arches, not instead of them — a Mac controller still needs to
    /// stage what a linux first node needs.
    #[test]
    fn own_darwin_platform_is_added_to_the_linux_floor() {
        let got = asset_platforms(&[], "macos", "aarch64");
        assert_eq!(got, vec![
            ("linux".to_string(), "aarch64".to_string()),
            ("linux".to_string(), "x86_64".to_string()),
            ("macos".to_string(), "aarch64".to_string()),
        ]);
    }

    /// Enrolled fleet facts add to the floor rather than replacing it, and
    /// duplicates (an enrolled node on a platform already in the floor)
    /// collapse to one entry.
    #[test]
    fn fleet_facts_extend_the_floor_and_dedup() {
        let toks = serde_json::json!([
            {"facts": {"os": "linux", "arch": "x86_64"}},
            {"facts": {"os": "macos", "arch": "aarch64"}},
        ]);
        let got = asset_platforms(toks.as_array().unwrap(), "linux", "x86_64");
        assert_eq!(got, vec![
            ("linux".to_string(), "aarch64".to_string()),
            ("linux".to_string(), "x86_64".to_string()),
            ("macos".to_string(), "aarch64".to_string()),
        ]);
    }

    /// Missing facts default to linux/x86_64 (same fallback `upload_cli_assets`
    /// used before this change), so a token with no `facts` block still yields
    /// a usable platform rather than being silently dropped.
    #[test]
    fn missing_facts_default_to_linux_x86_64() {
        let toks = serde_json::json!([{"node_name": "no-facts-yet"}]);
        let got = asset_platforms(toks.as_array().unwrap(), "linux", "aarch64");
        assert_eq!(got, vec![
            ("linux".to_string(), "aarch64".to_string()),
            ("linux".to_string(), "x86_64".to_string()),
        ]);
    }
}

#[cfg(test)]
mod retired_gate_tests {
    use super::{retired_gates_present, strip_yaml_gate, RETIRED_YAML_GATES};

    const CFG: &str = "# a comment the operator wrote\nsecurity:\n  exec_approval_mode: auto\n  exec_approval_timeout: 300\nmemory:\n  enabled: true\n";

    #[test]
    fn a_retired_gate_is_found_with_its_value() {
        let doc: serde_yaml::Value = serde_yaml::from_str(CFG).unwrap();
        let found = retired_gates_present(&doc);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].0, found[0].1, found[0].2, found[0].3.as_str()),
                   ("security", "exec_approval_mode", "NOO_EXEC_APPROVAL_MODE", "auto"));
    }

    #[test]
    fn a_clean_config_migrates_nothing() {
        let doc: serde_yaml::Value =
            serde_yaml::from_str("security:\n  exec_approval_timeout: 300\nmemory:\n  enabled: true\n").unwrap();
        assert!(retired_gates_present(&doc).is_empty());
        // An explicit null is not a setting, so there is nothing to carry.
        let doc: serde_yaml::Value = serde_yaml::from_str("security:\n  exec_approval_mode:\n").unwrap();
        assert!(retired_gates_present(&doc).is_empty());
    }

    #[test]
    fn stripping_keeps_comments_and_every_other_key() {
        let out = strip_yaml_gate(CFG, "security", "exec_approval_mode");
        assert!(out.contains("# a comment the operator wrote"), "{out}");
        assert!(out.contains("exec_approval_timeout: 300"), "{out}");
        assert!(out.contains("memory:"), "{out}");
        assert!(!out.contains("exec_approval_mode"), "{out}");
        assert!(out.ends_with('\n'));
        // And the result is what the gateway will accept: nothing left to find.
        let doc: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
        assert!(retired_gates_present(&doc).is_empty());
    }

    #[test]
    fn a_same_named_key_in_another_section_is_left_alone() {
        let cfg = "other:\n  exec_approval_mode: keep-me\nsecurity:\n  exec_approval_mode: auto\n";
        let out = strip_yaml_gate(cfg, "security", "exec_approval_mode");
        assert!(out.contains("keep-me"), "{out}");
        assert_eq!(out.matches("exec_approval_mode").count(), 1, "{out}");
    }

    #[test]
    fn the_list_is_not_empty_while_the_gateway_refuses() {
        // If this ever empties, the migration is dead code and the parity
        // test against posture.rs is what will say so.
        assert!(!RETIRED_YAML_GATES.is_empty());
    }
}

#[cfg(test)]
mod cli_action_tests {
    use super::*;

    #[test]
    fn newer_running_build_is_kept() {
        assert_eq!(decide_cli_action("0.5.68", "0.5.67", false), CliAction::KeepNewer);
        assert_eq!(decide_cli_action("0.6.0", "0.5.99", false), CliAction::KeepNewer);
        assert_eq!(decide_cli_action("0.5.10", "0.5.9", false), CliAction::KeepNewer);
    }

    #[test]
    fn older_running_build_upgrades() {
        assert_eq!(decide_cli_action("0.5.65", "0.5.67", false), CliAction::Upgrade);
        assert_eq!(decide_cli_action("0.5.65", "0.5.67", true), CliAction::Upgrade);
    }

    #[test]
    fn equal_is_noop() {
        assert_eq!(decide_cli_action("0.5.67", "0.5.67", false), CliAction::Noop);
        assert_eq!(decide_cli_action("0.5.67", "0.5.67", true), CliAction::Noop);
    }

    #[test]
    fn pinned_older_installs_as_downgrade() {
        assert_eq!(decide_cli_action("0.5.68", "0.5.60", true), CliAction::DowngradePinned);
    }

    #[test]
    fn unparsable_never_crashes_and_is_treated_as_different() {
        assert_eq!(decide_cli_action("0.5.68", "nightly", false), CliAction::Unparsable);
        assert_eq!(decide_cli_action("weird", "0.5.68", true), CliAction::Unparsable);
        assert_eq!(decide_cli_action("0.5", "0.5.68", false), CliAction::Unparsable);
        assert_eq!(decide_cli_action("0.5.x", "0.5.x", false), CliAction::Noop);
        assert_eq!(CliAction::Unparsable.as_str(), "upgrade");
    }

    #[test]
    fn prerelease_orders_below_its_release() {
        assert_eq!(decide_cli_action("0.5.68-rc.1", "0.5.68", false), CliAction::Upgrade);
        assert_eq!(decide_cli_action("0.5.68", "0.5.68-rc.1", false), CliAction::KeepNewer);
        assert_eq!(decide_cli_action("0.5.68-rc.2", "0.5.68-rc.10", false), CliAction::Upgrade);
        assert_eq!(decide_cli_action("0.5.68-alpha", "0.5.68-1", false), CliAction::KeepNewer);
        assert_eq!(decide_cli_action("0.5.68+abc", "0.5.68", false), CliAction::Noop);
    }

    #[test]
    fn latest_is_the_highest_final_never_a_candidate() {
        let r = |t: &str, p: bool| (t.to_string(), p);
        // List order is creation order: the rc was created after 0.5.75's final.
        let rels = vec![r("noo-cli-v0.5.76-rc.1", true), r("stack-v0.2.89", false),
                        r("noo-cli-v0.5.75", false), r("noo-cli-v0.5.74", false)];
        assert_eq!(pick_latest_cli(&rels).as_deref(), Some("0.5.75"));
        // A candidate GitHub forgot to mark is still skipped by its suffix.
        let rels = vec![r("noo-cli-v0.5.76-rc.1", false), r("noo-cli-v0.5.75", false)];
        assert_eq!(pick_latest_cli(&rels).as_deref(), Some("0.5.75"));
        // Highest wins, not first listed.
        let rels = vec![r("noo-cli-v0.5.9", false), r("noo-cli-v0.5.10", false)];
        assert_eq!(pick_latest_cli(&rels).as_deref(), Some("0.5.10"));
        // Only candidates: nothing to upgrade to.
        assert_eq!(pick_latest_cli(&[r("noo-cli-v0.5.76-rc.1", true)]), None);
    }

    #[test]
    fn a_candidate_build_upgrades_to_its_final() {
        assert_eq!(decide_cli_action("0.5.76-rc.1", "0.5.76", false), CliAction::Upgrade);
        assert_eq!(decide_cli_action("0.5.76-rc.1", "0.5.75", false), CliAction::KeepNewer);
    }

    #[test]
    fn a_candidate_pairing_is_not_replaced_by_the_previous_final() {
        // rc CLI paired with v0.2.89-rc.1; v0.2.88 is the newest final.
        assert!(!newer_than_pairing("v0.2.88", "v0.2.89-rc.1"));
        // A final above the candidate's release still wins.
        assert!(newer_than_pairing("v0.2.90", "v0.2.89-rc.1"));
        // Finals behave as before.
        assert!(newer_than_pairing("v0.2.89", "v0.2.88"));
        assert!(!newer_than_pairing("v0.2.88", "v0.2.88"));
    }

    #[test]
    fn action_strings() {
        assert_eq!(CliAction::KeepNewer.as_str(), "keep_newer");
        assert_eq!(CliAction::DowngradePinned.as_str(), "downgrade_pinned");
        assert_eq!(CliAction::Noop.as_str(), "noop");
        assert_eq!(CliAction::Upgrade.as_str(), "upgrade");
    }
}

/// F17: a mirror download is skipped only on a manifest that verifies
/// against the release key, names the running version, and lists the
/// running binary's digest. Every other outcome downloads.
#[cfg(test)]
mod mirror_verdict_tests {
    use super::{mirror_verdict, MirrorVerdict};
    use crate::release_sig::{pubkey_hex, sign, signing_key_from_seed_hex, verify_with_keys, VERSION_ASSET};
    use sha2::{Digest, Sha256};

    const ASSET: &str = "noo-x86_64-unknown-linux-musl";
    const RUNNING: &[u8] = b"the running noo build";
    const CURRENT: &str = "0.6.30";

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    /// `sha256sums.txt` naming `version` and listing `bin` as this platform's binary.
    fn manifest(version: &str, bin: &[u8]) -> String {
        format!("{}  {ASSET}\n{}  {VERSION_ASSET}\n", sha(bin), sha(format!("{version}\n").as_bytes()))
    }

    fn signed_by(seed: &str, text: &str) -> Result<Option<(String, String)>, String> {
        let key = signing_key_from_seed_hex(seed).unwrap();
        Ok(Some((text.to_string(), sign(&key, text.as_bytes()))))
    }

    /// The test release key stands in for the baked one.
    fn test_seed() -> String {
        "11".repeat(32)
    }

    fn decide(m: Result<Option<(String, String)>, String>, running: Option<&str>) -> MirrorVerdict {
        let pk = pubkey_hex(&signing_key_from_seed_hex(&test_seed()).unwrap());
        let verify = |d: &[u8], s: &str| verify_with_keys(d, s, &[pk.as_str()]);
        mirror_verdict(m, &verify, CURRENT, ASSET, running)
    }

    fn why(v: MirrorVerdict) -> String {
        match v {
            MirrorVerdict::Download(w) => w,
            MirrorVerdict::Current => panic!("skipped the download on a manifest that must not decide it"),
        }
    }

    #[test]
    fn a_verified_manifest_naming_this_binary_skips_the_download() {
        let running = sha(RUNNING);
        let v = decide(signed_by(&test_seed(), &manifest(CURRENT, RUNNING)), Some(&running));
        assert_eq!(v, MirrorVerdict::Current);
    }

    #[test]
    fn a_bad_signature_claiming_this_binary_downloads() {
        let running = sha(RUNNING);
        let claim = manifest(CURRENT, RUNNING);
        // Signed by a key this build does not trust.
        let w = why(decide(signed_by(&"22".repeat(32), &claim), Some(&running)));
        assert!(w.contains("does not verify"), "{w}");
        // A genuine signature over other bytes, served with the claim.
        let (_, sig) = signed_by(&test_seed(), &manifest(CURRENT, b"another build")).unwrap().unwrap();
        let w = why(decide(Ok(Some((claim.clone(), sig))), Some(&running)));
        assert!(w.contains("does not verify"), "{w}");
        // Not a signature at all.
        let w = why(decide(Ok(Some((claim.clone(), "noo-sig1.AAAA".into()))), Some(&running)));
        assert!(w.contains("does not verify"), "{w}");
        // Production wiring: the baked key never trusts the test key.
        let v = mirror_verdict(signed_by(&test_seed(), &claim), &crate::release_sig::verify, CURRENT, ASSET, Some(&running));
        assert!(why(v).contains("does not verify"));
    }

    #[test]
    fn a_verified_manifest_with_a_different_digest_downloads() {
        let running = sha(RUNNING);
        let w = why(decide(signed_by(&test_seed(), &manifest(CURRENT, b"a rebuilt noo")), Some(&running)));
        assert!(w.contains("differs from the running binary"), "{w}");
    }

    #[test]
    fn a_verified_manifest_for_another_version_downloads() {
        let running = sha(RUNNING);
        // Same digest, other release: the signed bytes must name this one.
        let w = why(decide(signed_by(&test_seed(), &manifest("0.6.31", RUNNING)), Some(&running)));
        assert!(w.contains("is not the one for 0.6.30"), "{w}");
        // An older manifest with no version row cannot name any release.
        let unbound = format!("{}  {ASSET}\n", sha(RUNNING));
        let w = why(decide(signed_by(&test_seed(), &unbound), Some(&running)));
        assert!(w.contains("is not the one for 0.6.30"), "{w}");
    }

    #[test]
    fn a_verified_manifest_without_this_platform_downloads() {
        let running = sha(RUNNING);
        let other = manifest(CURRENT, RUNNING).replace(ASSET, "noo-aarch64-unknown-linux-musl");
        assert!(!other.contains(ASSET), "the platform row was renamed");
        let w = why(decide(signed_by(&test_seed(), &other), Some(&running)));
        assert!(w.contains(&format!("lists no {ASSET}")), "{w}");
    }

    #[test]
    fn no_manifest_a_failed_fetch_or_an_unreadable_binary_downloads() {
        let running = sha(RUNNING);
        let w = why(decide(Err("connection refused".into()), Some(&running)));
        assert!(w.contains("could not read the mirror's signed") && w.contains("connection refused"), "{w}");
        let w = why(decide(Ok(None), Some(&running)));
        assert!(w.contains("serves no signed"), "{w}");
        let w = why(decide(signed_by(&test_seed(), &manifest(CURRENT, RUNNING)), None));
        assert!(w.contains("could not read the running binary"), "{w}");
    }

    /// The wiring: only a mirror run consults the manifest, production
    /// passes the baked-key check (never a permissive one), every reason to
    /// doubt falls back to the download, and the signature is checked
    /// before anything the manifest says is read.
    #[test]
    fn the_mirror_skip_trusts_only_the_release_key() {
        let up = super::phase_src::body("upgrade");
        let gate = up.find("if let Some(base) = base_url.as_deref()").expect("the skip runs on a mirror only");
        let call = up.find("mirror_verdict(manifest, &crate::release_sig::verify, &current, &asset, running_exe_sha().as_deref())")
            .expect("production decides with the baked release key and the running binary's digest");
        let arm = up.find("MirrorVerdict::Download(why) =>").expect("the download arm");
        let forced = up[arm..].find("action = CliAction::Upgrade;").map(|i| arm + i).expect("the download arm forces the fetch");
        let check = up.find("if check_only").expect("check_only");
        assert!(gate < call && call < arm && forced < check);
        let v = super::phase_src::body("mirror_verdict");
        let at = |n: &str| v.find(n).unwrap_or_else(|| panic!("{n}"));
        let verified = at("verify(manifest.as_bytes(), &sig)");
        assert!(verified < at("manifest_names_version(&manifest, current)"));
        assert!(verified < at("manifest_sha_for(&manifest, asset)"));
        assert!(verified < at("MirrorVerdict::Current"));
    }
}

#[cfg(test)]
mod short_cert_reconcile_tests {
    /// The short-leaf pass must run BEFORE the early return
    /// for "nothing missing", or an upgrade with every leaf present (the
    /// common case) never reaches it.
    #[test]
    fn the_short_leaf_pass_runs_before_the_nothing_missing_return() {
        let src = include_str!("upgrade.rs");
        let f = src.split("fn reconcile_service_certs(").nth(1).expect("reconcile_service_certs exists");
        let f = f.split("\nfn ").next().unwrap();
        let short = f.find("reconcile_short_service_certs(").expect("calls the short-leaf pass");
        let early = f.find("if missing.is_empty()").expect("keeps the early return");
        assert!(short < early, "the short-leaf pass must precede `if missing.is_empty()`");
    }
}

#[cfg(test)]
mod offline_roll_tests {
    use super::{judge_offline_after_grace, nodes_outcome, offline_nodes};
    use crate::commands::cluster_verify::parse_rfc3339_unix;
    use serde_json::json;

    fn now() -> i64 { parse_rfc3339_unix("2026-10-06T12:00:00Z").unwrap() }

    #[test]
    fn a_node_offline_before_the_roll_is_skipped_with_its_age_and_online_ones_are_not() {
        let recs = vec![
            ("host3".to_string(), Some(json!({"status": "online", "last_heartbeat": "2026-10-06T11:59:30Z"}))),
            ("host8-ma".to_string(), Some(json!({"status": "offline", "last_heartbeat": "2026-10-06T08:00:00Z"}))),
            // Stamped online but silent for hours: the heartbeat is the evidence.
            ("stale".to_string(), Some(json!({"status": "online", "last_heartbeat": "2026-10-06T09:00:00Z"}))),
            // No record / no stamp yet: not evidence of absence — staged as before.
            ("ghost".to_string(), None),
            ("fresh".to_string(), Some(json!({"status": "online"}))),
        ];
        let skipped = offline_nodes(&recs, now());
        let names: Vec<&str> = skipped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["host8-ma", "stale"]);
        assert!(skipped[0].1.contains("4 h"), "{}", skipped[0].1);
    }

    fn rec(stamp: &str) -> Vec<(String, Option<serde_json::Value>)> {
        vec![("host6".to_string(), Some(json!({"status": "online", "last_heartbeat": stamp})))]
    }

    /// v0.2.95 roll: gateway just restarted, record 28 min stale, then the
    /// node's heartbeat lands during the grace: staged, not skipped.
    #[test]
    fn a_stale_node_that_heartbeats_during_the_grace_is_not_skipped() {
        let t = std::cell::Cell::new(now());
        let mut reads = 0;
        let mut said = Vec::new();
        let skipped = judge_offline_after_grace(
            rec("2026-10-06T11:32:00Z"), Some(20), t.get(),
            &mut |_| { reads += 1; rec(if reads >= 2 { "2026-10-06T12:00:09Z" } else { "2026-10-06T11:32:00Z" }) },
            &mut |s| t.set(t.get() + s as i64),
            &mut || t.get(),
            &mut |l| said.push(l.to_string()),
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(reads >= 2 && said[0].contains("waiting for heartbeats from host6"), "{said:?}");
    }

    #[test]
    fn a_node_still_stale_after_the_grace_is_skipped_and_the_wait_is_bounded() {
        let t = std::cell::Cell::new(now());
        let mut slept = 0u64;
        let skipped = judge_offline_after_grace(
            rec("2026-10-06T11:32:00Z"), Some(20), t.get(),
            &mut |_| rec("2026-10-06T11:32:00Z"),
            &mut |s| { slept += s; t.set(t.get() + s as i64) },
            &mut || t.get(),
            &mut |_| {},
        );
        assert_eq!(skipped.len(), 1);
        assert!(slept <= 90, "{slept}");
    }

    #[test]
    fn an_old_gateway_is_trusted_at_once_with_no_wait() {
        let mut slept = 0u64;
        let skipped = judge_offline_after_grace(
            rec("2026-10-06T11:32:00Z"), Some(3600), now(),
            &mut |_| panic!("no re-read"), &mut |s| slept += s, &mut || now(), &mut |_| {},
        );
        assert_eq!((skipped.len(), slept), (1, 0));
    }

    /// v0.2.97 roll: the gateway had just restarted, and host2 (silent
    /// 21 h) and host8-ma (2 d) cost 90 s of "waiting for heartbeats".
    #[test]
    fn a_node_long_gone_before_the_restart_is_skipped_at_once() {
        let mut slept = 0u64;
        let mut said = Vec::new();
        let recs = vec![
            ("host2".to_string(), Some(json!({"status": "offline", "last_heartbeat": "2026-10-05T15:00:00Z"}))),
            ("host8-ma".to_string(), Some(json!({"status": "offline"}))),
        ];
        let skipped = judge_offline_after_grace(
            recs, Some(20), now(),
            &mut |_| panic!("no re-read for nodes no restart explains"),
            &mut |s| slept += s, &mut || now(), &mut |l| said.push(l.to_string()),
        );
        let names: Vec<&str> = skipped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["host2", "host8-ma"]);
        assert_eq!(slept, 0, "{said:?}");
        assert!(said.is_empty(), "{said:?}");
    }

    /// The wait still covers the node the restart can explain, and only it.
    #[test]
    fn only_a_recently_seen_node_is_waited_for() {
        let t = std::cell::Cell::new(now());
        let mut said = Vec::new();
        let recs = |fresh: bool| vec![
            ("host2".to_string(), Some(json!({"status": "offline", "last_heartbeat": "2026-10-05T15:00:00Z"}))),
            ("host6".to_string(), Some(json!({"status": "online",
                "last_heartbeat": if fresh { "2026-10-06T12:00:09Z" } else { "2026-10-06T11:32:00Z" }}))),
        ];
        let mut reads = 0;
        let skipped = judge_offline_after_grace(
            recs(false), Some(20), t.get(),
            &mut |_| { reads += 1; recs(reads >= 2) },
            &mut |s| t.set(t.get() + s as i64), &mut || t.get(),
            &mut |l| said.push(l.to_string()),
        );
        let names: Vec<&str> = skipped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["host2"]);
        assert!(said.iter().all(|l| l.contains("host6") && !l.contains("host2")), "{said:?}");
    }

    #[test]
    fn skipping_an_offline_node_warns_and_exits_zero() {
        let (rc, msg) = nodes_outcome(3, &["host8-ma".into()], &[], &[]);
        assert_eq!(rc, 0);
        assert!(msg.contains("2 of 3") && msg.contains("skipped offline: host8-ma"), "{msg}");
        let (rc, msg) = nodes_outcome(2, &[], &[], &[]);
        assert_eq!((rc, msg.contains("all 2 node(s)")), (0, true));
    }

    #[test]
    fn an_online_node_that_fails_still_fails_the_stage_even_beside_a_skipped_one() {
        let (rc, msg) = nodes_outcome(3, &["host8-ma".into()], &["host3".into()], &[]);
        assert_eq!(rc, 1);
        assert!(msg.contains("staging failed for: host3") && msg.contains("skipped offline: host8-ma"), "{msg}");
        let (rc, _) = nodes_outcome(2, &[], &[], &["host6".into()]);
        assert_eq!(rc, 1, "an unstaged Mac leaf pass still fails");
    }
}

#[cfg(test)]
mod keyless_tests {
    use super::keyless_of;
    use serde_json::json;

    fn req() -> Vec<(String, String)> {
        vec![("worker".into(), "svc:worker".into()), ("trellion".into(), "svc:trellion".into())]
    }

    /// The roll refuses while a consumer would be left with
    /// no credential the new gateway accepts.
    #[test]
    fn a_consumer_without_an_active_key_stops_the_roll() {
        let listing = json!({"keys": [{"consumer": "svc:trellion", "active": true}, {"consumer": "svc:worker", "active": false}]});
        assert_eq!(keyless_of(&req(), &listing), ["worker"]);
        let none = json!({"keys": []});
        assert_eq!(keyless_of(&req(), &none), ["worker", "trellion"]);
    }

    #[test]
    fn every_consumer_on_its_own_key_rolls() {
        let listing = json!({"keys": [{"consumer": "svc:worker", "active": true}, {"consumer": "svc:trellion", "active": true}]});
        assert!(keyless_of(&req(), &listing).is_empty());
    }

    #[test]
    fn the_check_runs_before_anything_moves() {
        let list = super::phase_src::list();
        assert!(super::phase_src::body("preflight_service_keys").contains("match pre_roll_key_verdict("), "the pre-roll key check");
        let check = list.find("preflight_service_keys(").expect("the pre-roll key check is in the phase list");
        for later in ["mint_audit_key(", "mint_system_credentials(", "refresh_deploy_slice("] {
            let at = list.find(later).unwrap_or_else(|| panic!("{later} missing"));
            assert!(check < at, "the key check must run before `{later}` — its refusal says nothing was changed");
        }
    }

    /// Review M2: the check fails CLOSED. An unreadable gateway refuses the
    /// roll unless --skip-gateway-key-check, which never skips the store
    /// check — and plain --force does not reach this check at all.
    #[test]
    fn an_unverifiable_gateway_refuses_unless_forced_and_the_store_always_counts() {
        use super::{pre_roll_key_verdict, PreRollKeys};
        let none: Vec<String> = vec![];
        assert_eq!(pre_roll_key_verdict(&none, Some(&none), false, false), PreRollKeys::Go);
        assert_eq!(pre_roll_key_verdict(&none, None, false, false), PreRollKeys::Unverifiable);
        assert_eq!(pre_roll_key_verdict(&none, None, true, false), PreRollKeys::GoUnverified);
        let worker = vec!["worker".to_string()];
        assert_eq!(pre_roll_key_verdict(&worker, None, true, false), PreRollKeys::Missing(worker.clone()), "the skip keeps the store check");
        let body = super::phase_src::body("preflight_service_keys");
        assert!(body.contains("pre_roll_key_verdict(&store_short, db_short.as_deref(), skip_gw_key_check, gw_down)"),
            "the pre-roll check must be steered by its own flag, not --force");
        assert!(super::phase_src::list().contains("preflight_service_keys(g, &roll, skip_gw_key_check)"),
            "and the list hands it that flag, not --force");
        assert_eq!(pre_roll_key_verdict(&worker, Some(&none), false, false), PreRollKeys::Missing(worker.clone()),
            "an active DB row is not enough: compose delivers from the store");
        let both = pre_roll_key_verdict(&worker, Some(&["trellion".to_string(), "worker".to_string()]), false, false);
        assert_eq!(both, PreRollKeys::Missing(vec!["worker".into(), "trellion".into()]));
    }

    /// A gateway that answers on `addr` once with `status` and `body`.
    fn one_shot_gateway(status: u16, body: &'static str) -> String {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            // The probe may retry after a 401 refresh attempt: serve a few.
            for _ in 0..3 {
                let Ok((tcp, _)) = l.accept() else { return };
                let Some(mut c) = crate::test_tls::accept(tcp) else { continue };
                let mut buf = [0u8; 2048];
                let _ = c.read(&mut buf);
                let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                crate::test_tls::close(&mut c);
            }
        });
        url
    }

    fn probe_globals(url: String) -> crate::Globals {
        crate::Globals { json: false, verbose: false, gateway_override: Some(url), timeout_secs: Some(5), token: Some("t".into()), quiet: false }
    }

    /// Down is not unreadable: a closed port falls back to the store check
    /// (with the warning that names the post-roll row), the store check
    /// still counts, and an answering gateway that cannot be read refuses.
    #[test]
    fn a_down_gateway_falls_back_to_the_store_check_but_an_unreadable_one_refuses() {
        let _ca = crate::test_tls::trust();
        use super::{pre_roll_key_verdict, read_gateway_key_shortfall, unverified_keys_warning, PreRollKeys};
        let req = vec![("worker".to_string(), "svc:worker".to_string())];
        let none: Vec<String> = vec![];
        let worker = vec!["worker".to_string()];

        // Closed port: bind, learn the port, drop the listener.
        let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
        let (db, down) = read_gateway_key_shortfall(&probe_globals(format!("https://127.0.0.1:{port}")), &req);
        assert_eq!((db.as_ref(), down), (None, true), "connection refused means nothing answered");
        assert_eq!(pre_roll_key_verdict(&none, db.as_deref(), false, down), PreRollKeys::GoUnverified, "store check passed: go, with the warning");
        assert_eq!(pre_roll_key_verdict(&worker, db.as_deref(), false, down), PreRollKeys::Missing(worker.clone()),
            "the store check RAN: a keyless store still refuses with the gateway down");
        let w = unverified_keys_warning(false);
        assert!(w.contains("the gateway is down") && w.contains("noo cluster verify --controller") && w.contains("`service keys`"), "{w}");
        assert!(unverified_keys_warning(true).starts_with("--skip-gateway-key-check"));

        // Crash-looping gateway (0.6.9 rehearsal B5.keycheck): it accepts and
        // resets before any status line. Nothing answered, so the upgrade
        // that would fix it goes ahead on the store check.
        let crashing = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("https://{}", l.local_addr().unwrap());
            std::thread::spawn(move || {
                if let Ok((c, _)) = l.accept() {
                    // Leave the request unread: the close goes out as RST.
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    drop(c);
                }
            });
            url
        };
        let (db, down) = read_gateway_key_shortfall(&probe_globals(crashing), &req);
        assert_eq!((db.as_ref(), down), (None, true), "a reset before any response means nothing answered");
        assert_eq!(pre_roll_key_verdict(&none, db.as_deref(), false, down), PreRollKeys::GoUnverified);

        // Answers 401 / 500 / garbage: unreadable, refuses.
        for (st, body) in [(401u16, "{}"), (403, "{}"), (500, "{}"), (200, "not json")] {
            let (db, down) = read_gateway_key_shortfall(&probe_globals(one_shot_gateway(st, body)), &req);
            assert_eq!((db.as_ref(), down), (None, false), "{st} {body}");
            assert_eq!(pre_roll_key_verdict(&none, db.as_deref(), false, down), PreRollKeys::Unverifiable, "{st}");
        }

        // Answers 200 with the list: today's full check.
        let (db, down) = read_gateway_key_shortfall(&probe_globals(one_shot_gateway(200, r#"{"keys":[]}"#)), &req);
        assert!(!down);
        assert_eq!(db.as_deref(), Some(&worker[..]), "no active key for worker in the listing");
        assert_eq!(pre_roll_key_verdict(&none, db.as_deref(), false, down), PreRollKeys::Missing(worker.clone()));
    }

    /// The controller's own node, with the live read: a gateway that does not
    /// answer, or refuses the sign-in, comes back as a failed node (the read
    /// never ends the process), and two refusals in a row are a stop.
    #[test]
    fn the_own_nodes_failed_enrollment_read_is_a_failed_staging() {
        let _ca = crate::test_tls::trust();
        use super::{upgrade_self_node, EnrollmentReads};
        let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
        let (mut failed, mut pending) = (Vec::new(), Vec::new());
        let mut reads = EnrollmentReads::new(false);
        upgrade_self_node(&probe_globals(format!("https://127.0.0.1:{port}")), "ctrl", &mut failed, &mut pending, &mut reads);
        assert_eq!(failed, ["ctrl (self node)"]);
        assert!(pending.is_empty() && reads.stop_line().is_none());
        for stops in [false, true] {
            upgrade_self_node(&probe_globals(one_shot_gateway(401, "{}")), "ctrl", &mut failed, &mut pending, &mut reads);
            assert_eq!(reads.stop_line().is_some(), stops);
        }
        assert_eq!((failed.len(), pending.len()), (3, 0));
    }

    #[test]
    fn the_partial_stack_exit_is_named_and_not_retried() {
        use super::{stuck_stack_message, LAUNCHER_EXIT_STACK_PARTIAL};
        assert_eq!(LAUNCHER_EXIT_STACK_PARTIAL, 75);
        let sh = include_str!("../../../scripts/lib-stuck-container.sh");
        assert!(sh.contains("NOO_EXIT_STACK_PARTIAL=75"), "the Rust and shell codes must agree");
        let m = stuck_stack_message("ollama-embed\nc5bba1c9\n", "v0.6.7");
        assert!(m.starts_with("stack up except ollama-embed;") && m.contains("reboot") && m.contains("`noo upgrade --stack`"), "{m}");
        assert!(stuck_stack_message("", "v0.6.7").starts_with("stack up except one service;"));
        // i277e: a service held because the GPU did not answer says so.
        let g = stuck_stack_message("ollama-embed\nc5bba1c9 gpu\n", "v0.6.14");
        assert!(g.starts_with("stack up except ollama-embed; the GPU did not answer") && g.contains("reboot"), "{g}");
        assert!(!m.contains("GPU"), "{m}");
        let body = super::phase_src::body("launch_stack");
        let retry = body.find("launcher failed").unwrap();
        assert!(body[..retry].rfind("LAUNCHER_EXIT_STACK_PARTIAL").is_some_and(|i| retry - i < 300), "no retry for 75");
    }

    /// The two reasons are of two services: each gets its own.
    #[test]
    fn a_mixed_report_gives_each_service_its_own_reason() {
        let m = super::stuck_stack_message("redis\naaa\nollama-embed\nbbb gpu\n", "v0.6.7");
        assert!(m.starts_with("stack up except redis; its container will not exit; and ollama-embed; the GPU did not answer"), "{m}");
    }

    use super::{closing, roll_verdict, Closing, RollVerdict};
    use crate::commands::gpu_recover::{Cause, NoGpu};

    fn lost_embedder() -> Result<Vec<NoGpu>, String> {
        Ok(vec![NoGpu { service: "ollama-embed".into(), cause: Cause::Lost }])
    }

    #[test]
    fn a_clean_exit_with_an_empty_record_is_clean() {
        assert_eq!(roll_verdict(Some(0), "", Ok(Vec::new()), "v1"), RollVerdict::Clean);
    }

    #[test]
    fn a_lost_card_goes_on_and_is_not_clean() {
        let v = roll_verdict(Some(0), "", lost_embedder(), "v1");
        assert!(matches!(&v, RollVerdict::Degraded { held, .. } if held.is_empty()), "{v:?}");
        assert!(v.lacks().is_some_and(|l| l.starts_with("without the GPU: ollama-embed runs on CPU")));
    }

    #[test]
    fn a_start_only_the_gpu_held_goes_on_and_names_the_container() {
        let v = roll_verdict(Some(75), "ollama-embed\nbbb gpu\n", Ok(Vec::new()), "v1");
        assert_eq!(v.held().iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["bbb"]);
        assert!(v.lacks().is_some_and(|l| l.contains("ollama-embed is not running")));
    }

    #[test]
    fn a_record_that_cannot_be_read_is_unknown_never_clean() {
        let v = roll_verdict(Some(0), "", Err("permission denied".into()), "v1");
        assert!(matches!(v, RollVerdict::Unknown { .. }), "{v:?}");
        assert!(v.lacks().is_some_and(|l| l.contains("cannot be told") && l.contains("permission denied")));
        let held = roll_verdict(Some(75), "ollama-embed\nbbb gpu\n", Err("permission denied".into()), "v1");
        assert!(held.lacks().is_some_and(|l| l.contains("ollama-embed is not running")), "what this start held is still known");
    }

    #[test]
    fn a_stack_that_is_not_up_stops_whatever_the_record_says() {
        let stop = |code, report: &str| match roll_verdict(code, report, lost_embedder(), "v1") {
            RollVerdict::Stop { message, .. } => message,
            other => panic!("{other:?}"),
        };
        assert!(stop(Some(75), "redis\naaa\n").starts_with("stack up except redis;"));
        assert!(stop(Some(75), "redis\naaa\nollama-embed\nbbb gpu\n").contains("redis"));
        assert!(stop(Some(1), "").contains("launcher exited with 1"));
        assert!(stop(None, "").contains("the pin IS moved to v1"));
    }

    #[test]
    fn a_clean_run_has_no_last_word_on_the_gpu() {
        for (json, again) in [(true, true), (false, true), (false, false)] {
            assert_eq!(closing(0, &RollVerdict::Clean, json, again), Closing::Nothing);
        }
    }

    #[test]
    fn a_run_without_the_gpu_ends_with_it_and_a_stopped_one_keeps_its_own_next_step() {
        let v = roll_verdict(Some(0), "", lost_embedder(), "v1");
        assert!(matches!(closing(0, &v, false, true), Closing::Warn { next: true, .. }));
        assert!(matches!(closing(1, &v, false, true), Closing::Warn { next: false, .. }));
        assert_eq!(closing(0, &v, false, false), Closing::Nothing, "said a moment ago");
    }

    #[test]
    fn the_json_line_names_each_service_its_reason_and_what_to_run() {
        let Closing::Json(v) = closing(0, &roll_verdict(Some(0), "", lost_embedder(), "v1"), true, true) else { panic!("json") };
        let d = &v["gpu_degraded"];
        assert_eq!(d["services"], serde_json::json!([{"service": "ollama-embed", "reason": "lost"}]));
        assert!(d["unknown"].is_null(), "{v}");
        assert!(d["warnings"][0].as_str().is_some_and(|w| w.contains("ollama-embed runs on CPU")), "{v}");
        assert_eq!(d["next"][0]["command"], "noo stack gpu-recover");
    }

    #[test]
    fn gpu_recover_is_offered_only_for_a_service_it_moves() {
        let next = |report: &str| {
            let v = roll_verdict(Some(75), report, Ok(Vec::new()), "v1");
            v.next_steps().iter().map(|(cmd, _)| *cmd).collect::<Vec<_>>()
        };
        assert_eq!(next("vllm\nccc gpu\n"), ["noo stack start"]);
        for moved in ["ollama-embed", "nvidia-exporter"] {
            assert_eq!(next(&format!("vllm\nccc gpu\n{moved}\nbbb gpu\n")), ["noo stack gpu-recover", "noo stack start"], "{moved}");
        }
    }

    #[test]
    fn the_json_line_says_when_the_services_are_not_known() {
        let v = roll_verdict(Some(0), "", Err("permission denied".into()), "v1");
        let Closing::Json(v) = closing(0, &v, true, false) else { panic!("json") };
        assert_eq!(v["gpu_degraded"]["unknown"], "permission denied");
    }

    /// The process moves to the new tag before it says how the stack is, in
    /// the one arm every stack that is up takes.
    #[test]
    fn every_stack_that_is_up_takes_the_arm_that_sets_the_tag() {
        let body = super::phase_src::body("launch_stack");
        let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("{s} not in launch_stack"));
        let stop = at("Ok(RollVerdict::Stop { message, hint }) => {");
        let up = at("Ok(rolled) => {");
        let pin = at("std::env::set_var(\"NOO_IMAGE_TAG\", tag)");
        assert!(stop < up && up < pin && pin < at("if let Some(lacks) = rolled.lacks() {"));
        assert!(body.contains("roll_verdict(s.code(), &report, gpu_recover::read_record(root), tag)"));
    }

    /// --quiet: the shared close is silent, so the caller prints the line on
    /// stderr itself.
    #[test]
    fn a_quiet_run_still_says_that_its_stack_lacks_the_gpu() {
        let run = super::phase_src::body("run_fleet_stages");
        assert!(run.contains("closing(rc, &rolled, g.json, phased || ui::quiet())"));
        assert!(run.contains("if ui::quiet() => ui::say_err("));
    }

    /// The launcher appends to its report, so a retry must not be judged by
    /// what the first launch wrote.
    #[test]
    fn each_launch_starts_with_an_empty_report() {
        let body = super::phase_src::body("launch_stack");
        let launch = body.find("let launch = ||").expect("the launch");
        let cleared = body.find("std::fs::remove_file(&stuck_report)").expect("the report is cleared");
        let built = body.find("let mut c = build_launch();").expect("the command");
        assert!(launch < cleared && cleared < built, "inside the launch, so the retry clears it too");
    }

    #[test]
    fn a_blank_store_key_is_a_missing_one() {
        let req = vec![("worker".to_string(), "svc:worker".to_string())];
        assert_eq!(super::keyless_in_store_of(&req, &|_| false), ["worker"]);
        assert!(super::keyless_in_store_of(&req, &|k| k == "NOO_SVC_KEY_WORKER").is_empty());
    }

    /// i33: the add-on preflight runs before anything in the roll mints or
    /// moves, and the add-on pins are written in the same step as stack.lock.
    #[test]
    fn the_addon_preflight_runs_before_anything_moves_and_pins_land_with_stack_lock() {
        let list = super::phase_src::list();
        let at = |needle: &str| list.find(needle).unwrap_or_else(|| panic!("{needle} not in the phase list"));
        let pre = at("addon_preflight(g, &roll.root, &roll.tag");
        assert!(list.contains("addon_preflight(g, &roll.root, &roll.tag, target_stack_lock.as_deref(), allow_downgrade)"),
            "--allow-downgrade is the only way past the add-on downgrade rule on a roll");
        for later in ["mint_audit_key(", "mint_system_credentials(", "refresh_deploy_slice(", "move_pin(", "launch_stack("] {
            assert!(pre < at(later), "the add-on preflight must run before `{later}`");
        }
        // The pins land in the same phase as stack.lock, before the tag moves.
        let pin = super::phase_src::body("move_pin");
        let lock = pin.find("write_stack_lock(g, tag, root").expect("stack.lock is written by the pin phase");
        let pins = pin.find("commit_addon_pins(g, root, tag").expect("the add-on pins are written by the pin phase");
        assert!(lock < pins && pins < pin.find("upsert_env(root, \"NOO_IMAGE_TAG\", tag)").expect("the tag moves"), "add-on pins are written with stack.lock, before the tag moves");
        assert!(list.contains("move_pin(g, &roll, target_stack_lock.as_deref(), &addon_prep)"), "the pin phase gets the prepared add-on pins");
    }

    /// i57c: a release with no lock refuses on a dist install (before anything
    /// is written), proceeds on a dev one; a release with a lock is not refused.
    #[test]
    fn a_dist_roll_to_a_tag_with_no_lock_is_refused() {
        let mut missing = |_: &str, _: &str| Err(crate::release_fetch::FetchError::new(crate::release_fetch::FetchClass::NotFound, "404"));
        let none = super::stack_lock_with("v9.9.9", &mut missing, &|_, _| Ok(0)).unwrap();
        assert!(none.is_none());
        let why = super::no_lock_refusal("dist", "v9.9.9").expect("dist refuses");
        assert!(why.contains("Nothing was changed") && why.contains("stack-v9.9.9"));
        assert!(super::no_lock_refusal("", "v9.9.9").is_none(), "dev keeps the warning-only path");
        let mut has = |_: &str, name: &str| Ok(if name.ends_with(".sig") { b"sig".to_vec() } else { b"# stack v9.9.9\ngateway@sha256:aa\n".to_vec() });
        assert!(super::stack_lock_with("v9.9.9", &mut has, &|_, _| Ok(0)).unwrap().is_some());
    }

    #[test]
    fn a_lock_signed_for_another_tag_is_refused_and_a_legacy_one_warned() {
        use super::{lock_tag_binding as b, LockBinding};
        let row = "gateway@sha256:aa\n";
        // bound: exact tag, with or without the stack- prefix
        assert_eq!(b("v0.6.6", &format!("# stack v0.6.6\n{row}")).unwrap(), LockBinding::Bound);
        assert_eq!(b("stack-v0.6.6-rc.1", &format!("# stack v0.6.6-rc.1\n{row}")).unwrap(), LockBinding::Bound);
        // an older release's validly signed lock replayed under a newer tag
        let e = b("v0.6.7", &format!("# stack v0.6.5\n{row}")).unwrap_err();
        assert_eq!(e.0, "stack_lock_tag_mismatch");
        assert!(e.1.contains("v0.6.5"), "{}", e.1);
        // an rc's lock is not the final's
        assert_eq!(b("v0.6.6", &format!("# stack v0.6.6-rc.1\n{row}")).unwrap_err().0, "stack_lock_tag_mismatch");
        // no line: legacy for releases before the binding, refused from it on
        assert_eq!(b("v0.6.5", row).unwrap(), LockBinding::Legacy);
        assert_eq!(b("v0.6.5-rc.2", row).unwrap(), LockBinding::Legacy);
        // 0.6.6 (and its rcs) shipped before the lock job signed the line
        assert_eq!(b("v0.6.6", row).unwrap(), LockBinding::Legacy);
        assert_eq!(b("stack-v0.6.6-rc.1", row).unwrap(), LockBinding::Legacy);
        assert_eq!(b("v0.6.7", row).unwrap_err().0, "stack_lock_tag_unbound");
        assert_eq!(b("v0.6.7-rc.1", row).unwrap_err().0, "stack_lock_tag_unbound");
        assert_eq!(b("custom-build", row).unwrap_err().0, "stack_lock_tag_unbound");
    }

    #[test]
    fn stack_lock_with_applies_the_tag_binding() {
        fn serve(text: &'static str) -> Box<super::ReleaseFileFetch<'static>> {
            Box::new(move |_: &str, name: &str| Ok(if name.ends_with(".sig") { b"sig".to_vec() } else { text.as_bytes().to_vec() }))
        }
        let mut replay = serve("# stack v0.6.5\ngateway@sha256:aa\n");
        let e = super::stack_lock_with("v0.6.7", &mut *replay, &|_, _| Ok(0)).unwrap_err();
        assert_eq!(e.0, "stack_lock_tag_mismatch");
        let mut good = serve("# stack v0.6.7\ngateway@sha256:aa\n");
        assert!(super::stack_lock_with("v0.6.7", &mut *good, &|_, _| Ok(0)).unwrap().is_some());
    }

    #[test]
    fn the_missing_lock_refusal_precedes_the_addon_preflight() {
        let list = super::phase_src::list();
        let at = |n: &str| list.find(n).unwrap_or_else(|| panic!("{n}"));
        assert!(at("refuse_unlocked_dist_roll(") < at("addon_preflight("));
        let refusal = super::phase_src::body("refuse_unlocked_dist_roll");
        assert!(refusal.contains("no_lock_refusal(&mode, tag)"), "the refusal phase owns the missing-lock refusal");
        assert!(refusal.contains("noo upgrade --check --stack"));
    }

    #[test]
    fn noop_message_does_not_suggest_the_flag_already_passed() {
        let unpinned = super::noop_message("0.6.4", false);
        assert!(unpinned.contains("use --version"), "{unpinned}");
        let pinned = super::noop_message("0.6.4", true);
        assert!(!pinned.contains("--version") && pinned.contains("0.6.4"), "{pinned}");
    }

    #[test]
    fn the_by_tag_advisory_is_printed_only_after_the_refusal_check() {
        let src = include_str!("upgrade.rs");
        let body = super::phase_src::body("refuse_unlocked_dist_roll");
        let refusal = body.find("no_lock_refusal(&mode").unwrap();
        let advisory = body.find("warn_pulled_by_tag(g, tag)").unwrap();
        assert!(refusal < advisory);
        let fetch = &src[src.find("fn fetch_stack_lock(").unwrap()..src.find("pub(crate) fn noop_message").unwrap()];
        assert!(!fetch.contains("images pulled by tag"), "fetch_stack_lock must stay silent");
    }

    #[test]
    fn hold_lines() {
        assert_eq!(super::hold_line("v0.6.0", "v0.6.1", &[("trellion_intel".into(), "x".into())]),
            "v0.6.1 published; held at v0.6.0 by trellion_intel");
        assert!(super::hold_line("v0.6.0", "v0.6.1", &[]).contains("every add-on that is on has a lock for it"));
        let r = crate::addons::resolve::Refusal::NoAnchor;
        let fix = super::addon_hold_fix("evolve", &r, "v0.6.25");
        assert!(fix.starts_with("noo addons disable evolve"), "{fix}");
        // Path (b): how to turn it back on after the roll, for that tag.
        assert!(fix.contains("noo addons enable evolve --lock <bundle.json>") && fix.contains("signed for v0.6.25"), "{fix}");
        let d = crate::addons::resolve::Refusal::Downgrade { pinned: "2.0.0".into(), offered: "1.0.0".into() };
        assert!(super::addon_hold_fix("evolve", &d, "v0.6.25").starts_with("noo upgrade --stack --allow-downgrade"));
    }

    #[test]
    fn pick_latest_stack_takes_the_highest_final() {
        let rels = vec![
            ("stack-v0.2.9".to_string(), false),
            ("stack-v0.2.104".to_string(), false),
            ("stack-v0.2.105-rc.1".to_string(), true),
            ("stack-v0.2.106".to_string(), true), // marked prerelease: never latest
            ("stack-v0.2.103".to_string(), false),
            ("noo-cli-v0.9.0".to_string(), false), // other line
        ];
        assert_eq!(super::pick_latest_stack(&rels).as_deref(), Some("0.2.104"));
        assert_eq!(super::pick_latest_stack(&[]), None);
    }
}

#[cfg(test)]
mod pg_leaf_tests {
    use crate::pki::{ClusterCa, PG_LEAVES};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("noo-pg-leaves-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// An install upgraded from before role leaves has only the shared
    /// service leaves: the reconcile mints every role leaf, and a second
    /// roll changes nothing.
    #[test]
    fn an_old_install_gets_every_role_leaf_once() {
        let ca = ClusterCa::new(scratch("old"));
        ca.generate_ca("t", 3650).unwrap();
        ca.issue_service_cert("worker", &[], &[], 90).unwrap();
        let first = super::reconcile_pg_leaves(&ca).expect("mints");
        assert_eq!(first.len(), PG_LEAVES.len());
        assert!(first.contains(&"noo_app@worker".to_string()), "{first:?}");
        assert_eq!(super::reconcile_pg_leaves(&ca).unwrap(), Vec::<String>::new(), "a second roll issues nothing");
        for l in PG_LEAVES {
            assert_eq!(ca.pg_leaf_cn(l).unwrap().as_deref(), Some(l.role));
        }
    }

    /// No CA: nothing to issue and nothing to refuse (upgrade_stack's
    /// install-incomplete guard owns that case).
    #[test]
    fn no_ca_is_not_a_refusal_here() {
        let ca = ClusterCa::new(scratch("noca"));
        assert_eq!(super::reconcile_pg_leaves(&ca).unwrap(), Vec::<String>::new());
    }

    /// A leaf that cannot be issued (the services dir is a FILE, the way an
    /// unwritable directory fails) is an Err naming the leaf, not a silent
    /// skip: the roll must stop.
    #[test]
    fn an_unissuable_leaf_is_reported_so_the_roll_can_refuse() {
        let ca = ClusterCa::new(scratch("fail"));
        ca.generate_ca("t", 3650).unwrap();
        std::fs::write(ca.dir.join("services"), b"in the way").unwrap();
        let err = super::reconcile_pg_leaves(&ca).expect_err("cannot issue under a file");
        // The gateway's leaves live under gateway/, so they still issue.
        assert_eq!(err.len(), PG_LEAVES.iter().filter(|l| l.owner != "gateway").count());
        assert!(err.iter().all(|(_, why)| !why.is_empty()));
        assert!(err.iter().any(|(l, _)| l.owner == "worker" && l.role == "noo_app"));
    }

    /// The step runs BEFORE anything moves (the pin, the slice, the
    /// launcher) and refuses rather than warns.
    #[test]
    fn the_role_leaf_stage_runs_before_anything_moves_and_refuses() {
        let list = super::phase_src::list();
        let at = |n: &str| list.find(n).unwrap_or_else(|| panic!("{n} not in the phase list"));
        let stage = at("issue_pg_role_leaves(");
        for later in ["migrate_retired_yaml_gates(", "refresh_deploy_slice(", "move_pin(", "reconcile_service_certs(g)", "launch_stack("] {
            assert!(stage < at(later), "the role leaves must exist before `{later}`");
        }
        let phase = super::phase_src::body("issue_pg_role_leaves");
        assert!(phase.contains("reconcile_pg_leaves(&crate::pki::ClusterCa::new("), "the phase issues the role leaves");
        assert!(phase.contains("pg_role_leaf_failed"), "a missing leaf is a refusal, not a warning");
    }
}

#[cfg(test)]
mod legacy_addon_leaf_tests {
    /// The roll retires every pre-0.6.13 add-on leaf it can find, before the
    /// pin moves, through the one helper `noo addons enable` uses too.
    #[test]
    fn the_roll_retires_legacy_addon_leaves_before_the_pin_moves() {
        let list = super::phase_src::list();
        let at = |n: &str| list.find(n).unwrap_or_else(|| panic!("{n} not in the phase list"));
        assert!(at("retire_legacy_addon_leaves(") < at("move_pin("));
        let phase = super::phase_src::body("retire_legacy_addon_leaves");
        assert!(phase.contains("retire_legacy_leaf_here(") && phase.contains("provisioned::read_all("), "{phase}");
    }
}

#[cfg(test)]
mod door_node_id_tests {
    /// The roll warns about a NODE_ID the doors would refuse, using the doors'
    /// own rule (tests/test_stunnel_door_pinning.py runs the shell side).
    #[test]
    fn door_node_id_problem_matches_the_doors_rule() {
        for ok in ["host8", "ctrl", "node_1.lan", "\"host8\"", "'host8'"] {
            assert_eq!(super::door_node_id_problem(ok), None, "{ok}");
        }
        for bad in ["", "  ", "auto", "a b", "x;y", "host8/../x", "$(id)"] {
            assert!(super::door_node_id_problem(bad).is_some(), "{bad:?}");
        }
        assert!(super::phase_src::body("warn_door_node_id").contains("door_node_id_problem("), "the phase must call it");
        assert!(super::phase_src::list().contains("warn_door_node_id("), "the roll must run the phase");
    }
}

/// Test support: the non-test source of this file, sliced so a test asserts
/// the ORDER of the phase list (`list`) or the CONTENT of the one phase that
/// owns a behaviour (`body`). Slicing a phase, not "the rest of the file",
/// means a needle can only be satisfied by the code it is about.
#[cfg(test)]
pub(crate) mod phase_src {
    /// This file as guards read it: comments blanked, every `#[cfg(test)]`
    /// item removed whole (followup 215, `crate::test_src`).
    pub(crate) fn code() -> &'static str {
        static CODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        CODE.get_or_init(|| crate::test_src::own_code(include_str!("upgrade.rs")))
    }

    /// `fn <name>(` through its own closing brace; panics when it is gone.
    pub(crate) fn body(name: &str) -> &'static str {
        crate::test_src::fn_body(code(), &format!("fn {name}("))
    }

    /// The ordered phase list of `noo upgrade --stack`.
    pub(crate) fn list() -> &'static str {
        body("upgrade_stack")
    }
}

#[cfg(test)]
mod storage_dir_tests {
    fn missing_storage_dirs(data: &std::path::Path, state: &std::path::Path, pg_data: &str) -> Vec<(String, std::path::PathBuf)> {
        super::storage_dir_targets(data, state, pg_data)
            .into_iter()
            .filter(|(_, p)| !p.exists())
            .collect()
    }
    use crate::onboard::{STATE_SUBDIRS, STORAGE_SUBDIRS};

    /// A data root holding every storage directory except `skip`.
    fn root_without(tag: &str, names: &[&str], skip: &[&str]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("noo-storage-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for n in names {
            if !skip.contains(n) {
                std::fs::create_dir_all(d.join(n)).unwrap();
            }
        }
        d
    }

    /// 0.6.16: a data root onboarded by 0.6.15 has every directory but
    /// `tempo`; the roll must find exactly that one (the launcher refused the
    /// move on every existing controller without it).
    #[test]
    fn an_old_data_root_missing_tempo_needs_exactly_tempo() {
        let root = root_without("tempo", STORAGE_SUBDIRS, &["tempo"]);
        assert_eq!(missing_storage_dirs(&root, &root, ""), vec![("tempo".to_string(), root.join("tempo"))]);
        std::fs::create_dir_all(root.join("tempo")).unwrap();
        assert!(missing_storage_dirs(&root, &root, "").is_empty(), "a complete root needs nothing");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// i675 F13: the gateway now mounts HF_CACHE_DIR/hub read-only. An
    /// existing install that never fetched a model has hf-cache but no hub/;
    /// the roll must create exactly that one, before the pin moves and so
    /// before the gateway is recreated (Docker would make it root-owned).
    #[test]
    fn an_old_data_root_without_hf_hub_needs_exactly_hf_hub() {
        let root = root_without("hfhub", STORAGE_SUBDIRS, &["hf-cache/hub"]);
        assert!(root.join("hf-cache").is_dir());
        assert_eq!(missing_storage_dirs(&root, &root, ""), vec![("hf-cache/hub".to_string(), root.join("hf-cache/hub"))]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// With `NOO_STATE_ROOT` set elsewhere the state set lives there, and a
    /// nested directory (the voice models) is found too.
    #[test]
    fn a_separate_state_root_gets_its_new_dir_there() {
        let data = root_without("data", STORAGE_SUBDIRS, &["models/voice/piper"]);
        let state = root_without("state", STATE_SUBDIRS, &["tempo"]);
        let missing = missing_storage_dirs(&data, &state, "");
        assert_eq!(missing, vec![
            ("models/voice/piper".to_string(), data.join("models/voice/piper")),
            ("tempo".to_string(), state.join("tempo")),
        ]);
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&state);
    }

    /// An install root whose `.env` names `data` as its data root.
    fn install_at(tag: &str, data: &std::path::Path) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!("noo-check-install-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(&r).unwrap();
        std::fs::write(r.join(".env"), format!("NOO_DATA_ROOT={}\n", data.display())).unwrap();
        r
    }

    /// `noo upgrade --check`: a box missing one of the roll's directories is
    /// told which, with the onboarding remedy, and nothing is created.
    #[test]
    fn check_names_a_missing_dir_with_the_remedy_and_creates_nothing() {
        let data = root_without("check", STORAGE_SUBDIRS, &["tempo"]);
        let root = install_at("check", &data);
        let dirs = super::storage_dirs_seen(&root, None);
        let (j, c, caveat) = super::storage_check_report(dirs.as_ref(), "0.6.17", "cli", "0.6.17", None);
        assert_eq!(c.verdict, crate::commands::cluster_verify::Verdict::Warn, "{}", c.detail);
        assert_eq!(j["verdict"], "warn");
        assert_eq!(j["checked"], true);
        assert_eq!(j["missing"], serde_json::json!([data.join("tempo").display().to_string()]));
        assert_eq!(j["remedy"], "noo onboard --only storage");
        assert_eq!(caveat, None, "the running CLI's list is the roll's");
        assert!(!data.join("tempo").exists(), "--check must never create a directory");
        std::fs::create_dir_all(data.join("tempo")).unwrap();
        let (j, _, _) = super::storage_check_report(super::storage_dirs_seen(&root, None).as_ref(), "0.6.17", "cli", "0.6.17", None);
        assert_eq!(j["verdict"], "ok");
        assert_eq!(j["missing"], serde_json::json!([]));
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// With an upgrade pending and no readable list in the target's lock, the
    /// list checked is this CLI's, and the caveat says so and why.
    #[test]
    fn a_pending_upgrade_without_a_lock_list_says_whose_list_was_checked() {
        let (lists, from, source, caveat) = super::storage_list_choice("0.6.17", "0.6.18",
            || Err("stack-v0.6.18.lock carries no storage list".into()));
        assert_eq!((lists, from.as_str(), source), (None, "0.6.17", "cli"));
        let caveat = caveat.expect("a caveat when the lists differ");
        for want in ["noo 0.6.17's list", "carries no storage list", "noo upgrade --all --check"] {
            assert!(caveat.contains(want), "{want}: {caveat}");
        }
        let (j, _, _) = super::storage_check_report(None, &from, source, "0.6.18", Some(caveat.clone()));
        assert_eq!(j["caveat"].as_str(), Some(caveat.as_str()), "--json carries the caveat too");
        let (_, _, _, none) = super::storage_list_choice("0.6.17", "0.6.17", || panic!("no fetch when this CLI is the target"));
        assert_eq!(none, None);
        let (j, _, _) = super::storage_check_report(None, "0.6.17", "cli", "0.6.17", None);
        assert!(j["caveat"].is_null());
    }

    /// i467 "done when": from a box on CLI N, a directory only N+1 adds is
    /// found through N+1's lock list, with the remedy, and nothing is created.
    #[test]
    fn a_dir_only_the_target_adds_is_found_through_its_lock_list() {
        let data = root_without("lock", STORAGE_SUBDIRS, &[]);
        let root = install_at("lock", &data);
        let mut storage: Vec<String> = STORAGE_SUBDIRS.iter().map(|s| s.to_string()).collect();
        storage.push("newdir".into());
        let state: Vec<String> = STATE_SUBDIRS.iter().map(|s| s.to_string()).collect();
        let (lists, from, source, caveat) = super::storage_list_choice("0.6.17", "0.6.18", || Ok((storage, state)));
        assert_eq!((source, caveat), ("lock", None));
        let (j, _, _) = super::storage_check_report(super::storage_dirs_seen(&root, lists.as_ref()).as_ref(), &from, source, "0.6.18", None);
        assert_eq!(j["list_source"], "lock");
        assert_eq!(j["missing"], serde_json::json!([data.join("newdir").display().to_string()]));
        // Onboarding (this CLI's list) can never make `newdir`: the remedy is
        // the roll, which creates it before the pin moves (0.6.17 review c4).
        assert_eq!(j["remedy"], crate::commands::cluster_verify::STORAGE_DIRS_LOCK_ONLY_REMEDY);
        assert!(!j["remedy"].as_str().unwrap().contains("onboard"), "{}", j["remedy"]);
        assert!(!data.join("newdir").exists(), "--check must never create a directory");
        // This CLI's own list finds nothing missing on the same box.
        let (j, _, _) = super::storage_check_report(super::storage_dirs_seen(&root, None).as_ref(), "0.6.17", "cli", "0.6.17", None);
        assert_eq!(j["verdict"], "ok");
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// harness 0.6.17 review c2: `--check --tag X` holds the box to X's
    /// lock, as the roll does, even when no CLI upgrade is pending (the
    /// check used `list_target`, this CLI's version, and fetched nothing);
    /// and it checks the roll's set, this CLI's compiled list PLUS the
    /// lock's, so a compiled directory the lock leaves out is still checked.
    #[test]
    fn check_with_a_tag_holds_the_box_to_that_tags_lock_and_the_rolls_set() {
        assert_eq!(super::storage_check_target("0.6.17", Some("stack-v0.6.18")), "0.6.18");
        assert_eq!(super::storage_check_target("0.6.17", Some("v0.6.18-rc.2")), "0.6.18-rc.2");
        assert_eq!(super::storage_check_target("0.6.17", None), "0.6.17");
        let target = super::storage_check_target("0.6.17", Some("v0.6.18"));
        let fetched = std::cell::Cell::new(None::<String>);
        let data = root_without("tagcheck", STORAGE_SUBDIRS, &["tempo"]);
        let root = install_at("tagcheck", &data);
        let mut storage: Vec<String> = STORAGE_SUBDIRS.iter().filter(|s| **s != "tempo").map(|s| s.to_string()).collect();
        storage.push("newdir".into());
        let state: Vec<String> = STATE_SUBDIRS.iter().map(|s| s.to_string()).collect();
        let (lists, from, source, _) = super::storage_list_choice("0.6.17", &target, || {
            fetched.set(Some(super::norm_stack_tag(&target)));
            Ok((storage, state))
        });
        assert_eq!(fetched.take().as_deref(), Some("v0.6.18"), "the tag's lock is read, not this CLI's list");
        assert_eq!((source, from.as_str()), ("lock", "the 0.6.18 stack lock"));
        let seen = super::storage_dirs_seen(&root, lists.as_ref()).expect("NOO_DATA_ROOT is set");
        assert_eq!(seen.lock_only, vec![data.join("newdir")]);
        let (j, _, _) = super::storage_check_report(Some(&seen), &from, source, &target, None);
        assert_eq!(j["target"], "0.6.18");
        let mut missing: Vec<String> = j["missing"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        missing.sort();
        let mut want = vec![data.join("newdir").display().to_string(), data.join("tempo").display().to_string()];
        want.sort();
        assert_eq!(missing, want, "the compiled `tempo` the lock omits is still the roll's");
        // A compiled directory is missing too: onboarding makes that one.
        assert_eq!(j["remedy"], "noo onboard --only storage");
        let _ = std::fs::remove_dir_all(&data);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// harness 0.6.17 review c4: a directory only the target's lock names
    /// that the roll could not create is never sent back to onboarding,
    /// which does not know it (the operator would loop).
    #[test]
    fn a_lock_only_create_failure_never_names_onboarding() {
        assert!(!super::storage_dir_failure_remedy(true).contains("onboard"), "{}", super::storage_dir_failure_remedy(true));
        assert!(super::storage_dir_failure_remedy(true).contains("noo upgrade --stack"));
        assert_eq!(super::storage_dir_failure_remedy(false), "noo onboard --only storage   # then re-run: noo upgrade --stack");
        let body = crate::test_src::fn_body(super::phase_src::code(), "fn reconcile_storage_dirs(");
        assert!(body.contains("lock_only_failed |= d.lock_only;") && body.contains("Some(storage_dir_failure_remedy(lock_only_failed))"), "{body}");
    }

    /// The lock's lines read back as this build's lists; a lock before i467
    /// has none; anything else unreadable is an error, never a guess.
    #[test]
    fn lock_storage_lists_reads_only_well_formed_pairs() {
        let compiled = (STORAGE_SUBDIRS.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                        STATE_SUBDIRS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let lock = format!("# stack v0.6.18\n{}x@sha256:00\n", crate::onboard::storage_lock_lines_tests::storage_lock_lines());
        assert_eq!(super::lock_storage_lists(&lock), Ok(Some(compiled)));
        assert_eq!(super::lock_storage_lists("# stack v0.6.16\nx@sha256:00\n"), Ok(None));
        for bad in [
            "# storage-subdirs a,b\n",
            "# storage-subdirs a,b\n# state-subdirs a\n# storage-subdirs a\n",
            "# storage-subdirs a,../etc\n# state-subdirs a\n",
            "# storage-subdirs a,/etc\n# state-subdirs a\n",
            "# storage-subdirs a,,b\n# state-subdirs a\n",
            "# storage-subdirs a\n# state-subdirs b\n",
        ] {
            assert!(super::lock_storage_lists(bad).is_err(), "{bad:?}");
        }
    }

    /// The lines are inside the signed bytes: a lock carrying them signs and
    /// verifies through the roll's own fetch-and-verify, and a lock whose
    /// storage line was altered after signing is refused.
    #[test]
    fn the_storage_lines_are_covered_by_the_lock_signature() {
        let key = crate::release_sig::signing_key_from_seed_hex(&"11".repeat(32)).unwrap();
        let pk = crate::release_sig::pubkey_hex(&key);
        let lock = format!("# stack v0.6.18\n# mesh-migration-head 100_x\n{}gateway@sha256:{}\n",
            crate::onboard::storage_lock_lines_tests::storage_lock_lines(), "ab".repeat(32));
        let sig = crate::release_sig::sign(&key, lock.as_bytes());
        let verify = |d: &[u8], s: &str| crate::release_sig::verify_with_keys(d, s, &[pk.as_str()]);
        let serve = |body: String| {
            let sig = sig.clone();
            move |_: &str, name: &str| -> Result<Vec<u8>, crate::release_fetch::FetchError> {
                Ok(if name.ends_with(".sig") { sig.clone().into_bytes() } else { body.clone().into_bytes() })
            }
        };
        let text = super::stack_lock_with("v0.6.18", &mut serve(lock.clone()), &verify).unwrap().expect("a lock");
        assert!(super::lock_storage_lists(&text).unwrap().is_some());
        let tampered = lock.replacen(",tempo,", ",tempo,extra,", 1);
        assert_ne!(tampered, lock, "the tamper applied");
        let e = super::stack_lock_with("v0.6.18", &mut serve(tampered), &verify).unwrap_err();
        assert_eq!(e.0, "stack_lock_invalid", "{}", e.1);
    }

    /// No NOO_DATA_ROOT: "not checked", never OK.
    #[test]
    fn check_without_a_data_root_is_not_checked() {
        let root = std::env::temp_dir().join(format!("noo-check-noenv-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let (j, _, _) = super::storage_check_report(super::storage_dirs_seen(&root, None).as_ref(), "0.6.17", "cli", "0.6.17", None);
        assert_eq!((j["checked"].as_bool(), j["verdict"].as_str()), (Some(false), Some("warn")));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Postgres' device is NOO_PG_DATA: under another path it is not ours to
    /// make, so its absence under the root is not "missing".
    #[test]
    fn postgres_elsewhere_is_not_created() {
        let root = root_without("pg", STORAGE_SUBDIRS, &["postgres"]);
        assert!(missing_storage_dirs(&root, &root, "/home/op/noo-pg/postgres").is_empty());
        assert_eq!(missing_storage_dirs(&root, &root, "").len(), 1, "an unset NOO_PG_DATA means the root's own postgres");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Onboarding's creation helper makes the directory (a name with no
    /// service owner, so no container is started by the test).
    #[test]
    fn the_shared_helper_creates_the_directory() {
        let root = root_without("create", &[], &[]);
        let target = root.join("noo-data");
        crate::onboard::steps::create_storage_dir("noo-data", &target).unwrap();
        assert!(target.is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A temp data root holding `dirs`.
    fn base_with(tag: &str, dirs: &[&str]) -> std::path::PathBuf {
        let b = std::env::temp_dir().join(format!("noo-plan-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        for d in dirs {
            std::fs::create_dir_all(b.join(d)).unwrap();
        }
        std::fs::create_dir_all(&b).unwrap();
        b
    }

    /// i467 item 3: a name only the target stack's lock carries is planned
    /// beside the compiled ones; a name both carry is planned once.
    #[test]
    fn the_roll_plans_the_union_of_its_list_and_the_locks() {
        let b = base_with("union", &[]);
        let compiled = vec![("tempo".to_string(), b.join("tempo"))];
        let lock = vec![("tempo".to_string(), b.join("tempo")), ("newdir".to_string(), b.join("newdir"))];
        let p = super::plan_storage_dirs(compiled, lock).unwrap();
        let got: Vec<(&str, bool)> = p.iter().map(|d| (d.name.as_str(), d.lock_only)).collect();
        assert_eq!(got, vec![("tempo", false), ("newdir", true)]);
        assert_eq!(p[1].base, b);
        let _ = std::fs::remove_dir_all(&b);
    }

    /// Names from the lock become paths, so this CLI checks each lock-only
    /// one itself: `../etc` and `/tmp/x` refuse (in the lock parser AND in
    /// the plan, which does not trust the parser), and nothing is planned.
    #[test]
    fn a_lock_naming_a_path_outside_the_root_refuses() {
        let b = base_with("escape", &[]);
        for name in ["../etc", "/tmp/x"] {
            let lock_text = format!("# storage-subdirs noo-data,{name}\n# state-subdirs noo-data\n");
            assert!(super::lock_storage_lists(&lock_text).is_err(), "the lock parser refuses {name}");
            let e = super::plan_storage_dirs(vec![], vec![(name.to_string(), b.join(name))]).unwrap_err();
            assert!(e[0].contains("not a directory name"), "{name}: {e:?}");
        }
        let e = super::plan_storage_dirs(vec![], vec![("ollama/x".to_string(), b.join("ollama/x")), ("x/y".to_string(), b.join("x/y"))]).unwrap_err();
        assert_eq!(e.len(), 1, "nested only beneath a directory this CLI places: {e:?}");
        assert!(e[0].contains("\"x/y\"") && e[0].contains("does not place"), "{e:?}");
        let _ = std::fs::remove_dir_all(&b);
    }

    /// A symlink on the way would send the create (and the stack's bind)
    /// outside the root: refused, and its target is never written.
    #[test]
    fn a_symlink_under_the_root_refuses_a_lock_only_dir() {
        let b = base_with("link", &[]);
        let elsewhere = base_with("link-target", &[]);
        std::os::unix::fs::symlink(&elsewhere, b.join("models")).unwrap();
        let e = super::plan_storage_dirs(vec![], vec![("models/new".to_string(), b.join("models/new"))]).unwrap_err();
        assert!(e[0].contains("is a symlink"), "{e:?}");
        assert!(!elsewhere.join("new").exists());
        let _ = std::fs::remove_dir_all(&b);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    /// A valid lock-only name is created through onboarding's helper and
    /// carries its root's owner (it has no subdir_owner entry).
    #[test]
    fn a_lock_only_dir_is_created_with_its_roots_owner() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(crate::onboard::steps::subdir_owner("newdir"), None);
        let b = base_with("own", &[]);
        let p = super::plan_storage_dirs(vec![], vec![("newdir".to_string(), b.join("newdir"))]).unwrap();
        crate::onboard::steps::create_storage_dir(&p[0].name, &p[0].path).unwrap();
        let (root, made) = (std::fs::metadata(&b).unwrap(), std::fs::metadata(b.join("newdir")).unwrap());
        assert!(made.is_dir());
        assert_eq!((made.uid(), made.gid()), (root.uid(), root.gid()));
        let _ = std::fs::remove_dir_all(&b);
    }

    /// The roll refuses an unreadable lock list and a refused name before it
    /// creates anything, and lock-only directories get their root's owner.
    #[test]
    fn the_roll_refuses_bad_lock_names_before_creating() {
        let body = super::phase_src::body("reconcile_storage_dirs");
        let at = |n: &str| body.find(n).unwrap_or_else(|| panic!("{n} not in reconcile_storage_dirs"));
        let create = at("create_storage_dir(");
        assert!(at("\"stack_lock_storage_unreadable\"") < create);
        assert!(at("\"stack_lock_storage_name\"") < create);
        assert!(at("plan_storage_dirs(") < create);
        assert!(body.contains("crate::onboard::steps::create_storage_dir(&d.name, &d.path)"), "every dir, lock-only included, through onboarding's helper");
        let steps = crate::test_src::own_code(include_str!("../onboard/steps.rs"));
        let create = crate::test_src::fn_body(&steps, "pub(crate) fn create_storage_dir(");
        assert!(create.contains("intended_owner(name, &base)") && create.contains("owner_mismatch("), "which gives it its intended owner, checked");
        let plan = crate::test_src::fn_body(super::phase_src::code(), "pub(crate) fn plan_storage_dirs(");
        assert!(plan.contains("crate::onboard::steps::storage_base"), "and places it with the same base rule");
        assert!(!super::phase_src::code().contains("fn own_like("), "no second owner rule");
    }

    /// The step runs after the new deploy slice and BEFORE the pin moves (a
    /// failure leaves the old release pinned) and long before the launcher's
    /// bind check; it creates through onboarding's helper and refuses loudly.
    #[test]
    fn storage_dirs_are_made_before_the_pin_moves() {
        let list = super::phase_src::list();
        let at = |n: &str| list.find(n).unwrap_or_else(|| panic!("{n} not in the phase list"));
        let step = at("reconcile_storage_dirs(g, &roll.root, &roll.tag, target_stack_lock.as_deref())");
        // i458 (b): the slice is written AFTER this refusal, so a refused
        // roll leaves the old compose (slice_moves_with_the_pin pins that).
        for later in ["refresh_deploy_slice(", "move_pin(", "launch_stack("] {
            assert!(step < at(later), "the data directories must exist before `{later}`");
        }
        let body = super::phase_src::body("reconcile_storage_dirs");
        assert!(body.contains("crate::onboard::steps::create_storage_dir("), "created through onboarding's helper");
        assert!(body.contains("\"storage_dir_failed\""), "a directory that cannot be made is a refusal");
    }
}

/// i388: under `--json`, stdout carries only JSON lines. The nodes and seats
/// stages printed their per-node labels, blank separators and failure lines
/// with raw `println!` whatever the mode, so `noo --json upgrade --nodes`
/// (and the stage-2 re-exec of `--all --json`) was not parseable line by
/// line. Narration now goes through `ui::say`/`ui::blank` (dropped under
/// --json/--quiet) and failure lines through `ui::say_err` (stderr there).
#[cfg(test)]
mod json_stdout_tests {
    use crate::commands::provision::ApplyEnd;

    const CHILD_ENV: &str = "NOO_TEST_SETTLE_END_CHILD";
    const BEGIN: &str = "<<<settle-end-begin>>>";
    const END: &str = "<<<settle-end-end>>>";
    const CHILD: &str = "commands::upgrade::json_stdout_tests::settle_end_child";

    /// The child half: runs only when the test below re-execs this binary
    /// with CHILD_ENV set, so its prints reach a real stdout (libtest
    /// captures them in-process). Every ApplyEnd that needs no gateway.
    #[test]
    fn settle_end_child() {
        let Ok(mode) = std::env::var(CHILD_ENV) else { return };
        let json = mode == "json";
        if json {
            crate::ui::set_silent(true);
        }
        let g = crate::Globals {
            json, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: false,
        };
        println!("{BEGIN}");
        let mut rows = Vec::new();
        for end in [
            ApplyEnd::NotReported { fetched: false },
            ApplyEnd::NotReported { fetched: true },
            ApplyEnd::Applied { rc: 2, msg: "applier: refused the bundle".to_string(), refusal: None, at: None },
            ApplyEnd::LegacyUnconfirmed,
        ] {
            rows.push(super::settle_end(&g, "rh-node", end, false, None, 600).0);
        }
        if json {
            // what wait_and_settle_nodes prints under --json
            println!("{}", serde_json::json!({"nodes_apply": rows}));
        }
        println!("{END}");
    }

    const SOLE_CHILD: &str = "commands::upgrade::json_stdout_tests::sole_server_child";

    /// The child half for the sole-server notice and the `--keep-served`
    /// refusal, as [`settle_end_child`].
    #[test]
    fn sole_server_child() {
        let Ok(mode) = std::env::var(CHILD_ENV) else { return };
        let json = mode == "json";
        if json {
            crate::ui::set_silent(true);
        }
        let g = crate::Globals {
            json, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: false,
        };
        let seen = crate::commands::roll_stagger::SoleView {
            sole: vec![("node_c".to_string(), vec!["fast".to_string()])],
            unread: vec![],
        };
        println!("{BEGIN}");
        crate::commands::roll_stagger::Notice::new(true, false).say(&g, &seen);
        crate::commands::roll_stagger::Notice::new(true, true).refusal(&seen, true).expect("refused").print(&g);
        println!("{END}");
    }

    /// The notice is stdout (one JSON line with --json); the refusal is
    /// stderr in both modes (one JSON object with --json).
    #[test]
    fn the_sole_server_notice_and_refusal_keep_their_streams() {
        let (out, err) = child_of(SOLE_CHILD, "human");
        assert!(out.iter().any(|l| l.contains("node_c: the only node serving fast")), "stdout: {out:?}");
        assert!(!out.iter().any(|l| l.contains("refused (--keep-served)")), "stdout: {out:?}");
        assert!(err.contains("refused (--keep-served): node_c is the only server of fast"), "stderr: {err}");
        let (out, err) = child_of(SOLE_CHILD, "json");
        assert_eq!(out.len(), 1, "one stdout line: {out:?}");
        let v: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(v["sole_servers"][0]["node"], "node_c");
        let line = err.lines().find(|l| l.starts_with('{')).unwrap_or_else(|| panic!("no JSON on stderr: {err}"));
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["code"], "sole_server");
    }

    const NONE_CHILD: &str = "commands::upgrade::json_stdout_tests::none_serving_child";

    /// The child half for the line that nobody is seen serving, as
    /// [`settle_end_child`].
    #[test]
    fn none_serving_child() {
        let Ok(mode) = std::env::var(CHILD_ENV) else { return };
        let json = mode == "json";
        if json {
            crate::ui::set_silent(true);
        }
        let g = crate::Globals {
            json, verbose: false, gateway_override: None, timeout_secs: None, token: None, quiet: false,
        };
        println!("{BEGIN}");
        crate::commands::roll_stagger::Notice::new(true, false).say_none(&g);
        println!("{END}");
    }

    /// Nobody seen serving is said on stdout in both modes: one JSON line
    /// with --json, and nothing on stderr.
    #[test]
    fn the_none_serving_line_goes_to_stdout() {
        let (out, err) = child_of(NONE_CHILD, "human");
        assert!(out.iter().any(|l| l.to_lowercase().contains("the gateway shows no node serving any model class")), "stdout: {out:?}");
        assert!(!err.contains("no node serving"), "stderr: {err}");
        let (out, err) = child_of(NONE_CHILD, "json");
        assert_eq!(out.len(), 1, "one stdout line: {out:?}");
        let v: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(v, serde_json::json!({"sole_servers": null, "none_serving": true}));
        assert!(!err.contains("none_serving"), "stderr: {err}");
    }

    fn child(mode: &str) -> (Vec<String>, String) {
        child_of(CHILD, mode)
    }

    fn child_of(test: &str, mode: &str) -> (Vec<String>, String) {
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", test, "--nocapture", "--test-threads", "1"])
            .env(CHILD_ENV, mode)
            .output()
            .expect("re-exec the test binary");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(out.status.success(), "child failed: {stdout}");
        let lines: Vec<String> = stdout.lines()
            // libtest may print `test <name> ... ` ahead of the first line
            .skip_while(|l| !l.ends_with(BEGIN)).skip(1)
            .take_while(|l| !l.starts_with(END))
            .map(str::to_string)
            .collect();
        assert!(stdout.contains(END), "the child never reached its end marker: {stdout}");
        (lines, String::from_utf8_lossy(&out.stderr).to_string())
    }

    #[test]
    fn settle_end_writes_only_json_lines_to_stdout_under_json() {
        // the human run prints the node's label and its failure lines: the
        // test can see stdout, so an empty --json stdout means something
        let (human, _) = child("human");
        assert!(human.iter().any(|l| l.contains("rh-node") && l.contains("never fetched")), "human stdout: {human:?}");
        let (json, err) = child("json");
        assert!(!json.is_empty(), "the nodes_apply row must be on stdout");
        for l in &json {
            assert!(serde_json::from_str::<serde_json::Value>(l).is_ok(), "non-JSON stdout line under --json: {l:?} (all: {json:?})");
        }
        let v: serde_json::Value = serde_json::from_str(json.last().unwrap()).unwrap();
        assert_eq!(v["nodes_apply"][0]["outcome"], "not_fetched");
        assert_eq!(v["nodes_apply"][2]["outcome"], "refused");
        // failures are not dropped: they go to stderr
        assert!(err.contains("rh-node: bundle staged but the node never fetched it"), "stderr: {err}");
        assert!(err.contains("the applier refused the bundle (exit 2)"), "stderr: {err}");
    }

    /// `fn <name>(` through its own closing brace, in `src` (followup 215:
    /// `test_src::fn_body`, never the first column-0 brace). `file` names it
    /// in the panic when it is gone.
    fn body<'a>(src: &'a str, file: &str, name: &str) -> &'a str {
        assert!(src.contains(&format!("fn {name}(")), "fn {name} not found in {file}");
        crate::test_src::fn_body(src, &format!("fn {name}("))
    }

    /// Every stdout print reachable from the nodes and seats stages goes
    /// through a mode-aware printer; a raw `println!` is allowed only on a
    /// line that is itself the JSON branch (names `g.json` or prints `json!`).
    #[test]
    fn fleet_stage_functions_have_no_raw_stdout_print() {
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        let files: [(&str, &str, &[&str]); 3] = [
            ("upgrade.rs", up.as_str(),
             &["upgrade_nodes", "wait_and_settle_nodes", "prefetch_post_apply_records", "settle_end", "mac_leaves_pass", "upgrade_self_node", "upload_cli_assets", "print_stagger"]),
            ("kiosk_seat.rs", include_str!("kiosk_seat.rs"), &["upgrade_seats"]),
            ("cluster_verify.rs", include_str!("cluster_verify.rs"), &["verify_node_after_apply"]),
        ];
        let mut raw = Vec::new();
        for (file, src, fns) in files {
            for name in fns {
                for line in body(src, file, name).lines() {
                    let code = line.split("//").next().unwrap_or("").replace("eprintln!(", "").replace("eprint!(", "");
                    if (code.contains("println!(") || code.contains("print!(")) && !code.contains("g.json") && !code.contains("json!(") {
                        raw.push(format!("{file} fn {name}: {}", line.trim()));
                    }
                }
            }
        }
        assert!(raw.is_empty(), "raw stdout prints in the fleet stages (use ui::say / ui::blank / ui::say_err):\n{}", raw.join("\n"));
    }
}

/// i458 (b): the deploy slice moves with the pin. A roll refused in the
/// stack stage left the NEW release's compose and scripts over the OLD
/// images on ctrl (0.6.16): stage 1's `stack sync-assets` and the stack
/// stage's refresh both wrote the slice before the storage refusal.
#[cfg(test)]
mod slice_pin_tests {
    use super::{slice_defer, sync_assets_status};

    #[test]
    fn the_slice_waits_while_the_pin_is_behind_the_pairing() {
        // the ctrl state: CLI paired with 0.6.16, stack still on 0.6.15
        assert_eq!(slice_defer("v0.6.15", "stack-v0.6.16"), Some(("v0.6.15".into(), "v0.6.16".into())));
        // an rc CLI over the last final, and one rc over another
        assert!(slice_defer("v0.6.16", "stack-v0.6.17-rc.1").is_some());
        assert!(slice_defer("v0.6.17-rc.1", "stack-v0.6.17-rc.2").is_some());
        // the forms .env carries
        assert!(slice_defer("stack-v0.6.15", "v0.6.16").is_some());
    }

    #[test]
    fn the_slice_refreshes_at_or_past_the_pairing_and_without_one() {
        assert_eq!(slice_defer("v0.6.16", "stack-v0.6.16"), None, "the stack runs this release");
        assert_eq!(slice_defer("v0.6.17", "stack-v0.6.16"), None, "a stack cut after this CLI (the pairing is a floor)");
        assert_eq!(slice_defer("", "stack-v0.6.16"), None, "a fresh install has no pin yet");
        assert_eq!(slice_defer("v0.6.15", ""), None, "a dev build carries no pairing");
    }

    #[test]
    fn stage_one_reads_the_sync_assets_status() {
        assert_eq!(sync_assets_status("\u{7b}\"status\":\"deferred\",\"action\":\"sync-assets\"\u{7d}\n").as_deref(), Some("deferred"));
        assert_eq!(sync_assets_status("\u{7b}\"status\":\"ok\",\"action\":\"sync-assets\"\u{7d}").as_deref(), Some("ok"));
        assert_eq!(sync_assets_status("deploy slice refreshed under /root/.noo\n"), None, "an older binary's human line");
    }

    /// The stack stage writes the slice after the last refusal and right
    /// before the pin: every preflight and the storage refusal come first.
    #[test]
    fn slice_moves_with_the_pin() {
        let list = super::phase_src::list();
        let at = |n: &str| list.find(n).unwrap_or_else(|| panic!("{n} not in the phase list"));
        let slice = at("refresh_deploy_slice(");
        for earlier in ["preflight_db_compat(", "preflight_service_keys(", "addon_preflight(", "reconcile_storage_dirs("] {
            assert!(at(earlier) < slice, "`{earlier}` can refuse the roll: it must run before the slice is written");
        }
        assert!(slice < at("move_pin("), "the slice is written with the pin");
        // and `stack sync-assets` (what stage 1 runs) asks the same question
        let mesh = crate::test_src::own_code(include_str!("mesh.rs"));
        let body = crate::test_src::fn_body(&mesh, "pub fn mesh_sync_assets(");
        let ask = body.find("slice_waits_for_stack(").expect("sync-assets must ask slice_waits_for_stack");
        assert!(ask < body.find("materialize(").expect("materialize"), "before it writes anything");
    }
}

/// The 0.6.26 roll: staging overlapped the launch, the new gateway handed
/// node-pi the v0.6.26 ollama ref before its arm64 tar existed, and node-pi
/// refused it for two minutes (`node.reconcile_refused`, one operator alert).
#[cfg(test)]
mod stage_before_launch_tests {
    #[test]
    fn node_images_are_staged_before_the_stack_moves() {
        let src = crate::test_src::own_code(include_str!("upgrade.rs"));
        let up = crate::test_src::fn_body(&src, "fn upgrade_stack(");
        let start = up.find("start_stage_release_images(").expect("the roll stages node images");
        let join = up.find(".finish_before_launch(g);").expect("and joins them");
        let launch = up.find("launch_stack(g, &roll, staging, stops)").expect("then launches");
        assert!(start < join && join < launch, "staging is finished before launch_stack");
    }
}

/// i1167a: the gateway the roll starts has hashed nothing (the pre-launch
/// pre-warm hit the one it replaced), so the digests are waited for AFTER the
/// stack is up and BEFORE any node is rolled.
#[cfg(test)]
mod warm_digests_tests {
    #[test]
    fn the_digests_are_warmed_after_the_gateway_is_up_and_before_the_node_phase() {
        let src = crate::test_src::own_code(include_str!("upgrade.rs"));
        let f = crate::test_src::fn_body(&src, "fn run_fleet_stages(");
        let wait = f.find("let budget = if stack { 180 } else { 60 };").expect("the gateway wait");
        let warm = wait + f[wait..].find("warm_release_digests(g);").expect("the nodes path warms");
        let nodes = f.find("rc = upgrade_nodes(g, allow_unserved, if seats {").expect("the node phase");
        assert!(wait < warm && warm < nodes, "warm after the gateway wait, before upgrade_nodes");
        // The stack-only path warms too: nodes reconcile on their own.
        assert_eq!(f.matches("warm_release_digests(g);").count(), 2, "stack-only and nodes paths");
        let helper = crate::test_src::fn_body(&src, "fn warm_release_digests(");
        assert!(helper.contains("warm_release_tars("), "it waits for the 200");
        // It never runs inside the launcher phase (the old gateway is still up there).
        let launch = crate::test_src::fn_body(&src, "fn launch_stack(");
        assert!(!launch.contains("warm_release"), "not before the new gateway is up");
        let up = crate::test_src::fn_body(&src, "fn upgrade_stack(");
        assert!(!up.contains("warm_release"), "not before the new gateway is up");
    }
}

#[cfg(test)]
mod roll_recreates_tests {
    use super::{launcher_args, reapply_meaning, roll_apply_line, roll_forces_recreate, SAME_TAG_FORCES_RECREATE};

    /// i1122 (0.6.30): a roll is the same label-driven start a plain `noo
    /// stack start` runs. Compose recreates what its config hash says moved
    /// (every first-party ref carries the stack tag) and `noo.inputs` what a
    /// changed secret or mounted file moved; nats, redis, model-cache and the
    /// monitoring set keep their containers. `--recreate` reaches the
    /// launcher only when `noo upgrade --recreate` asked for it.
    #[test]
    fn the_roll_forces_every_container_only_when_asked() {
        assert_eq!(launcher_args(false), ["--dist"], "a roll is label-driven by default");
        assert_eq!(launcher_args(true), ["--dist", "--recreate"]);
        assert!(!roll_forces_recreate(false, "v0.6.29", "v0.6.30"), "a tag move is label-driven");
        assert!(!roll_forces_recreate(false, "", "v0.6.30"), "so is an unpinned install's first roll");
        assert!(roll_forces_recreate(true, "v0.6.29", "v0.6.30"), "noo upgrade --recreate is the escape");
        assert!(roll_forces_recreate(true, "v0.6.30", "v0.6.30"), "the escape forces a re-apply too");
    }

    /// A same-tag re-apply follows ONE switch, SAME_TAG_FORCES_RECREATE, and
    /// says what it does. The release lead's decision (2026-11-20) is
    /// label-driven: if the operator objects, flip the const and this
    /// first assert together; nothing else changes.
    #[test]
    fn a_same_tag_reapply_follows_the_one_switch() {
        // black_box: the decision is read as a value, not asserted on a const.
        assert!(!std::hint::black_box(SAME_TAG_FORCES_RECREATE), "0.6.30: a re-apply recreates only what is out of line");
        assert_eq!(roll_forces_recreate(false, "v0.6.30", "v0.6.30"), SAME_TAG_FORCES_RECREATE);
        assert_eq!(roll_forces_recreate(false, " v0.6.30", "v0.6.30 "), SAME_TAG_FORCES_RECREATE);
        assert_eq!(reapply_meaning(false), "only the containers out of line are recreated (--recreate restarts everything)");
        assert_eq!(reapply_meaning(true), "every container recreated");
    }

    /// The roll's line per stack apply names what moved and what held, from
    /// the container listings around the launcher.
    #[test]
    fn the_apply_line_names_what_was_recreated_and_what_was_kept() {
        let before = "gateway g1\nworker w1\nnats n1\nredis r1\n";
        let after = "gateway g2\nworker w2\nnats n1\nredis r1\nvoice v1\n";
        assert_eq!(roll_apply_line(before, after, false).as_deref(),
            Some("2 recreated (gateway, worker), 2 kept (nats, redis), 1 created (voice); --recreate restarts everything"));
        // A same-tag re-apply with nothing out of line.
        assert_eq!(roll_apply_line(before, before, false).as_deref(),
            Some("0 recreated, 4 kept (gateway, nats, redis, worker); --recreate restarts everything"));
        // Forced: nothing kept, and it says why.
        let forced = "gateway g2\nworker w2\nnats n2\nredis r2\n";
        assert_eq!(roll_apply_line(before, forced, true).as_deref(),
            Some("4 recreated (gateway, nats, redis, worker), 0 kept — --recreate: every container"));
        // Docker could not list a side: no line, never an invented "0 kept".
        assert_eq!(roll_apply_line("", after, false), None);
        assert_eq!(roll_apply_line(before, " \n", false), None);
    }

    /// The source guard: the word reaches the launcher through
    /// `launcher_args(roll.force_recreate)` only; `force_recreate` is set in
    /// one place, from the operator's flag and the one switch; and the slice
    /// is refreshed before the launch (an older launcher would read the word
    /// as a service name, 035942b0).
    #[test]
    fn recreate_reaches_the_launcher_only_from_the_flag_or_the_switch() {
        let src = crate::test_src::own_code(include_str!("upgrade.rs"));
        let launch = crate::test_src::fn_body(&src, "fn launch_stack(");
        assert!(launch.contains(".arg(root.join(\"scripts/noomesh-start.sh\")).args(launcher_args(roll.force_recreate))"), "{launch}");
        assert!(!launch.contains("\"--recreate\""), "no literal --recreate on the launch");
        assert!(!src.contains("NOO_START_RECREATE"), "no environment switch");
        // Every quoted literal in the code (tests stripped): the parser arm,
        // the stage-2 forward and launcher_args.
        let lits = src.matches("\"--recreate\"").count();
        assert_eq!(lits, 3, "\"--recreate\" appears in the parser, the stage-2 forward and launcher_args only");
        assert!(src.contains("\"--recreate\" => recreate = true,"), "the parser arm sets the escape");
        assert_eq!(src.matches("force_recreate: bool,").count(), 1, "one field");
        assert_eq!(src.matches("Roll { ").count(), 1, "one construction");
        assert!(src.contains("let force_recreate = roll_forces_recreate(recreate, &prev, &tag);"));
        let same = crate::test_src::fn_body(&src, "fn roll_forces_recreate(");
        assert!(same.contains("SAME_TAG_FORCES_RECREATE && prev.trim() == tag.trim()"), "{same}");
        let up = crate::test_src::fn_body(&src, "fn upgrade_stack(");
        let slice = up.find("refresh_deploy_slice(g, &roll);").expect("the slice is refreshed");
        let go = up.find("launch_stack(g, &roll, staging, stops)").expect("then launched");
        assert!(slice < go, "the launcher that may get --recreate is this binary's own");
        // The apply line is printed on success, before "stack now on".
        let ok = launch.find("Ok(rolled) =>").expect("the success arm");
        let line = launch.find("roll_apply_line(&before, &after, roll.force_recreate)").expect("the apply line");
        let done = launch.find("stack now on").expect("the success close");
        assert!(ok < line && line < done);
        assert!(launch.find("let before = ").expect("listed before") < launch.find("let mut status = launch();").expect("the launch"));
    }
}

#[cfg(test)]
mod embedder_after_roll_tests {
    /// i545 finding 53 and the rc.3 rehearsal: only onboard and `noo migrate
    /// import` created the embedder, so a box whose onboard embedder step
    /// failed never got one from any later upgrade.
    #[test]
    fn a_successful_roll_ensures_the_embedder_in_a_running_embed_container() {
        let src = crate::test_src::own_code(include_str!("upgrade.rs"));
        let launch = crate::test_src::fn_body(&src, "fn launch_stack(");
        let success = launch.find("Ok(rolled) =>").expect("the success arm");
        let done = launch.find("stack now on").expect("the success close");
        let call = launch.find("ensure_embedder_after_roll(g)").expect("the roll ensures the embedder");
        assert!(success < done && done < call, "the embedder is ensured in the success arm, after the stack is up");
        let ensure = crate::test_src::fn_body(&src, "fn ensure_embedder_after_roll(");
        let running = ensure.find("EmbedState::NotRunning").expect("a running check");
        let create = ensure.find("ensure_embed_model_core(&model)").expect("the shared fetch-and-create");
        assert!(running < create, "nothing is created in a container that is down");
    }
}

/// 123 (outside tester, 0.6.21): a self node that had never reported an
/// apply held `stage_applier_first`'s 600 s fetch wait inside STAGING, so
/// ctrl was staged only after it; and "stopped at the nodes stage" hid
/// that ctrl then upgraded fine.
#[cfg(test)]
mod nodes_stage_nonblocking_tests {
    use super::{full_bundle_follows, node_outcome_lines, node_outcome_rows, nodes_outcome, outcome_of, stage_rail, EnrollmentReads, NodeOutcome, Outcome, RailOutcome, RailStep};
    use crate::commands::provision::{applier_first_due, ApplyEnd, EnrollmentUnread, PendingApply};
    use crate::commands::roll_stagger::Stagger;

    /// A stagger that holds no node: no view shows anybody serving.
    fn no_groups() -> Stagger {
        Stagger::from_views(&serde_json::Value::Null, &serde_json::Value::Null, &[], None)
    }

    fn pend(n: &str) -> PendingApply {
        PendingApply { node: n.to_string(), sha: "sha-1".into(), legacy: false, applier_first: false }
    }

    /// [`stage_rail`] over one node per entry of `reads`, in order, each
    /// staged node applying: (table, (node, line) said, what it left).
    #[allow(clippy::type_complexity)]
    fn roll(reads: Vec<Result<bool, EnrollmentUnread>>) -> (Vec<(String, Outcome)>, Vec<(String, String)>, RailOutcome) {
        let order: Vec<String> = (0..reads.len()).map(|i| format!("node_{i}")).collect();
        let mut answers = reads.into_iter();
        let mut said: Vec<(String, String)> = Vec::new();
        let out = stage_rail(
            &order, &[], &mut no_groups(), &mut EnrollmentReads::new(false),
            &mut |_: &str| answers.next().expect("one read per node"),
            &mut |_: &mut Stagger, n: &str, _: bool| RailStep::Staged(pend(n)),
            &mut |n: &str, line: &str| said.push((n.to_string(), line.to_string())),
        );
        let waited: Vec<NodeOutcome> = out.pending.iter().map(|p| row(&p.node, Outcome::Applied, 30)).collect();
        let rows = node_outcome_rows(&order, &[], &waited, &out.failed);
        (rows.into_iter().map(|r| (r.node, r.outcome)).collect(), said, out)
    }

    fn signed_out() -> Result<bool, EnrollmentUnread> {
        Err(EnrollmentUnread::SignIn("Sign in again.".into()))
    }

    /// One node's read fails: that node is failed, with the cause and the
    /// command that resumes, and the others are staged.
    #[test]
    fn a_failed_enrollment_read_costs_that_node_only() {
        for unread in [Err(EnrollmentUnread::Other("HTTP 503".into())), signed_out()] {
            let why = match &unread {
                Err(EnrollmentUnread::Other(w) | EnrollmentUnread::SignIn(w)) => w.clone(),
                Ok(_) => unreachable!("both reads fail"),
            };
            let (rows, said, out) = roll(vec![Ok(false), unread, Ok(false)]);
            assert_eq!(rows, [
                ("node_0".to_string(), Outcome::Applied),
                ("node_1".to_string(), Outcome::NotStaged),
                ("node_2".to_string(), Outcome::Applied),
            ], "the roll goes on after node_1");
            assert_eq!((out.stopped, out.held.len(), said.len()), (None, 0, 1));
            let (node, line) = &said[0];
            assert_eq!(node, "node_1");
            assert!(line.starts_with("node_1: not staged: its enrollment could not be read") && line.contains(&why), "{line}");
            assert!(line.ends_with("`noo upgrade --nodes` resumes"), "{line}");
            let (rc, msg) = nodes_outcome(3, &[], &out.failed, &[]);
            assert_eq!((rc, msg.as_str()), (1, "staging failed for: node_1"));
        }
    }

    /// Two sign-ins refused in a row: nothing more is staged, the node
    /// staged before them keeps its row, and the cause is explained once.
    #[test]
    fn two_refused_sign_ins_in_a_row_stop_the_staging() {
        let (rows, said, out) = roll(vec![Ok(false), signed_out(), signed_out(), Ok(false)]);
        assert_eq!(rows, [
            ("node_0".to_string(), Outcome::Applied),
            ("node_1".to_string(), Outcome::NotStaged),
            ("node_2".to_string(), Outcome::NotStaged),
        ], "node_3 was not touched");
        assert_eq!(out.held, ["node_3"]);
        assert_eq!(said.iter().filter(|(_, l)| l.contains("Sign in again.")).count(), 1, "{said:?}");
        assert_eq!(said[1].1, "node_2: not staged: the sign-in was refused again; no further node is staged");
        let stop = out.stopped.expect("stopped");
        assert!(stop.contains("`noo auth login`") && stop.ends_with("`noo upgrade --nodes` resumes"), "{stop}");
        // Not in a row: a read that ended otherwise is between them.
        for between in [Ok(false), Err(EnrollmentUnread::Other("timed out".into()))] {
            let (rows, said, out) = roll(vec![signed_out(), between, signed_out(), Ok(false)]);
            assert_eq!((rows.len(), rows[3].1, out.stopped), (4, Outcome::Applied, None));
            assert!(said.last().unwrap().1.ends_with("the sign-in was refused again"), "{said:?}");
        }
        assert!(EnrollmentReads::new(true).resume.ends_with("--keep-served"));
    }

    /// A staging that fails goes on to the next node; a stop of the stagger
    /// holds its node and every later one; a node skipped as offline is
    /// neither read nor staged, before the stop or after it.
    #[test]
    fn a_failed_staging_goes_on_and_a_stop_holds_the_rest() {
        let order: Vec<String> = (0..6).map(|i| format!("node_{i}")).collect();
        let skipped = [("node_0".to_string(), "last seen 3 h ago".to_string()), ("node_5".to_string(), "last seen 3 h ago".to_string())];
        let mut read: Vec<String> = Vec::new();
        let out = stage_rail(
            &order, &skipped, &mut no_groups(), &mut EnrollmentReads::new(false),
            &mut |n: &str| {
                read.push(n.to_string());
                Ok(())
            },
            &mut |_: &mut Stagger, n: &str, _: ()| match n {
                "node_1" => RailStep::Failed,
                "node_3" => RailStep::Stop("stopped before node_3".into()),
                _ => RailStep::Staged(pend(n)),
            },
            &mut |_: &str, line: &str| panic!("no read failed: {line}"),
        );
        assert_eq!(read, ["node_1", "node_2", "node_3"]);
        assert_eq!(out.failed, ["node_1"]);
        assert_eq!(out.pending.iter().map(|p| p.node.as_str()).collect::<Vec<_>>(), ["node_2"]);
        assert_eq!(out.held, ["node_3", "node_4"]);
        assert_eq!(out.stopped.as_deref(), Some("stopped before node_3"));
    }

    #[test]
    fn the_applier_goes_first_only_for_a_legacy_non_mac_node_with_an_applier_to_send() {
        assert!(applier_first_due(true, false, true));
        for (legacy, darwin, present) in [(false, false, true), (true, true, true), (true, false, false)] {
            assert!(!applier_first_due(legacy, darwin, present), "{legacy} {darwin} {present}");
        }
    }

    /// The old handshake went on to the full bundle after a refused applier
    /// or a missing report, and failed only when the node never fetched.
    #[test]
    fn the_full_bundle_follows_the_applier_unless_the_node_never_fetched() {
        for end in [
            ApplyEnd::Applied { rc: 0, msg: String::new(), refusal: None, at: None },
            ApplyEnd::Applied { rc: 2, msg: String::new(), refusal: None, at: None },
            ApplyEnd::LegacyUnconfirmed,
            ApplyEnd::NotReported { fetched: true },
        ] {
            assert!(full_bundle_follows(&end), "{end:?}");
        }
        assert!(!full_bundle_follows(&ApplyEnd::NotReported { fetched: false }));
    }

    #[test]
    fn every_end_has_an_outcome_and_a_reason() {
        assert_eq!(outcome_of(&ApplyEnd::Applied { rc: 0, msg: "ok".into(), refusal: None, at: None }).0, Outcome::Applied);
        let (o, why) = outcome_of(&ApplyEnd::Applied { rc: 3, msg: String::new(), refusal: None, at: None });
        assert_eq!(o, Outcome::Refused);
        assert!(why.contains("exit 3"), "{why}");
        // A named refusal gives that refusal's reason; a name of another code does not.
        let (_, why) = outcome_of(&ApplyEnd::Applied { rc: 76, msg: String::new(), refusal: Some("payload_for_other_node".into()), at: None });
        assert_eq!(why, format!("the applier refused the bundle (exit 76): {}",
            crate::commands::provision::apply_refusal_for(76, Some("payload_for_other_node")).why));
        assert!(why.contains("names another node"), "{why}");
        let (_, why) = outcome_of(&ApplyEnd::Applied { rc: 76, msg: String::new(), refusal: Some("bundle_shape".into()), at: None });
        assert!(why.ends_with(crate::commands::provision::apply_refusal(76).why), "{why}");
        assert_eq!(outcome_of(&ApplyEnd::LegacyUnconfirmed).0, Outcome::Unconfirmed);
        assert_eq!(outcome_of(&ApplyEnd::NotReported { fetched: true }).0, Outcome::NotReported);
        assert_eq!(outcome_of(&ApplyEnd::NotReported { fetched: false }).0, Outcome::NotFetched);
    }

    fn row(n: &str, o: Outcome, secs: u64) -> NodeOutcome {
        NodeOutcome { node: n.into(), outcome: o, why: format!("{} why", o.word()), elapsed_secs: secs }
    }

    /// The tester's run: the self node failed (never fetched), ctrl
    /// applied. Both have a line; a skipped node and a staging failure too;
    /// a node this stage never touched has none.
    #[test]
    fn every_touched_node_gets_a_row_in_order() {
        let order: Vec<String> = ["host8", "ctrl", "host6", "untouched", "Lenovo-P52s"].iter().map(|s| s.to_string()).collect();
        let skipped = vec![("host8".to_string(), "last seen 3 h ago".to_string())];
        let waited = vec![row("ctrl", Outcome::Applied, 95), row("Lenovo-P52s", Outcome::NotFetched, 600)];
        let failed = vec!["host6".to_string(), "Lenovo-P52s (self node)".to_string()];
        let rows = node_outcome_rows(&order, &skipped, &waited, &failed);
        let got: Vec<(&str, Outcome)> = rows.iter().map(|r| (r.node.as_str(), r.outcome)).collect();
        assert_eq!(got, [
            ("host8", Outcome::SkippedOffline),
            ("ctrl", Outcome::Applied),
            ("host6", Outcome::NotStaged),
            ("Lenovo-P52s", Outcome::NotFetched),
        ]);
        assert!(rows[0].why.contains("last seen 3 h ago"), "{:?}", rows[0]);
        // A self node that failed to STAGE (not waited on) is NotStaged.
        let rows = node_outcome_rows(&["me".to_string()], &[], &[], &["me (self node)".to_string()]);
        assert_eq!(rows.iter().map(|r| r.outcome).collect::<Vec<_>>(), [Outcome::NotStaged]);
    }

    #[test]
    fn the_table_has_one_line_per_node_with_outcome_seconds_and_why() {
        let lines = node_outcome_lines(&[row("ctrl-1", Outcome::Applied, 95), row("Lenovo-P52s", Outcome::NotFetched, 600)]);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("ctrl-1") && lines[0].contains("applied") && lines[0].contains("95s"), "{}", lines[0]);
        assert!(lines[1].contains("Lenovo-P52s") && lines[1].contains("not fetched") && lines[1].contains("600s") && lines[1].contains("why"), "{}", lines[1]);
    }

    /// Under `--stage-only` the child stages the applier and RETURNS before
    /// any fetch wait, and the provision verb then returns (scrubbing the
    /// work dir, which holds the signed full bundle) before staging it.
    #[test]
    fn stage_only_never_waits_for_the_applier() {
        let prov = crate::test_src::own_code(include_str!("provision.rs"));
        let saf = crate::test_src::fn_body(&prov, "fn stage_applier_first(");
        let ret = saf.find("if a.stage_only {\n                return (legacy, true);").expect("the stage-only return");
        let wait = saf.find("wait_bundle_fetched(g, &node, 600)").expect("the single-node wait remains");
        assert!(saf.find("poke_fetch(g, &node)").unwrap() < ret && ret < wait, "stage, poke, return; then (only without --stage-only) wait");
        assert!(saf.contains("applier_first_due(legacy, darwin, !apply.is_empty())"), "one decision");
        assert!(saf.contains("std::env::var(FULL_BUNDLE_ENV)"), "the restage after the applier stages the full bundle");
        let verb = crate::test_src::fn_body(&prov, "pub fn cluster_provision(");
        let early = verb.find("if applier_only {").expect("the early return");
        let scrub = verb[early..].find("scrub(&work);").map(|i| i + early).expect("the work dir is scrubbed");
        let staged = verb.find("stage_bundle(").expect("the full stage");
        assert!(early < scrub && scrub < staged && verb[early..staged].contains("return Ok(0);"), "{verb}");
        let first_for = crate::test_src::fn_body(&prov, "pub(crate) fn applier_first_for(");
        assert!(first_for.contains("applier_first_due("), "the parent reads the same decision");
    }

    /// The combined wait restages the full bundle of an applier-first node
    /// in a second round, with the env set only around that child.
    #[test]
    fn the_combined_wait_restages_the_full_bundle_after_the_applier() {
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        let w = crate::test_src::fn_body(&up, "fn wait_and_settle_nodes(");
        assert!(w.contains("if p.applier_first && full_bundle_follows(&end) {"), "{w}");
        assert!(w.find("restage_full_bundle(g, &n, p.legacy)").unwrap() < w.rfind("wait_nodes_applied_timed(g, &second").unwrap());
        let r = crate::test_src::fn_body(&up, "fn restage_full_bundle(");
        let set = r.find("std::env::set_var(super::provision::FULL_BUNDLE_ENV, \"1\")").unwrap();
        let child = r.find("provision_one(g, n, &[\"--stage-only\"])").unwrap();
        let unset = r.find("std::env::remove_var(super::provision::FULL_BUNDLE_ENV)").unwrap();
        assert!(set < child && child < unset, "{r}");
        let nodes = crate::test_src::fn_body(&up, "fn upgrade_nodes(");
        assert_eq!(nodes.matches("print_node_outcomes(g, &node_outcome_rows(").count(), 2, "both waits print the table");
        assert!(nodes.find("let read = super::provision::applier_first_for(g, n);").unwrap()
            < nodes.find("provision_one(g, n, &[\"--stage-only\"])").unwrap(), "read before staging");
    }
}

#[cfg(test)]
mod roll_marker_tests {
    use super::*;

    #[test]
    fn the_marker_is_one_timestamp() {
        assert_eq!(parse_roll("1794456735\n"), Some(1_794_456_735));
        assert_eq!(parse_roll(""), None);
        assert_eq!(parse_roll("0"), None);
        assert_eq!(parse_roll("yesterday"), None);
    }

    #[test]
    fn both_roll_stages_record_and_a_clean_nodes_stage_names_verify_wait() {
        let own = crate::test_src::own_code(include_str!("upgrade.rs"));
        assert_eq!(own.matches("record_roll();").count(), 2, "stack and nodes stages");
        assert!(own.contains("ui::guide(&[(VERIFY_AFTER_ROLL, VERIFY_AFTER_ROLL_WHY)]);"));
        assert_eq!(VERIFY_AFTER_ROLL, "noo cluster verify --wait");
    }
}

#[cfg(test)]
mod latest_redirect_tests {
    use super::latest_cli_from_location;

    #[test]
    fn only_a_final_noo_cli_tag_is_taken_from_the_redirect() {
        assert_eq!(latest_cli_from_location("https://github.com/o/r/releases/tag/noo-cli-v0.6.23").as_deref(), Some("0.6.23"));
        assert_eq!(latest_cli_from_location("https://github.com/o/r/releases/tag/noo-cli-v1.10.0/\r\n").as_deref(), Some("1.10.0"));
        for bad in [
            "https://github.com/o/r/releases/tag/stack-v0.6.23",
            "https://github.com/o/r/releases/tag/noo-cli-v0.6.24-rc.2",
            "https://github.com/o/r/releases/tag/noo-cli-v0.6",
            "https://github.com/o/r/releases/tag/noo-cli-v0.6.x",
            "https://github.com/o/r/releases",
            "",
        ] {
            assert_eq!(latest_cli_from_location(bad), None, "{bad}");
        }
    }

    /// resolve_latest asks the redirect before gh or the API.
    #[test]
    fn resolve_latest_tries_the_redirect_first() {
        let own = crate::test_src::own_code(include_str!("upgrade.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn resolve_latest(");
        let redirect = body.find("latest_via_redirect()").expect("the redirect lane");
        let gh = body.find("which(\"gh\")").expect("the gh lane");
        assert!(redirect < gh, "{body}");
    }
}

#[cfg(test)]
mod netns_reconcile_tests {
    use super::netns_unit_needs_install;
    use crate::netns_unit::State;

    #[test]
    fn the_stack_stage_installs_a_missing_stale_or_disabled_unit_on_systemd_only() {
        for s in [State::Missing, State::Stale, State::Disabled] {
            assert!(netns_unit_needs_install(true, s), "{s:?}");
            assert!(!netns_unit_needs_install(false, s), "no systemd: {s:?}");
        }
        assert!(!netns_unit_needs_install(true, State::Current));
    }

    /// The stack stage (also under --all) reconciles it with the other local
    /// state, before the launcher.
    #[test]
    fn the_stack_stage_calls_the_reconcile() {
        let own = crate::test_src::own_code(include_str!("upgrade.rs"));
        let body = crate::test_src::fn_body(&own, "fn upgrade_stack(");
        assert!(body.contains("reconcile_netns_unit(g, &roll.root);"), "{body}");
    }
}

/// The command that puts the slots back to compose's default after this
/// upgrade set one slot (i802).
pub(crate) const KEEP_FOUR_SLOTS: &str = "noo config set compose_env '{\"OLLAMA_EMBED_NUM_PARALLEL\":\"4\"}' && noo stack restart --force ollama-embed";

/// i802 (operator's decision): on a CPU-only CONTROLLER whose stack Ollama
/// runs compose's default of 4 slots because nothing ever set them, the
/// upgrade sets one slot (noomesh.yaml compose_env) and says so, with the
/// command that undoes it. A value set anywhere, a GPU box, an unreadable
/// config: nothing changes. Only the controller's stack roll calls this;
/// a node's upgrade never does.
fn reconcile_cpu_only_slots(g: &Globals, root: &std::path::Path) {
    let (cpu_only, readable, value) = crate::commands::cluster_verify::ollama_slots_setting_here(root);
    if !slots_upgrade_sets_one(cpu_only, readable, value.as_deref()) {
        return;
    }
    let path = root.join("noomesh.yaml");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    if std::fs::write(&path, set_compose_env_text(&text, "OLLAMA_EMBED_NUM_PARALLEL", "1")).is_err() {
        if !g.json {
            println!("{}", ui::note(&format!("could not write noomesh.yaml; one Ollama slot is still recommended: {}", crate::commands::cluster_verify::CPU_ONLY_SLOTS_REMEDY)));
        }
        return;
    }
    if !g.json {
        println!("{}", ui::note(&slots_changed_line()));
    }
}

/// The upgrade's own words for the change, with the undo.
pub(crate) fn slots_changed_line() -> String {
    format!(
        "changed: Ollama slots 4 -> 1 on this CPU-only box (noomesh.yaml compose_env). {}. To keep 4: {KEEP_FOUR_SLOTS}",
        crate::commands::cluster_verify::CPU_ONLY_SLOTS_ADVICE
    )
}

/// Set one slot only where nothing chose the slots on a CPU-only box.
pub(crate) fn slots_upgrade_sets_one(cpu_only: bool, readable: bool, value: Option<&str>) -> bool {
    cpu_only && readable && value.map(str::trim).filter(|v| !v.is_empty()).is_none()
}

/// `key: "value"` under the top-level `compose_env:` mapping of a
/// noomesh.yaml text, keeping every other line as it is (comments
/// included); the section is appended when absent.
pub(crate) fn set_compose_env_text(text: &str, key: &str, value: &str) -> String {
    let entry = |indent: &str| format!("{indent}{key}: \"{value}\"");
    let lines: Vec<&str> = text.lines().collect();
    if let Some(i) = lines.iter().position(|l| l.trim_end() == "compose_env:") {
        // The indent of the section's first child, else two spaces.
        let indent: String = lines[i + 1..]
            .iter()
            .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .filter(|l| l.starts_with(' '))
            .map(|l| l.chars().take_while(|c| *c == ' ').collect())
            .unwrap_or_else(|| "  ".to_string());
        let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        out.insert(i + 1, entry(&indent));
        return out.join("\n") + "\n";
    }
    let mut out = text.trim_end_matches('\n').to_string();
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!("compose_env:\n{}\n", entry("  ")));
    out
}

#[cfg(test)]
mod cpu_only_slots_upgrade_tests {
    use super::*;

    /// i802 (operator's decision): unset on a CPU-only box -> set and said;
    /// an explicit value (4 or anything) -> untouched; a GPU box -> untouched;
    /// unreadable config -> untouched.
    #[test]
    fn one_slot_is_set_only_where_nobody_chose_and_it_is_said() {
        assert!(slots_upgrade_sets_one(true, true, None));
        assert!(!slots_upgrade_sets_one(true, true, Some("4")), "an explicit 4 is the operator's");
        assert!(!slots_upgrade_sets_one(true, true, Some("2")));
        // A GPU box with a READABLE config and nothing set: only the CPU-only
        // gate keeps it at its slots (a mutant dropping the gate survived
        // while this case also read as unreadable).
        assert!(!slots_upgrade_sets_one(false, true, None), "a GPU box");
        assert!(!slots_upgrade_sets_one(true, false, None), "an unreadable config");
        let said = slots_changed_line();
        assert!(said.starts_with("changed: Ollama slots 4 -> 1") && said.contains("3x faster") && said.ends_with(KEEP_FOUR_SLOTS), "{said}");
        assert!(KEEP_FOUR_SLOTS.contains(r#""OLLAMA_EMBED_NUM_PARALLEL":"4""#));
    }

    #[test]
    fn the_key_goes_under_compose_env_and_nothing_else_moves() {
        let with = "# my config\ngateway:\n  url: x\ncompose_env:\n    NOO_IMAGE_TAG: \"v1\"  # pinned\nother: 1\n";
        let out = set_compose_env_text(with, "OLLAMA_EMBED_NUM_PARALLEL", "1");
        assert_eq!(out, "# my config\ngateway:\n  url: x\ncompose_env:\n    OLLAMA_EMBED_NUM_PARALLEL: \"1\"\n    NOO_IMAGE_TAG: \"v1\"  # pinned\nother: 1\n");
        let parsed: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
        assert_eq!(parsed["compose_env"]["OLLAMA_EMBED_NUM_PARALLEL"], serde_yaml::Value::from("1"));
        assert_eq!(parsed["compose_env"]["NOO_IMAGE_TAG"], serde_yaml::Value::from("v1"));
        let without = set_compose_env_text("gateway:\n  url: x\n", "OLLAMA_EMBED_NUM_PARALLEL", "1");
        assert_eq!(without, "gateway:\n  url: x\ncompose_env:\n  OLLAMA_EMBED_NUM_PARALLEL: \"1\"\n");
        assert_eq!(set_compose_env_text("", "K", "1"), "compose_env:\n  K: \"1\"\n");
    }

    /// Only the controller's stack roll changes it; a node's upgrade never does.
    #[test]
    fn only_the_controllers_stack_roll_sets_the_slots() {
        let own = crate::test_src::own_code(include_str!("upgrade.rs"));
        assert_eq!(own.matches("reconcile_cpu_only_slots(g, &roll.root);").count(), 1);
        let stack = crate::test_src::fn_body(&own, "fn upgrade_stack(");
        assert!(stack.contains("reconcile_cpu_only_slots(g, &roll.root);"), "{stack}");
        let nodes = crate::test_src::fn_body(&own, "fn upgrade_nodes(");
        assert!(!nodes.contains("reconcile_cpu_only_slots"), "a node's upgrade never touches it");
    }
}

/// The roll's node report for a node agent's stop drain (node-agent-go
/// stopdrain, option B of the 0.6.26 roll's chat 502).
#[cfg(test)]
mod drain_report_tests {
    use super::*;
    use serde_json::json;

    /// One line per rolled node whose stop DURING this roll hit the bound;
    /// nothing for a stop that drained cleanly, a stop before this roll, a
    /// node not in this roll, or an agent that never reported.
    #[test]
    fn a_stop_that_hit_the_bound_during_the_roll_gets_one_line() {
        let nodes = json!({"nodes": [
            {"id": "node_a", "last_stop": {"bound_hit": true, "cut_at_bound": 2, "oldest_age_secs": 41, "at_unix": 2000}},
            {"id": "node_b", "last_stop": {"bound_hit": false, "drained": 3, "at_unix": 2000}},
            {"id": "node_c", "last_stop": {"bound_hit": true, "cut_at_bound": 1, "oldest_age_secs": 33, "at_unix": 900}},
            {"id": "node_d"},
            {"id": "elsewhere", "last_stop": {"bound_hit": true, "cut_at_bound": 1, "at_unix": 2000}},
        ]});
        let order: Vec<String> = ["node_a", "node_b", "node_c", "node_d"].iter().map(|s| s.to_string()).collect();
        let lines = drain_bound_hits(&nodes, &order, 1000);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("node_a: its agent's stop cut 2 streaming answer(s) at the 30 s drain bound (oldest 41 s old)"), "{}", lines[0]);
        // The bare-array shape of /api/cluster/nodes reads the same.
        let bare = nodes["nodes"].clone();
        assert_eq!(drain_bound_hits(&bare, &order, 1000), lines);
    }

    #[test]
    fn the_nodes_stage_prints_it_after_the_table() {
        let code = include_str!("upgrade.rs");
        let body = crate::test_src::fn_body(code, "fn upgrade_nodes(");
        let table = body.find("print_node_outcomes(g, &node_outcome_rows(&order, &skipped, &waited, &failed));").expect("the table");
        let report = body.find("print_node_reports(g, &order, roll_started, &before);").expect("the drain report");
        assert!(table < report, "after the table");
        assert!(body.find("let roll_started").expect("the roll's start") < table);
    }
}

/// The roll's report of the nodes whose driver lost the GPU.
#[cfg(test)]
mod gpu_lost_nodes_tests {
    use super::*;
    use serde_json::{json, Value};

    const HEARD: &str = "1970-01-01T00:33:20Z"; // 2000
    const SINCE: u64 = 1000;

    fn node(id: &str, heard: &str, gc: Value) -> Value {
        json!({"id": id, "last_heartbeat": heard, "gpu_contention": gc})
    }

    fn lost_gc() -> Value {
        json!({"state": "free", "method": "not-measured", "unmeasured": "driver-lost",
               "unmeasured_detail": "Unable to determine the device handle"})
    }

    fn gone(node: &str, detail: &str, before_roll: bool) -> GpuLost {
        GpuLost { node: node.into(), detail: detail.into(), before_roll }
    }

    /// Only a node of this roll, heard since it began, whose driver lost the
    /// card: not a slow probe, a node without a report, or an old record.
    #[test]
    fn a_node_whose_driver_lost_the_gpu_is_named_with_the_reason() {
        let after = json!({"nodes": [
            node("node_a", HEARD, lost_gc()),
            node("node_b", HEARD, json!({"state": "free", "method": "nvidia-smi"})),
            node("node_c", HEARD, json!({"method": "not-measured", "unmeasured": "probe-timeout"})),
            node("node_d", "1970-01-01T00:15:00Z", lost_gc()), // 900
            json!({"id": "node_e", "last_heartbeat": HEARD}),
            node("node_f", HEARD, json!({"unmeasured": "driver-lost"})),
            node("elsewhere", HEARD, lost_gc()),
        ]});
        let order: Vec<String> = ["node_a", "node_b", "node_c", "node_d", "node_e", "node_f"].iter().map(|s| s.to_string()).collect();
        let want = vec![
            gone("node_a", "Unable to determine the device handle", false),
            gone("node_f", "no detail", false),
        ];
        assert_eq!(gpu_lost_nodes(&[], &after, &order, SINCE), want);
        // The bare-array shape of /api/cluster/nodes reads the same.
        assert_eq!(gpu_lost_nodes(&[], &after["nodes"], &order, SINCE), want);
    }

    /// The first beat of a restarted agent says nothing of the GPU yet: the
    /// record from before the roll names the node, and the line says so.
    #[test]
    fn a_node_that_has_not_looked_again_is_named_for_its_report_before_the_roll() {
        let order = vec!["node_a".to_string(), "node_b".to_string()];
        let before = vec![
            ("node_a".to_string(), Some(node("node_a", "1970-01-01T00:15:00Z", lost_gc()))),
            ("node_b".to_string(), None),
        ];
        let after = json!({"nodes": [
            node("node_a", HEARD, json!({"state": "free", "method": "not-measured"})),
            node("node_b", HEARD, json!({"state": "free", "method": "not-measured"})),
        ]});
        let want = vec![gone("node_a", "Unable to determine the device handle", true)];
        assert_eq!(gpu_lost_nodes(&before, &after, &order, SINCE), want);
        // The records at the end could not be read.
        assert_eq!(gpu_lost_nodes(&before, &Value::Null, &order, SINCE), want);
        assert!(want[0].line().starts_with("node_a: before this roll it reported"), "{}", want[0].line());
        assert!(!want[0].line().contains("cannot start"), "a report from before the roll says nothing of now");
    }

    #[test]
    fn a_report_since_the_roll_began_goes_before_the_older_one() {
        let order = vec!["node_a".to_string()];
        let before = vec![("node_a".to_string(), Some(node("node_a", HEARD, json!({"unmeasured": "driver-lost"}))))];
        let after = json!({"nodes": [node("node_a", HEARD, lost_gc())]});
        let got = gpu_lost_nodes(&before, &after, &order, SINCE);
        assert_eq!(got, vec![gone("node_a", "Unable to determine the device handle", false)]);
        assert!(got[0].line().contains("cannot start until node_a is rebooted"), "{}", got[0].line());
    }

    /// Both ends of the stage print it after their table, from records read
    /// before anything is staged.
    #[test]
    fn both_paths_of_the_nodes_stage_print_it_after_the_table() {
        let code = include_str!("upgrade.rs");
        let body = crate::test_src::fn_body(code, "fn upgrade_nodes(");
        let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("{s} not in upgrade_nodes"));
        let own_before = at("let before = [(me.clone(), super::provision::live_node_record(g, &me))];");
        let own_stage = at("upgrade_self_node(g, &me, &mut failed, &mut pending, &mut reads);");
        let own_table = at("print_node_outcomes(g, &node_outcome_rows(std::slice::from_ref(&me), &[], &waited, &failed));");
        let own_report = at("print_node_reports(g, std::slice::from_ref(&me), roll_started, &before);");
        assert!(own_before < own_stage && own_stage < own_table && own_table < own_report);
        let all_before = at("let mut before = records.clone();");
        let all_stage = at("provision_one(g, n, &[\"--stage-only\"])");
        let all_table = at("print_node_outcomes(g, &node_outcome_rows(&order, &skipped, &waited, &failed));");
        let all_report = at("print_node_reports(g, &order, roll_started, &before);");
        assert!(all_before < all_stage && all_stage < all_table && all_table < all_report);
        let reports = crate::test_src::fn_body(code, "fn print_node_reports(");
        assert!(reports.contains("print_drain_bound_hits(g, &after, order, since_unix);"));
        assert!(reports.contains("print_gpu_lost_nodes(g, &gpu_lost_nodes(before, &after, order, since_unix));"));
    }
}

/// The roll's tail: post-apply checks judged from the apply report and run
/// together, and the seats staged before the node phase.
#[cfg(test)]
mod roll_settle_tests {
    use super::*;
    use crate::commands::cluster_verify::RecordSeen;
    use crate::commands::provision::{ApplyEnd, PendingApply};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn pend(n: &str) -> PendingApply {
        PendingApply { node: n.to_string(), sha: "s".into(), legacy: false, applier_first: false }
    }

    fn applied(rc: i64, at: Option<i64>) -> Option<(ApplyEnd, u64)> {
        Some((ApplyEnd::Applied { rc, msg: String::new(), refusal: None, at }, 3))
    }

    /// Guards `prefetch_post_apply_records`' `par_map(&work, ...)`: six nodes'
    /// checks (each a simulated 15 s) are in flight together, so the tail is
    /// about one node's time, not six. A serial loop peaks at 1 in flight and
    /// fails; the answers sit at their input indices whatever finishes first.
    #[test]
    fn six_nodes_post_apply_checks_run_together_and_come_back_in_order() {
        let names = ["n1", "n2", "n3", "n4", "n5", "n6"];
        let pending: Vec<PendingApply> = names.iter().map(|n| pend(n)).collect();
        let settled: Vec<_> = (0..6).map(|i| applied(0, Some(1000 + i as i64))).collect();
        let (in_flight, peak, all_in) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicBool::new(false));
        let simulated_secs = AtomicUsize::new(0);
        let out = prefetch_post_apply_records(&settled, &pending, None, &|node, since| {
            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            if now == 6 { all_in.store(true, Ordering::SeqCst); }
            // Hold this check "open" until every check has started (a serial
            // run never gets there; the bound keeps a failure from hanging).
            let mut spins = 0u64;
            while !all_in.load(Ordering::SeqCst) && spins < 50_000_000 { std::thread::yield_now(); spins += 1; }
            simulated_secs.fetch_add(15, Ordering::SeqCst);
            in_flight.fetch_sub(1, Ordering::SeqCst);
            RecordSeen { record: Some(serde_json::json!({"id": node, "since": since})), heard: true }
        });
        assert_eq!(peak.load(Ordering::SeqCst), 6, "all six waits overlap: 6 x 15 s of waiting costs one 15 s");
        assert_eq!(simulated_secs.load(Ordering::SeqCst), 90);
        for (i, n) in names.iter().enumerate() {
            let rec = out[i].as_ref().expect("an applied node is checked").record.clone().unwrap();
            assert_eq!(rec["id"], *n, "answers sit at their node's index");
            assert_eq!(rec["since"], 1000 + i as i64, "each judged from ITS apply instant");
        }
    }

    /// Guards the filter in `prefetch_post_apply_records`: only exit-0 applies
    /// are waited for early, and never the controller's own node (its hostd
    /// restart runs in order, and its record is read after it).
    #[test]
    fn only_applied_non_self_nodes_are_checked_early() {
        let pending: Vec<PendingApply> = ["a", "me", "refused", "unreported", "b"].iter().map(|n| pend(n)).collect();
        let settled = vec![applied(0, Some(10)), applied(0, Some(11)), applied(2, Some(12)), None, applied(0, None)];
        let out = prefetch_post_apply_records(&settled, &pending, Some("me"), &|node, _| RecordSeen { record: Some(serde_json::json!({"id": node})), heard: true });
        let got: Vec<bool> = out.iter().map(|o| o.is_some()).collect();
        assert_eq!(got, [true, false, false, false, true]);
        // An outcome with no apply report (legacy fetcher, nothing reported) has
        // no apply instant to judge from: it is never checked early.
        let pending: Vec<PendingApply> = ["legacy", "silent"].iter().map(|n| pend(n)).collect();
        let settled = vec![Some((ApplyEnd::LegacyUnconfirmed, 3)), Some((ApplyEnd::NotReported { fetched: true }, 3))];
        let out = prefetch_post_apply_records(&settled, &pending, None, &|node, _| RecordSeen { record: Some(serde_json::json!({"id": node})), heard: true });
        assert!(out.iter().all(|o| o.is_none()), "no report, no early check");
    }

    /// Guards the premise `applied_at` is a safe instant: on every applier path
    /// the apply report is posted AFTER the agent was restarted, so a heartbeat
    /// stamped after the report cannot come from the old process. Linux: the
    /// applier restarts the agent synchronously and the fetcher reports after
    /// the applier returns. macOS: the apply boots out, bootstraps and
    /// kickstarts the agent before it returns, and the report follows it; the
    /// only detached helper there removes the FETCH daemon. Where the agent is
    /// not restarted at all there is one process, old and new alike. If any
    /// of these orders is reversed, the early check must not use `applied_at`.
    #[test]
    fn the_apply_report_follows_the_agent_restart_on_every_applier_path() {
        if let Some(p) = crate::test_support::repo_file_or_skip("scripts/noo-apply.sh") {
            let apply = std::fs::read_to_string(p).expect("noo-apply.sh");
            let restart = apply.find("elif [ \"$need_restart\" = 1 ]; then\n    systemctl restart noo-node-agent\n").expect("the agent restart");
            assert!(apply[restart..].contains("systemctl is-active noo-node-agent"), "and it waits for the agent");
            for deferred in ["restart noo-node-agent &\n", "restart --no-block", "systemctl --no-block restart noo-node-agent"] {
                assert!(!apply.contains(deferred), "the restart is synchronous: {deferred}");
            }
        }
        if let Some(p) = crate::test_support::repo_file_or_skip("scripts/noo-fetch.sh") {
            let fetch = std::fs::read_to_string(p).expect("noo-fetch.sh");
            let run = fetch.find("if /usr/local/bin/noo-apply \"$TMP/bundle.tar\" > \"$TMP/apply.log\" 2>&1; then rc=0").expect("the apply");
            let ok = run + fetch[run..].find("    report 0\n").expect("the success report");
            assert!(run < ok, "the success report follows the applier's return");
            assert!(!fetch[..run].contains("report 0"), "no success report before the apply");
        }
        let nf = crate::test_src::own_code(include_str!("node_fetch.rs"));
        let fetch = crate::test_src::fn_body(&nf, "pub fn node_fetch(");
        let apply_at = fetch.find("match darwin_apply(&blob, &base, &user, &node, as_root) {").expect("the Mac apply");
        let report_at = fetch.find("report(0, &format!(\"{msg}{}\", release_check_note(&base, as_root)));").expect("the Mac success report");
        assert!(apply_at < report_at, "the Mac report follows the apply");
        let da = crate::test_src::fn_body(&nf, "pub(crate) fn darwin_apply(");
        let out = da.find("launchctl(&[\"bootout\", &target])").expect("bootout");
        let boot = da.find("launchctl(&[\"bootstrap\", \"system\", &daemon_plist])").expect("bootstrap");
        let kick = da.find("launchctl(&[\"kickstart\", \"-k\", &target])").expect("kickstart");
        assert!(out < boot && boot < kick, "the agent is restarted inside the apply");
        assert!(!da.contains(".spawn("), "no detached restart of the agent inside the Mac apply");
        assert!(fetch.contains("/bin/sleep 3; {LAUNCHCTL} bootout system/{FETCH_LABEL}"), "the detached helper boots out the fetch daemon");
        assert!(!fetch.contains("bootout system/{AGENT_LABEL}"), "never the agent");
    }

    /// Guards where the early waits sit: inside the combined apply wait, and
    /// before the Mac leaves wait, which runs after the nodes table (its own
    /// restage is a separate apply, judged from its own report).
    #[test]
    fn the_early_waits_sit_before_the_mac_leaves_wait() {
        let up = up_src();
        let n = crate::test_src::fn_body(&up, "fn upgrade_nodes(");
        let settle = n.find("wait_and_settle_nodes(g, &pending, me.as_deref(), &mut failed, report_wait)").expect("the combined wait");
        let leaves = n.find("mac_leaves_pass(g, &waiting, leaf_budget, report_wait)").expect("the leaves wait");
        assert!(settle < leaves, "the nodes settle, then the Mac leaves wait");
        let w = crate::test_src::fn_body(&up, "fn wait_and_settle_nodes(");
        assert!(!w.contains("mac_leaves_pass("), "the early waits do not reach into the leaves pass");
        let m = crate::test_src::fn_body(&up, "fn mac_leaves_pass(");
        assert!(!m.contains("prefetch_post_apply_records("), "the leaves restage is judged by its own report, one node at a time");
    }

    /// Guards the call order in `wait_and_settle_nodes`: every wait runs
    /// before the print loop starts, the loop still walks `pending` in order
    /// and settles one node at a time, and the waits print nothing, so one
    /// node's lines are never interleaved with another's.
    #[test]
    fn the_waits_run_before_the_print_loop_which_keeps_node_order() {
        let up = crate::test_src::own_code(include_str!("upgrade.rs"));
        let w = crate::test_src::fn_body(&up, "fn wait_and_settle_nodes(");
        let pre = w.find("prefetch_post_apply_records(").expect("the early waits");
        let loop_at = w.find("for (i, p) in pending.iter().enumerate() {\n        let n = p.node.clone();").expect("the print loop walks pending in order");
        let settle = w.find("settle_end(g, &n, end, is_self, seen[i].take(), report_wait)").expect("one settle per node, in the loop");
        assert!(pre < loop_at && loop_at < settle, "{w}");
        assert!(w.find("wait_nodes_applied_timed(g, &second").unwrap() < pre, "after the second round too");
        let pf = crate::test_src::fn_body(&up, "fn prefetch_post_apply_records(");
        assert!(pf.contains("par_map(&work,"), "bounded, together: {pf}");
        for printer in ["ui::", "println!", "print!(", "say("] {
            assert!(!pf.contains(printer), "the early waits print nothing ({printer})");
        }
        let cv = crate::test_src::own_code(include_str!("cluster_verify.rs"));
        let aw = crate::test_src::fn_body(&cv, "pub(crate) fn await_record_since(");
        assert!(!aw.contains("ui::") && !aw.contains("println!"), "nor does the wait itself");
    }

    /// Guards where the instant comes from: the report's stamp is read where
    /// the wait first sees `applied`, and the post-apply wait judges from it,
    /// not from the time its turn came (`PostApply::from_now`).
    #[test]
    fn the_post_apply_wait_is_judged_from_the_apply_report() {
        let prov = crate::test_src::own_code(include_str!("provision.rs"));
        let wait = crate::test_src::fn_body(&prov, "fn wait_applied_timed_via(");
        assert!(wait.contains("st.get(\"applied_at\")") && wait.contains("post_apply_since("), "{wait}");
        assert!(wait.find("post_apply_since(").unwrap() < wait.find("ends[i] = Some(ApplyEnd::Applied { rc, msg, refusal, at })").unwrap());
        let up = up_src();
        let settle = crate::test_src::fn_body(&up, "fn settle_end(");
        assert!(settle.contains("since: at.unwrap_or_else(super::cluster_verify::now_unix)"), "{settle}");
        assert!(settle.contains("after_remote_applied_at(g, n, &msg, &post)") && settle.contains("after_self_applied_at(g, n, &msg, &post)"), "{settle}");
        let cv = crate::test_src::own_code(include_str!("cluster_verify.rs"));
        let v = crate::test_src::fn_body(&cv, "pub(crate) fn verify_node_after_apply(");
        assert!(!v.contains("let since = now_unix()"), "the turn's own clock is not the instant");
        assert!(v.contains("await_node_record(g, node, post.since)"), "{v}");
    }

    fn up_src() -> String {
        crate::test_src::own_code(include_str!("upgrade.rs"))
    }

    /// Guards the seat order: staged after the CLI assets upload (and so
    /// after the stack stage that precedes `upgrade_nodes`), before the
    /// nodes loop stages anything; reported where the Seats stage always was
    /// (after the nodes); and `--no-seats` stages nothing early and waits for
    /// nothing later.
    #[test]
    fn seats_are_staged_after_the_assets_and_before_the_nodes_and_reported_after() {
        let up = up_src();
        let n = crate::test_src::fn_body(&up, "fn upgrade_nodes(");
        let assets = n.find("upload_cli_assets(g, toks);").expect("assets upload");
        let early = n.find("crate::commands::kiosk_seat::stage_seats_early(g)").expect("early seat staging");
        let first_node = n.find("provision_one(g, n, &[\"--stage-only\"])").expect("the nodes loop");
        assert!(assets < early && early < first_node, "{n}");
        assert!(n.contains("if let Some(slot) = early_seats {"), "no slot, no early staging");
        let f = crate::test_src::fn_body(&up, "fn run_fleet_stages(");
        let stack = f.find("upgrade_stack(g,").expect("stack stage");
        let nodes = f.find("rc = upgrade_nodes(g, allow_unserved, if seats { Some(&mut early_seats) } else { None }, &mut notice)?;").expect("--no-seats passes no slot");
        let report = f.find("crate::commands::kiosk_seat::upgrade_seats(g, early_seats)").expect("the Seats stage");
        assert!(stack < nodes && nodes < report, "{f}");
        assert!(f[nodes..report].contains("if seats {\n"), "the later stage is gated by the same flag");
        // `--no-seats` clears `seats` for an `--all`/`--nodes` run.
        assert!(up.contains("let seats = seats_only || (nodes && !no_seats);"));
        let ks = crate::test_src::own_code(include_str!("kiosk_seat.rs"));
        let st = crate::test_src::fn_body(&ks, "pub(crate) fn stage_seats_early(");
        assert!(st.contains("stage_seat(g, s)") && !st.contains("println!") && !st.contains("ui::"), "staging early prints nothing: {st}");
        let late = crate::test_src::fn_body(&ks, "pub(crate) fn upgrade_seats(");
        assert!(late.find("early_staged.as_mut().and_then(|it| it.next())").unwrap() < late.find("None => stage_seat(g, s)").unwrap(), "{late}");
        assert!(late.find("wait_applied_via(").unwrap() > late.find("ui::phase(\"Seats\")").unwrap(), "the wait and verdict stay under the Seats heading");
    }
}
