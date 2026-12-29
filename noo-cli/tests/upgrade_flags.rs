// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo upgrade` flags that end in a usage error (exit 2) before anything is
//! read or changed. Every run also passes `--check` (which only reads) and
//! names an unreachable release mirror, so a run that got past the flags
//! would still install nothing.

#[path = "common/scratch_dir.rs"]
mod scratch_dir;
use scratch_dir::ScratchDir;

use std::process::{Command, Output, Stdio};

fn upgrade(args: &[&str]) -> Output {
    let home = ScratchDir::new("noo-upgrade-flags");
    let repo = home.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    Command::new(env!("CARGO_BIN_EXE_noo"))
        .args(["upgrade", "--check"])
        .args(args)
        .env_clear()
        .env("HOME", &*home)
        .env("PATH", "/usr/bin:/bin")
        .env("NOO_REPO_ROOT", &repo)
        .env("NOO_CLI_BASE_URL", "http://127.0.0.1:9")
        .stdin(Stdio::null())
        .output()
        .expect("run noo binary")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn keep_served_with_a_flag_that_accepts_the_gap_is_a_usage_error() {
    for other in ["--allow-unserved", "--allow-sole-server"] {
        let o = upgrade(&["--all", "--keep-served", other]);
        let err = text(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{other}: {err}");
        assert!(err.contains(&format!("--keep-served and {other} contradict each other")), "{err}");
    }
}

/// `--keep-served` judges the nodes a roll takes: without a node phase it is
/// a usage error, not a flag that does nothing.
#[test]
fn keep_served_without_a_node_phase_is_a_usage_error() {
    let cases: [&[&str]; 4] = [&[], &["--stack"], &["--seats"], &["--stack", "--seats"]];
    for stages in cases {
        let mut args = stages.to_vec();
        args.push("--keep-served");
        let o = upgrade(&args);
        let err = text(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{stages:?}: {err}");
        assert!(err.contains("--keep-served applies to the node roll only (--nodes or --all)"), "{stages:?}: {err}");
    }
}

/// A pinned older version runs the roll by its own rules, so `--keep-served`
/// is refused before the CLI is swapped.
#[test]
fn keep_served_with_an_older_pinned_version_is_a_usage_error() {
    let o = upgrade(&["--all", "--keep-served", "--version", "0.0.1"]);
    let err = text(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(err.contains("--keep-served cannot be given with a --version older than this CLI"), "{err}");
    assert!(err.contains("--allow-sole-server"), "{err}");
}

/// The retired flag is accepted and prints one line; the exit here is the
/// `--seats --no-seats` contradiction's, reached after it.
#[test]
fn the_retired_flag_prints_its_note() {
    let o = upgrade(&["--allow-sole-server", "--seats", "--no-seats"]);
    let (out, err) = (text(&o.stdout), text(&o.stderr));
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(err.contains("--seats and --no-seats contradict each other"), "{err}");
    assert_eq!(out.matches("--allow-sole-server is deprecated and does nothing").count(), 1, "{out}");
}
