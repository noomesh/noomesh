// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The start of both processes, run for real over cluster TLS material that
//! cannot be used: `main()` in a child process, with its own environment and
//! a directory of its own, and what it returned and logged.
//!
//! The child is this test binary running one test. What `main()` returns is
//! printed after [`RETURNED`]. Its `noomesh.yaml` does not parse, so a gateway
//! that gets past its start checks stops at the config, before a database.

use std::path::Path;
use std::process::Command;

use crate::tls::cluster_client_material_tests::{file, with_settings, Files};

/// Set in the child only.
const CHILD: &str = "NOO_TEST_START_CHILD";
const RETURNED: &str = "MAIN RETURNED: ";

/// Run `test` of this file alone in a child process. `first` is its first
/// argument (`main()` reads it; to the test runner it is a name no test has).
fn child(test: &str, first: Option<&str>, files: &Files, settings: [Option<&Path>; 3], env: &[(&str, &str)]) -> String {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(first)
        .args(["--exact", &format!("start_check_tests::{test}"), "--nocapture"])
        .env_clear()
        .current_dir(&files.dir)
        .env("HOME", &files.dir)
        // `main()` runs on a test thread here, whose stack is smaller.
        .env("RUST_MIN_STACK", "33554432")
        .env(CHILD, "1")
        .envs(env.iter().copied());
    for (var, path) in ["NOO_TLS_CA", "NOO_TLS_CERT", "NOO_TLS_KEY"].into_iter().zip(settings) {
        if let Some(p) = path {
            cmd.env(var, p);
        }
    }
    let out = cmd.output().unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && said.contains("1 passed"), "the child did not run its test: {said}");
    said
}

/// The child's half: `main()` itself.
fn run_main() {
    match crate::main() {
        Ok(()) => println!("{RETURNED}ok"),
        Err(e) => println!("{RETURNED}{e}"),
    }
}

fn returned(said: &str) -> &str {
    let at = said.find(RETURNED).unwrap_or_else(|| panic!("main() did not return: {said}"));
    said[at + RETURNED.len()..].lines().next().unwrap_or("")
}

/// Whether the log has an ERROR record that carries the refusal.
fn logged_refusal(said: &str) -> bool {
    said.lines().any(|l| l.contains("\"level\":\"ERROR\"") && l.contains("refusing to start: "))
}

#[test]
fn the_gateway_refuses_to_start_over_material_it_cannot_use() {
    if std::env::var_os(CHILD).is_some() {
        return run_main();
    }
    let f = Files::new("gateway-start");
    file(&f.dir, "noomesh.yaml", "services: [");
    let run = |ca, cert, key| child("the_gateway_refuses_to_start_over_material_it_cannot_use", None, &f, [ca, cert, key], &[]);
    let (ca, cert, key) = (Some(f.ca.as_path()), Some(f.cert.as_path()), Some(f.key.as_path()));
    for (what, said, named) in [
        ("CA holds no certificate", run(Some(f.junk.as_path()), cert, key), ["cluster TLS material is configured", "NOO_TLS_CA at"]),
        ("key of another certificate", run(ca, cert, Some(f.other_key.as_path())), ["cluster TLS material is configured", "NOO_TLS_KEY at"]),
        ("CA unset", run(None, cert, key), ["its TLS material is not usable", "NOO_TLS_CA is unset"]),
    ] {
        let e = returned(&said);
        assert!(e.starts_with("refusing to start: ") && named.iter().all(|n| e.contains(n)), "{what}: {said}");
        assert!(logged_refusal(&said), "{what}: the log does not say so: {said}");
    }
    // The control: usable material passes both checks and stops at the config.
    let said = run(ca, cert, key);
    assert!(returned(&said) != "ok" && !said.contains("refusing to start"), "{said}");
}

#[test]
fn the_harness_refuses_to_start_over_material_it_cannot_use() {
    if std::env::var_os(CHILD).is_some() {
        return run_main();
    }
    let f = Files::new("harness-start");
    // The bus it is told of: nothing may reach it before the check.
    let bus = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    bus.set_nonblocking(true).unwrap();
    let url = format!("tls://127.0.0.1:{}", bus.local_addr().unwrap().port());
    let env = [
        ("NODE_ID", "node_a"),
        ("NOO_GATEWAY_URL", "https://localhost:1"),
        ("NATS_URL", url.as_str()),
        ("NATS_NODE_USER", "node_a"),
        ("NATS_NODE_PASSWORD", "pw"),
        ("NOO_HARNESS_MODEL_URL", "https://localhost:1"),
        ("NOO_HARNESS_MODEL", "m"),
    ];
    let run = |ca, cert, key| child("the_harness_refuses_to_start_over_material_it_cannot_use", Some("harness"), &f, [ca, cert, key], &env);
    let (ca, cert, key) = (Some(f.ca.as_path()), Some(f.cert.as_path()), Some(f.key.as_path()));
    for (what, said, named) in [
        ("CA holds no certificate", run(Some(f.junk.as_path()), cert, key), "NOO_TLS_CA at"),
        ("pair without a CA", run(None, cert, key), "NOO_TLS_CA is not set"),
    ] {
        let e = returned(&said);
        assert!(e.starts_with("refusing to start: ") && e.contains(named), "{what}: {said}");
        assert!(logged_refusal(&said), "{what}: the log does not say so: {said}");
        assert!(bus.accept().is_err(), "{what}: it dialled the bus first");
    }
    // The control: usable material passes the check and dials the bus.
    let said = run(ca, cert, key);
    assert!(!said.contains("refusing to start"), "{said}");
    assert!(bus.accept().is_ok(), "the control did not dial the bus: {said}");
}

/// Each shared cluster client, as the process gets it, over a CA that cannot
/// be used: the call is refused here, naming the file. In a child, because
/// each is built once per process.
#[tokio::test(flavor = "multi_thread")]
async fn every_shared_cluster_client_refuses_over_material_it_cannot_use() {
    const TEST: &str = "every_shared_cluster_client_refuses_over_material_it_cannot_use";
    if std::env::var_os(CHILD).is_none() {
        let f = Files::new("shared-clients");
        child(TEST, None, &f, [Some(&f.junk), Some(&f.cert), Some(&f.key)], &[]);
        return;
    }
    use crate::tls::loopback_verification_tests::{issue, serve};
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (_, leaf) = issue("shared clients CA", "localhost");
    for (name, client) in [
        ("cluster_client", crate::tls::cluster_client()),
        ("cluster_stream_client", crate::tls::cluster_stream_client()),
        ("failover_client", crate::tls::failover_client()),
        ("loopback_client", crate::tls::loopback_client()),
    ] {
        let port = serve(&leaf).await;
        let e = client.get(format!("https://localhost:{port}/health")).send().await.expect_err(name);
        assert!(crate::tls::is_cluster_material_refusal(&e), "{name}: {e:?}");
        assert!(format!("{e:?}").contains("junk.pem"), "{name}: {e:?}");
    }
}

/// The migration connection gets its DSN with the install's material, or an
/// error that names the setting.
#[test]
fn the_migration_dsn_is_refused_over_material_it_cannot_use() {
    let f = Files::new("migration-dsn");
    let dsn = || {
        std::env::set_var("NOO_MIGRATIONS_DSN", "postgresql+asyncpg://u:p@postgres:5432/db");
        let dsn = crate::mesh_migrate::migration_dsn();
        std::env::remove_var("NOO_MIGRATIONS_DSN");
        dsn
    };
    for (what, ca, cert, key, named) in f.unusable() {
        let e = with_settings(ca, cert, key, dsn).err().unwrap_or_else(|| panic!("{what}: a DSN was given"));
        assert!(e.contains(named) && e.contains("cannot be used"), "{what}: {e}");
    }
    let ok = f.with_valid(dsn).unwrap();
    assert!(ok.starts_with("postgresql://u:p@postgres:5432/db?sslmode=verify-full&"), "{ok}");
}
