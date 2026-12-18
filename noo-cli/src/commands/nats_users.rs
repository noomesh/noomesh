// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo cluster nats-users render` and `noo cluster nats-creds rotate` —
//! stage 2 of an earlier release.
//!
//! # What this is for
//!
//! The bus had ONE user/password. The gateway, the workers, trellion and
//! every node presented it. A worker node holding that credential can dispatch
//! jobs to any GPU, subscribe to `worker.>` and read every prompt, answer
//! inference discovery for another node, or purge a stream. Per-principal
//! credentials with subject permissions are the fix; this module mints them
//! and renders the server-side block. Since an earlier release they are the ONLY
//! users: the shared principal is never rendered, and the rendered file
//! references no environment variable at all.
//!
//! # Three rules this module exists to obey
//!
//! 1. **Nodes come from the gateway REGISTRY, never a file.** `noo cluster
//!    reconnect` read the deleted ansible inventory as its only node source
//!    and reported success having done nothing (fixed 2026-09-04). There is
//!    no inventory path in this file, deliberately. [`nodes_from_registry`]
//!    parses `/api/cluster/nodes` and nothing else.
//!
//! 2. **Minting is not delivering.** `security pki issue-node` wrote the
//!    controller's disk, touched no node, and read as if the job were done —
//!    a node ran for hours on a certificate nobody had delivered. So the
//!    default verb here mints AND stages AND waits for the node's own apply
//!    report, and exits non-zero if the node does not confirm. `--mint-only`
//!    is the deliberate exception and prints `delivered: false`.
//!
//! 3. **The rendered config carries no recoverable secret.** Passwords go
//!    into the sops store; `users.conf` gets the bcrypt hash NATS verifies
//!    against (`nats server passwd` parity). That is what makes the rendered
//!    file safe to commit and safe to mount read-only into the container,
//!    and it removes the "who can read the file" question entirely.

use std::collections::BTreeMap;

use crate::output::{fail, ExitCode};
use crate::ui::{self, Glyph};
use crate::{Globals, Unhandled};

/// The one account. Isolation comes from per-user permissions, not from
/// separate accounts, because the gateway, the workers and the nodes share
/// the same JetStream streams and KV buckets.
const ACCOUNT: &str = "NOO";

/// Where the rendered block lands, relative to the repo root.
/// `nats-tls.conf` (the only NATS config) `include`s it by this basename.
pub const USERS_CONF: &str = "monitoring/nats/users.conf";

// ── password minting ─────────────────────────────────────────────────────

/// A NATS password: 32 chars, alphanumeric, **leading letter**.
///
/// Alphanumeric-with-a-leading-letter is not cosmetic. The NATS config
/// parser treats an unquoted token specially depending on how it starts —
/// a leading `$` is a variable reference, a leading digit starts a number —
/// and a password that round-trips through an env var, a dotenv line and a
/// config file has three chances to be mangled. Restricting the alphabet
/// costs ~5 bits against a 32-char secret and removes the whole class.
///
/// Entropy comes from the same CSPRNG the secret registry mints with
/// (`security_local::token_urlsafe` → `/dev/urandom`), re-mapped onto the
/// smaller alphabet by rejection rather than by modulo, so the distribution
/// stays flat.
pub fn mint_password() -> String {
    const ALPHA: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
    const ALNUM: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(32);
    while out.len() < 32 {
        // token_urlsafe is base64url over urandom: uniform over its own
        // alphabet, so keeping only the characters we want (and discarding
        // '-'/'_') is rejection sampling, not a biased fold.
        for c in crate::commands::security_local::token_urlsafe(48).chars() {
            let set = if out.is_empty() { ALPHA } else { ALNUM };
            if set.contains(&(c as u8)) {
                out.push(c);
                if out.len() == 32 {
                    break;
                }
            }
        }
    }
    out
}

/// The bcrypt hash NATS stores in its config. `nats server passwd` uses
/// cost 11; matching it keeps a hand-generated hash and a rendered one
/// indistinguishable to the server.
pub fn nats_bcrypt(password: &str) -> Result<String, String> {
    bcrypt::hash(password, 11).map_err(|e| format!("bcrypt: {e}"))
}

// ── principals ───────────────────────────────────────────────────────────

/// A NATS user to render. `hash` is its bcrypt digest — every principal has
/// one. (The legacy shared user, whose password was an env reference, was
/// retired by an earlier release; there is no digest-less principal any more.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub user: String,
    pub hash: String,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The only JetStream administrator and the only KV writer.
    Gateway,
    /// noo-worker — and, for ONE release, an add-on whose own principal is
    /// not rendered yet (it falls back to presenting this one).
    Worker,
    /// An add-on's own principal ([`ADDON_PRINCIPALS`]): the user name is the
    /// add-on key, and the grant is exactly the subjects that add-on serves.
    Addon,
    /// One per node. The `&str` is the node id, which appears in every
    /// subject this user may touch.
    Node,
}

/// A node id that is safe to embed in a NATS subject and in a user name.
///
/// `.` `*` `>` and whitespace are subject syntax: an id carrying one would
/// silently widen the permission it appears in, which is the exact opposite
/// of what this file is for. Refuse rather than sanitize — a node whose
/// adopted name cannot be expressed is an operator decision, not something
/// to paper over with a rewritten id that then fails to match the node's
/// own view of its name.
pub fn valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Sops key holding this node's password: `NATS_NODE_PASSWORD_<ID>`,
/// upper-cased with `-` folded to `_` (dotenv keys are `[A-Za-z0-9_]`).
pub fn node_secret_key(id: &str) -> String {
    format!(
        "NATS_NODE_PASSWORD_{}",
        id.to_ascii_uppercase().replace('-', "_")
    )
}

/// Node ids already present as principals in a rendered `users.conf`.
///
/// The file is written WHOLE, so whoever renders it must name every node
/// that is currently on the bus or the render is a fleet-wide auth outage
/// dressed up as a smaller file. The registry is the authority for that
/// list — but a render can happen when the gateway is not answering (a
/// re-run of `noo onboard` renders in the SECRETS step, four steps before
/// it touches services), and "the gateway said nothing" is
/// indistinguishable from "there are no nodes" unless somebody reads the
/// file that is already there. This is that reader: the
/// currently-authorised set, used as a floor.
///
/// Pure, so the floor is testable without a controller.
pub fn node_users_in_conf(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("user:") else { continue };
        let Some(id) = rest.trim().trim_matches('"').strip_prefix("node-") else { continue };
        // A rendered id is always a valid node id; anything else is a
        // hand-edit we must not feed back into a permission subject.
        if valid_node_id(id) && !out.iter().any(|x| x == id) {
            out.push(id.to_string());
        }
    }
    out.sort();
    out
}

// ── registry enumeration ─────────────────────────────────────────────────

/// Node ids from `/api/cluster/nodes`. The `id` → `node_id` → `name` fallback
/// is the #78 lesson (the mesh-KV entry uses `id`, the DB row uses `name`).
///
/// Pure so the "registry, never a file" rule is testable without a gateway.
pub fn nodes_from_registry(doc: &serde_json::Value) -> Vec<String> {
    let mut out: Vec<String> = doc["nodes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|n| {
                    n.get("id")
                        .and_then(|v| v.as_str())
                        .or_else(|| n.get("node_id").and_then(|v| v.as_str()))
                        .or_else(|| n.get("name").and_then(|v| v.as_str()))
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// Ask the gateway for the fleet. Hard-fails on an unreachable gateway
/// rather than falling back to anything: a render that silently enumerates
/// zero nodes writes a `users.conf` that locks every node off the bus.
fn registry_nodes(g: &Globals) -> Vec<String> {
    let doc = crate::http::get_json(g, "/api/cluster/nodes", true, 15);
    let nodes = nodes_from_registry(&doc);
    if nodes.is_empty() {
        fail(
            g.json,
            ExitCode::Generic,
            "empty_registry",
            "the gateway registry lists no nodes — refusing to render a users.conf that would \
             lock every node off the bus",
            Some("check `noo cluster status`; this command has no inventory-file fallback by design"),
        );
    }
    nodes
}

// ── rendering ────────────────────────────────────────────────────────────

/// Is this an ENVIRONMENT REFERENCE that NATS would expand?
///
/// In a NATS config a bare `$NAME` token is substituted from the process
/// environment; the same token in quotes is a literal string. The renderer
/// no longer EMITS one
/// one), but the question still has to be answered for two readers: the
/// launcher's pre-`up` check and `noo cluster verify`, which must spot an
/// on-disk users.conf rendered by an older CLI that still names
/// `$NATS_USER` — the file that took host8's bus down on the stack-v0.2.78
/// roll once the compose stopped handing the variable to the server.
///
/// The subtlety that makes a naive `starts_with('$')` wrong: a bcrypt
/// digest also starts with `$` (`$2b$11$...`). It is not an env reference
/// because `2b$11$...` is not an identifier. The test for an identifier — a
/// letter or underscore, then alphanumerics and underscores — is what
/// separates the two.
fn is_env_ref(v: &str) -> bool {
    let Some(name) = v.strip_prefix('$') else { return false };
    !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Every environment variable a users.conf NAMES (unquoted `$VAR` values),
/// in file order, deduplicated. Comments are ignored. Pure, so the launcher
/// check, `noo cluster verify` and the tests all read one parse.
///
/// A file this renderer wrote returns nothing. A file an older CLI rendered
/// with the legacy principal returns `["NATS_USER", "NATS_PASSWORD"]`.
pub fn env_refs_in_conf(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let Some((_, value)) = line.split_once(':') else { continue };
        let v = value.trim().trim_end_matches(',').trim();
        if is_env_ref(v) {
            let name = v[1..].to_string();
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

/// One value, rendered the way NATS will read it: ALWAYS quoted.
///
/// Quoting is what makes a value a literal. It used to be conditional —
/// bare for an env reference, quoted otherwise — because the legacy
/// principal was `user: $NATS_USER` / `password: $NATS_PASSWORD`, and the
/// two halves once disagreed (stack v0.2.22 quoted the user and not the
/// password, registering a user literally named `$NATS_USER`). With that
/// principal retired nothing the renderer writes may expand,
/// so there is no longer a branch to get wrong: a rendered users.conf
/// cannot depend on the server's environment, and NATS can never refuse it
/// for "variable reference ... can not be found".
fn nats_value(v: &str) -> String {
    format!("\"{v}\"")
}

/// The node id as ONE NATS subject token, matching the agent's
/// `messaging.SubjectToken` byte for byte.
///
/// The agent sets a custom inbox prefix of `_INBOX_node_<token>`
/// (`nats.go NodeInboxPrefix`), and the grant said `_INBOX_node-<id>` — a
/// hyphen where the agent writes an underscore. So every request/reply a node
/// made had its own reply inbox denied. Two spellings of one identifier, in
/// two languages, with nothing comparing them.
fn subject_token(id: &str) -> String {
    let out: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if out.is_empty() { "unknown".to_string() } else { out }
}

/// How long a worker / add-on / node may take to answer a request it received.
///
/// `allow_responses: true` is NOT unlimited: nats-server reads it as one reply
/// within DEFAULT_ALLOW_RESPONSE_EXPIRATION, **two minutes**. A reply published
/// later is refused as a permissions violation on `_INBOX_gw.…` — the work
/// finished, the caller was told "unreachable". It hit every graph recluster
/// on host8 (3m38s on 2026-10-04, 13 min on 10-03). The longest synchronous
/// requests are `worker.graph.recluster` (RECLUSTER_TIMEOUT, 900 s) and a
/// harness turn (NOO_HARNESS_TURN_TIMEOUT_SECS, default 900 s), so the window
/// is 20 minutes. tests/test_nats_response_expiry_parity.py fails if either
/// timeout outgrows it.
pub(crate) const RESPONSE_EXPIRES: &str = "20m";

/// The WORKER principal's reply inbox, granted to it as a static publish.
///
/// `allow_responses` is not durable. nats-server keeps the "you may answer
/// this one reply subject" entries in a per-connection map, and every
/// config reload re-authorizes each client (`reloadAuthorization` ->
/// `isClientAuthorized` -> `RegisterUser` -> `setPermissions`), which
/// replaces that map with an empty one. So any request in flight across a
/// SIGHUP has its reply refused as a `Publish Violation` on `_INBOX_gw.…`,
/// however short the request — the window above never comes into it. On
/// ctrl 2026-10-14 a 12 s `worker.rag.query` (MCP `noo_rag_query`) was
/// delivered at 20:54:32, NATS reloaded at 20:54:37 (a provision's
/// re-render + HUP), and the reply at 20:54:44 was refused (i69). A slow
/// answer is simply more likely to straddle a reload.
///
/// PER PRINCIPAL, not the gateway's whole inbox (i70). #74 granted the
/// worker `_INBOX_gw.>`, which also covered every reply the gateway awaits
/// from a node. Now the gateway addresses each remote principal's replies
/// to a prefix of its own — `worker_client` uses `_INBOX_gw.worker.<nuid>`
/// for every `worker.>` request, a node's harness requests use
/// `_INBOX_gw.node.<token>.<nuid>` — and each principal holds a static
/// grant on its own prefix only. noo-trellion and noo-trellion-intel
/// present the worker principal, so this is the add-ons' grant too.
///
/// Must equal the gateway's `nats_credentials::WORKER_REPLY_PREFIX` + `.>`
/// — tests/test_nats_principal_reply_grant_parity.py compares the two
/// crates. `allow_responses` stays for the other requesters the worker
/// answers (`agent.msg.direct.*`, `agent.peer.*.task.*`).
pub(crate) const WORKER_REPLY_INBOX: &str = "_INBOX_gw.worker.>";

/// The root of every node principal's reply inbox. A node is granted
/// `<root>.<subject_token(id)>.>` — its own requests' replies and nothing
/// wider; never the root. Must equal the gateway's
/// `nats_credentials::NODE_REPLY_ROOT` (same parity test). Discovery
/// (`mesh.inference.discover`) is a queue request ANY node may answer, so it
/// cannot be addressed to one node's prefix and stays on `allow_responses`.
pub(crate) const NODE_REPLY_ROOT: &str = "_INBOX_gw.node";

/// Control over the bus (i131 phase 1): the controller sends a node's small
/// control calls to `node.<id>.rpc.<op>`, the node answers on the reply inbox
/// it was given (its own `NODE_REPLY_ROOT` prefix, a static grant that
/// survives a reload) and publishes long-op progress on `node.<id>.evt.<op_id>`.
///
/// Who may do what, and why the subject permission is only the FIRST gate
/// (a refused publish returns nil to the sender; the node also verifies a
/// signed envelope, `node-agent-go/internal/ctrlrpc`):
///   - a node SUBSCRIBES `node.<its id>.rpc.>` and nothing wider, so it can
///     hear no other node's control traffic;
///   - a node PUBLISHES `node.<its id>.evt.>` (progress) and its reply
///     prefix, never `node.*.rpc.>`: it cannot command a peer;
///   - the gateway holds `>`/`>` and is the only principal that publishes
///     `node.*.rpc.>`; the worker and every add-on carry an explicit deny so
///     a future widening of their allow list cannot reach it.
/// Must equal the Go agent's `ctrlrpc` subjects (`node.<id>.rpc.` / `.evt.`).
pub(crate) const NODE_RPC_DENY: &str = "node.*.rpc.>";

/// The gateway's own inbox prefix; every remote principal's reply prefix is
/// one token under it. Must equal `nats_credentials::INBOX_PREFIX`.
pub(crate) const GATEWAY_INBOX: &str = "_INBOX_gw";

/// An add-on that answers its `worker.*` subjects as a NATS principal of its
/// OWN (i70 residue). Until this, noo-trellion and noo-trellion-intel logged
/// in as the worker and so held every grant the worker holds — each other's
/// subjects, the core worker's, and the worker's reply prefix.
#[derive(Debug)]
pub struct AddonPrincipal {
    /// The NATS user, which is also the add-on key (`addons.<name>` in
    /// noomesh.yaml, the `addon:` of its overlay's `x-noo-addon`). One name.
    pub name: &'static str,
    /// The secret-store key that holds its password.
    pub secret_key: &'static str,
    /// The overlay that declares it when the add-on ships in this tree;
    /// `None` = read through the add-on's SIGNED bundle
    /// (`secrets::trusted_addon_overlay`).
    pub core_overlay: Option<&'static str>,
    /// The subjects it SERVES — subscribe, nothing else. These are the
    /// gateway's ownership predicates (`addons::is_trellion_subject`,
    /// `addons::is_trellion_intel_subject`) as NATS wildcards, family for
    /// family: the gateway routes a subject to the add-on by the same
    /// predicate, and tests/test_nats_addon_principal_subjects.py holds the
    /// two, and every `@worker_handler` the add-on's surface registers, together.
    pub subjects: &'static [&'static str],
    /// The containers that present it (recreated on a rotation).
    pub containers: &'static [&'static str],
}

/// Every add-on principal. evolve is absent on purpose: it uses no NATS.
pub const ADDON_PRINCIPALS: &[AddonPrincipal] = &[
    AddonPrincipal {
        name: "trellion",
        secret_key: "NATS_TRELLION_PASSWORD",
        core_overlay: Some("docker-compose.trellion.yml"),
        subjects: &["worker.rag.>", "worker.memory.>", "worker.recall.>", "worker.api.snapshots.>", "worker.autonomy.check_rag"],
        containers: &["noo-trellion"],
    },
    AddonPrincipal {
        name: "trellion_intel",
        secret_key: "NATS_TRELLION_INTEL_PASSWORD",
        core_overlay: None,
        subjects: &["worker.temporal.>", "worker.graph.>", "worker.retrieval.>", "worker.api.heartbeat.run_ml"],
        containers: &["noo-trellion-intel"],
    },
];

/// An add-on principal's reply prefix grant: `_INBOX_gw.<name>.>`. The
/// gateway addresses every request for that add-on's subjects to
/// `_INBOX_gw.<name>.<nuid>` (`nats_credentials::reply_prefix_for`).
pub(crate) fn addon_reply_inbox(name: &str) -> String {
    format!("{GATEWAY_INBOX}.{name}.>")
}

fn quoted_list(items: &[&str]) -> String {
    items.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", ")
}

/// Does this overlay text declare `name` as its NATS principal
/// (`x-noo-addon.nats_principal: <name>`)? The name must be the add-on key
/// itself — a block naming another add-on's principal declares nothing.
pub fn overlay_declares_principal(text: &str, name: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(text)
        .ok()
        .and_then(|d| d.get("x-noo-addon")?.get("nats_principal")?.as_str().map(|p| p == name))
        .unwrap_or(false)
}

/// The add-on principals this install's overlays declare, in
/// [`ADDON_PRINCIPALS`] order. Declaration, not config: an add-on's
/// principal is rendered only once the overlay that starts its container
/// delivers the password — otherwise the server would move the add-on's
/// subjects off the worker while the container still presents the worker
/// (an older trellion-intel bundle does).
pub fn declared_addon_principals(root: &std::path::Path) -> Vec<&'static str> {
    ADDON_PRINCIPALS
        .iter()
        .filter(|a| {
            let text = match a.core_overlay {
                Some(f) => std::fs::read_to_string(root.join(f)).ok(),
                None => crate::commands::secrets::trusted_addon_overlay(root, a.name).map(|(_, t)| t),
            };
            text.is_some_and(|t| overlay_declares_principal(&t, a.name))
        })
        .map(|a| a.name)
        .collect()
}

/// Add-on principals a rendered users.conf already names. Pure.
pub fn addon_users_in_conf(text: &str) -> Vec<&'static str> {
    let users: Vec<String> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("user:").map(|u| u.trim().trim_matches('"').to_string()))
        .collect();
    ADDON_PRINCIPALS.iter().filter(|a| users.iter().any(|u| u == a.name)).map(|a| a.name).collect()
}

fn perms_for(role: Role, id: &str, addons_rendered: &[&str]) -> String {
    let ind = "          ";
    let tok = subject_token(id);
    // The worker serves what no add-on principal serves. An add-on that HAS
    // its own principal takes its subjects with it (denied to the worker);
    // one that does not yet (an older bundle, one release) still presents
    // the worker, so the worker keeps that add-on's reply prefix.
    let worker_addon_replies: String = ADDON_PRINCIPALS
        .iter()
        .filter(|a| !addons_rendered.contains(&a.name))
        .map(|a| format!(", \"{}\"", addon_reply_inbox(a.name)))
        .collect();
    let worker_sub_deny: String = ADDON_PRINCIPALS
        .iter()
        .filter(|a| addons_rendered.contains(&a.name))
        .flat_map(|a| a.subjects.iter())
        .map(|s| format!(", \"{s}\""))
        .collect();
    let addon_subjects = ADDON_PRINCIPALS.iter().find(|a| a.name == id).map(|a| quoted_list(a.subjects)).unwrap_or_default();
    let addon_reply = addon_reply_inbox(id);
    match role {
        Role::Gateway => format!(
            "{ind}publish: {{ allow: [\">\"] }}\n\
             {ind}subscribe: {{ allow: [\">\"] }}\n"
        ),
        Role::Worker => format!(
            "{ind}publish: {{\n\
             {ind}  allow: [\"events.cluster.*\", \"events.job.cancel\", \"agent.collab.>\", \"agent.msg.>\", \"$JS.API.STREAM.INFO.*\", \"{WORKER_REPLY_INBOX}\"{worker_addon_replies}]\n\
             {ind}  deny: [\"$JS.API.STREAM.CREATE.>\", \"$JS.API.STREAM.UPDATE.>\", \"$JS.API.STREAM.DELETE.>\", \"$JS.API.STREAM.PURGE.>\", \"$JS.API.CONSUMER.DELETE.>\", \"$KV.>\", \"tasks.>\", \"{NODE_RPC_DENY}\"]\n\
             {ind}}}\n\
             {ind}subscribe: {{\n\
             {ind}  allow: [\"worker.>\", \"_INBOX_worker.>\", \"agent.msg.direct.*\", \"agent.peer.*.task.*\"]\n\
             {ind}  deny: [\"$KV.>\", \"tasks.>\"{worker_sub_deny}]\n\
             {ind}}}\n\
             {ind}allow_responses: {{ max: 1, expires: \"{RESPONSE_EXPIRES}\" }}\n"
        ),
        // An add-on: subscribe on exactly the subjects it serves and its own
        // client inbox (`_INBOX_<name>`, nats-py's `inbox_prefix`, where its
        // JetStream `STREAM.INFO` answers land); publish on its own reply
        // prefix and that one JetStream read. Nothing the worker holds beyond
        // that — no agent.*, no events.*, no other add-on's subjects, no
        // worker reply prefix. allow_responses stays, as for the worker, for
        // a requester that is not the gateway.
        Role::Addon => format!(
            "{ind}publish: {{\n\
             {ind}  allow: [\"$JS.API.STREAM.INFO.*\", \"{addon_reply}\"]\n\
             {ind}  deny: [\"$JS.API.STREAM.CREATE.>\", \"$JS.API.STREAM.UPDATE.>\", \"$JS.API.STREAM.DELETE.>\", \"$JS.API.STREAM.PURGE.>\", \"$JS.API.CONSUMER.DELETE.>\", \"$KV.>\", \"tasks.>\", \"worker.>\", \"{NODE_RPC_DENY}\"]\n\
             {ind}}}\n\
             {ind}subscribe: {{\n\
             {ind}  allow: [{addon_subjects}, \"_INBOX_{id}.>\"]\n\
             {ind}  deny: [\"$KV.>\", \"tasks.>\"]\n\
             {ind}}}\n\
             {ind}allow_responses: {{ max: 1, expires: \"{RESPONSE_EXPIRES}\" }}\n"
        ),
        // The JetStream API subjects a node needs are NOT a matter of taste:
        // they are whatever the nats.go client sends. `js.Subscribe` on a
        // durable does three requests before a single message arrives —
        // `$JS.API.STREAM.NAMES` to find the stream for the subject, then
        // CONSUMER.INFO, then CONSUMER.CREATE — and on a server >= 2.9 with a
        // filter subject set, the create subject carries the filter as extra
        // tokens (`CONSUMER.CREATE.<stream>.<consumer>.<filter…>`,
        // nats.go `apiConsumerCreateWithFilterSubjectT`), so the bare form is
        // not the one sent. The consumer-name token still pins the node, which
        // is what the trailing `>` is safe to widen past.
        //
        // `nc.Publish` returns nil on a DENIED publish — the client is told
        // nothing. So a missing subject here does not fail loudly: the node
        // simply never binds, keeps heartbeating, and silently runs no jobs.
        // That was #1218.
        Role::Node => format!(
            "{ind}publish: {{\n\
             {ind}  allow: [\"mesh.gossip.announce.{id}\", \"events.job.ack.{id}\", \"events.job.complete.{id}\", \"events.job.failed.{id}\", \"events.node.registered.{id}\", \"events.ingest.doc.parsed.{id}\", \"harness.turn.{id}.>\", \"harness.ready.{id}\", \"$JS.API.CONSUMER.CREATE.TASKS.node_{id}_dispatch\", \"$JS.API.CONSUMER.CREATE.TASKS.node_{id}_dispatch.>\", \"$JS.API.CONSUMER.INFO.TASKS.node_{id}_dispatch\", \"$JS.API.CONSUMER.MSG.NEXT.TASKS.node_{id}_dispatch\", \"$JS.API.CONSUMER.CREATE.EVENTS.node_{id}_cancel\", \"$JS.API.CONSUMER.CREATE.EVENTS.node_{id}_cancel.>\", \"$JS.API.CONSUMER.INFO.EVENTS.node_{id}_cancel\", \"$JS.API.CONSUMER.MSG.NEXT.EVENTS.node_{id}_cancel\", \"$JS.ACK.TASKS.node_{id}_dispatch.>\", \"$JS.ACK.EVENTS.node_{id}_cancel.>\", \"$JS.API.CONSUMER.INFO.WORK_EMBED.*\", \"$JS.API.CONSUMER.MSG.NEXT.WORK_EMBED.*\", \"$JS.ACK.WORK_EMBED.*.>\", \"$JS.API.STREAM.NAMES\", \"{NODE_REPLY_ROOT}.{tok}.>\", \"node.{id}.evt.>\"]\n\
             {ind}  deny: [\"tasks.>\", \"worker.>\", \"$KV.>\", \"$JS.API.STREAM.CREATE.>\", \"$JS.API.STREAM.DELETE.>\", \"$JS.API.STREAM.PURGE.>\", \"$JS.API.STREAM.UPDATE.>\", \"$JS.API.CONSUMER.DELETE.>\", \"{NODE_RPC_DENY}\"]\n\
             {ind}}}\n\
             {ind}subscribe: {{\n\
             {ind}  allow: [\"_INBOX_node_{tok}.>\", \"mesh.inference.discover\", \"harness.run.{id}\", \"harness.task.{id}\", \"node.{id}.rpc.>\"]\n\
             {ind}  deny: [\"tasks.>\", \"worker.>\", \"$KV.>\", \"_INBOX.>\"]\n\
             {ind}}}\n\
             {ind}allow_responses: {{ max: 1, expires: \"{RESPONSE_EXPIRES}\" }}\n"
        ),
    }
}

/// The whole `users.conf` file, as a string. Pure — the test renders it and
/// asserts on the shape, which is the only safe way to check this: applying
/// a wrong permission set to a live fleet is an outage.
///
/// Every principal is rendered with a quoted user and a quoted bcrypt
/// digest; the file names no environment variable. (The legacy shared user
/// used to be rendered here, inside the account, until `--drop-legacy` —
/// An earlier release retired it and the flag.)
pub fn render_users_conf(principals: &[Principal]) -> String {
    let mut s = String::new();
    s.push_str(
        "# GENERATED by `noo cluster nats-users render` — do not hand-edit.\n\
         #\n\
         # One NATS user per principal. Isolation is per-user\n\
         # subject permissions inside ONE account, because the gateway, the\n\
         # workers and the nodes share streams and KV buckets.\n\
         #\n\
         # Passwords are bcrypt digests (`nats server passwd` parity, cost 11):\n\
         # this file holds nothing an attacker can present. The plaintext lives\n\
         # only in secrets/env.sops and on the node that owns it.\n\
         #\n\
         # `include`d by nats-tls.conf. Reload without dropping\n\
         # sessions: docker kill -s HUP noo-nats\n\n",
    );
    s.push_str("accounts {\n");
    s.push_str(&format!("  {ACCOUNT}: {{\n"));
    s.push_str("    jetstream: enabled\n");
    s.push_str("    users: [\n");
    let addons_rendered: Vec<&str> =
        principals.iter().filter(|p| p.role == Role::Addon).map(|p| p.user.as_str()).collect();
    for p in principals {
        let id = match p.role {
            Role::Addon => p.user.as_str(),
            _ => p.user.strip_prefix("node-").unwrap_or(""),
        };
        s.push_str("      {\n");
        s.push_str(&format!("        user: {}\n", nats_value(&p.user)));
        s.push_str(&format!("        password: {}\n", nats_value(&p.hash)));
        s.push_str("        permissions: {\n");
        s.push_str(&perms_for(p.role, id, &addons_rendered));
        s.push_str("        }\n");
        s.push_str("      }\n");
    }
    s.push_str("    ]\n");
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

// ── `noo cluster nats-users render` ──────────────────────────────────────

/// Passwords for a set of principals, reusing what the store already holds.
///
/// **Idempotence is the requirement here, not an optimisation.** Rendering
/// happens on three occasions — the operator's rollout verb, a fresh
/// onboard, and every node provision — and a render that re-minted would
/// silently rotate the gateway's and every other node's password out from
/// under them. So an existing value is kept and re-hashed; only what is
/// missing is minted. `rotate` is the explicit opt-out.
///
/// The principals to render, plus the (secret key, password) pairs that are
/// NEW and therefore have to reach the store.
pub type RenderPlan = (Vec<Principal>, Vec<(String, String)>);

/// The two principals that live on the controller and can therefore be
/// rotated without a delivery: a re-render + HUP + container recreate is
/// the whole rotation. A NODE's credential is never on this list — minting
/// one without delivering it takes that node off the bus, which is why
/// nodes have their own verb (`nats-creds rotate <node>`) that delivers
/// FIRST and re-renders LAST.
pub const CONTROLLER_PRINCIPALS: &[&str] = &["gateway", "worker"];

/// Every principal whose credential lives on the controller and is rotated
/// by a re-render + HUP + recreate: [`CONTROLLER_PRINCIPALS`] and the add-on
/// principals ([`ADDON_PRINCIPALS`]). `render --rotate` still re-mints only
/// the first two; `nats-creds rotate <name>` takes any of these.
pub fn rotatable_principals() -> Vec<&'static str> {
    CONTROLLER_PRINCIPALS.iter().copied().chain(ADDON_PRINCIPALS.iter().map(|a| a.name)).collect()
}

/// Store keys whose plaintexts are equal — two principals sharing one
/// password are one principal, whatever the users.conf says. Pure.
pub fn shared_passwords(pairs: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (i, (ka, va)) in pairs.iter().enumerate() {
        for (kb, vb) in &pairs[i + 1..] {
            if !va.is_empty() && va == vb {
                out.push((ka.clone(), kb.clone()));
            }
        }
    }
    out
}

/// Bcrypt digests an existing users.conf already carries, by user name.
///
/// A render prefers the store (it re-hashes the stored plaintext), but a
/// principal the server ALREADY authorises whose plaintext is not in the
/// store — an orphaned or mis-keyed node password — must keep the digest it
/// has: minting a fresh password there would take a working node off the
/// bus with nothing delivered to it. Pure.
pub fn digests_in_conf(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut user: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("user:") {
            user = Some(rest.trim().trim_matches('"').to_string());
        } else if let Some(rest) = t.strip_prefix("password:") {
            let v = rest.trim();
            // A quoted bcrypt digest only — never an env reference.
            if let (Some(u), Some(d)) = (user.take(), v.strip_prefix('"').and_then(|x| x.strip_suffix('"'))) {
                if d.starts_with("$2") {
                    out.insert(u, d.to_string());
                }
            }
        }
    }
    out
}

/// The principals to render. `kept` is [`digests_in_conf`] of the file on
/// disk; `mint_missing` says what to do about a principal with neither a
/// stored password nor a kept digest — mint one (the operator's verb, a
/// fresh onboard) or refuse (the upgrade roll, which must change no
/// credential at all).
///
/// `addons` is [`declared_addon_principals`]: each is rendered with its
/// own grant when the store holds its password (or it is minted here). One
/// with neither on a render that mints nothing (the upgrade roll) is left
/// out — its container presents the worker for one more release, and the
/// worker keeps its subjects ([`perms_for`]).
pub fn principals_for(
    store: &crate::commands::secrets::SecretStore,
    nodes: &[String],
    rotate: &[String],
    kept: &BTreeMap<String, String>,
    mint_missing: bool,
    addons: &[&str],
) -> Result<RenderPlan, String> {
    let rotatable = rotatable_principals();
    for r in rotate {
        if !rotatable.contains(&r.as_str()) {
            return Err(format!(
                "'{r}' cannot be rotated by a render: only {} live on the controller. \
                 A node's credential must be DELIVERED — `noo cluster nats-creds rotate <node>`",
                rotatable.join("/")
            ));
        }
        if ADDON_PRINCIPALS.iter().any(|a| a.name == r) && !addons.contains(&r.as_str()) {
            return Err(format!(
                "'{r}' has no principal on this install: its overlay does not declare one \
                 (x-noo-addon.nats_principal), so its container presents the worker — \
                 `noo addons upgrade {r}` brings a bundle that does"
            ));
        }
    }
    let mut fresh: Vec<(String, String)> = Vec::new();
    let mut out: Vec<Principal> = Vec::new();
    let take = |user: String, role: Role, key: String, out: &mut Vec<Principal>, fresh: &mut Vec<(String, String)>| -> Result<(), String> {
        // The plaintext is read here and goes exactly two places: into
        // bcrypt (one-way) and, for a node, into the signed bundle for that
        // node. It is never printed, logged or written to a file.
        let re_mint = rotate.iter().any(|r| r == &user);
        let existing = if re_mint { None } else { store.get(&key).filter(|v| !v.is_empty()) };
        let hash = match existing {
            Some(v) => nats_bcrypt(v)?,
            None => match kept.get(&user).filter(|_| !re_mint) {
                Some(d) => d.clone(),
                None if mint_missing || re_mint => {
                    let v = mint_password();
                    let h = nats_bcrypt(&v)?;
                    fresh.push((key, v));
                    h
                }
                None => {
                    return Err(format!(
                        "{key} is not in the secret store and users.conf has no digest for '{user}' — \
                         this render changes no credential, so it will not mint one. Run \
                         `noo cluster nats-users render` (mints a missing controller pair) or \
                         `noo cluster nats-creds rotate <node>` (mints AND delivers a node's)"
                    ))
                }
            },
        };
        out.push(Principal { user, hash, role });
        Ok(())
    };
    take("gateway".into(), Role::Gateway, "NATS_GATEWAY_PASSWORD".into(), &mut out, &mut fresh)?;
    take("worker".into(), Role::Worker, "NATS_WORKER_PASSWORD".into(), &mut out, &mut fresh)?;
    for a in ADDON_PRINCIPALS.iter().filter(|a| addons.contains(&a.name)) {
        let stored = store.get(a.secret_key).is_some_and(|v| !v.is_empty());
        let re_mint = rotate.iter().any(|r| r == a.name);
        if !stored && !kept.contains_key(a.name) && !mint_missing && !re_mint {
            continue;
        }
        take(a.name.into(), Role::Addon, a.secret_key.into(), &mut out, &mut fresh)?;
    }
    for id in nodes {
        take(format!("node-{id}"), Role::Node, node_secret_key(id), &mut out, &mut fresh)?;
    }
    // No two principals may share a password: a shared one makes the grants
    // above one grant, whichever user name the holder presents.
    let mut plain: Vec<(String, String)> = Vec::new();
    for p in &out {
        let key = match p.role {
            Role::Gateway => "NATS_GATEWAY_PASSWORD".to_string(),
            Role::Worker => "NATS_WORKER_PASSWORD".to_string(),
            Role::Addon => ADDON_PRINCIPALS.iter().find(|a| a.name == p.user).map(|a| a.secret_key.to_string()).unwrap_or_default(),
            Role::Node => node_secret_key(p.user.strip_prefix("node-").unwrap_or("")),
        };
        let v = fresh.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
            .or_else(|| store.get(&key).map(str::to_string))
            .unwrap_or_default();
        plain.push((key, v));
    }
    if let Some((a, b)) = shared_passwords(&plain).first() {
        return Err(format!(
            "{a} and {b} hold the SAME password — two principals sharing one are one principal, so \
             nothing was rendered. Rotate one: `noo cluster nats-creds rotate <principal|node>`"
        ));
    }
    Ok((out, fresh))
}

/// Mint what is missing, write it to the store, render `users.conf`.
///
/// Store FIRST, file second. A failed store write has changed nothing; a
/// failed file write leaves a password no server accepts yet, which a
/// re-run fixes. The reverse order is the unrecoverable one — a server
/// demanding a credential nobody holds.
///
/// `repo` is the tree whose `monitoring/nats/users.conf` is written, so the
/// onboarding wizard can render into the install it is building. Does not
/// reload the bus (a fresh install has none to reload).
pub fn render_to(
    repo: &std::path::Path,
    nodes: &[String],
    rotate: &[String],
) -> Result<RenderOutcome, String> {
    render_with(repo, nodes, rotate, true, Reload::Skip)
}

/// What happens to the bus after a render that changed the file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reload {
    /// Leave the bus alone.
    Skip,
    /// SIGHUP it, inside the render's lock, once the written file is verified.
    Hup,
}

/// The full render: the caller's nodes plus every node in the issued-nodes
/// ledger, written under the install's bus lock, reloaded under it.
pub fn render_with(
    repo: &std::path::Path,
    nodes: &[String],
    rotate: &[String],
    mint_missing: bool,
    reload: Reload,
) -> Result<RenderOutcome, String> {
    render_plan(repo, BusPlan { nodes, ..BusPlan::default() }, rotate, mint_missing, reload)
}

fn render_plan(
    repo: &std::path::Path,
    plan: BusPlan<'_>,
    rotate: &[String],
    mint_missing: bool,
    reload: Reload,
) -> Result<RenderOutcome, String> {
    for id in plan.nodes.iter().chain(plan.issue) {
        if !valid_node_id(id) {
            return Err(format!(
                "node id '{id}' cannot be expressed as a NATS subject token — rename the node; \
                 a sanitized id would not match the node's own view of its name"
            ));
        }
    }
    let override_build = plan.seams.build;
    let override_store = plan.seams.store;
    let issue_nodes: Vec<String> = plan.issue.to_vec();
    let missing: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let build = |all_nodes: &[String]| -> Result<(String, usize, Vec<String>), String> {
        if let Some(b) = override_build {
            return b(all_nodes);
        }
        let sops = repo.join("secrets/env.sops");
        let store = match override_store {
            Some(load) => load()?,
            None => crate::commands::secrets::SecretStore::load_sops(&sops)?,
        };
        let kept = digests_in_conf(&std::fs::read_to_string(repo.join(USERS_CONF)).unwrap_or_default());
        let addons = declared_addon_principals(repo);
        // A node with no stored password and no digest in the file is never
        // given a fresh password by a render that is not its own provision.
        let (renderable, lost) = split_unrecoverable(&store, all_nodes, &kept, &issue_nodes);
        missing.borrow_mut().extend(lost);
        let (principals, fresh) = principals_for(&store, &renderable, rotate, &kept, mint_missing, &addons)?;
        // The controller principals need their USER NAMES in the environment as
        // well as their passwords in the store, or the render is only half a
        // migration: the server would demand `gateway`/`worker` while the
        // containers still had nothing but the shared pair to present. Names,
        // not secrets, so `.env` and not the sops store.
        ensure_controller_users_in_env(repo)?;
        let minted: Vec<String> = fresh.iter().map(|(k, _)| k.clone()).collect();
        if !fresh.is_empty() {
            crate::commands::secrets::store_upsert(&fresh)
                .map_err(|e| format!("could not write the minted password(s) to {}: {e} — nothing was rendered", sops.display()))?;
        }
        Ok((render_users_conf(&principals), principals.len(), minted))
    };
    let signal: &dyn Fn() -> bool = &signal_nats;
    let mut out = render_locked_within(repo, plan, USERS_LOCK_WAIT, build, if reload == Reload::Hup { Some(signal) } else { None })?;
    out.missing_passwords = missing.into_inner();
    Ok(out)
}

/// Split `nodes` into those a render can write a user for and those it
/// cannot: a node with a stored password, a digest already in the file, or
/// whose own provision (`issue`) is rendering gets a user; any other node has
/// a delivered credential nothing here can reproduce, and minting a new
/// password for it would write a digest the node does not hold. Those are
/// left out and named, for the operator to re-provision.
pub fn split_unrecoverable(
    store: &crate::commands::secrets::SecretStore,
    nodes: &[String],
    kept: &BTreeMap<String, String>,
    issue: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut renderable = Vec::new();
    let mut lost = Vec::new();
    for n in nodes {
        let has_password = store.get(&node_secret_key(n)).is_some_and(|v| !v.is_empty());
        let has_digest = kept.contains_key(&format!("node-{n}"));
        if has_password || has_digest || issue.contains(n) {
            renderable.push(n.clone());
        } else {
            lost.push(n.clone());
        }
    }
    (renderable, lost)
}

/// How long a render waits for another `noo` process that is rendering.
const USERS_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
const USERS_LOCK: &str = "monitoring/nats/.users.lock";
/// The nodes this install has issued a bus credential to, one line each:
/// `<id> issued <unix-seconds>` until the registry lists the node, then
/// `<id> seen`. The durable source of "who must be in users.conf": the
/// registry lists a node only once its agent has registered, which is AFTER
/// its provision rendered.
pub const ISSUED_NODES: &str = "monitoring/nats/issued-nodes";
/// A credential issued this recently, not yet rendered, is a provision in
/// flight and not a missing user.
pub const FRESH_ISSUE_SECS: u64 = 300;

/// An exclusive advisory lock on the install's bus state, held for the life
/// of the value: one writer, and one reloader, of users.conf and the ledger
/// at a time. Waits up to `timeout`, then names the lock.
pub struct UsersLock(std::fs::File, crate::lock_holder::Holding);

impl UsersLock {
    pub fn take(repo: &std::path::Path, timeout: std::time::Duration) -> Result<UsersLock, String> {
        use std::os::unix::io::AsRawFd as _;
        let path = repo.join(USERS_LOCK);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let holder = crate::lock_holder::sidecar_for(&path);
        let mut notice = crate::lock_holder::Notice::new(&holder);
        let deadline = std::time::Instant::now() + timeout;
        loop {
            // SAFETY: flock on a descriptor this value owns.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(UsersLock(f, crate::lock_holder::publish(&holder)));
            }
            notice.on_wait();
            if std::time::Instant::now() >= deadline {
                return Err(format!(
                    "{} has held the bus users lock ({}) for longer than {}s — \
                     nothing was rendered; re-run once it finishes",
                    crate::lock_holder::who(&holder), path.display(), timeout.as_secs()));
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
}

impl Drop for UsersLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        self.1.release();
        // SAFETY: unlocking our own descriptor.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One ledger line: has the registry listed the node since it was issued,
/// and when it was issued (0 once seen).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issued {
    seen: bool,
    at: u64,
}

/// The ledger. Strict: a line is exactly `<valid node id> issued <secs>` or
/// `<valid node id> seen`; anything else (extra words, a brace, a name that
/// is not a NATS subject token) is skipped, so no line can become a stanza.
/// Ids are compared exactly as the registry stores them: `Alpha` and `alpha`
/// are two ledger lines (the render still never emits both: it keeps the
/// first spelling, since they share one store key).
fn parse_issued(text: &str) -> BTreeMap<String, Issued> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let entry = match parts.as_slice() {
            [id, "seen"] => (*id, Issued { seen: true, at: 0 }),
            [id, "issued", at] => match at.parse::<u64>() {
                Ok(at) => (*id, Issued { seen: false, at }),
                Err(_) => continue,
            },
            _ => continue,
        };
        if valid_node_id(entry.0) {
            out.insert(entry.0.to_string(), entry.1);
        }
    }
    out
}

fn read_issued(repo: &std::path::Path) -> BTreeMap<String, Issued> {
    parse_issued(&std::fs::read_to_string(repo.join(ISSUED_NODES)).unwrap_or_default())
}

fn write_issued(repo: &std::path::Path, issued: &BTreeMap<String, Issued>) -> Result<(), String> {
    let path = repo.join(ISSUED_NODES);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut text = String::new();
    for (id, e) in issued {
        if e.seen {
            text.push_str(&format!("{id} seen\n"));
        } else {
            text.push_str(&format!("{id} issued {}\n", e.at));
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let r = std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r.map_err(|e| format!("could not record the issued credential in {}: {e}", path.display()))
}

/// Node ids holding an issued credential on this install.
#[cfg(test)]
pub fn issued_nodes(repo: &std::path::Path) -> Vec<String> {
    read_issued(repo).into_keys().collect()
}

/// Record that `node` now holds a bus credential — BEFORE any render, so a
/// render another process runs from here on includes it. (Production records
/// it inside [`node_credential_with`], under the same lock as the mint.)
#[cfg(test)]
pub fn issue_node(repo: &std::path::Path, node: &str) -> Result<(), String> {
    if !valid_node_id(node) {
        return Err(format!("node id '{node}' cannot be expressed as a NATS subject token"));
    }
    let _held = UsersLock::take(repo, USERS_LOCK_WAIT)?;
    let mut issued = read_issued(repo);
    if issued.contains_key(node) {
        return Ok(());
    }
    issued.insert(node.to_string(), Issued { seen: false, at: unix_now() });
    write_issued(repo, &issued)
}

/// A node list read from `/api/cluster/nodes`, or `None` when it proves
/// nothing: the gateway reports a failed merge in `error`, and an empty list
/// is never a registry with no nodes.
pub fn registry_from_doc(doc: &serde_json::Value) -> Option<Vec<String>> {
    if !doc.get("error").is_none_or(serde_json::Value::is_null) {
        return None;
    }
    Some(nodes_from_registry(doc)).filter(|n| !n.is_empty())
}

/// The registry's answer folded into the ledger: a node it lists is `seen`;
/// a node that was seen and is no longer listed has been forgotten (the
/// list holds every registered node, offline ones included: it is the
/// `cluster_nodes` table merged with the live mesh, and only `forget` deletes
/// a row), so its credential stops being issued. A node never listed is
/// kept. Callers pass a registry read under the bus lock.
fn fold_registry(issued: &mut BTreeMap<String, Issued>, registry: &[String]) {
    for n in registry {
        if let Some(e) = issued.get_mut(n) {
            *e = Issued { seen: true, at: 0 };
        }
    }
    issued.retain(|k, e| !e.seen || registry.iter().any(|n| n == k));
}

/// Who must be in users.conf right now: the registry's nodes plus every
/// node in the ledger, except a credential issued under
/// [`FRESH_ISSUE_SECS`] ago and not yet rendered (a provision in flight, not
/// a missing user).
fn holders_from(
    issued: &BTreeMap<String, Issued>,
    registry: &[String],
    now: u64,
    rendered: &[String],
    rotating: &BTreeMap<String, u64>,
) -> Vec<String> {
    let mid_rotation = |id: &String| rotating.get(id).is_some_and(|at| now.saturating_sub(*at) < ROTATE_GRACE_SECS);
    let mut out: Vec<String> = registry.iter().filter(|id| !mid_rotation(id)).cloned().collect();
    for (id, e) in issued {
        let in_flight = !e.seen && now.saturating_sub(e.at) < FRESH_ISSUE_SECS && !rendered.contains(id);
        if !in_flight && !mid_rotation(id) {
            out.push(id.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A node whose bus password is being rotated: the new password is stored
/// before it is delivered and rendered, so until the render the stored
/// password and the digest in the file differ BY DESIGN.
pub const ROTATING_NODES: &str = "monitoring/nats/rotating-nodes";
/// How long a rotation in flight is excused from the verify row. After it, a
/// mismatch is a failure.
pub const ROTATE_GRACE_SECS: u64 = 900;

fn read_rotating(repo: &std::path::Path) -> BTreeMap<String, u64> {
    let text = std::fs::read_to_string(repo.join(ROTATING_NODES)).unwrap_or_default();
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let [id, at] = parts.as_slice() {
            if let (true, Ok(at)) = (valid_node_id(id), at.parse::<u64>()) {
                out.insert((*id).to_string(), at);
            }
        }
    }
    out
}

/// Record, under the bus lock, that these nodes' stored passwords are about
/// to change ahead of their delivery. The next successful render clears it
/// (the file is then derived from the store again).
pub fn mark_rotating(repo: &std::path::Path, nodes: &[String]) -> Result<(), String> {
    let _held = UsersLock::take(repo, USERS_LOCK_WAIT)?;
    let mut rotating = read_rotating(repo);
    for n in nodes.iter().filter(|n| valid_node_id(n)) {
        rotating.insert(n.clone(), unix_now());
    }
    let path = repo.join(ROTATING_NODES);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text: String = rotating.iter().map(|(id, at)| format!("{id} {at}\n")).collect();
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let r = std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r.map_err(|e| format!("could not record the rotation in {}: {e}", path.display()))
}

/// users.conf and the node ids that must be in it, read together under the
/// bus lock (a render in progress finishes first; if the lock cannot be taken
/// in 5 s the read goes ahead without it).
pub fn bus_state(repo: &std::path::Path, registry: &[String]) -> (Option<String>, Vec<String>) {
    let _held = UsersLock::take(repo, std::time::Duration::from_secs(5)).ok();
    let conf = std::fs::read_to_string(repo.join(USERS_CONF)).ok();
    let rendered = node_users_in_conf(conf.as_deref().unwrap_or_default());
    (conf, holders_from(&read_issued(repo), registry, unix_now(), &rendered, &read_rotating(repo)))
}

/// Where a render reads the secret store from.
pub type LoadStore<'a> = &'a dyn Fn() -> Result<crate::commands::secrets::SecretStore, String>;

/// A builder of the users file text from the full node list.
pub type BuildConf<'a> = &'a dyn Fn(&[String]) -> Result<(String, usize, Vec<String>), String>;

/// Seams a test uses to reach a render the way production does, with what
/// production reaches through the secret store and the clock replaced.
#[derive(Default, Clone, Copy)]
pub struct BusSeams<'a> {
    /// Runs right before the render asks for the lock: whatever can happen
    /// between a caller's start and its lock.
    pub before_lock: Option<&'a dyn Fn()>,
    /// Builds the file text from the full node list instead of the store.
    pub build: Option<BuildConf<'a>>,
    /// Reads the secret store instead of `secrets/env.sops`.
    pub store: Option<LoadStore<'a>>,
}

/// Everything a render decides, read under one lock.
#[derive(Default)]
struct BusPlan<'a> {
    seams: BusSeams<'a>,
    /// Nodes the caller already names.
    nodes: &'a [String],
    /// Nodes whose credential is issued by this render.
    issue: &'a [String],
    /// Nodes revoked by this render: out of the ledger and the file.
    exclude: &'a [String],
    /// Keep every node user the file has, read under the lock (the roll
    /// paths: they add no node and drop none the ledger does not).
    keep_file_users: bool,
    /// The registry, read UNDER the lock. `None` inside = not readable.
    registry: Option<&'a dyn Fn() -> Option<Vec<String>>>,
}

/// The one writer of users.conf: take the lock, apply the plan to the ledger,
/// let `build` produce the text from the full node list, write it verified,
/// and reload (when `reload` is given and the file changed) before letting go.
fn render_locked_within(
    repo: &std::path::Path,
    plan: BusPlan<'_>,
    wait: std::time::Duration,
    build: impl FnOnce(&[String]) -> Result<(String, usize, Vec<String>), String>,
    reload: Option<&dyn Fn() -> bool>,
) -> Result<RenderOutcome, String> {
    render_locked_with_writer(repo, plan, wait, build, reload, &write_in_place)
}

fn render_locked_with_writer(
    repo: &std::path::Path,
    plan: BusPlan<'_>,
    wait: std::time::Duration,
    build: impl FnOnce(&[String]) -> Result<(String, usize, Vec<String>), String>,
    reload: Option<&dyn Fn() -> bool>,
    writer: &dyn Fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<RenderOutcome, String> {
    if let Some(gap) = plan.seams.before_lock {
        gap();
    }
    let _held = UsersLock::take(repo, wait)?;
    let target = repo.join(USERS_CONF);
    let on_disk = std::fs::read_to_string(&target).unwrap_or_default();
    let mut issued = read_issued(repo);
    let before = issued.clone();
    for e in plan.issue {
        issued.entry(e.clone()).or_insert_with(|| Issued { seen: false, at: unix_now() });
    }
    for x in plan.exclude {
        issued.remove(x);
    }
    // Persist the existence of every credential BEFORE rendering.
    if issued != before {
        write_issued(repo, &issued)?;
    }
    let registry = plan.registry.and_then(|read| read());
    let mut registry_unreadable = None;
    let mut all: Vec<String> = plan.nodes.to_vec();
    match (&registry, plan.registry.is_some()) {
        (Some(reg), _) => {
            fold_registry(&mut issued, reg);
            all.extend(reg.iter().cloned());
        }
        (None, true) => {
            // The registry could not be read: keep every user the file has.
            let kept = node_users_in_conf(&on_disk);
            registry_unreadable = Some(kept.len());
            all.extend(kept);
        }
        (None, false) => {}
    }
    if issued != before {
        write_issued(repo, &issued)?;
    }
    if plan.keep_file_users {
        all.extend(node_users_in_conf(&on_disk));
    }
    all.extend(issued.keys().cloned());
    all.retain(|n| !plan.exclude.contains(n));
    all.sort();
    // One user per store key: `Alpha` and `alpha` share one, so the first
    // spelling wins.
    let mut seen_keys: Vec<String> = Vec::new();
    all.retain(|n| {
        let k = n.to_ascii_lowercase();
        if seen_keys.contains(&k) { false } else { seen_keys.push(k); true }
    });
    let (text, users, minted) = build(&all)?;
    if let Some(p) = target.parent() {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let changed = write_verified(&target, text.as_bytes(), writer)?;
    // The file is derived from the store again: no rotation is pending.
    let _ = std::fs::remove_file(repo.join(ROTATING_NODES));
    let reloaded = if changed { reload.map(|r| r()).unwrap_or(false) } else { true };
    Ok(RenderOutcome { target, users, minted, changed, reloaded, registry_unreadable, missing_passwords: Vec::new() })
}

fn write_in_place(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::{Seek as _, Write as _};
    f.seek(std::io::SeekFrom::Start(0))?;
    f.write_all(bytes)
}

/// Replace users.conf with `bytes` without ever leaving it torn.
///
/// Identical bytes: nothing is written (`Ok(false)`). Otherwise the new text
/// is staged in `users.conf.new`, the current bytes are kept in
/// `users.conf.bak`, and the new bytes go into the EXISTING inode (compose
/// bind-mounts this one file into the bus container, so a rename would leave
/// the container reading the old inode) with one write at offset 0, then
/// `set_len`; the file is never truncated first. It is read back and
/// compared; on any error or mismatch the previous bytes are put back in the
/// same inode and the error says so.
///
/// Residual window, accepted: while a shorter text overwrites a longer file,
/// the old tail follows the new bytes until `set_len`. The file is never
/// empty, only this process writes it, the reload comes after `set_len`, and
/// a crash in that window leaves a file longer than its content, which the
/// next render's byte comparison sees as different and rewrites.
fn write_verified(
    target: &std::path::Path,
    bytes: &[u8],
    writer: &dyn Fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<bool, String> {
    use std::io::Write as _;
    let current = std::fs::read(target).ok();
    if current.as_deref() == Some(bytes) {
        return Ok(false);
    }
    let sibling = |ext: &str| {
        let mut n = target.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        n.push(ext);
        target.with_file_name(n)
    };
    let (new, bak) = (sibling(".new"), sibling(".bak"));
    let stage = |path: &std::path::Path, b: &[u8]| -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(b)?;
        f.sync_all()
    };
    stage(&new, bytes).map_err(|e| format!("could not stage {}: {e} — {} is unchanged", new.display(), target.display()))?;
    if let Some(cur) = &current {
        stage(&bak, cur).map_err(|e| format!("could not keep {}: {e} — {} is unchanged", bak.display(), target.display()))?;
    }
    let put = |content: &[u8], w: &dyn Fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(target)?;
        w(&mut f, content)?;
        f.set_len(content.len() as u64)?;
        f.sync_all()?;
        if std::fs::read(target)? != content {
            return Err(std::io::Error::other("the file read back differs from what was written"));
        }
        Ok(())
    };
    match put(bytes, writer) {
        Ok(()) => {
            let _ = std::fs::remove_file(&new);
            Ok(true)
        }
        Err(e) => {
            let restored = match &current {
                Some(cur) => put(cur, &write_in_place).is_ok(),
                None => std::fs::remove_file(target).is_ok(),
            };
            if restored {
                Err(format!("could not write {}: {e} — the previous users were restored", target.display()))
            } else {
                Err(format!(
                    "could not write {}: {e} — and restoring the previous users FAILED: copy {} over it",
                    target.display(), bak.display()))
            }
        }
    }
}

/// `NATS_GATEWAY_USER=gateway` / `NATS_WORKER_USER=worker` in `.env`, if
/// they are not already set. Never overwrites: an operator who renamed a
/// principal has said something, and this is not the place to argue.
fn ensure_controller_users_in_env(repo: &std::path::Path) -> Result<(), String> {
    let env_path = repo.join(".env");
    for (key, value) in [("NATS_GATEWAY_USER", "gateway"), ("NATS_WORKER_USER", "worker")] {
        if !crate::onboard::env::read_env_key(&env_path, key).trim().is_empty() {
            continue;
        }
        crate::onboard::env::update_env_key(&env_path, key, value)
            .map_err(|e| format!("could not write {key} to {}: {e}", env_path.display()))?;
    }
    Ok(())
}

#[derive(Debug)]
pub struct RenderOutcome {
    pub target: std::path::PathBuf,
    pub users: usize,
    /// Secret-store KEYS minted by this render. Names only, never values.
    pub minted: Vec<String>,
    /// The file's bytes changed (an identical render writes nothing and does
    /// not reload).
    pub changed: bool,
    /// The bus was told to re-read the file (or had nothing new to read).
    pub reloaded: bool,
    /// The registry could not be read: how many node users were kept as they
    /// were, none added or removed from the registry.
    pub registry_unreadable: Option<usize>,
    /// Nodes left out because their bus password is missing from the store
    /// and no digest for them is in the file.
    pub missing_passwords: Vec<String>,
}

impl RenderOutcome {
    /// The one line a provision or render prints when the registry could not
    /// be read.
    /// The line a render prints for nodes it could not write a user for.
    pub fn missing_note(&self) -> Option<String> {
        if self.missing_passwords.is_empty() {
            return None;
        }
        Some(self.missing_passwords.iter().map(|n| format!(
            "bus password for {n} is missing from the store: re-provision it (`noo cluster provision {n}`)"))
            .collect::<Vec<_>>().join("; "))
    }

    pub fn registry_note(&self) -> Option<String> {
        self.registry_unreadable.map(|n| format!(
            "registry unreadable: kept {n} existing node users, none added or removed from the registry"))
    }
}

/// Every node that holds a bus credential, rendered: the registry ∪ the
/// issued-nodes ledger ∪ `extra`, reloaded. Used wherever a render happens
/// somewhere other than the operator's own verb — `noo cluster provision`,
/// which must add the node being born WITHOUT dropping the users of any
/// other node (the file is written whole, so an incomplete node list is an
/// auth outage for the node left out, not a smaller file).
///
/// The registry alone is not enough: a node is listed there only once its
/// agent has registered, which is after its provision rendered. The ledger
/// ([`issue_node`], written when the credential is issued) closes that gap.
/// The registry is read under the lock. When it cannot be read, the users
/// the file already carries are kept and the outcome says so.
pub fn render_all(g: &Globals, extra: &[String]) -> Result<RenderOutcome, String> {
    let repo = crate::envfile::repo_root();
    render_registry(&repo, g, extra, &[], &[], Reload::Hup)
}

/// The registry as a closure the render calls under its lock.
fn registry_reader(g: &Globals) -> impl Fn() -> Option<Vec<String>> + '_ {
    move || crate::http::get_json_opt(g, "/api/cluster/nodes", true, 10).and_then(|d| registry_from_doc(&d))
}

fn render_registry(repo: &std::path::Path, g: &Globals, issue: &[String], exclude: &[String], rotate: &[String], reload: Reload) -> Result<RenderOutcome, String> {
    let read = registry_reader(g);
    render_plan(repo, BusPlan { issue, exclude, registry: Some(&read), ..BusPlan::default() }, rotate, true, reload)
}

/// Where a node's bus password lives. Production: the sops store. Tests: a
/// fake, so "forget removes it" and "a re-provision mints a new one" are
/// behaviours under test, not source shapes.
pub trait BusPasswords {
    /// The stored password, `None` when there is none.
    fn get(&self, node: &str) -> Result<Option<String>, String>;
    fn put(&self, node: &str, password: &str) -> Result<(), String>;
    /// Remove it; already absent is fine.
    fn remove(&self, node: &str) -> Result<(), String>;
}

/// The install's `secrets/env.sops`.
pub struct SopsPasswords<'a>(pub &'a std::path::Path);

impl BusPasswords for SopsPasswords<'_> {
    fn get(&self, node: &str) -> Result<Option<String>, String> {
        let store = crate::commands::secrets::SecretStore::load_sops(&self.0.join("secrets/env.sops"))?;
        Ok(store.get(&node_secret_key(node)).filter(|v| !v.is_empty()).map(str::to_string))
    }
    fn put(&self, node: &str, password: &str) -> Result<(), String> {
        crate::commands::secrets::store_upsert(&[(node_secret_key(node), password.to_string())])
    }
    fn remove(&self, node: &str) -> Result<(), String> {
        let sops = self.0.join("secrets/env.sops");
        let key = node_secret_key(node);
        let store = crate::commands::secrets::SecretStore::load_sops(&sops)?;
        if !store.contains(&key) {
            return Ok(());
        }
        crate::commands::secrets::remove_keys(&[key], &sops).map(|_| ())
    }
}

/// Why a revoke did not complete.
#[derive(Debug, PartialEq, Eq)]
pub enum RevokeError {
    /// The render or reload failed: the node's bus user may still be present.
    Render(String),
    /// The user is gone but its stored password was not removed.
    Password(String),
}

impl RevokeError {
    /// What to tell the operator, true for the case: (message, what to run).
    pub fn explain(&self, node: &str) -> (String, String) {
        match self {
            RevokeError::Render(e) => (
                format!("{node} was forgotten, but its bus user is STILL PRESENT in users.conf ({e})"),
                format!("noo cluster forget {node}   # run it again: it finishes the revoke"),
            ),
            RevokeError::Password(e) => (
                format!("{node}'s bus user IS gone, but its stored password was NOT removed ({e})"),
                format!("noo cluster forget {node}   # run it again: it removes the stored password"),
            ),
        }
    }
}

/// Revoke a removed node's bus access: its ledger line and user go and the
/// bus is reloaded (`render`), THEN its password leaves the store, so a later
/// provision of the same name issues a NEW credential. Every step is
/// idempotent, so running it again after a failure finishes the job.
pub fn revoke_with(
    node: &str,
    render: impl FnOnce() -> Result<RenderOutcome, String>,
    store: &dyn BusPasswords,
) -> Result<RenderOutcome, RevokeError> {
    let out = render().map_err(RevokeError::Render)?;
    store.remove(node).map_err(RevokeError::Password)?;
    Ok(out)
}

/// [`revoke_with`] over the real registry, users file and store.
pub fn revoke_node(g: &Globals, repo: &std::path::Path, node: &str) -> Result<RenderOutcome, RevokeError> {
    revoke_with(
        node,
        || render_registry(repo, g, &[], std::slice::from_ref(&node.to_string()), &[], Reload::Hup),
        &SopsPasswords(repo),
    )
}

/// Whether this install still holds anything for `node`: a ledger entry, a
/// user in the file, or a stored password. A forget whose gateway row is
/// already gone proceeds to the revoke while this is true.
pub fn holds_anything(repo: &std::path::Path, node: &str, store: &dyn BusPasswords) -> bool {
    read_issued(repo).contains_key(node)
        || node_users_in_conf(&std::fs::read_to_string(repo.join(USERS_CONF)).unwrap_or_default()).iter().any(|n| n == node)
        || store.get(node).ok().flatten().is_some()
}

/// [`holds_anything`] for this install; false when it is not the controller.
pub fn bus_holds(node: &str) -> bool {
    let repo = crate::envfile::repo_root();
    repo.join(USERS_CONF).is_file() && holds_anything(&repo, node, &SopsPasswords(&repo))
}

/// What the gateway's answer to a forget means, from its HTTP status.
#[derive(Debug, PartialEq, Eq)]
pub enum ForgetStep {
    /// The gateway removed the node.
    Forgotten,
    /// The gateway has no such node, but this install still holds its bus
    /// credential: carry on to the revoke.
    NotRegisteredButHeld,
    /// Nothing to do, or the gateway refused.
    Refused,
}

pub fn forget_step(status: u16, bus_holds: bool) -> ForgetStep {
    match status {
        200..=299 => ForgetStep::Forgotten,
        404 if bus_holds => ForgetStep::NotRegisteredButHeld,
        _ => ForgetStep::Refused,
    }
}

/// The failure to report when a forget's bus revoke did not complete.
pub struct RevokeFailure {
    pub message: String,
    pub remedy: String,
}

/// Revoke `node` on this install after it was forgotten. `None` when this is
/// not the controller; `Ok(line)` when complete; `Err` says exactly what is
/// left, and the caller exits non-zero.
pub fn revoke_for_forget(g: &Globals, node: &str) -> Option<Result<String, RevokeFailure>> {
    let repo = crate::envfile::repo_root();
    if !repo.join(USERS_CONF).is_file() {
        return None;
    }
    Some(match revoke_node(g, &repo, node) {
        Ok(out) => Ok(format!(
            "bus user and credential revoked ({} users remain{})",
            out.users,
            if out.reloaded { ", noo-nats reloaded" } else { "; reload noo-nats: docker kill -s HUP noo-nats" })),
        Err(e) => Err(failure_of(node, &e)),
    })
}

/// A revoke error as the failure a forget reports.
pub fn failure_of(node: &str, e: &RevokeError) -> RevokeFailure {
    let (message, remedy) = e.explain(node);
    RevokeFailure { message, remedy }
}

/// What a forget (or teardown) says and exits with, decided in one place
/// from the outcome of the bus revoke.
#[derive(Debug, PartialEq, Eq)]
pub struct ForgetReport {
    /// 0 when the bus revoke completed or does not apply here, 1 when it did not.
    pub exit: i32,
    /// The one line to show for the bus, success or failure.
    pub line: Option<String>,
    /// What to run, present exactly when the revoke did not complete.
    pub remedy: Option<String>,
}

pub fn forget_report(bus: &Option<Result<String, RevokeFailure>>) -> ForgetReport {
    let failed = matches!(bus, Some(Err(_)));
    let exit = if failed { 1 } else { 0 };
    match bus {
        Some(Ok(l)) => ForgetReport { exit, line: Some(l.clone()), remedy: None },
        Some(Err(f)) => ForgetReport { exit, line: Some(f.message.clone()), remedy: Some(f.remedy.clone()) },
        None => ForgetReport { exit, line: None, remedy: None },
    }
}

impl ForgetReport {
    /// The `--json` fields: `bus`, and when the revoke did not complete
    /// `bus_revoked: false` and `bus_remedy`.
    pub fn add_json(&self, obj: &mut serde_json::Map<String, serde_json::Value>) {
        if let Some(l) = &self.line {
            obj.insert("bus".into(), serde_json::Value::String(l.clone()));
        }
        if let Some(r) = &self.remedy {
            obj.insert("bus_revoked".into(), serde_json::Value::Bool(false));
            obj.insert("bus_remedy".into(), serde_json::Value::String(r.clone()));
        }
    }
}

/// `teardown-node`'s exit: 0 only when the node was verified dismantled AND
/// its bus revoke (the report's exit) completed.
pub fn teardown_exit(dismantled: bool, bus: &ForgetReport) -> i32 {
    if dismantled && bus.exit == 0 { 0 } else { 1 }
}

/// The re-render `noo upgrade --stack` runs BEFORE its launcher.
///
/// A live controller's users.conf was rendered by an older CLI and may still
/// name `$NATS_USER`/`$NATS_PASSWORD`; the new compose no longer hands the
/// server either, and NATS refuses to parse a users.conf whose variable it
/// cannot resolve — the stack-v0.2.78 outage. So the file is re-rendered
/// first, the way `noo cluster nats-users render` does it, with two
/// differences that make it safe to run unattended inside a roll:
///
/// * the node list is what users.conf already authorises ∪ the registry
///   (best-effort — the old gateway may be down), never the registry alone;
/// * it MINTS NOTHING: every principal keeps its stored password or, failing
///   that, the digest the server already verifies. A principal with neither
///   is a refusal naming the verb that mints it.
///
/// Returns `None` when the file on disk names no environment variable —
/// nothing to do, and the file is left byte-for-byte alone.
pub fn rerender_for_roll(g: &Globals, repo: &std::path::Path) -> Result<Option<RenderOutcome>, String> {
    let read = registry_reader(g);
    rerender_for_roll_with(repo, &read, BusSeams::default(), Reload::Hup)
}

/// [`rerender_for_roll`] over an explicit registry read, seams and reload.
pub(crate) fn rerender_for_roll_with(
    repo: &std::path::Path,
    registry: &dyn Fn() -> Option<Vec<String>>,
    seams: BusSeams<'_>,
    reload: Reload,
) -> Result<Option<RenderOutcome>, String> {
    let existing = std::fs::read_to_string(repo.join(USERS_CONF)).unwrap_or_default();
    if env_refs_in_conf(&existing).is_empty() {
        return Ok(None);
    }
    // The users the file already names are read INSIDE the render's lock
    // (`keep_file_users`), after any forget that was running has finished.
    let out = render_plan(repo, BusPlan { keep_file_users: true, registry: Some(registry), seams, ..BusPlan::default() }, &[], false, reload)?;
    if let Some(note) = out.missing_note() {
        ui::warned(&note);
    }
    Ok(Some(out))
}

/// Give every DECLARED add-on its own principal on an install that predates
/// it — `noo upgrade --stack` (after the new overlays and add-on pins are
/// written, before the launcher) and `noo addons enable` run this.
///
/// Mints each declared add-on's missing password (the same alphabet as every
/// NATS password), then re-renders users.conf the way the upgrade roll does —
/// node list = what the file already authorises ∪ the registry, no node or
/// controller credential minted — so the add-on's principal appears and the
/// worker's grant loses that add-on's subjects. The caller HUPs.
///
/// `Ok(None)`: nothing to do (every declared add-on is already rendered, or
/// there is no users.conf yet — onboarding renders it whole).
pub fn reconcile_addon_principals(g: &Globals, root: &std::path::Path) -> Result<Option<RenderOutcome>, String> {
    let read = registry_reader(g);
    reconcile_with(root, &read, BusSeams::default(), Reload::Hup, &mint_addon_passwords)
}

/// Mint (into the store) the declared add-ons' missing passwords; the
/// store keys it minted.
fn mint_addon_passwords(root: &std::path::Path, declared: &[&'static str]) -> Result<Vec<(String, String)>, String> {
    let store = crate::commands::secrets::SecretStore::load_sops(&root.join("secrets/env.sops"))?;
    let fresh: Vec<(String, String)> = ADDON_PRINCIPALS
        .iter()
        .filter(|a| declared.contains(&a.name))
        .filter(|a| !store.get(a.secret_key).is_some_and(|v| !v.is_empty()))
        .map(|a| (a.secret_key.to_string(), mint_password()))
        .collect();
    if !fresh.is_empty() {
        crate::commands::secrets::store_upsert(&fresh)
            .map_err(|e| format!("could not write {} to the store: {e} — nothing was rendered",
                fresh.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", ")))?;
    }
    Ok(fresh)
}

type AddonMint<'a> = &'a dyn Fn(&std::path::Path, &[&'static str]) -> Result<Vec<(String, String)>, String>;

/// [`reconcile_addon_principals`] over an explicit registry read, seams,
/// reload and password minter.
pub(crate) fn reconcile_with(
    root: &std::path::Path,
    registry: &dyn Fn() -> Option<Vec<String>>,
    seams: BusSeams<'_>,
    reload: Reload,
    mint: AddonMint<'_>,
) -> Result<Option<RenderOutcome>, String> {
    let Ok(conf) = std::fs::read_to_string(root.join(USERS_CONF)) else { return Ok(None) };
    let declared = declared_addon_principals(root);
    let rendered = addon_users_in_conf(&conf);
    if declared.iter().all(|d| rendered.contains(d)) {
        return Ok(None);
    }
    let fresh = mint(root, &declared)?;
    let mut out = render_plan(root, BusPlan { keep_file_users: true, registry: Some(registry), seams, ..BusPlan::default() }, &[], false, reload)?;
    out.minted = fresh.into_iter().map(|(k, _)| k).collect();
    if let Some(note) = out.missing_note() {
        ui::warned(&note);
    }
    Ok(Some(out))
}

/// This node's own bus credential, as the `nats-creds` bundle payload.
///
/// Minted at PROVISION time, not at onboard time, for the obvious reason:
/// the node does not exist yet when the controller is built. It rides the
/// provision bundle exactly as the node's certificate does — same rail,
/// same signature, same applier.
///
/// Reuse-or-mint, like every other render path: re-provisioning a node
/// must not silently rotate a credential the running agent is using.
pub fn node_credential_payload(repo: &std::path::Path, node: &str) -> Result<Vec<u8>, String> {
    node_credential_with(repo, node, &SopsPasswords(repo))
}

/// [`node_credential_payload`] over any password store.
///
/// Get-or-mint, store, and record the credential as issued ALL happen under
/// the bus lock, so no render (whose password reads are under the same lock)
/// can observe a node that is issued but has no stored password, or one whose
/// password another process is still creating. LOCK ORDER: the bus lock is
/// the OUTER lock; the store's own lock is taken inside `store.put`.
pub fn node_credential_with(repo: &std::path::Path, node: &str, store: &dyn BusPasswords) -> Result<Vec<u8>, String> {
    if !valid_node_id(node) {
        return Err(format!("node id '{node}' cannot be expressed as a NATS subject token"));
    }
    let _held = UsersLock::take(repo, USERS_LOCK_WAIT)?;
    let pw = match store.get(node)? {
        Some(v) => v,
        None => {
            let v = mint_password();
            store.put(node, &v)?;
            v
        }
    };
    // The credential exists from here: record it where every later render
    // reads it.
    let mut issued = read_issued(repo);
    if !issued.contains_key(node) {
        issued.insert(node.to_string(), Issued { seen: false, at: unix_now() });
        write_issued(repo, &issued)?;
    }
    Ok(creds_payload(node, &pw).into_bytes())
}

/// Ask a running NATS server to re-read its config. A HUP reloads
/// authorization WITHOUT dropping sessions, which is the whole reason the
/// rollout can happen with the fleet up. Best-effort and non-fatal: on a
/// box where the server is not up yet (a fresh onboard) there is nothing to
/// reload, and that is not an error.
///
/// When the signal is delivered it also waits (up to 3 s) for nats-server's
/// verdict and records a CONFIRMED reload for the next `noo stack start`
/// (nats_reload.rs): without it the next plain start recreated nats for the
/// users.conf it had already re-read, dropping every node's link once.
/// The signal itself. Only ever sent from inside a render, under the bus
/// lock, once the written file is verified: no other process can reload
/// while one is writing.
fn signal_nats() -> bool {
    let prefix = std::env::var("NOO_CONTAINER_PREFIX").unwrap_or_else(|_| "noo".into());
    let root = crate::envfile::repo_root();
    let paths = super::nats_reload::Paths::for_install(&root, root.join(USERS_CONF));
    let ctl = super::nats_reload::DockerNats { name: format!("{prefix}-nats") };
    super::nats_reload::hup_and_record(&ctl, &paths, 30, std::time::Duration::from_millis(100))
}

// ── `noo cluster nats-users render` ──────────────────────────────────────

const RENDER_USAGE: &str =
    "usage: noo cluster nats-users render [--rotate] [--dry-run] [-y|--yes]\n\
     --rotate re-mints the CONTROLLER principals (gateway, worker) only; a node's \
     credential is rotated by `noo cluster nats-creds rotate <node>`, which delivers it.\n\
     --drop-legacy is accepted and ignored for one release: the shared user is never \
     rendered";

pub fn cluster_nats_users_render(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut drop_legacy_given = false;
    let mut dry_run = false;
    let mut rotate = false;
    let mut yes = false;
    for tok in args {
        match tok.as_str() {
            // Deprecated no-op, accepted for ONE release. The
            // committed baseline users.conf, the isolation runbook and every
            // pre-536 scan finding told operators to run exactly
            // `render --drop-legacy`; a usage error at the moment they follow
            // that advice would be worse than a flag that does nothing.
            "--drop-legacy" => drop_legacy_given = true,
            "--rotate" => rotate = true,
            "--dry-run" => dry_run = true,
            "-y" | "--yes" => yes = true,
            "-h" | "--help" => {
                println!("{RENDER_USAGE}");
                return Ok(0);
            }
            _ => return Err(Unhandled),
        }
    }

    // Registry, never a file. There is no other node source in this command.
    let nodes = registry_nodes(g);
    let repo = crate::envfile::repo_root();

    if dry_run {
        let target = repo.join(USERS_CONF);
        let addons = declared_addon_principals(&repo);
        if g.json {
            println!("{}", serde_json::json!({
                "dry_run": true, "target": target, "nodes": nodes,
                "addon_principals": addons,
                "users": nodes.len() + 2 + addons.len(),
                "legacy_user_kept": false, "rotate": rotate,
            }));
        } else {
            let addon_part: String = addons.iter().map(|a| format!("{a}, ")).collect();
            ui::done(&format!(
                "would render {} — gateway, worker, {addon_part}{} node user(s)",
                target.display(), nodes.len()));
            println!("{}", ui::note("nothing was minted or written"));
        }
        return Ok(0);
    }

    if rotate {
        // Re-minting changes the password the running gateway and worker
        // present; they keep the old one until the stack is recreated.
        super::confirm_destructive(g, yes, "re-mint the NATS passwords of", &CONTROLLER_PRINCIPALS.join(", "));
    }
    let rotate_list: Vec<String> = if rotate {
        CONTROLLER_PRINCIPALS.iter().map(|p| p.to_string()).collect()
    } else {
        Vec::new()
    };
    let out = match render_registry(&repo, g, &[], &[], &rotate_list, Reload::Hup) {
        Ok(o) => o,
        Err(e) => fail(g.json, ExitCode::Generic, "render_failed", &e, None),
    };
    let reloaded = out.reloaded;

    if g.json {
        println!("{}", serde_json::json!({
            "target": out.target, "users": out.users, "nodes": nodes,
            "minted_keys": out.minted, "legacy_user_kept": false,
            "reloaded": reloaded,
        }));
    } else {
        ui::done(&format!("{} users rendered to {}", out.users, out.target.display()));
        if out.minted.is_empty() {
            println!("{}", ui::note("every password already existed in the store and was reused — this render changed no credential"));
        } else {
            ui::done(&format!("{} password(s) minted into secrets/env.sops", out.minted.len()));
        }
        if rotate {
            println!("{}", ui::status_line(Glyph::Warn,
                "gateway + worker passwords ROTATED — the server now verifies the new digests; recreate \
                 noo-gateway, noo-worker, noo-trellion (an env change needs a recreate): noo stack restart --force"));
        }
        if let Some(note) = out.registry_note() {
            println!("{}", ui::note(&note));
        }
        if let Some(note) = out.missing_note() {
            println!("{}", ui::status_line(Glyph::Warn, &note));
        }
        if !out.changed {
            println!("{}", ui::note("users.conf was already current — nothing written, nothing to reload"));
        } else if reloaded {
            ui::done("noo-nats reloaded (SIGHUP — no session was dropped)");
        } else {
            println!("{}", ui::note("could not signal noo-nats — reload it yourself: docker kill -s HUP noo-nats"));
        }
        if drop_legacy_given {
            println!("{}", ui::note("--drop-legacy is deprecated and does nothing: the shared user is never rendered"));
        }
        ui::guide(&[
            ("curl -s 127.0.0.1:8222/connz?auth=1", "see which user each connection is actually using"),
            ("noo cluster nats-creds rotate <node>", "mint AND deliver one node's credential over the rail"),
        ]);
    }
    Ok(0)
}

// ── `noo cluster nats-creds rotate` ──────────────────────────────────────

/// The payload of the `nats-creds` bundle kind: a dotenv fragment the
/// applier merges into `/etc/noo-node-agent.env`.
///
/// `NODE=` is first and is load-bearing: the applier refuses a bundle whose
/// `NODE` is not the node it resolved, so a signed credential for node A
/// cannot be replayed onto node B. Teardown established that shape.
pub fn creds_payload(node: &str, password: &str) -> String {
    format!("NODE={node}\nNATS_NODE_USER=node-{node}\nNATS_NODE_PASSWORD={password}\n")
}

const ROTATE_USAGE: &str =
    "usage: noo cluster nats-creds rotate <node|gateway|worker|trellion|trellion_intel>... [--mint-only] [--restart] [-y|--yes]\n\
     nodes: mint, deliver over the rail, confirm, then re-render + HUP\n\
     gateway/worker/trellion/trellion_intel: mint, re-render + HUP, then recreate the holders (--restart does it)";

/// Which of the named targets are controller principals. Mixing them with
/// nodes is refused: the two rotations have OPPOSITE orders (a node gets
/// its credential before the server demands it; a controller principal
/// has the server demand it and is then recreated), and one command that
/// did both would have to pick one order and get the other wrong.
pub(crate) fn split_targets(targets: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let (principals, nodes): (Vec<String>, Vec<String>) = targets
        .iter()
        .cloned()
        .partition(|t| rotatable_principals().contains(&t.to_ascii_lowercase().as_str()));
    if !principals.is_empty() && !nodes.is_empty() {
        return Err(format!(
            "rotate controller principals ({}) and nodes ({}) in separate runs — their \
             rotations happen in opposite orders",
            principals.join(", "),
            nodes.join(", ")
        ));
    }
    Ok((principals.iter().map(|p| p.to_ascii_lowercase()).collect(), nodes))
}

/// Rotate the controller-side principals: mint, re-render, HUP, recreate.
///
/// Order is the REVERSE of a node's. The server is told the new digest
/// first (render + HUP), and from that instant the running holder loops on
/// `Authorization Violation` until it is recreated with the new env — a
/// window measured in seconds with `--restart`, and an explicit,
/// printed next step without it. A node cannot be done this way because
/// its credential has to travel; these live on the same box as the store.
fn rotate_controller_principals(g: &Globals, principals: &[String], restart: bool, yes: bool) -> Result<i32, Unhandled> {
    super::confirm_destructive(g, yes, "rotate the bus credential of", &principals.join(", "));
    let repo = crate::envfile::repo_root();
    let known = registry_nodes(g);
    let out = match render_with(&repo, &known, principals, true, Reload::Hup) {
        Ok(o) => o,
        Err(e) => fail(g.json, ExitCode::Generic, "render_failed", &e, Some("nothing was rotated")),
    };
    let reloaded = out.reloaded;
    let holders: Vec<&str> = principals
        .iter()
        .flat_map(|p| match p.as_str() {
            "gateway" => vec!["noo-gateway"],
            // An add-on presents its own principal; for one release an add-on
            // without one still presents the worker, so the worker's holders
            // keep naming them.
            "worker" => vec!["noo-worker", "noo-trellion", "noo-trellion-intel"],
            other => ADDON_PRINCIPALS.iter().find(|a| a.name == other).map(|a| a.containers.to_vec()).unwrap_or_default(),
        })
        .collect();
    if g.json {
        println!("{}", serde_json::json!({
            "principals": principals, "minted_keys": out.minted, "users": out.users,
            "target": out.target, "reloaded": reloaded, "holders_to_recreate": holders,
            "restarted": restart,
        }));
    } else {
        ui::done(&format!("{} password(s) minted into secrets/env.sops: {}", out.minted.len(), out.minted.join(", ")));
        ui::done(&format!("{} users re-rendered to {}", out.users, out.target.display()));
        if reloaded {
            ui::done("noo-nats reloaded (SIGHUP) — the server now verifies the NEW digest");
        } else {
            println!("{}", ui::note("could not signal noo-nats — reload it yourself: docker kill -s HUP noo-nats"));
        }
        println!("{}", ui::status_line(Glyph::Warn, &format!(
            "{} hold the OLD password and will loop on 'Authorization Violation' until recreated",
            holders.join(", ")
        )));
    }
    if !restart {
        if !g.json {
            ui::guide(&[("noo stack restart --force", "RECREATES the holders with the new value; a plain restart keeps the old environment, which is what the sentence in brackets has always said")]);
        }
        return Ok(0);
    }
    let script = repo.join("scripts/noomesh-restart.sh");
    // --force: a plain run of this script is `docker compose restart`, which
    // keeps the OLD environment — and the holders are being restarted precisely
    // because their credential changed. Same defect as the secrets rotate path
    // (2026-09-13), where the operator was left on a revoked token.
    // Same binary as this process — see mesh.rs::run_script for why.
    let cli_bin = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let st = std::process::Command::new("bash")
        .arg(&script)
        .arg("--force")
        .current_dir(&repo)
        .env("NOO_CLI_BIN", &cli_bin)
        .status();
    match st {
        Ok(s) if s.success() => {
            if !g.json {
                ui::done("stack recreated — the holders now present the new credential");
            }
            Ok(0)
        }
        // Exit 75: everything was recreated EXCEPT a container Docker does not
        // answer for (named above); a holder among the left-out ones still
        // presents the old credential until this host is rebooted.
        Ok(s) if s.code() == Some(75) => {
            if !g.json {
                println!("{}", ui::status_line(Glyph::Warn, "stack recreated EXCEPT a container Docker does not answer for (named above) — the store and server ARE rotated; a holder left out keeps the old credential until this host is rebooted"));
            }
            Ok(1)
        }
        _ => {
            if !g.json {
                println!("{}", ui::status_line(Glyph::Warn, "stack recreate FAILED — the store and server ARE rotated; run: noo stack restart --force"));
            }
            Ok(1)
        }
    }
}

pub fn cluster_nats_creds_rotate(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let mut targets: Vec<String> = Vec::new();
    let mut mint_only = false;
    let mut restart = false;
    let mut yes = false;
    for tok in args {
        match tok.as_str() {
            "--mint-only" => mint_only = true,
            "--restart" => restart = true,
            "-y" | "--yes" | "--force" => yes = true,
            "-h" | "--help" => {
                println!("{ROTATE_USAGE}");
                return Ok(0);
            }
            t if t.starts_with('-') => return Err(Unhandled),
            t => targets.push(t.to_string()),
        }
    }
    if targets.is_empty() {
        return Err(Unhandled);
    }
    let (principals, nodes) = match split_targets(&targets) {
        Ok(x) => x,
        Err(e) => fail(g.json, ExitCode::Usage, "mixed_targets", &e, None),
    };
    if !principals.is_empty() {
        if mint_only {
            fail(g.json, ExitCode::Usage, "mint_only_is_for_nodes",
                "--mint-only pre-mints for an OFFLINE node; a controller principal is on this box and is rotated in one step",
                None);
        }
        return rotate_controller_principals(g, &principals, restart, yes);
    }

    // Registry, never a file — including for "is this a node at all?".
    let known = registry_nodes(g);
    for n in &nodes {
        if !known.iter().any(|k| k.eq_ignore_ascii_case(n)) {
            fail(g.json, ExitCode::Generic, "unknown_node",
                &format!("'{n}' is not in the gateway registry"),
                Some("`noo cluster status` lists the fleet; this command has no inventory-file fallback"));
        }
        if !valid_node_id(n) {
            fail(g.json, ExitCode::Generic, "bad_node_id",
                &format!("node id '{n}' cannot be expressed as a NATS subject token"), None);
        }
    }
    super::confirm_destructive(g, yes, "rotate the NATS credential on", &nodes.join(", "));

    // Mint + store, for every named node, before touching any of them.
    let mut minted: BTreeMap<String, String> = BTreeMap::new();
    let mut pairs: Vec<(String, String)> = Vec::new();
    for n in &nodes {
        let pw = mint_password();
        pairs.push((node_secret_key(n), pw.clone()));
        minted.insert(n.clone(), pw);
    }
    // The new passwords are stored ahead of their delivery and render: tell
    // verify, so it does not call the interval a mismatch.
    let _ = mark_rotating(&crate::envfile::repo_root(), &nodes);
    if let Err(e) = crate::commands::secrets::store_upsert(&pairs) {
        fail(g.json, ExitCode::Generic, "store_write_failed",
            &format!("could not write the minted password(s) to secrets/env.sops: {e}"),
            Some("nothing was delivered"));
    }

    if mint_only {
        // The deliberate exception: pre-minting for an
        // offline node is legitimate, and saying so plainly is the whole
        // point of the flag existing.
        if g.json {
            println!("{}", serde_json::json!({
                "nodes": nodes, "minted": true, "delivered": false,
                "keys": pairs.iter().map(|(k, _)| k).collect::<Vec<_>>(),
                "next": "noo cluster nats-creds rotate <node>  (without --mint-only) delivers it",
            }));
        } else {
            ui::done(&format!("minted {} credential(s) into secrets/env.sops", pairs.len()));
            println!("{}", ui::status_line(Glyph::Warn, "delivered: false"));
            println!("{}", ui::note(
                "the node still presents its OLD credential. `noo cluster nats-creds rotate <node>` \
                 (no --mint-only) stages the bundle and waits for the node's apply report"));
            println!("{}", ui::note(
                "re-render the server side too — `noo cluster nats-users render` — or the new \
                 password is one nothing accepts"));
        }
        return Ok(0);
    }

    // Deliver. `deliver_kind_to_nodes` is the shared rail skeleton: signed
    // bundle, pull-first staging, gate fallback, per-node honest outcome.
    let payloads = minted.clone();
    let payload = move |node: &str| -> Result<Vec<u8>, String> {
        payloads
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(node))
            .map(|(n, pw)| creds_payload(n, pw).into_bytes())
            .ok_or_else(|| format!("no minted credential for {node}"))
    };
    let rc = crate::commands::cluster_provision::deliver_kind_to_nodes(
        g,
        &nodes,
        "nats-creds",
        &payload,
        "the applier merges it into /etc/noo-node-agent.env and restarts the agent, \
         which reconnects presenting node-<id>",
    )?;
    if rc != 0 {
        // Delivery failed or was SKIPPED, so the node still presents its
        // OLD credential — which the server still accepts, because the
        // render below has not happened. Leaving the server side untouched
        // is what keeps a failed rotation from being an outage.
        if !g.json {
            println!("{}", ui::status_line(Glyph::Warn,
                "server side NOT re-rendered — every node keeps the credential it already has"));
            println!("{}", ui::note(
                "a SKIPPED node had another bundle staged (one slot per node, no queue) — re-run \
                 this command once that bundle collects; nothing was clobbered"));
        }
        return Ok(rc);
    }

    // Server side LAST. The node now holds the new credential and is
    // retrying auth; the render + HUP is what starts accepting it. The
    // other order would have taken the node off the bus for the whole
    // delivery window, and would have stranded it there on a failure.
    let repo = crate::envfile::repo_root();
    match render_with(&repo, &known, &[], true, Reload::Hup) {
        Ok(out) => {
            let reloaded = out.reloaded;
            if g.json {
                println!("{}", serde_json::json!({
                    "nodes": nodes, "delivered": true, "users": out.users,
                    "target": out.target, "reloaded": reloaded,
                }));
            } else {
                ui::done(&format!("{} users re-rendered to {}", out.users, out.target.display()));
                if reloaded {
                    ui::done("noo-nats reloaded (SIGHUP) — the new credential is now accepted");
                } else {
                    println!("{}", ui::note("could not signal noo-nats — reload it yourself: docker kill -s HUP noo-nats (the node retries auth until you do)"));
                }
            }
        }
        Err(e) => fail(g.json, ExitCode::Generic, "render_failed",
            &format!("the node HAS the new credential but the server side did not re-render: {e}"),
            Some("run `noo cluster nats-users render` — the node retries auth until you do")),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gateways' change feed (`feed.changed.*`) is published and heard by
    /// the gateway principal alone. The other roles are allow-lists, so the
    /// subject is denied to them by omission; this keeps a later edit from
    /// adding it.
    #[test]
    fn node_worker_and_addon_permissions_do_not_grant_feed() {
        for (role, id) in [(Role::Node, "node_a"), (Role::Worker, "worker"), (Role::Addon, "some-addon")] {
            let block = perms_for(role, id, &[]);
            assert!(!block.contains("feed."), "{role:?} grants the change feed: {block}");
        }
        // The check can fail: the gateway's `>` is how it reaches the feed.
        assert!(perms_for(Role::Gateway, "ctrl", &[]).contains("\">\""));
    }

    /// i77's NATS half of "a seat can never obtain node credentials": the bus
    /// principals come from the NODE registry (`/api/cluster/nodes`) and the
    /// two controller principals, and nothing else. A kiosk seat lives in its
    /// own registry (`/api/cluster/seats`), which no code here reads, so a
    /// seat cannot have a principal — not by name, not by role. The gateway
    /// half is `auth::tests::seat_cannot_reach_node_routes`.
    #[test]
    fn seat_has_no_bus_principal() {
        // The fleet as the gateway lists it: the nodes, and separately a seat.
        let nodes = serde_json::json!({"nodes": [{"id": "host3"}, {"id": "ctrl"}]});
        let seats = serde_json::json!({"seats": [{"seat_name": "lobby", "role": "seat"}]});
        let ids = nodes_from_registry(&nodes);
        assert_eq!(ids, ["ctrl", "host3"]);
        // The seats document is not a nodes document: read as one, it
        // yields nothing (it has no `nodes` array).
        assert!(nodes_from_registry(&seats).is_empty());
        let mut principals: Vec<Principal> = vec![
            Principal { user: "gateway".into(), hash: "$2b$11$g".into(), role: Role::Gateway },
            Principal { user: "worker".into(), hash: "$2b$11$w".into(), role: Role::Worker },
        ];
        for id in &ids {
            principals.push(Principal { user: format!("node-{id}"), hash: "$2b$11$n".into(), role: Role::Node });
        }
        let conf = render_users_conf(&principals);
        assert!(!conf.contains("lobby"), "a seat must never be a bus principal:\n{conf}");
        assert!(!conf.to_ascii_lowercase().contains("seat"), "{conf}");
        // Structural: the renderer's only fleet source is the node registry.
        let src = include_str!("nats_users.rs");
        let prod = crate::test_src::own_code(src);
        assert!(!prod.contains("/api/cluster/seats") && !prod.contains("kiosk_seat"),
            "nats_users must never enumerate seats");
        assert!(prod.contains("\"/api/cluster/nodes\""));
        // And the shipped server config has no seat user either.
        let shipped = include_str!("../../../monitoring/nats/nats-tls.conf");
        assert!(!shipped.to_ascii_lowercase().contains("seat"), "nats-tls.conf names a seat");
        let users = include_str!("../../../monitoring/nats/users.conf");
        assert!(!users.to_ascii_lowercase().contains("seat"), "the shipped users.conf names a seat");
    }

    // ── users.conf value quoting (the v0.2.22 outage) ─────────────────

    /// What an older CLI rendered for the legacy principal — the text still
    /// on host8's disk when the shared user was retired.
    const LEGACY_BLOCK: &str = "      {\n        user: $NATS_USER\n        password: $NATS_PASSWORD\n        \
        permissions: {\n          publish: { allow: [\">\"] }\n        }\n      }\n";

    #[test]
    fn the_rendered_file_names_no_environment_variable() {
        // NATS refuses to parse a users.conf whose `$VAR` it
        // cannot resolve, and the compose no longer hands the server any.
        // So a rendered file must reference NOTHING in the environment.
        let conf = render_users_conf(&sample());
        assert_eq!(env_refs_in_conf(&conf), Vec::<String>::new(), "{conf}");
        assert!(!conf.contains("$NATS_USER") && !conf.contains("$NATS_PASSWORD"), "{conf}");
        // ...and the parse can SEE one, or the assertion above is vacuous.
        assert_eq!(env_refs_in_conf(LEGACY_BLOCK), ["NATS_USER", "NATS_PASSWORD"]);
        // A commented-out reference is not one.
        assert!(env_refs_in_conf("# user: $NATS_USER\n").is_empty());
        // Every rendered principal has a bcrypt digest.
        for line in conf.lines().filter(|l| l.trim().starts_with("password:")) {
            assert!(line.trim().starts_with("password: \"$2"), "{line}");
        }
    }

    #[test]
    fn even_a_dollar_user_name_is_rendered_as_a_literal() {
        // The renderer has no bare-value branch left: whatever it is handed
        // is quoted, so it can never emit something NATS would expand.
        let conf = render_users_conf(&[Principal {
            user: "$NATS_USER".into(),
            hash: "$2b$11$x".into(),
            role: Role::Worker,
        }]);
        assert!(conf.contains("user: \"$NATS_USER\"\n"), "{conf}");
        assert!(env_refs_in_conf(&conf).is_empty(), "{conf}");
    }

    #[test]
    fn a_real_principal_is_quoted_on_both_fields() {
        let conf = render_users_conf(&[Principal {
            user: "gateway".into(),
            hash: "$2b$11$abcdefghijklmnopqrstuv".into(),
            role: Role::Gateway,
        }]);
        assert!(conf.contains("user: \"gateway\"\n"), "{conf}");
        assert!(
            conf.contains("password: \"$2b$11$abcdefghijklmnopqrstuv\"\n"),
            "a bcrypt digest starts with `$` but is NOT an env reference — unquoting it \
             would make NATS try to expand it:\n{conf}"
        );
    }

    #[test]
    fn an_env_reference_is_a_dollar_followed_by_an_identifier() {
        assert!(is_env_ref("$NATS_USER"));
        assert!(is_env_ref("$_x9"));
        // A bcrypt digest: `$` then `2b$...`, which is not an identifier.
        assert!(!is_env_ref("$2b$11$abc"));
        assert!(!is_env_ref("$"));
        assert!(!is_env_ref("$NATS-USER"), "a hyphen is not identifier-safe");
        assert!(!is_env_ref("$NATS USER"));
        assert!(!is_env_ref("gateway"));
        assert!(!is_env_ref("node-host3"));
    }

    #[test]
    fn every_node_user_is_quoted() {
        // Node users are literal names and must never be bare — `node-x`
        // is not an identifier, so an unquoted one would not even parse.
        let conf = render_users_conf(&[Principal {
            user: "node-host3".into(),
            hash: "$2b$11$zzz".into(),
            role: Role::Node,
        }]);
        assert!(conf.contains("user: \"node-host3\"\n"), "{conf}");
    }

    #[test]
    fn password_shape_is_parser_safe() {
        for _ in 0..64 {
            let p = mint_password();
            assert_eq!(p.len(), 32);
            assert!(p.chars().next().unwrap().is_ascii_alphabetic(), "leading letter: {p}");
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric()), "alphanumeric only: {p}");
        }
        assert_ne!(mint_password(), mint_password());
    }

    /// The node source is the REGISTRY. `cluster reconnect` read a deleted
    /// inventory file and reported success having done nothing; this pins
    /// that the enumeration here is a pure function of the gateway's answer.
    #[test]
    fn nodes_come_from_the_registry_document() {
        let doc = serde_json::json!({"nodes": [
            {"id": "host9"}, {"node_id": "host8"}, {"name": "host3"},
            {"id": "host9"},
        ]});
        assert_eq!(nodes_from_registry(&doc), vec!["host3", "host8", "host9"]);
        // An empty/absent registry yields nothing to render — the caller
        // turns that into a refusal, never a quiet success.
        assert!(nodes_from_registry(&serde_json::json!({})).is_empty());
        assert!(nodes_from_registry(&serde_json::json!({"nodes": []})).is_empty());
    }

    fn sample() -> Vec<Principal> {
        vec![
            Principal { user: "gateway".into(), hash: "$2b$11$g".into(), role: Role::Gateway },
            Principal { user: "worker".into(), hash: "$2b$11$w".into(), role: Role::Worker },
            Principal { user: "node-host9".into(), hash: "$2b$11$r".into(), role: Role::Node },
            Principal { user: "node-host8".into(), hash: "$2b$11$p".into(), role: Role::Node },
        ]
    }

    #[test]
    fn rendered_config_has_the_expected_shape() {
        let text = render_users_conf(&sample());
        assert!(text.contains("accounts {"));
        assert!(text.contains("NOO: {"));
        assert!(text.contains("jetstream: enabled"));
        assert!(text.contains("users: ["));
        // Braces balance — the cheapest proof the block is includable.
        assert_eq!(text.matches('{').count(), text.matches('}').count());
        assert_eq!(text.matches('[').count(), text.matches(']').count());
        // bcrypt hashes are QUOTED.
        assert!(text.contains("password: \"$2b$11$g\""));
        // Gateway is the only JetStream admin / KV writer: full rights.
        let gw = text.split("user: \"gateway\"").nth(1).unwrap();
        assert!(gw.contains("publish: { allow: [\">\"] }"));
        // Worker is denied the admin surface and the workers' KV.
        let w = text.split("user: \"worker\"").nth(1).unwrap();
        assert!(w.contains("\"worker.>\""));
        assert!(w.contains("\"$KV.>\""));
        assert!(w.contains("$JS.API.STREAM.PURGE.>"));
        assert!(w.contains("allow_responses: { max: 1, expires: \"20m\" }"), "{w}");
        // i69/i70: a reply to the gateway must survive a NATS reload, which
        // wipes allow_responses entries — so each remote principal holds a
        // static publish on ITS OWN reply prefix, and on nobody else's.
        let w_block = w.split("user: \"node-").next().unwrap();
        let w_publish = w_block.split("subscribe:").next().unwrap();
        assert!(w_publish.contains("\"_INBOX_gw.worker.>\""), "{w_block}");
        assert!(!w_publish.contains("\"_INBOX_gw.>\""), "the worker may not answer into every gateway reply:\n{w_block}");
        assert!(!w_publish.contains("_INBOX_gw.node"), "the worker may not answer a node's replies:\n{w_block}");
        for node in text.split("user: \"node-").skip(1) {
            let id = node.split('"').next().unwrap();
            let publish = node.split("subscribe:").next().unwrap();
            let grants: Vec<&str> = publish
                .split('"')
                .filter(|g| g.starts_with("_INBOX"))
                .collect();
            // Exactly one inbox grant: its own prefix. Not the root, not
            // the worker's, not another node's.
            assert_eq!(grants, vec![format!("_INBOX_gw.node.{id}.>")], "node {id}:\n{node}");
        }
        assert!(!text.contains("allow_responses: true"), "a bare `true` is a 2-minute reply window");
    }

    /// The property the whole proposal exists for: node A's user may not
    /// name node B anywhere.
    #[test]
    fn per_node_permissions_name_only_that_node() {
        let text = render_users_conf(&sample());
        let host9 = text
            .split("user: \"node-host9\"")
            .nth(1)
            .unwrap()
            .split("user: \"node-host8\"")
            .next()
            .unwrap();
        assert!(host9.contains("events.job.complete.host9"));
        // The inbox prefix is the agent's, byte for byte: nats.go is given
        // `NodeInboxPrefix(nodeID)` = "_INBOX_node_" + SubjectToken(nodeID).
        // This said "_INBOX_node-host9" — a hyphen where the agent writes an
        // underscore — so every reply the node waited for was denied.
        assert!(host9.contains("_INBOX_node_host9.>"));
        assert!(!host9.contains("_INBOX_node-"), "the inbox prefix is _INBOX_node_<token>, not a hyphen");
        // The three requests js.Subscribe makes before a message can arrive.
        assert!(host9.contains("\"$JS.API.STREAM.NAMES\""));
        assert!(host9.contains("$JS.API.CONSUMER.INFO.TASKS.node_host9_dispatch"));
        assert!(host9.contains("$JS.API.CONSUMER.CREATE.TASKS.node_host9_dispatch.>"));
        // ... and nothing may deny them back. A blanket $JS.API.STREAM.> deny
        // beat the allow above: deny wins, so widening the allow alone did not
        // work. Only the four mutating verbs are denied.
        assert!(!host9.contains("\"$JS.API.STREAM.>\""));
        // i179: a node may BIND and pull the embed consumers (token wildcard: `embed_*` would be literal; the
        // gateway creates them), and nothing more on WORK_EMBED.
        assert!(host9.contains("\"$JS.API.CONSUMER.INFO.WORK_EMBED.*\""));
        assert!(host9.contains("\"$JS.API.CONSUMER.MSG.NEXT.WORK_EMBED.*\""));
        assert!(host9.contains("\"$JS.ACK.WORK_EMBED.*.>\""));
        assert!(!host9.contains("CONSUMER.CREATE.WORK_EMBED"), "a node binds the embed consumers, it never creates them");
        assert!(host9.contains("node_host9_dispatch"));
        assert!(!host9.contains("host8"), "host9's block names another node:\n{host9}");
        assert!(host9.contains("deny: [\"tasks.>\", \"worker.>\", \"$KV.>\""));
        // The default inbox is nobody's but the gateway's.
        assert!(host9.contains("\"_INBOX.>\""));
    }

    #[test]
    fn node_ids_that_would_widen_a_subject_are_refused() {
        assert!(valid_node_id("host8"));
        assert!(valid_node_id("node_1"));
        assert!(!valid_node_id("a.b"));
        assert!(!valid_node_id("*"));
        assert!(!valid_node_id(">"));
        assert!(!valid_node_id("a b"));
        assert!(!valid_node_id(""));
    }

    #[test]
    fn secret_key_naming_is_dotenv_safe() {
        assert_eq!(node_secret_key("host8"), "NATS_NODE_PASSWORD_HOST8");
        assert!(node_secret_key("host8")
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'));
    }

    /// The payload names its node, so a signed credential for A cannot be
    /// replayed onto B (the teardown kind's guard, reused).
    #[test]
    fn creds_payload_binds_the_node() {
        let p = creds_payload("host9", "Abc123");
        assert!(p.starts_with("NODE=host9\n"));
        assert!(p.contains("NATS_NODE_USER=node-host9\n"));
        assert!(p.contains("NATS_NODE_PASSWORD=Abc123\n"));
    }

    /// Rendering happens on three occasions (operator verb, fresh onboard,
    /// every node provision). A render that re-minted would rotate the
    /// gateway's and every other node's password out from under them, so
    /// an existing value must be REUSED and only a missing one minted.
    #[test]
    fn a_render_reuses_what_the_store_already_holds() {
        let dir = std::env::temp_dir().join(format!("noo-nats-users-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let envp = dir.join("reuse.env");
        std::fs::write(&envp, "NATS_GATEWAY_PASSWORD=Keepthisone\nNATS_NODE_PASSWORD_HOST9=Alsokeepme\n").unwrap();
        let store = crate::commands::secrets::SecretStore::load_env(&envp);
        let nodes = vec!["host9".to_string(), "host8".to_string()];

        let none = BTreeMap::new();
        let (principals, fresh) = principals_for(&store, &nodes, &[], &none, true, &[]).unwrap();
        // gateway + worker + 2 nodes — and no legacy principal
        assert_eq!(principals.len(), 4);
        // Only what was ABSENT is minted — names only, never values.
        let keys: Vec<&str> = fresh.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["NATS_WORKER_PASSWORD", "NATS_NODE_PASSWORD_HOST8"]);
        // The kept values are the ones the server will now verify against.
        let gw = principals.iter().find(|p| p.user == "gateway").unwrap();
        assert!(bcrypt::verify("Keepthisone", &gw.hash).unwrap());
        let rp = principals.iter().find(|p| p.user == "node-host9").unwrap();
        assert!(bcrypt::verify("Alsokeepme", &rp.hash).unwrap());

        // --rotate re-mints the CONTROLLER principals only. A node's
        // password is never re-minted by a render: minted-but-undelivered
        // is a node off the bus (N10).
        let both: Vec<String> = CONTROLLER_PRINCIPALS.iter().map(|p| p.to_string()).collect();
        let (_, fresh) = principals_for(&store, &nodes, &both, &none, true, &[]).unwrap();
        let keys: Vec<&str> = fresh.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["NATS_GATEWAY_PASSWORD", "NATS_WORKER_PASSWORD", "NATS_NODE_PASSWORD_HOST8"]);
        // One principal at a time is the rotate verb's shape.
        let (_, fresh) = principals_for(&store, &nodes, &["gateway".to_string()], &none, true, &[]).unwrap();
        let keys: Vec<&str> = fresh.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["NATS_GATEWAY_PASSWORD", "NATS_WORKER_PASSWORD", "NATS_NODE_PASSWORD_HOST8"],
            "gateway re-minted, worker minted because ABSENT, host9 kept");
        // Naming a node as a rotate target is refused, not silently honoured.
        assert!(principals_for(&store, &nodes, &["node-host9".to_string()], &none, true, &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_render_leaves_nothing_that_grants_the_whole_bus() {
        // The text, not just the principal list: the DEFAULT render (there
        // is no other since an earlier release) must contain no `$NATS_USER` line
        // in the file the server reads.
        let (principals, _) = principals_for(
            &crate::commands::secrets::SecretStore::load_env(std::path::Path::new("/nonexistent")),
            &["host9".to_string()],
            &[],
            &BTreeMap::new(),
            true,
            &[],
        )
        .unwrap();
        assert_eq!(principals.len(), 3, "gateway + worker + host9, nothing else");
        let text = render_users_conf(&principals);
        assert!(!text.contains("$NATS_USER"), "{text}");
        assert!(!text.contains("$NATS_PASSWORD"), "{text}");

        // Exactly ONE principal may hold `>`: the gateway, which is the
        // JetStream administrator and the KV writer. Count the wide grants
        // and the user lines that precede them.
        let wide = text.matches("allow: [\">\"]").count();
        assert_eq!(wide, 2, "only the gateway's publish+subscribe may be `>`:\n{text}");
        let gw_block = text
            .split("      {\n")
            .find(|b| b.contains("user: \"gateway\""))
            .expect("a gateway principal");
        assert_eq!(gw_block.matches("allow: [\">\"]").count(), 2);
    }

    /// The roll render (`rerender_for_roll`) changes NO credential: a
    /// principal without a stored password keeps the digest the server
    /// already verifies, and one with neither is refused, never minted.
    #[test]
    fn the_roll_render_keeps_digests_and_mints_nothing() {
        let on_disk = format!(
            "{}{}",
            render_users_conf(&[
                Principal { user: "gateway".into(), hash: "$2b$11$GWDIGEST".into(), role: Role::Gateway },
                Principal { user: "worker".into(), hash: "$2b$11$WKDIGEST".into(), role: Role::Worker },
                Principal { user: "node-host3".into(), hash: "$2b$11$AWDIGEST".into(), role: Role::Node },
            ]),
            LEGACY_BLOCK
        );
        let kept = digests_in_conf(&on_disk);
        assert_eq!(kept.get("node-host3").map(String::as_str), Some("$2b$11$AWDIGEST"));
        assert!(!kept.keys().any(|k| k.contains("NATS")), "an env-ref password is not a digest: {kept:?}");
        assert_eq!(node_users_in_conf(&on_disk), ["host3"]);

        let empty = crate::commands::secrets::SecretStore::load_env(std::path::Path::new("/nonexistent"));
        let (p, fresh) = principals_for(&empty, &["host3".to_string()], &[], &kept, false, &[]).unwrap();
        assert!(fresh.is_empty(), "the roll minted {:?}", fresh.iter().map(|(k, _)| k).collect::<Vec<_>>());
        assert_eq!(p.iter().map(|x| x.hash.as_str()).collect::<Vec<_>>(),
            ["$2b$11$GWDIGEST", "$2b$11$WKDIGEST", "$2b$11$AWDIGEST"]);
        let text = render_users_conf(&p);
        assert!(env_refs_in_conf(&text).is_empty(), "{text}");

        // A node the registry knows but neither store nor file does: refused.
        let err = principals_for(&empty, &["host3".to_string(), "newbie".to_string()], &[], &kept, false, &[])
            .unwrap_err();
        assert!(err.contains("NATS_NODE_PASSWORD_NEWBIE") && err.contains("nats-creds rotate"), "{err}");
    }

    #[test]
    fn a_render_writes_the_controller_user_names_into_env() {
        // Half a migration is the failure this closes: the server would
        // demand `gateway`/`worker` while the containers had only the
        // shared pair to present. The refusal messages name this command,
        // so this command has to finish the job.
        let dir = std::env::temp_dir().join(format!("noo-nats-env-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        ensure_controller_users_in_env(&dir).unwrap();
        let env = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("NATS_GATEWAY_USER=gateway"), "{env}");
        assert!(env.contains("NATS_WORKER_USER=worker"), "{env}");

        // Idempotent, and never overwrites a rename the operator made.
        std::fs::write(dir.join(".env"), "NATS_GATEWAY_USER=gw-renamed\n").unwrap();
        ensure_controller_users_in_env(&dir).unwrap();
        let env = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert!(env.contains("NATS_GATEWAY_USER=gw-renamed"), "{env}");
        assert!(env.contains("NATS_WORKER_USER=worker"), "{env}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_targets_split_by_where_the_credential_lives() {
        let (p, n) = split_targets(&["Gateway".into(), "worker".into()]).unwrap();
        assert_eq!(p, ["gateway", "worker"]);
        assert!(n.is_empty());
        let (p, n) = split_targets(&["host9".into(), "host8".into()]).unwrap();
        assert!(p.is_empty());
        assert_eq!(n, ["host9", "host8"]);
        // Opposite orders — never one run.
        assert!(split_targets(&["gateway".into(), "host9".into()]).is_err());
    }

    #[test]
    fn the_rendered_file_names_its_own_node_principals() {
        // The floor `noo onboard` re-renders against. Plant the failure:
        // the parse must FIND the nodes, or the guard reads as "no nodes"
        // and hands the caller the empty list that caused the outage.
        let conf = render_users_conf(&[
            Principal { user: "gateway".into(), hash: "$2a$x".into(), role: Role::Gateway },
            Principal { user: "worker".into(), hash: "$2a$x".into(), role: Role::Worker },
            Principal { user: "node-host8".into(), hash: "$2a$x".into(), role: Role::Node },
            Principal { user: "node-host9".into(), hash: "$2a$x".into(), role: Role::Node },
        ]);
        let found = node_users_in_conf(&conf);
        assert_eq!(found, ["host8", "host9"], "did not re-read its own output:\n{conf}");

        // Round trip: re-rendering with the recovered ids reproduces every
        // node principal. This is the property onboard depends on.
        let again = render_users_conf(
            &[
                Principal { user: "gateway".into(), hash: "$2a$x".into(), role: Role::Gateway },
                Principal { user: "worker".into(), hash: "$2a$x".into(), role: Role::Worker },
            ]
            .into_iter()
            .chain(found.iter().map(|id| Principal {
                user: format!("node-{id}"),
                hash: "$2a$x".into(),
                role: Role::Node,
            }))
            .collect::<Vec<_>>(),
        );
        assert_eq!(node_users_in_conf(&again), ["host8", "host9"]);

        // And the guard fails when it should: a controller-only file has
        // no node principals, which is the genuine fresh-install answer.
        let fresh = render_users_conf(&[Principal {
            user: "gateway".into(),
            hash: "$2a$x".into(),
            role: Role::Gateway,
        }]);
        assert!(node_users_in_conf(&fresh).is_empty(), "{fresh}");
        // A hand-edited id that cannot be a subject token is refused, not
        // sanitized — same rule as `valid_node_id` at render time.
        assert!(node_users_in_conf("        user: \"node-bad.id\"\n").is_empty());
    }

    #[test]
    fn a_render_keeps_every_password_the_store_already_holds() {
        // Onboard re-renders on every run. `principals_for` must be
        // reuse-or-mint for the controller pair AND for each node, or a
        // re-run rotates credentials nobody delivered.
        let dir = std::env::temp_dir().join(format!("noo-nats-reuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let envp = dir.join(".env");
        std::fs::write(
            &envp,
            format!(
                "NATS_GATEWAY_PASSWORD=gw-existing\nNATS_WORKER_PASSWORD=wk-existing\n{}=node-existing\n",
                node_secret_key("host8")
            ),
        )
        .unwrap();
        let store = crate::commands::secrets::SecretStore::load_env(&envp);
        assert!(store.contains("NATS_GATEWAY_PASSWORD"), "the fixture did not load");
        let nodes = vec!["host8".to_string(), "host9".to_string()];
        let (principals, fresh) = principals_for(&store, &nodes, &[], &BTreeMap::new(), true, &[]).unwrap();
        assert_eq!(principals.len(), 4, "gateway + worker + 2 nodes");
        // Only the node with NO stored password is minted.
        assert_eq!(
            fresh.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            [node_secret_key("host9").as_str()],
            "a re-run rotated a credential it should have reused"
        );
        // The kept ones really are the stored ones (verify, don't assume).
        let gw = principals.iter().find(|p| p.user == "gateway").unwrap();
        assert!(bcrypt::verify("gw-existing", &gw.hash).unwrap());
        let node = principals.iter().find(|p| p.user == "node-host8").unwrap();
        assert!(bcrypt::verify("node-existing", &node.hash).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── add-on principals (i70 residue) ───────────────────────────────

    fn with_addons() -> Vec<Principal> {
        let mut p = sample();
        p.insert(2, Principal { user: "trellion".into(), hash: "$2b$11$t".into(), role: Role::Addon });
        p.insert(3, Principal { user: "trellion_intel".into(), hash: "$2b$11$i".into(), role: Role::Addon });
        p
    }

    /// One principal's block of a rendered file.
    fn block<'a>(text: &'a str, user: &str) -> &'a str {
        text.split("      {\n").find(|b| b.contains(&format!("user: \"{user}\""))).unwrap_or_else(|| panic!("no {user} in:\n{text}"))
    }

    fn list_after<'a>(section: &'a str, key: &str) -> Vec<&'a str> {
        let rest = section.split(key).nth(1).unwrap_or("");
        let inner = rest.split('[').nth(1).unwrap_or("").split(']').next().unwrap_or("");
        inner.split(", ").map(|x| x.trim_matches('"')).filter(|x| !x.is_empty()).collect()
    }

    #[test]
    fn an_addon_principal_subscribes_on_its_subjects_and_publishes_on_its_own_prefix() {
        let text = render_users_conf(&with_addons());
        assert_eq!(text.matches('{').count(), text.matches('}').count());
        for a in ADDON_PRINCIPALS {
            let b = block(&text, a.name);
            let (publish, subscribe) = b.split_once("subscribe:").unwrap();
            let pub_allow = list_after(publish, "allow:");
            assert_eq!(pub_allow, ["$JS.API.STREAM.INFO.*", &format!("_INBOX_gw.{}.>", a.name)], "{b}");
            let mut sub_allow = list_after(subscribe, "allow:");
            assert_eq!(sub_allow.pop(), Some(format!("_INBOX_{}.>", a.name).as_str()), "{b}");
            assert_eq!(sub_allow, a.subjects, "{b}");
            assert!(b.contains("allow_responses: { max: 1, expires: \"20m\" }"), "{b}");
            // Nothing of the worker's: not its reply prefix, not its subject tree.
            assert!(!b.contains("_INBOX_gw.worker"), "{b}");
            assert!(!sub_allow.contains(&"worker.>"), "{b}");
            assert!(!b.contains("agent."), "{b}");
        }
        // Neither add-on may serve the other's subjects.
        let t = block(&text, "trellion");
        let i = block(&text, "trellion_intel");
        assert!(!t.contains("worker.graph") && !t.contains("_INBOX_gw.trellion_intel"), "{t}");
        assert!(!i.contains("worker.rag") && !i.contains("\"_INBOX_gw.trellion.>\""), "{i}");
    }

    /// The worker's grant no longer covers an add-on's subjects once that
    /// add-on has a principal of its own — and keeps them (with the add-on's
    /// reply prefix) for one release while it does not.
    #[test]
    fn the_worker_grant_no_longer_covers_addon_subjects() {
        let text = render_users_conf(&with_addons());
        let w = block(&text, "worker");
        let (publish, subscribe) = w.split_once("subscribe:").unwrap();
        let sub_deny: Vec<&str> = {
            let rest = subscribe.split("deny: [").nth(1).unwrap().split(']').next().unwrap();
            rest.split(", ").map(|x| x.trim_matches('"')).collect()
        };
        for a in ADDON_PRINCIPALS {
            for s in a.subjects {
                assert!(sub_deny.contains(s), "the worker may still subscribe {s}:\n{w}");
            }
            assert!(!publish.contains(&format!("_INBOX_gw.{}", a.name)), "the worker answers into {}'s prefix:\n{w}", a.name);
        }
        // Core subjects stay the worker's.
        assert!(!sub_deny.iter().any(|d| d.starts_with("worker.tool") || *d == "worker.>"), "{w}");

        // Fallback: no add-on principal rendered → the worker keeps the
        // subjects AND the add-ons' reply prefixes (they present it).
        let text = render_users_conf(&sample());
        let w = block(&text, "worker");
        let (publish, subscribe) = w.split_once("subscribe:").unwrap();
        for a in ADDON_PRINCIPALS {
            assert!(publish.contains(&format!("\"_INBOX_gw.{}.>\"", a.name)), "{w}");
            for s in a.subjects {
                assert!(!subscribe.contains(&format!("\"{s}\"")), "{w}");
            }
        }
    }

    // ── control over the bus (i131 phase 1) ───────────────────────────

    /// NATS subject matching: `*` is one token, `>` the rest (one or more).
    fn subject_matches(pattern: &str, subject: &str) -> bool {
        let p: Vec<&str> = pattern.split('.').collect();
        let s: Vec<&str> = subject.split('.').collect();
        for (i, tok) in p.iter().enumerate() {
            if *tok == ">" {
                return s.len() > i;
            }
            match s.get(i) {
                Some(x) if *tok == "*" || tok == x => {}
                _ => return false,
            }
        }
        p.len() == s.len()
    }

    /// May `user` PUBLISH / SUBSCRIBE `subject` under the rendered file? Deny
    /// wins over allow, as in nats-server.
    fn permits(text: &str, user: &str, publish: bool, subject: &str) -> bool {
        let b = block(text, user);
        let (pubsec, subsec) = b.split_once("subscribe:").unwrap();
        let sec = if publish { pubsec } else { subsec };
        let allowed = list_after(sec, "allow:").iter().any(|a| subject_matches(a, subject));
        let denied = list_after(sec, "deny:").iter().any(|d| subject_matches(d, subject));
        allowed && !denied
    }

    #[test]
    fn subject_matching_is_nats_matching() {
        assert!(subject_matches("node.host9.rpc.>", "node.host9.rpc.stop"));
        assert!(subject_matches("node.host9.rpc.>", "node.host9.rpc.skills.run"));
        assert!(!subject_matches("node.host9.rpc.>", "node.host9.rpc"));
        assert!(!subject_matches("node.host9.rpc.>", "node.host8.rpc.stop"));
        assert!(subject_matches("node.*.rpc.>", "node.host8.rpc.stop"));
        assert!(subject_matches(">", "anything.at.all"));
        assert!(!subject_matches("node.*.evt.>", "node.host8.rpc.stop"));
    }

    /// A node hears ITS OWN control traffic and no other node's; it publishes
    /// its own progress and replies; and nothing but the gateway publishes
    /// `node.*.rpc.>` (the first gate; the signed envelope is the second).
    #[test]
    fn only_the_gateway_publishes_node_rpc_and_a_node_hears_only_its_own() {
        let text = render_users_conf(&with_addons());
        let rpc9 = "node.host9.rpc.stop";
        let rpc9_dotted = "node.host9.rpc.skills.run";
        let rpc8 = "node.host8.rpc.stop";

        // The gateway sends to any node.
        assert!(permits(&text, "gateway", true, rpc9) && permits(&text, "gateway", true, rpc8));

        // Nobody else sends to any node: not the worker, not an add-on, and
        // not a node (including a node with a stolen valid envelope).
        for user in ["worker", "trellion", "trellion_intel", "node-host9", "node-host8"] {
            for subj in [rpc9, rpc9_dotted, rpc8] {
                assert!(!permits(&text, user, true, subj), "{user} may publish {subj}:\n{}", block(&text, user));
            }
        }
        // ...by an explicit deny, so a later widening of an allow list
        // (`worker.>` -> `>`) still cannot reach it.
        for user in ["worker", "trellion", "trellion_intel", "node-host9", "node-host8"] {
            let b = block(&text, user);
            let pubsec = b.split_once("subscribe:").unwrap().0;
            assert!(list_after(pubsec, "deny:").contains(&NODE_RPC_DENY), "{user} has no explicit deny of {NODE_RPC_DENY}:\n{b}");
        }

        // A node subscribes to its own rpc subjects only.
        assert!(permits(&text, "node-host9", false, rpc9) && permits(&text, "node-host9", false, rpc9_dotted));
        assert!(!permits(&text, "node-host9", false, rpc8), "host9 may hear host8's control traffic");
        assert!(!permits(&text, "node-host8", false, rpc9), "host8 may hear host9's control traffic");
        assert!(!permits(&text, "node-host9", false, "node.*.rpc.>"), "a wildcard subscription must not be granted");
        for user in ["worker", "trellion", "trellion_intel"] {
            assert!(!permits(&text, user, false, rpc9), "{user} may hear node control traffic");
        }

        // Progress: a node publishes its own event stream and nobody else's.
        assert!(permits(&text, "node-host9", true, "node.host9.evt.op-0123456789"));
        assert!(!permits(&text, "node-host9", true, "node.host8.evt.op-0123456789"));
        assert!(!permits(&text, "node-host8", true, "node.host9.evt.op-0123456789"));

        // Replies ride the node's static reply prefix (survives a reload),
        // the same grant its harness replies use, and only its own.
        assert!(permits(&text, "node-host9", true, "_INBOX_gw.node.host9.AbCd123"));
        assert!(!permits(&text, "node-host9", true, "_INBOX_gw.node.host8.AbCd123"));
    }

    /// The strings node-agent-go/internal/ctrlrpc/service_test.go grants its
    /// embedded server (which really enforces them) are the ones rendered here.
    #[test]
    fn node_rpc_grants_match_the_go_service_test() {
        let text = render_users_conf(&sample());
        let b = block(&text, "node-host9");
        let (pubsec, subsec) = b.split_once("subscribe:").unwrap();
        assert!(list_after(subsec, "allow:").contains(&"node.host9.rpc.>"), "{b}");
        assert!(list_after(pubsec, "allow:").contains(&"node.host9.evt.>"), "{b}");
        assert!(list_after(pubsec, "allow:").contains(&"_INBOX_gw.node.host9.>"), "{b}");
        assert!(list_after(pubsec, "deny:").contains(&"node.*.rpc.>"), "{b}");
        let go = std::fs::read_to_string(crate::test_support::repo_file("node-agent-go/internal/ctrlrpc/service_test.go"))
            .expect("the Go service test is part of this tree");
        for needle in ["\"node.\"+id+\".rpc.>\"", "\"node.\"+id+\".evt.>\"", "\"_INBOX_gw.node.\" + id + \".>\"", "\"node.*.rpc.>\""] {
            assert!(go.contains(needle), "service_test.go no longer grants {needle}");
        }
    }

    #[test]
    fn no_two_principals_share_a_password() {
        let dir = std::env::temp_dir().join(format!("noo-nats-dup-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let envp = dir.join("dup.env");
        std::fs::write(&envp, "NATS_GATEWAY_PASSWORD=Gwone\nNATS_WORKER_PASSWORD=Same\nNATS_TRELLION_PASSWORD=Same\n").unwrap();
        let store = crate::commands::secrets::SecretStore::load_env(&envp);
        let err = principals_for(&store, &[], &[], &BTreeMap::new(), true, &["trellion"]).unwrap_err();
        assert!(err.contains("NATS_WORKER_PASSWORD") && err.contains("NATS_TRELLION_PASSWORD"), "{err}");
        // Distinct passwords render, each add-on its own principal, and the
        // digests verify only their own plaintext.
        std::fs::write(&envp, "NATS_GATEWAY_PASSWORD=Gwone\nNATS_WORKER_PASSWORD=Wkone\nNATS_TRELLION_PASSWORD=Trone\n").unwrap();
        let store = crate::commands::secrets::SecretStore::load_env(&envp);
        let (p, fresh) = principals_for(&store, &[], &[], &BTreeMap::new(), true, &["trellion", "trellion_intel"]).unwrap();
        assert_eq!(p.iter().map(|x| x.user.as_str()).collect::<Vec<_>>(), ["gateway", "worker", "trellion", "trellion_intel"]);
        assert_eq!(fresh.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["NATS_TRELLION_INTEL_PASSWORD"]);
        let t = p.iter().find(|x| x.user == "trellion").unwrap();
        assert_eq!(t.role, Role::Addon);
        assert!(bcrypt::verify("Trone", &t.hash).unwrap());
        assert!(!bcrypt::verify("Wkone", &t.hash).unwrap());
        assert_eq!(shared_passwords(&[("A".into(), "x".into()), ("B".into(), "y".into()), ("C".into(), "x".into())]),
            [("A".to_string(), "C".to_string())]);
        assert!(shared_passwords(&[("A".into(), String::new()), ("B".into(), String::new())]).is_empty(),
            "an absent password is not a shared one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The roll mints nothing: an add-on with no stored password and no
    /// digest is left out (its container falls back to the worker for one
    /// release), never refused and never minted.
    #[test]
    fn the_roll_leaves_an_unminted_addon_on_the_worker() {
        let empty = crate::commands::secrets::SecretStore::load_env(std::path::Path::new("/nonexistent"));
        let kept: BTreeMap<String, String> =
            [("gateway", "$2b$11$G"), ("worker", "$2b$11$W")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let (p, fresh) = principals_for(&empty, &[], &[], &kept, false, &["trellion"]).unwrap();
        assert!(fresh.is_empty());
        assert_eq!(p.len(), 2, "{p:?}");
        // An undeclared add-on cannot be rotated into existence.
        let err = principals_for(&empty, &[], &["trellion_intel".to_string()], &kept, true, &["trellion"]).unwrap_err();
        assert!(err.contains("nats_principal"), "{err}");
        assert_eq!(split_targets(&["trellion".into(), "Trellion_Intel".into()]).unwrap().0, ["trellion", "trellion_intel"]);
    }

    #[test]
    fn a_principal_is_declared_by_its_overlay_and_only_under_its_own_name() {
        let yes = "x-noo-addon:\n  addon: trellion\n  nats_principal: trellion\n";
        assert!(overlay_declares_principal(yes, "trellion"));
        assert!(!overlay_declares_principal(yes, "trellion_intel"), "a block declares its own add-on's principal only");
        assert!(!overlay_declares_principal("x-noo-addon:\n  addon: trellion\n", "trellion"));
        assert!(!overlay_declares_principal("not: [yaml", "trellion"));
        // The core overlay declares trellion's.
        let core = include_str!("../../../docker-compose.trellion.yml");
        assert!(overlay_declares_principal(core, "trellion"));
        assert_eq!(addon_users_in_conf(&render_users_conf(&with_addons())), ["trellion", "trellion_intel"]);
        assert!(addon_users_in_conf(&render_users_conf(&sample())).is_empty());
    }

    #[test]
    fn bcrypt_hash_verifies() {
        let pw = mint_password();
        let h = nats_bcrypt(&pw).unwrap();
        assert!(h.starts_with("$2"), "{h}");
        assert!(bcrypt::verify(&pw, &h).unwrap());
    }

    // ── one writer, every issued credential, never a torn file ───────────

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("noo-nats-lock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// What `render_plan` hands `render_locked_within`, minus the secret store.
    fn conf_for(nodes: &[String]) -> Result<(String, usize, Vec<String>), String> {
        let mut p = vec![Principal { user: "gateway".into(), hash: "$2b$11$x".into(), role: Role::Gateway }];
        for n in nodes {
            p.push(Principal { user: format!("node-{n}"), hash: "$2b$11$x".into(), role: Role::Node });
        }
        Ok((render_users_conf(&p), p.len(), Vec::new()))
    }

    const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn render(repo: &std::path::Path, plan: BusPlan<'_>) -> RenderOutcome {
        render_locked_within(repo, plan, WAIT, conf_for, None).unwrap()
    }

    fn users(repo: &std::path::Path) -> Vec<String> {
        node_users_in_conf(&std::fs::read_to_string(repo.join(USERS_CONF)).unwrap())
    }

    fn with_nodes(nodes: &[String]) -> BusPlan<'_> {
        BusPlan { nodes, ..BusPlan::default() }
    }

    /// The rehearsal's order: both credentials issued, neither node in the
    /// registry yet, A renders then B renders. B's render used to write A out.
    #[test]
    fn two_provisions_issued_before_either_registers_both_stay_on_the_bus() {
        let repo = scratch("both");
        issue_node(&repo, "alpha").unwrap();
        issue_node(&repo, "beta").unwrap();
        let ctrl = strs(&["ctrl"]);
        render(&repo, with_nodes(&ctrl));
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"]);
        render(&repo, with_nodes(&ctrl));
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"], "and the second render keeps both");
    }

    /// B issues and renders between A's read of the source and A's write.
    #[test]
    fn a_render_that_starts_inside_another_renders_read_to_write_window_loses_nothing() {
        let repo = scratch("window");
        issue_node(&repo, "alpha").unwrap();
        let b = std::cell::RefCell::new(None);
        let ctrl = strs(&["ctrl"]);
        render_locked_within(&repo, with_nodes(&ctrl), WAIT, |nodes| {
            assert!(nodes.iter().any(|n| n == "alpha") && !nodes.iter().any(|n| n == "beta"), "{nodes:?}");
            let r = repo.clone();
            *b.borrow_mut() = Some(std::thread::spawn(move || {
                issue_node(&r, "beta").unwrap();
                let c = strs(&["ctrl"]);
                render_locked_within(&r, with_nodes(&c), WAIT, conf_for, None).unwrap();
            }));
            // Long enough for the other render to be well under way: without
            // the lock it writes first and this stale list overwrites it.
            std::thread::sleep(std::time::Duration::from_millis(400));
            conf_for(nodes)
        }, None).unwrap();
        b.into_inner().unwrap().join().unwrap();
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"]);
    }

    /// A render refused by the lock says who holds it; with no readable
    /// record the text is the one it always was.
    #[test]
    fn a_refused_render_names_the_lock_holder() {
        let repo = scratch("who");
        let held = UsersLock::take(&repo, std::time::Duration::from_secs(1)).unwrap();
        let err = render_locked_within(&repo, BusPlan::default(), std::time::Duration::from_millis(150), conf_for, None).unwrap_err();
        assert!(err.contains(&format!("(pid {}, running", std::process::id())) && err.contains("has held the bus users lock"), "{err}");
        let record = crate::lock_holder::sidecar_for(&repo.join(USERS_LOCK));
        assert!(record.is_file());
        assert!(std::fs::metadata(&record).unwrap().len() > 0);
        // No readable record: the old text.
        std::fs::remove_file(&record).unwrap();
        let err = render_locked_within(&repo, BusPlan::default(), std::time::Duration::from_millis(150), conf_for, None).unwrap_err();
        assert!(err.starts_with("another `noo` process has held the bus users lock"), "{err}");
        drop(held);
        assert!(!record.exists());
    }

    /// A render waits for another process holding the lock, then includes
    /// what that process recorded; it does not wait forever.
    #[test]
    fn a_render_waits_for_the_lock_holder_and_gives_up_after_the_bound() {
        let repo = scratch("held");
        let held = UsersLock::take(&repo, std::time::Duration::from_secs(1)).unwrap();
        let err = render_locked_within(&repo, BusPlan::default(), std::time::Duration::from_millis(150), conf_for, None).unwrap_err();
        assert!(err.contains("bus users lock") && err.contains("nothing was rendered"), "{err}");
        let r = repo.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            write_issued(&r, &BTreeMap::from([("alpha".to_string(), Issued { seen: false, at: unix_now() })])).unwrap();
            drop(held);
        });
        let started = std::time::Instant::now();
        let ctrl = strs(&["ctrl"]);
        render(&repo, with_nodes(&ctrl));
        assert!(started.elapsed() >= std::time::Duration::from_millis(250), "the render did not wait for the lock");
        assert_eq!(users(&repo), ["alpha", "ctrl"]);
        t.join().unwrap();
    }

    fn registry_of(ids: &'static [&'static str]) -> impl Fn() -> Option<Vec<String>> {
        move || Some(strs(ids))
    }

    /// A node the registry listed and no longer lists has been forgotten: the
    /// next render drops its user. One never listed is kept, and an offline
    /// node the registry still lists keeps its user.
    #[test]
    fn a_forgotten_nodes_user_is_gone_and_an_unregistered_or_offline_one_is_not() {
        let repo = scratch("forgotten");
        issue_node(&repo, "alpha").unwrap();
        issue_node(&repo, "beta").unwrap();
        let both = registry_of(&["ctrl", "alpha"]); // alpha is listed (offline nodes stay listed)
        render(&repo, BusPlan { registry: Some(&both), ..BusPlan::default() });
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"]);
        let without = registry_of(&["ctrl"]);
        render(&repo, BusPlan { registry: Some(&without), ..BusPlan::default() });
        assert_eq!(users(&repo), ["beta", "ctrl"], "alpha was seen and is gone; beta never registered");
        assert_eq!(issued_nodes(&repo), ["beta"]);
    }

    /// The registry is read under the lock: a render that waited for another
    /// process sees the registry as it is when it gets the lock, not as it
    /// was when it started.
    #[test]
    fn the_registry_is_read_under_the_lock_so_a_stale_snapshot_never_prunes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let repo = scratch("stale");
        write_issued(&repo, &BTreeMap::from([("alpha".to_string(), Issued { seen: true, at: 0 })])).unwrap();
        let registered = std::sync::Arc::new(AtomicBool::new(false));
        let lock_held_in_read = std::sync::Arc::new(AtomicBool::new(false));
        let held = UsersLock::take(&repo, std::time::Duration::from_secs(1)).unwrap();
        let (r, flag, seen_lock) = (repo.clone(), registered.clone(), lock_held_in_read.clone());
        let p1 = std::thread::spawn(move || {
            let read = || {
                // From inside the read, the bus lock must be held (by this render).
                seen_lock.store(UsersLock::take(&r, std::time::Duration::from_millis(40)).is_err(), Ordering::SeqCst);
                Some(if flag.load(Ordering::SeqCst) { strs(&["ctrl", "alpha"]) } else { strs(&["ctrl"]) })
            };
            render_locked_within(&r, BusPlan { registry: Some(&read), ..BusPlan::default() }, WAIT, conf_for, None).unwrap();
        });
        // P1 is waiting; the node registers; only then does P1 get the lock.
        std::thread::sleep(std::time::Duration::from_millis(200));
        registered.store(true, Ordering::SeqCst);
        drop(held);
        p1.join().unwrap();
        assert!(lock_held_in_read.load(Ordering::SeqCst), "the registry was read outside the lock");
        assert_eq!(users(&repo), ["alpha", "ctrl"], "a stale snapshot pruned a live node");
    }

    /// A registry that cannot be read changes nothing and says so.
    #[test]
    fn an_unreadable_registry_keeps_every_user_and_says_so() {
        let repo = scratch("blind");
        issue_node(&repo, "alpha").unwrap();
        let ok = registry_of(&["ctrl", "alpha"]);
        render(&repo, BusPlan { registry: Some(&ok), ..BusPlan::default() });
        let blind = || -> Option<Vec<String>> { None };
        let out = render(&repo, BusPlan { registry: Some(&blind), issue: &strs(&["beta"]), ..BusPlan::default() });
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"], "none removed, the new one added from the ledger");
        assert_eq!(out.registry_unreadable, Some(2));
        assert_eq!(out.registry_note().unwrap(), "registry unreadable: kept 2 existing node users, none added or removed from the registry");
        assert!(render(&repo, with_nodes(&[])).registry_note().is_none());
        assert_eq!(registry_from_doc(&serde_json::json!({"nodes": [{"id": "alpha", "status": "offline"}], "error": null})), Some(strs(&["alpha"])));
        assert_eq!(registry_from_doc(&serde_json::json!({"nodes": [{"id": "alpha"}], "error": "cannot read cluster_nodes"})), None);
        assert_eq!(registry_from_doc(&serde_json::json!({"nodes": []})), None);
    }

    /// Revoking a node (forget) takes it out of the ledger and the file at
    /// once, even while the registry still lists it, and works for a node
    /// that never registered.
    #[test]
    fn a_revoked_node_is_out_of_the_ledger_and_the_file_whether_or_not_it_registered() {
        let repo = scratch("revoke");
        issue_node(&repo, "alpha").unwrap();
        issue_node(&repo, "beta").unwrap();
        let listed = registry_of(&["ctrl", "alpha"]);
        render(&repo, BusPlan { registry: Some(&listed), ..BusPlan::default() });
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"]);
        let gone = strs(&["alpha", "beta"]);
        render(&repo, BusPlan { registry: Some(&listed), exclude: &gone, ..BusPlan::default() });
        assert_eq!(users(&repo), ["ctrl"]);
        assert!(issued_nodes(&repo).is_empty(), "{:?}", issued_nodes(&repo));
        // A later provision issues afresh.
        issue_node(&repo, "alpha").unwrap();
        assert_eq!(issued_nodes(&repo), ["alpha"]);
    }

    fn write_failures(repo: &std::path::Path, failing: &dyn Fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>) -> Result<RenderOutcome, String> {
        let ctrl = strs(&["ctrl", "gamma"]);
        render_locked_with_writer(repo, with_nodes(&ctrl), WAIT, conf_for, None, failing)
    }

    /// A write that dies half way, or lands short, leaves the previous users
    /// byte for byte, in the same inode, and says so.
    #[test]
    fn a_failed_write_restores_the_previous_users_byte_for_byte() {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;
        let repo = scratch("torn");
        let ctrl = strs(&["ctrl"]);
        render(&repo, with_nodes(&ctrl));
        let before = std::fs::read(repo.join(USERS_CONF)).unwrap();
        let ino = std::fs::metadata(repo.join(USERS_CONF)).unwrap().ino();
        let dies = |f: &mut std::fs::File, b: &[u8]| -> std::io::Result<()> {
            f.write_all(&b[..b.len() / 2])?;
            Err(std::io::Error::other("disk full"))
        };
        let err = write_failures(&repo, &dies).unwrap_err();
        assert!(err.contains("users.conf") && err.contains("the previous users were restored"), "{err}");
        assert_eq!(std::fs::read(repo.join(USERS_CONF)).unwrap(), before);
        let short = |f: &mut std::fs::File, b: &[u8]| -> std::io::Result<()> { f.write_all(&b[..b.len() / 2]) };
        let err = write_failures(&repo, &short).unwrap_err();
        assert!(err.contains("the previous users were restored"), "{err}");
        assert_eq!(std::fs::read(repo.join(USERS_CONF)).unwrap(), before);
        assert_eq!(std::fs::metadata(repo.join(USERS_CONF)).unwrap().ino(), ino);
        assert!(repo.join("monitoring/nats/users.conf.bak").is_file());
    }

    /// Identical text: no write, no reload. A change: one reload, the inode
    /// the same, the staging file gone, the previous bytes kept in `.bak`.
    #[test]
    fn an_identical_render_writes_and_reloads_nothing_and_a_change_reloads_once_in_place() {
        use std::os::unix::fs::MetadataExt as _;
        let repo = scratch("same");
        let reloads = std::cell::Cell::new(0);
        let reload = || { reloads.set(reloads.get() + 1); true };
        let run = |nodes: &[&str]| {
            let n = strs(nodes);
            render_locked_within(&repo, with_nodes(&n), WAIT, conf_for, Some(&reload)).unwrap()
        };
        let first = run(&["ctrl", "alpha", "beta"]);
        assert!(first.changed && first.reloaded);
        let ino = std::fs::metadata(repo.join(USERS_CONF)).unwrap().ino();
        let mtime = std::fs::metadata(repo.join(USERS_CONF)).unwrap().modified().unwrap();
        let same = run(&["ctrl", "alpha", "beta"]);
        assert!(!same.changed);
        assert_eq!(reloads.get(), 1, "an identical render must not reload");
        assert_eq!(std::fs::metadata(repo.join(USERS_CONF)).unwrap().modified().unwrap(), mtime, "nothing was written");
        let previous = std::fs::read(repo.join(USERS_CONF)).unwrap();
        let shorter = run(&["ctrl"]);
        assert!(shorter.changed);
        assert_eq!(reloads.get(), 2);
        assert_eq!(std::fs::metadata(repo.join(USERS_CONF)).unwrap().ino(), ino, "rewritten in place");
        assert_eq!(users(&repo), ["ctrl"]);
        assert!(!repo.join("monitoring/nats/users.conf.new").exists());
        assert_eq!(std::fs::read(repo.join("monitoring/nats/users.conf.bak")).unwrap(), previous);
    }

    /// Nobody else can reload (or write) between this render's write start
    /// and its verification: the write and the reload both run under the lock.
    #[test]
    fn the_write_and_the_reload_both_run_under_the_lock() {
        let repo = scratch("under");
        let probe = |r: &std::path::Path| UsersLock::take(r, std::time::Duration::from_millis(40)).is_err();
        let in_write = std::cell::Cell::new(false);
        let writer = |f: &mut std::fs::File, b: &[u8]| -> std::io::Result<()> {
            in_write.set(probe(&repo));
            write_in_place(f, b)
        };
        let in_reload = std::cell::Cell::new(false);
        let reload = || { in_reload.set(probe(&repo)); true };
        let ctrl = strs(&["ctrl"]);
        render_locked_with_writer(&repo, with_nodes(&ctrl), WAIT, conf_for, Some(&reload), &writer).unwrap();
        assert!(in_write.get(), "the write ran without the lock");
        assert!(in_reload.get(), "the reload ran without the lock");
    }

    /// A ledger line that is not exactly `<node id> seen|issued <secs>` never
    /// becomes a user, and ids are exact: `Alpha` and `alpha` are two lines
    /// that share one store key, so the render emits one user.
    #[test]
    fn ledger_names_are_validated_and_compared_exactly() {
        let long = "n".repeat(65);
        let text = format!(
            "good seen\nbad{{id seen\nsp ace seen\nx issued 1 extra\n{{evil issued 5\n{long} seen\nalpha issued soon\nok_2 issued 7\n\"q seen\n");
        let parsed = parse_issued(&text);
        assert_eq!(parsed.keys().cloned().collect::<Vec<_>>(), ["good", "ok_2"]);
        let repo = scratch("names");
        for bad in ["bad name", "a\nb", "{x}", long.as_str(), ""] {
            assert!(issue_node(&repo, bad).is_err(), "{bad:?}");
        }
        std::fs::create_dir_all(repo.join("monitoring/nats")).unwrap();
        std::fs::write(repo.join(ISSUED_NODES), &text).unwrap();
        render(&repo, BusPlan::default());
        assert_eq!(users(&repo), ["good", "ok_2"]);
        assert!(!std::fs::read_to_string(repo.join(USERS_CONF)).unwrap().contains("evil"));
        std::fs::write(repo.join(ISSUED_NODES), "Alpha seen\nalpha seen\n").unwrap();
        assert_eq!(read_issued(&repo).len(), 2);
        render(&repo, BusPlan::default());
        assert_eq!(users(&repo).len(), 1, "one store key, one user: {:?}", users(&repo));
        let mut ledger = BTreeMap::from([("Alpha".to_string(), Issued { seen: false, at: 1 })]);
        fold_registry(&mut ledger, &strs(&["alpha"]));
        assert!(!ledger["Alpha"].seen, "ids are compared exactly as the registry stores them");
    }

    /// A credential issued moments ago and not yet rendered is a provision in
    /// flight, not a missing user; an old one is.
    #[test]
    fn a_fresh_unrendered_credential_is_not_a_missing_user_but_an_old_one_is() {
        let ledger = BTreeMap::from([
            ("young".to_string(), Issued { seen: false, at: 1_000 }),
            ("old".to_string(), Issued { seen: false, at: 100 }),
            ("done".to_string(), Issued { seen: true, at: 0 }),
        ]);
        let h = holders_from(&ledger, &strs(&["ctrl"]), 1_100, &[], &BTreeMap::new());
        assert_eq!(h, ["ctrl", "done", "old"]);
        assert!(holders_from(&ledger, &[], 1_100, &strs(&["young"]), &BTreeMap::new()).contains(&"young".to_string()));
    }

    #[test]
    fn every_render_goes_through_the_lock_and_a_credential_is_recorded_before_any_render() {
        let src = include_str!("nats_users.rs");
        assert!(crate::test_src::fn_body(src, "fn render_plan(").contains("render_locked_within("));
        let issue = crate::test_src::fn_body(src, "pub fn node_credential_with(");
        assert!(issue.contains("write_issued(repo, &issued)?;"), "the credential must be recorded where every render reads it");
        assert!(issue.find("UsersLock::take(").unwrap() < issue.find("store.get(").unwrap(), "minted under the bus lock");
        assert!(issue.find("store.put(").unwrap() < issue.find("write_issued(").unwrap());
        let w = crate::test_src::fn_body(src, "fn render_locked_with_writer(");
        let at = |m: &str| w.find(m).unwrap_or_else(|| panic!("{m}"));
        assert!(at("UsersLock::take(") < at("plan.registry.and_then(") && at("plan.registry.and_then(") < at("build(&all)")
            && at("build(&all)") < at("write_verified(") && at("write_verified(") < at("reload.map("),
            "lock, then the registry, then build, then the verified write, then the reload");
        assert!(crate::test_src::fn_body(src, "fn render_plan(").contains("&signal_nats"), "the reload is the render's, under its lock");
        let revoke = crate::test_src::fn_body(src, "pub fn revoke_with(");
        assert!(revoke.find("render()").unwrap() < revoke.find("store.remove(").unwrap(), "the user goes before the password");
        assert!(crate::test_src::fn_body(src, "impl BusPasswords for SopsPasswords<'_> {").contains("remove_keys("));
        // The roll paths read the file inside the render's lock, never before it.
        for f in ["pub(crate) fn rerender_for_roll_with(", "pub(crate) fn reconcile_with("] {
            let b = crate::test_src::fn_body(src, f);
            assert!(!b.contains("node_users_in_conf") && !b.contains("nodes"), "{f} must not read or pass node users before the lock");
            assert!(b.contains("keep_file_users: true"), "{f}");
        }
        // The public entry points only forward.
        for f in ["pub fn rerender_for_roll(", "pub fn reconcile_addon_principals("] {
            let b = crate::test_src::fn_body(src, f);
            assert!(!b.contains("node_users_in_conf") && !b.contains("read_to_string"), "{f}");
        }
        // Forget and teardown decide on the HTTP status, not on message text.
        for (name, code) in [("forget", include_str!("cluster.rs")), ("teardown", include_str!("security_local.rs"))] {
            assert!(code.contains("forget_step("), "{name} must use forget_step");
        }
        assert!(!crate::test_src::fn_body(include_str!("cluster.rs"), "pub fn cluster_forget(").contains("contains(\"404\")"));
        let write = crate::test_src::fn_body(src, "fn write_verified(");
        assert!(write.contains("set_len(") && write.contains("truncate(false)"), "never truncate the live file first");
    }

    // ── revoke, re-provision, roll paths ────────────────────────────────

    #[derive(Default)]
    struct FakeStore {
        pw: std::cell::RefCell<BTreeMap<String, String>>,
        fail_remove: std::cell::Cell<bool>,
    }

    impl BusPasswords for FakeStore {
        fn get(&self, node: &str) -> Result<Option<String>, String> {
            Ok(self.pw.borrow().get(node).cloned())
        }
        fn put(&self, node: &str, password: &str) -> Result<(), String> {
            self.pw.borrow_mut().insert(node.to_string(), password.to_string());
            Ok(())
        }
        fn remove(&self, node: &str) -> Result<(), String> {
            if self.fail_remove.get() {
                return Err("the store is locked".into());
            }
            self.pw.borrow_mut().remove(node);
            Ok(())
        }
    }

    fn revoke_in(repo: &std::path::Path, node: &str, store: &FakeStore) -> Result<RenderOutcome, RevokeError> {
        let gone = strs(&[node]);
        revoke_with(node, || render_locked_within(repo, BusPlan { exclude: &gone, keep_file_users: true, ..BusPlan::default() }, WAIT, conf_for, None), store)
    }

    /// Forget revokes: the ledger entry, the user and the stored password go.
    #[test]
    fn forget_removes_the_user_the_ledger_line_and_the_stored_password() {
        let repo = scratch("forget-all");
        let store = FakeStore::default();
        node_credential_with(&repo, "alpha", &store).unwrap();
        node_credential_with(&repo, "beta", &store).unwrap();
        render(&repo, with_nodes(&strs(&["ctrl"])));
        assert_eq!(users(&repo), ["alpha", "beta", "ctrl"]);
        revoke_in(&repo, "alpha", &store).unwrap();
        assert_eq!(users(&repo), ["beta", "ctrl"]);
        assert_eq!(issued_nodes(&repo), ["beta"]);
        assert!(store.get("alpha").unwrap().is_none() && store.get("beta").unwrap().is_some());
    }

    /// A re-provision after a forget issues a different password; without a
    /// forget in between it reuses the stored one.
    #[test]
    fn provision_after_forget_mints_a_new_password_and_without_forget_reuses_it() {
        let repo = scratch("reprovision");
        let store = FakeStore::default();
        let first = node_credential_with(&repo, "alpha", &store).unwrap();
        assert_eq!(node_credential_with(&repo, "alpha", &store).unwrap(), first, "no forget: same credential");
        render(&repo, with_nodes(&strs(&["ctrl"])));
        revoke_in(&repo, "alpha", &store).unwrap();
        let again = node_credential_with(&repo, "alpha", &store).unwrap();
        assert_ne!(again, first, "after a forget the credential is new");
        assert!(issued_nodes(&repo).contains(&"alpha".to_string()));
    }

    /// A render that fails leaves the user present and says so; the stored
    /// password stays, and running the revoke again finishes it.
    #[test]
    fn a_failed_render_reports_the_user_still_present_and_a_rerun_finishes() {
        let repo = scratch("render-fails");
        let store = FakeStore::default();
        node_credential_with(&repo, "alpha", &store).unwrap();
        render(&repo, with_nodes(&strs(&["ctrl"])));
        let err = revoke_with("alpha", || Err("could not write users.conf".into()), &store).unwrap_err();
        assert!(matches!(err, RevokeError::Render(_)));
        let (msg, remedy) = err.explain("alpha");
        assert!(msg.contains("STILL PRESENT") && remedy.contains("noo cluster forget alpha"), "{msg} / {remedy}");
        assert!(store.get("alpha").unwrap().is_some(), "the password stays until the user is gone");
        assert_eq!(users(&repo), ["alpha", "ctrl"]);
        revoke_in(&repo, "alpha", &store).unwrap();
        assert_eq!(users(&repo), ["ctrl"]);
        assert!(store.get("alpha").unwrap().is_none());
    }

    /// The user is gone but the password cannot be removed: reported as
    /// exactly that, and the same command run again removes it.
    #[test]
    fn a_failed_password_removal_reports_the_user_gone_and_a_rerun_finishes() {
        let repo = scratch("pw-fails");
        let store = FakeStore::default();
        node_credential_with(&repo, "alpha", &store).unwrap();
        render(&repo, with_nodes(&strs(&["ctrl"])));
        store.fail_remove.set(true);
        let err = revoke_in(&repo, "alpha", &store).unwrap_err();
        assert!(matches!(err, RevokeError::Password(_)));
        let (msg, remedy) = err.explain("alpha");
        assert!(msg.contains("IS gone") && msg.contains("stored password was NOT removed") && remedy.contains("run it again"), "{msg} / {remedy}");
        assert_eq!(users(&repo), ["ctrl"], "the bus user is gone");
        assert!(holds_anything(&repo, "alpha", &store), "the stored password is still held");
        store.fail_remove.set(false);
        revoke_in(&repo, "alpha", &store).unwrap();
        assert!(!holds_anything(&repo, "alpha", &store), "nothing left to revoke");
    }

    /// With the registry row already gone (404), the forget proceeds exactly
    /// when this install still holds something for the node; the decision is
    /// the status code's.
    #[test]
    fn a_forget_proceeds_on_a_404_only_while_the_install_still_holds_the_node() {
        assert_eq!(forget_step(200, false), ForgetStep::Forgotten);
        assert_eq!(forget_step(204, true), ForgetStep::Forgotten);
        assert_eq!(forget_step(404, true), ForgetStep::NotRegisteredButHeld);
        assert_eq!(forget_step(404, false), ForgetStep::Refused);
        assert_eq!(forget_step(500, true), ForgetStep::Refused);
        assert_eq!(forget_step(401, true), ForgetStep::Refused);
        let repo = scratch("holds");
        let store = FakeStore::default();
        assert!(!holds_anything(&repo, "alpha", &store));
        issue_node(&repo, "alpha").unwrap();
        assert!(holds_anything(&repo, "alpha", &store), "a ledger entry");
        let repo2 = scratch("holds-file");
        render(&repo2, with_nodes(&strs(&["alpha"])));
        assert!(holds_anything(&repo2, "alpha", &store), "a user in the file");
        let repo3 = scratch("holds-store");
        store.put("alpha", "pw").unwrap();
        assert!(holds_anything(&repo3, "alpha", &store), "a stored password");
    }

    /// A roll path starts, a forget completes before it gets the lock: the
    /// revoked user stays gone, because the roll reads the file under the lock.
    #[test]
    fn a_forget_that_completes_before_a_roll_render_gets_the_lock_stays_forgotten() {
        let repo = scratch("roll");
        issue_node(&repo, "alpha").unwrap();
        render(&repo, with_nodes(&strs(&["ctrl"])));
        assert_eq!(users(&repo), ["alpha", "ctrl"]);
        let forgetting = UsersLock::take(&repo, std::time::Duration::from_secs(1)).unwrap();
        let r = repo.clone();
        let roll = std::thread::spawn(move || {
            render_locked_within(&r, BusPlan { keep_file_users: true, ..BusPlan::default() }, WAIT, conf_for, None).unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        // The forget finishes while the roll waits: ledger line and user gone.
        write_issued(&repo, &BTreeMap::new()).unwrap();
        std::fs::write(repo.join(USERS_CONF), conf_for(&strs(&["ctrl"])).unwrap().0).unwrap();
        drop(forgetting);
        roll.join().unwrap();
        assert_eq!(users(&repo), ["ctrl"], "a stale list brought the revoked user back");
    }

    /// A file longer than its content (a crash between the write and the
    /// trim) is rewritten by the next render; the staging and backup files
    /// are private.
    #[test]
    fn a_file_longer_than_its_content_is_healed_and_the_backup_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let repo = scratch("heal");
        let ctrl = strs(&["ctrl"]);
        render(&repo, with_nodes(&ctrl));
        let good = std::fs::read(repo.join(USERS_CONF)).unwrap();
        let mut junk = good.clone();
        junk.extend_from_slice(b"# leftover tail of an older, longer file\n");
        std::fs::write(repo.join(USERS_CONF), &junk).unwrap();
        let out = render(&repo, with_nodes(&ctrl));
        assert!(out.changed);
        assert_eq!(std::fs::read(repo.join(USERS_CONF)).unwrap(), good);
        let mode = std::fs::metadata(repo.join("monitoring/nats/users.conf.bak")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// Re-provisioning a node already in the ledger keeps its issue time, so
    /// an old entry whose user is missing is a failure at once, not a new
    /// five-minute grace.
    #[test]
    fn re_issuing_keeps_the_issue_time_and_an_old_entry_with_no_user_counts_at_once() {
        let repo = scratch("reissue");
        write_issued(&repo, &BTreeMap::from([("alpha".to_string(), Issued { seen: false, at: 5 })])).unwrap();
        issue_node(&repo, "alpha").unwrap();
        assert_eq!(read_issued(&repo)["alpha"].at, 5);
        let holders = holders_from(&read_issued(&repo), &[], 5 + FRESH_ISSUE_SECS + 1, &[], &BTreeMap::new());
        assert_eq!(holders, ["alpha"]);
    }

    // ── exit decisions, mid-write observation, roll paths end to end ─────

    fn failure(e: RevokeError) -> Option<Result<String, RevokeFailure>> {
        Some(Err(failure_of("alpha", &e)))
    }

    /// What a forget reports and exits with, from the revoke's outcome.
    #[test]
    fn a_forget_exits_zero_only_when_the_bus_revoke_completed() {
        let ok = forget_report(&Some(Ok("bus user and credential revoked (3 users remain, noo-nats reloaded)".into())));
        assert_eq!(ok.exit, 0);
        assert!(ok.remedy.is_none() && ok.line.as_deref().unwrap().contains("revoked"));
        assert_eq!(forget_report(&None).exit, 0, "not the controller: nothing to revoke here");

        let render = forget_report(&failure(RevokeError::Render("could not write users.conf".into())));
        assert_eq!(render.exit, 1);
        assert!(render.line.as_deref().unwrap().contains("STILL PRESENT"), "{render:?}");
        assert!(render.remedy.as_deref().unwrap().contains("noo cluster forget alpha"));

        let pw = forget_report(&failure(RevokeError::Password("the store is locked".into())));
        assert_eq!(pw.exit, 1);
        assert!(pw.line.as_deref().unwrap().contains("IS gone, but its stored password was NOT removed"), "{pw:?}");

        let mut obj = serde_json::Map::new();
        pw.add_json(&mut obj);
        assert_eq!(obj["bus_revoked"], serde_json::Value::Bool(false));
        assert!(obj["bus_remedy"].as_str().unwrap().contains("run it again") && obj.contains_key("bus"));
        let mut done = serde_json::Map::new();
        ok.add_json(&mut done);
        assert!(done.contains_key("bus") && !done.contains_key("bus_revoked"));
    }

    /// teardown-node uses the same decision: a failed bus revoke makes it exit 1
    /// even when the node was verified dismantled.
    #[test]
    fn teardown_exits_nonzero_when_the_bus_revoke_failed_even_if_dismantled() {
        let done = forget_report(&Some(Ok("revoked".into())));
        let failed = forget_report(&failure(RevokeError::Render("x".into())));
        assert_eq!(teardown_exit(true, &done), 0);
        assert_eq!(teardown_exit(true, &failed), 1);
        assert_eq!(teardown_exit(false, &done), 1, "not yet dismantled stays 1");
        let src = include_str!("security_local.rs");
        assert!(src.contains("nats_users::teardown_exit(dismantled, &bus_report)"), "teardown exits through the shared decision");
    }

    /// While the new users are being written, the previous bytes are all still
    /// in the live file: it is never opened truncated.
    #[test]
    fn the_live_file_is_whole_at_the_moment_the_writer_is_handed_it() {
        let repo = scratch("midwrite");
        render(&repo, with_nodes(&strs(&["ctrl"])));
        let target = repo.join(USERS_CONF);
        let previous = std::fs::read(&target).unwrap();
        let seen: std::cell::RefCell<Option<(u64, Vec<u8>)>> = std::cell::RefCell::new(None);
        let writer = |f: &mut std::fs::File, b: &[u8]| -> std::io::Result<()> {
            *seen.borrow_mut() = Some((f.metadata()?.len(), std::fs::read(&target)?));
            write_in_place(f, b)
        };
        let more = strs(&["ctrl", "alpha", "beta"]);
        render_locked_with_writer(&repo, with_nodes(&more), WAIT, conf_for, None, &writer).unwrap();
        let (len, bytes) = seen.into_inner().expect("the writer ran");
        assert_eq!(len, previous.len() as u64, "the live file was shorter than its previous content mid-write");
        assert_eq!(bytes, previous, "the live file was not whole mid-write");
    }

    fn roll_conf(repo: &std::path::Path, nodes: &[&str]) {
        // A file an older CLI rendered: node users plus a variable reference.
        let mut text = conf_for(&strs(nodes)).unwrap().0;
        text.push_str("  password: $NATS_PASSWORD\n");
        std::fs::create_dir_all(repo.join("monitoring/nats")).unwrap();
        std::fs::write(repo.join(USERS_CONF), text).unwrap();
    }

    /// A forget completes between the roll path's start and its lock: through
    /// `rerender_for_roll_with` itself, the revoked user stays gone.
    #[test]
    fn rerender_for_roll_does_not_bring_back_a_node_forgotten_before_its_lock() {
        let repo = scratch("roll-through");
        issue_node(&repo, "alpha").unwrap();
        roll_conf(&repo, &["ctrl", "alpha"]);
        let forget = || {
            let gone = strs(&["alpha"]);
            render_locked_within(&repo, BusPlan { exclude: &gone, keep_file_users: true, ..BusPlan::default() }, WAIT, conf_for, None).unwrap();
        };
        let none = || -> Option<Vec<String>> { None };
        let seams = BusSeams { before_lock: Some(&forget), build: Some(&conf_for), ..BusSeams::default() };
        let _ = rerender_for_roll_with(&repo, &none, seams, Reload::Skip).unwrap().expect("the file named a variable");
        assert_eq!(users(&repo), ["ctrl"], "the roll resurrected a forgotten node");
        assert!(issued_nodes(&repo).is_empty());
    }

    /// The same for the add-on principal reconcile.
    #[test]
    fn reconcile_addon_principals_does_not_bring_back_a_node_forgotten_before_its_lock() {
        let repo = scratch("reconcile-through");
        std::fs::write(repo.join("docker-compose.trellion.yml"), "x-noo-addon:\n  addon: trellion\n  nats_principal: trellion\n").unwrap();
        issue_node(&repo, "alpha").unwrap();
        roll_conf(&repo, &["ctrl", "alpha"]);
        let forget = || {
            let gone = strs(&["alpha"]);
            render_locked_within(&repo, BusPlan { exclude: &gone, keep_file_users: true, ..BusPlan::default() }, WAIT, conf_for, None).unwrap();
        };
        let none = || -> Option<Vec<String>> { None };
        let mint = |_: &std::path::Path, declared: &[&'static str]| -> Result<Vec<(String, String)>, String> {
            assert_eq!(declared, ["trellion"]);
            Ok(vec![("NATS_TRELLION_PASSWORD".to_string(), "x".to_string())])
        };
        let seams = BusSeams { before_lock: Some(&forget), build: Some(&conf_for), ..BusSeams::default() };
        let out = reconcile_with(&repo, &none, seams, Reload::Skip, &mint).unwrap().expect("a declared add-on is not rendered");
        assert_eq!(out.minted, ["NATS_TRELLION_PASSWORD"]);
        assert_eq!(users(&repo), ["ctrl"], "the reconcile resurrected a forgotten node");
    }

    // ── the credential under the bus lock; a render never mints for a delivered node ──

    /// A plain-file bus password store with a slow commit and the real store
    /// lock around every write.
    struct FileStore {
        repo: std::path::PathBuf,
        commit_ms: u64,
    }

    impl crate::commands::secrets::StoreBackend for FileStore {
        fn load(&self) -> Result<BTreeMap<String, String>, String> {
            let text = std::fs::read_to_string(self.repo.join("secrets/pw.txt")).unwrap_or_default();
            Ok(text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect())
        }
        fn commit(&self, map: &BTreeMap<String, String>) -> Result<(), String> {
            std::thread::sleep(std::time::Duration::from_millis(self.commit_ms));
            let text: String = map.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            std::fs::write(self.repo.join("secrets/pw.txt"), text).map_err(|e| e.to_string())
        }
    }

    impl BusPasswords for FileStore {
        fn get(&self, node: &str) -> Result<Option<String>, String> {
            Ok(crate::commands::secrets::StoreBackend::load(self)?.get(&node_secret_key(node)).cloned())
        }
        fn put(&self, node: &str, password: &str) -> Result<(), String> {
            crate::commands::secrets::rmw_store(&self.repo.join("secrets/env.sops"), WAIT, self, |m| {
                m.insert(node_secret_key(node), password.to_string());
                Ok(())
            })
        }
        fn remove(&self, node: &str) -> Result<(), String> {
            crate::commands::secrets::rmw_store(&self.repo.join("secrets/env.sops"), WAIT, self, |m| {
                m.remove(&node_secret_key(node));
                Ok(())
            })
        }
    }

    /// Two provisions started together against a store with a slow commit:
    /// both passwords survive, and each bundle's password verifies against
    /// the digest the render writes.
    #[test]
    fn two_credentials_minted_together_both_survive_and_match_the_rendered_digests() {
        let repo = scratch("cred-race");
        std::fs::create_dir_all(repo.join("secrets")).unwrap();
        let store = std::sync::Arc::new(FileStore { repo: repo.clone(), commit_ms: 300 });
        let mut handles = Vec::new();
        for node in ["alpha", "beta"] {
            let (r, s) = (repo.clone(), store.clone());
            handles.push(std::thread::spawn(move || (node, node_credential_with(&r, node, s.as_ref()).unwrap())));
        }
        let bundles: Vec<(&str, Vec<u8>)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let stored = crate::commands::secrets::StoreBackend::load(store.as_ref()).unwrap();
        assert_eq!(stored.keys().cloned().collect::<Vec<_>>(), ["NATS_NODE_PASSWORD_ALPHA", "NATS_NODE_PASSWORD_BETA"]);
        let from_store = |nodes: &[String]| -> Result<(String, usize, Vec<String>), String> {
            let p: Vec<Principal> = nodes.iter().map(|n| Principal {
                user: format!("node-{n}"), hash: nats_bcrypt(&stored[&node_secret_key(n)]).unwrap(), role: Role::Node,
            }).collect();
            Ok((render_users_conf(&p), p.len(), Vec::new()))
        };
        render_locked_within(&repo, BusPlan::default(), WAIT, from_store, None).unwrap();
        let digests = digests_in_conf(&std::fs::read_to_string(repo.join(USERS_CONF)).unwrap());
        for (node, payload) in bundles {
            let pw = &stored[&node_secret_key(node)];
            assert_eq!(payload, creds_payload(node, pw).into_bytes(), "{node}: the bundle carries the stored password");
            assert!(bcrypt::verify(pw, &digests[&format!("node-{node}")]).unwrap(), "{node}: the bundle's password does not verify against the digest");
        }
    }

    /// The mint, the store write and the ledger record all happen with the
    /// bus lock held.
    #[test]
    fn a_credential_is_minted_stored_and_recorded_under_the_bus_lock() {
        struct Probe {
            repo: std::path::PathBuf,
            held: std::cell::RefCell<Vec<(&'static str, bool)>>,
        }
        impl BusPasswords for Probe {
            fn get(&self, _: &str) -> Result<Option<String>, String> {
                let held = UsersLock::take(&self.repo, std::time::Duration::from_millis(40)).is_err();
                self.held.borrow_mut().push(("get", held));
                Ok(None)
            }
            fn put(&self, _: &str, _: &str) -> Result<(), String> {
                let held = UsersLock::take(&self.repo, std::time::Duration::from_millis(40)).is_err();
                self.held.borrow_mut().push(("put", held));
                Ok(())
            }
            fn remove(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
        }
        let repo = scratch("cred-lock");
        let probe = Probe { repo: repo.clone(), held: Default::default() };
        node_credential_with(&repo, "alpha", &probe).unwrap();
        assert_eq!(probe.held.into_inner(), [("get", true), ("put", true)], "the store was touched outside the bus lock");
        assert!(issued_nodes(&repo).contains(&"alpha".to_string()));
    }

    /// A render finding a node with no stored password never writes a new
    /// digest for it: a digest already in the file is kept, a node whose own
    /// provision is rendering is minted, any other is left out and named.
    #[test]
    fn a_render_does_not_replace_the_password_of_a_node_it_did_not_issue() {
        let dir = scratch("unrecoverable");
        let envp = dir.join("store.env");
        std::fs::write(&envp, "NATS_GATEWAY_PASSWORD=g\nNATS_WORKER_PASSWORD=w\nNATS_NODE_PASSWORD_BETA=bpw\n").unwrap();
        let store = crate::commands::secrets::SecretStore::load_env(&envp);
        let kept = BTreeMap::from([("node-alpha".to_string(), "$2b$11$delivered-digest".to_string())]);
        let nodes = strs(&["alpha", "beta", "gamma", "delta"]);
        let (renderable, lost) = split_unrecoverable(&store, &nodes, &kept, &strs(&["delta"]));
        assert_eq!(renderable, ["alpha", "beta", "delta"]);
        assert_eq!(lost, ["gamma"]);
        let (principals, fresh) = principals_for(&store, &renderable, &[], &kept, true, &[]).unwrap();
        let hash_of = |u: &str| principals.iter().find(|p| p.user == u).map(|p| p.hash.clone());
        assert_eq!(hash_of("node-alpha").as_deref(), Some("$2b$11$delivered-digest"), "the delivered digest was replaced");
        assert!(hash_of("node-gamma").is_none(), "a node nobody issued got a user");
        let minted: Vec<&str> = fresh.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!minted.contains(&"NATS_NODE_PASSWORD_ALPHA") && !minted.contains(&"NATS_NODE_PASSWORD_GAMMA"), "{minted:?}");
        assert!(minted.contains(&"NATS_NODE_PASSWORD_DELTA"), "its own provision may mint");
        let out = RenderOutcome {
            target: std::path::PathBuf::new(), users: 0, minted: vec![], changed: false, reloaded: true,
            registry_unreadable: None, missing_passwords: lost,
        };
        assert!(out.missing_note().unwrap().contains("bus password for gamma is missing from the store: re-provision it"));
    }

    /// A rotation in flight (the new password stored, not yet delivered and
    /// rendered) is not a mismatch for the verify row; the next render ends
    /// the excuse, and so does the grace running out.
    #[test]
    fn a_node_mid_rotation_is_excused_until_the_render_or_the_grace_ends() {
        let repo = scratch("rotating");
        render(&repo, with_nodes(&strs(&["ctrl", "alpha"])));
        let registry = strs(&["ctrl", "alpha"]);
        assert_eq!(bus_state(&repo, &registry).1, ["alpha", "ctrl"]);
        mark_rotating(&repo, &strs(&["alpha"])).unwrap();
        assert_eq!(bus_state(&repo, &registry).1, ["ctrl"], "alpha is mid-rotation");
        render(&repo, with_nodes(&strs(&["ctrl", "alpha"])));
        assert_eq!(bus_state(&repo, &registry).1, ["alpha", "ctrl"], "a render ends the excuse");
        let old = BTreeMap::from([("alpha".to_string(), 10u64)]);
        let h = holders_from(&BTreeMap::new(), &registry, 10 + ROTATE_GRACE_SECS + 1, &[], &old);
        assert_eq!(h, ["alpha", "ctrl"], "the grace ran out");
    }

    /// The roll paths say which nodes they could not write a user for.
    #[test]
    fn the_roll_paths_print_the_missing_password_note() {
        let src = include_str!("nats_users.rs");
        for f in ["pub(crate) fn rerender_for_roll_with(", "pub(crate) fn reconcile_with("] {
            assert!(crate::test_src::fn_body(src, f).contains("missing_note()"), "{f}");
        }
    }

    /// Through the real render entry (`render_plan`, what provision and the
    /// roll call): a node with a delivered digest in the file and no stored
    /// password keeps that digest byte for byte even with `mint_missing`; a
    /// node with neither is left out and named, and nothing is minted for it.
    #[test]
    fn the_real_render_keeps_a_delivered_digest_and_leaves_out_a_node_with_neither() {
        let repo = scratch("render-real");
        std::fs::create_dir_all(repo.join("monitoring/nats")).unwrap();
        let delivered = "$2b$11$a-digest-the-node-already-holds-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let before = render_users_conf(&[
            Principal { user: "gateway".into(), hash: "$2b$11$g".into(), role: Role::Gateway },
            Principal { user: "node-alpha".into(), hash: delivered.into(), role: Role::Node },
        ]);
        std::fs::write(repo.join(USERS_CONF), before).unwrap();
        let envp = repo.join("store.env");
        std::fs::write(&envp, "NATS_GATEWAY_PASSWORD=g\nNATS_WORKER_PASSWORD=w\nNATS_NODE_PASSWORD_BETA=bpw\n").unwrap();
        let load = || -> Result<crate::commands::secrets::SecretStore, String> { Ok(crate::commands::secrets::SecretStore::load_env(&envp)) };
        let nodes = strs(&["alpha", "beta", "gamma"]);
        let out = render_plan(
            &repo,
            BusPlan { nodes: &nodes, seams: BusSeams { store: Some(&load), ..BusSeams::default() }, ..BusPlan::default() },
            &[],
            true,
            Reload::Skip,
        ).unwrap();
        let conf = std::fs::read_to_string(repo.join(USERS_CONF)).unwrap();
        assert_eq!(digests_in_conf(&conf)["node-alpha"], delivered, "the delivered digest was replaced");
        assert!(digests_in_conf(&conf).contains_key("node-beta"), "a node with a stored password gets its user");
        assert!(!conf.contains("node-gamma"), "a node nobody issued got a user");
        assert_eq!(out.missing_passwords, ["gamma"]);
        assert!(out.minted.iter().all(|k| k != "NATS_NODE_PASSWORD_GAMMA" && k != "NATS_NODE_PASSWORD_ALPHA"), "{:?}", out.minted);
    }
}
