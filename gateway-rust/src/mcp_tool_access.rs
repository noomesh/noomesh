// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Which tools of the user MCP door a key may see and call.
//!
//! The `mcp` scope opens `/mcp/user`. A tool in [`TOOL_NEEDS`] also needs a
//! scope of its own on the same key. [`lacks`] is the one place that decides
//! it, for the listing, a search over the listing and the call. A tool that
//! starts to need a scope is a row in the table, not a branch in the door.
//!
//! A tool the key may not call is not in its list, so a search over that list
//! does not find it either. Calling it by name answers the missing scope. The
//! door resolves the key again on every request, so a call is not judged by the
//! scopes the tool was listed with: a scope taken from a key takes effect
//! within 5 s (the key cache, `service_keys`). A rotated-out key keeps its
//! scopes until it is retired.
//!
//! The operator door (`/mcp/operator`) does not use this table: its one scope,
//! `mcp:operator`, acts for an admin over the whole catalogue, and its other
//! inference tools ask for no inference scope.
//!
//! An agent run started through either door does not call a tool in the table
//! yet: the token its tool calls carry names the account and the run, not the
//! key, so [`needs_scope`] keeps those tools' routes out of what that token may
//! use (`worker_delegation::route_allowed`).
//!
//! The routes that answer decisions ask [`may_decide`] themselves, whichever
//! way a call came. For a call of the user door they read what the key holds
//! from the signed token the door sends ([`token_scopes`]), so no header or
//! body field of a caller has a part in it.

use serde_json::Value;

use crate::auth::RequesterCtx;
use crate::service_keys::Consumer;

/// The scope of a decision call.
pub(crate) const DECISION: &str = "decision";

/// `(tool, the scope its caller's key needs besides "mcp")`.
const TOOL_NEEDS: &[(&str, &str)] = &[("noo_decide", DECISION)];

/// The scope a key with `key_scopes` lacks for `tool`; `None` when it may see
/// and call it.
pub(crate) fn lacks(key_scopes: &[String], tool: &str) -> Option<&'static str> {
    let (_, needed) = TOOL_NEEDS.iter().find(|(name, _)| *name == tool)?;
    (!key_scopes.iter().any(|s| s == needed)).then_some(*needed)
}

/// Whether `tool` needs a scope besides `mcp`: a key with none lacks one.
pub(crate) fn needs_scope(tool: &str) -> bool {
    lacks(&[], tool).is_some()
}

/// `list` (a `tools/list` array) without the tools the key may not call.
pub(crate) fn visible(key_scopes: &[String], mut list: Value) -> Value {
    if let Some(tools) = list.as_array_mut() {
        tools.retain(|t| t.get("name").and_then(Value::as_str).is_none_or(|name| lacks(key_scopes, name).is_none()));
    }
    list
}

/// What a call to a tool the key may not call is answered.
pub(crate) fn refusal(scope: &str) -> String {
    format!("key lacks the '{scope}' scope")
}

/// The scopes the user door signs into its token for a call to `tool`, beside
/// those of the account's role: the account's own, and the scope `tool` needs
/// when the key holds it. Only that tool's token carries it, so a run started
/// by another tool does not take it along; and an account scope of the same
/// name does not stand in for the key's.
pub(crate) fn token_scopes(key_scopes: &[String], account_scopes: &[String], tool: &str) -> Vec<String> {
    let mut out: Vec<String> = account_scopes.iter().filter(|s| !TOOL_NEEDS.iter().any(|(_, needed)| needed == s)).cloned().collect();
    let held = TOOL_NEEDS.iter().filter(|(name, _)| *name == tool && lacks(key_scopes, name).is_none());
    out.extend(held.map(|(_, needed)| needed.to_string()));
    out
}

/// Whether this caller may make a decision call: the one rule of every route
/// that answers one. `key` is the service key and `who` the account token the
/// auth layer found on the request; each one present has to allow it, and a
/// request with neither may not.
pub(crate) fn may_decide(key: Option<&Consumer>, who: Option<&RequesterCtx>) -> bool {
    (key.is_some() || who.is_some()) && key.is_none_or(|k| k.has_scope(DECISION)) && who.is_none_or(token_may_decide)
}

/// An account needs no scope for its own call, nor does the operator door. A
/// token that stands for a service key (an add-on's exchanged one, the user
/// door's) needs the scope among its own. An agent run's token names no key,
/// so it may not, whatever scopes its account has.
fn token_may_decide(who: &RequesterCtx) -> bool {
    let harness = who.harness.as_deref().unwrap_or_default();
    if who.act.as_ref().is_some_and(|a| a.sub == crate::worker_delegation::WORKER_ACTOR) || harness.starts_with(crate::auth::HARNESS_NODE_PREFIX) {
        return false;
    }
    if harness.starts_with(crate::person_gate::DOOR_HARNESS_PREFIX) && !crate::person_gate::operator_door_token(who) {
        return who.scopes.iter().any(|s| s == DECISION);
    }
    crate::auth::addon_token_lacks(&who.sub, &who.scopes, Some(DECISION)).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use serde_json::json;

    fn scopes(of: &[&str]) -> Vec<String> {
        of.iter().map(|s| s.to_string()).collect()
    }

    /// A row that names no tool, or a scope no key can be given, would hide
    /// nothing or hide a tool from everyone.
    #[test]
    fn every_row_names_a_tool_of_the_user_door_and_a_scope_a_key_can_have() {
        for (tool, scope) in TOOL_NEEDS {
            assert!(crate::mcp_external::tool(tool).is_some(), "{tool} is not on the user door");
            assert!(crate::routes::users::validate_key_scopes(&scopes(&[*scope])).is_ok(), "{scope} cannot be issued");
            assert_eq!(TOOL_NEEDS.iter().filter(|(t, _)| t == tool).count(), 1, "{tool} has more than one row");
        }
    }

    /// A row is enough: the route of its tool is closed to the token of an
    /// agent run, on whichever door's list the tool is.
    #[test]
    fn no_delegated_token_may_use_the_route_of_a_tool_in_the_table() {
        for (tool, _) in TOOL_NEEDS {
            assert!(needs_scope(tool), "{tool}");
            let spec = crate::mcp_external::tool(tool).expect("on the user door");
            // Each `{name}` of the path as one segment a caller could send.
            let path: Vec<&str> = spec.path.split('/').map(|s| if s.starts_with('{') { "x" } else { s }).collect();
            assert!(!crate::worker_delegation::route_allowed(&spec.method, &path.join("/")), "{tool}");
        }
        assert!(!needs_scope("noo_inference") && crate::worker_delegation::route_allowed("GET", "/api/inference/batches/x"));
    }

    #[test]
    fn a_tool_in_the_table_needs_its_own_scope_and_every_other_needs_none() {
        assert_eq!(lacks(&scopes(&["mcp"]), "noo_decide"), Some("decision"));
        assert_eq!(lacks(&scopes(&["mcp", "chat"]), "noo_decide"), Some("decision"), "another inference scope is not it");
        assert_eq!(lacks(&[], "noo_decide"), Some("decision"));
        assert_eq!(lacks(&scopes(&["mcp", "decision"]), "noo_decide"), None);
        for tool in ["noo_inference", "noo_rag_query", "no_such_tool", ""] {
            assert_eq!(lacks(&scopes(&["mcp"]), tool), None, "{tool}");
        }
        assert_eq!(refusal("decision"), "key lacks the 'decision' scope");
    }

    /// Only the token of the tool that needs the scope carries it, and only
    /// from the key.
    #[test]
    fn the_doors_token_carries_the_scope_for_its_tool_alone() {
        let key = scopes(&["mcp", "decision"]);
        assert_eq!(token_scopes(&key, &scopes(&["read", "ingest"]), "noo_decide"), scopes(&["read", "ingest", "decision"]));
        assert_eq!(token_scopes(&key, &scopes(&["read"]), "noo_agentic_inference"), scopes(&["read"]));
        assert_eq!(token_scopes(&scopes(&["mcp"]), &scopes(&["read", "decision"]), "noo_decide"), scopes(&["read"]), "the account's word is not the key's");
    }

    #[test]
    fn who_may_make_a_decision_call() {
        let token = |sub: &str, harness: Option<&str>, act: Option<&str>, held: &[&str]| RequesterCtx {
            sub: sub.into(),
            scopes: scopes(held),
            role: Role::User,
            harness: harness.map(str::to_string),
            act: act.map(|a| crate::auth::Actor { sub: a.into(), iss_user: None, task: None, feature: None }),
        };
        for (what, who, may) in [
            ("a person", token("alice", None, None, &["read"]), true),
            ("a token exchanged for an account", token("alice", None, Some("key:provisioner"), &["read"]), true),
            ("the operator door", token("root/laptop", Some("mcp-external:operator:laptop"), Some("key:operator:laptop"), &["read"]), true),
            ("the user door without", token("alice/bot", Some("mcp-external:bot"), Some("key:bot"), &["read", "chat"]), false),
            ("the user door with", token("alice/bot", Some("mcp-external:bot"), Some("key:bot"), &["read", "decision"]), true),
            ("a door token of no known key", token("alice", Some("mcp-external:bot"), None, &["read"]), false),
            ("an add-on without", token("addon:svc:rhaddon", None, None, &["chat"]), false),
            ("an add-on with", token("addon:svc:rhaddon", None, None, &["decision"]), true),
            ("an agent run", token("alice", Some("worker:run-1"), Some("svc:worker"), &["read", "decision"]), false),
            ("a loop on a node", token("alice", Some("node:n1"), None, &["read", "decision"]), false),
        ] {
            assert_eq!(may_decide(None, Some(&who)), may, "{what}");
            // Beside a key that holds the scope, the token is still asked.
            assert_eq!(may_decide(Some(&Consumer::all("k")), Some(&who)), may, "{what}, with a key");
        }
        // The rule reads no role. A "View as" token is the person's own at a
        // lower role with that role's scopes: it may what the person may, and
        // no role stands in for a scope.
        for role in [Role::User, Role::Operator, Role::Admin] {
            let at = |mut who: RequesterCtx| {
                who.role = role;
                who.scopes = role.legacy_scopes().iter().map(|s| s.to_string()).collect();
                may_decide(None, Some(&who))
            };
            assert!(at(token("alice", None, None, &[])), "a person, or their view, at {role:?}");
            assert!(!at(token("alice/bot", Some("mcp-external:bot"), Some("key:bot"), &[])), "the user door at {role:?}");
            assert!(!at(token("addon:svc:rhaddon", None, None, &[])), "an add-on at {role:?}");
            assert!(!at(token("alice", Some("worker:run-1"), Some("svc:worker"), &[])), "an agent run at {role:?}");
        }
        let mut key = Consumer::all("k");
        assert!(may_decide(Some(&key), None));
        key.scopes = scopes(&["chat", "mcp"]);
        assert!(!may_decide(Some(&key), None));
        assert!(!may_decide(Some(&key), Some(&token("alice", None, None, &["read"]))), "the key is asked beside a person too");
        assert!(!may_decide(None, None));
    }

    #[test]
    fn the_list_keeps_its_order_and_loses_only_what_the_key_may_not_call() {
        let list = json!([{"name": "noo_a"}, {"name": "noo_decide"}, {"name": "mcp_x_y"}]);
        assert_eq!(visible(&scopes(&["mcp"]), list.clone()), json!([{"name": "noo_a"}, {"name": "mcp_x_y"}]));
        assert_eq!(visible(&scopes(&["mcp", "decision"]), list.clone()), list);
    }
}
