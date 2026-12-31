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

use serde_json::Value;

/// `(tool, the scope its caller's key needs besides "mcp")`.
const TOOL_NEEDS: &[(&str, &str)] = &[("noo_decide", "decision")];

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

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn the_list_keeps_its_order_and_loses_only_what_the_key_may_not_call() {
        let list = json!([{"name": "noo_a"}, {"name": "noo_decide"}, {"name": "mcp_x_y"}]);
        assert_eq!(visible(&scopes(&["mcp"]), list.clone()), json!([{"name": "noo_a"}, {"name": "mcp_x_y"}]));
        assert_eq!(visible(&scopes(&["mcp", "decision"]), list.clone()), list);
    }
}
