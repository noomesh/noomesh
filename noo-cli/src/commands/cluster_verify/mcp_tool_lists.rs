// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The `bridged tool lists` row: whether a bridged MCP server's changed tool
//! list waits for an operator's confirmation.
//!
//! The controller serves each bridged server's APPROVED tool list; a changed
//! list a node reports is held until `noo mcp server upgrade <id>` confirms
//! or rejects it. The row warns while any change waits, so it cannot sit
//! unseen, and names the command. Read from `GET /api/mcp/servers`
//! (`pending_changes`, `pending_digest` on each server).

use super::{ok, warn, Check};
use serde_json::Value;

/// The row's display name.
pub(crate) const NAME: &str = "bridged tool lists";

pub(crate) fn mcp_tool_lists_check(body: Option<&Value>) -> Check {
    let Some(servers) = body.and_then(|b| b["servers"].as_array()) else {
        return warn(NAME, "not read: no answer from /api/mcp/servers", Some("noo mcp server list".into()));
    };
    if servers.iter().any(|s| s.get("pending_changes").is_none()) {
        return ok(NAME, "pending changes not reported (a gateway older than this CLI)");
    }
    let waiting: Vec<(String, i64)> = servers
        .iter()
        .filter(|s| s["pending_digest"].is_string() || s["pending_changes"].as_i64().unwrap_or(0) > 0)
        .map(|s| (s["id"].as_str().unwrap_or("?").to_string(), s["pending_changes"].as_i64().unwrap_or(0)))
        .collect();
    let Some((first, _)) = waiting.first() else {
        return ok(NAME, format!("{} bridged server(s); no changed tool list waits", servers.len()));
    };
    let list: Vec<String> = waiting
        .iter()
        .map(|(id, n)| format!("{id} ({})", crate::commands::mcp::pending_line(*n).unwrap_or_else(|| "a change pending".into())))
        .collect();
    warn(
        NAME,
        format!("a changed tool list waits for confirmation; the approved list is served until then: {}", list.join(", ")),
        Some(format!("noo mcp server upgrade {first}")),
    )
}

#[cfg(test)]
mod tests {
    use super::super::Verdict;
    use super::*;
    use serde_json::json;

    /// Nothing pending is OK; any pending change warns, names each waiting
    /// server with its count and the command; an older gateway is not read
    /// as "nothing pending" silently. Mutation: drop the warning, or read a
    /// missing field as zero.
    #[test]
    fn a_pending_change_warns_and_names_the_command() {
        let none = json!({"servers": [{"id": "srv_a", "pending_changes": 0, "pending_digest": null}]});
        let c = mcp_tool_lists_check(Some(&none));
        assert_eq!(c.verdict, Verdict::Ok);
        assert!(c.detail.contains("no changed tool list waits"), "{}", c.detail);

        let one = json!({"servers": [
            {"id": "srv_a", "pending_changes": 0, "pending_digest": null},
            {"id": "srv_b", "pending_changes": 3, "pending_digest": "sha256:ab"},
        ]});
        let c = mcp_tool_lists_check(Some(&one));
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("srv_b (3 changes pending)") && !c.detail.contains("srv_a"), "{}", c.detail);
        assert_eq!(c.remedy.as_deref(), Some("noo mcp server upgrade srv_b"));

        let older = json!({"servers": [{"id": "srv_a", "tools": 2}]});
        assert!(mcp_tool_lists_check(Some(&older)).detail.contains("not reported"));
        assert_eq!(mcp_tool_lists_check(None).verdict, Verdict::Warn);
    }
}
