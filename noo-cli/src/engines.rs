// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC
//! The engines a placement may name: asked of the gateway, with a built-in
//! list for when it cannot say.
//!
//! The gateway holds the one registry of engines and serves it at
//! `GET /api/cluster/engines`; a new engine then needs no CLI release.
//! [`fetch`] asks once per invocation. An older gateway (no such route), one
//! that does not answer, or an answer that is not the registry's shape gives
//! [`builtin`] instead, silently: `-v` says so in one line. The decision is
//! the pure [`decide`]; [`BUILTIN_PLACEABLE`] is the single CLI copy of the
//! list, and a test holds it to the gateway's table.

use crate::Globals;

/// Engines a placement may name today: the gateway's placeable engines that
/// are not removed, in registry order.
pub const BUILTIN_PLACEABLE: [&str; 7] = ["vllm", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness"];

/// Engines the gateway still takes a placement of only to wind it down.
pub const BUILTIN_REMOVED: [&str; 1] = ["embedding"];

/// The engines a placement may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engines {
    /// New placements may name these, in the order the gateway lists them.
    pub offered: Vec<String>,
    /// Placeable only to be wound down; another check owns their refusal.
    pub removed: Vec<String>,
}

/// The list built into this CLI.
pub fn builtin() -> Engines {
    Engines {
        offered: BUILTIN_PLACEABLE.iter().map(|s| s.to_string()).collect(),
        removed: BUILTIN_REMOVED.iter().map(|s| s.to_string()).collect(),
    }
}

/// The gateway's registry answer as a list: `{schema, engines: [{name,
/// placeable, removed, ..}]}`. Fields it adds later are ignored. `Err` says
/// what was wrong; an answer that offers no engine is wrong too, since using
/// it would refuse every placement.
pub fn parse(body: &serde_json::Value) -> Result<Engines, String> {
    if body["schema"].as_u64().is_none_or(|s| s < 1) {
        return Err("no schema number".to_string());
    }
    let rows = body["engines"].as_array().ok_or("no engines list")?;
    let (mut offered, mut removed) = (Vec::new(), Vec::new());
    for row in rows {
        let name = row["name"].as_str().filter(|n| !n.is_empty()).ok_or("an engine has no name")?;
        let placeable = row["placeable"].as_bool().ok_or_else(|| format!("{name} does not say whether it is placeable"))?;
        if !placeable {
            continue;
        }
        if row["removed"].as_bool().unwrap_or(false) {
            removed.push(name.to_string());
        } else {
            offered.push(name.to_string());
        }
    }
    if offered.is_empty() {
        return Err("it offers no engine".to_string());
    }
    Ok(Engines { offered, removed })
}

/// What to use for the gateway's answer (`Err` carries why it gave none), and
/// for a fallback, why. Pure.
pub fn decide(answer: Result<serde_json::Value, String>) -> (Engines, Option<String>) {
    match answer.and_then(|body| parse(&body)) {
        Ok(engines) => (engines, None),
        Err(why) => (builtin(), Some(why)),
    }
}

/// The engines for this invocation: the gateway's, else the built-in list.
pub fn fetch(g: &Globals) -> Engines {
    let (engines, fell_back) = decide(crate::http::get_json_try(g, "/api/cluster/engines", true, 5));
    if let (true, Some(why)) = (g.verbose, fell_back) {
        eprintln!("engines: using the built-in list ({why})");
    }
    engines
}

/// `a, b or c`.
fn or_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} or {last}", head.join(", ")),
    }
}

/// Whether a placement may name the engine of `backend` (a key: `vllm` or
/// `vllm:b`). `Err` is the refusal line. Pure.
pub fn check(engines: &Engines, backend: &str) -> Result<(), String> {
    let kind = crate::backend_key::kind_of(backend);
    if engines.offered.iter().chain(&engines.removed).any(|e| e == kind) {
        return Ok(());
    }
    Err(format!("`{kind}` is not an engine this gateway knows: place one of {}", or_list(&engines.offered)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(name: &str, placeable: bool, removed: bool) -> serde_json::Value {
        json!({"name": name, "placeable": placeable, "removed": removed, "serves_chat": true})
    }

    fn answer(rows: Vec<serde_json::Value>) -> serde_json::Value {
        json!({"schema": 1, "engines": rows})
    }

    #[test]
    fn a_registry_answer_is_the_list() {
        let body = answer(vec![row("vllm", true, false), row("newengine", true, false), row("embedding", true, true), row("openai", false, false)]);
        let (e, why) = decide(Ok(body));
        assert_eq!(why, None);
        assert_eq!(e.offered, ["vllm", "newengine"], "a new engine needs no CLI release");
        assert_eq!(e.removed, ["embedding"]);
        assert!(check(&e, "newengine").is_ok());
        assert!(check(&e, "openai").is_err(), "not placeable");
    }

    #[test]
    fn a_later_schema_with_more_fields_is_still_read() {
        let mut body = answer(vec![row("vllm", true, false)]);
        body["schema"] = json!(2);
        body["note"] = json!("more");
        body["engines"][0]["vram"] = json!({"x": 1});
        assert_eq!(decide(Ok(body)).0.offered, ["vllm"]);
    }

    #[test]
    fn every_failure_gives_the_built_in_list_and_a_reason() {
        let failures = [
            Err("HTTP 404: not found".to_string()),
            Err("gateway unreachable".to_string()),
            Ok(json!({})),
            Ok(json!("text")),
            Ok(json!({"schema": 1})),
            Ok(json!({"schema": 0, "engines": []})),
            Ok(json!({"engines": [row("vllm", true, false)]})),
            Ok(json!({"schema": "1", "engines": [row("vllm", true, false)]})),
            Ok(answer(vec![json!({"placeable": true})])),
            Ok(answer(vec![json!({"name": "vllm"})])),
            Ok(answer(vec![json!(7)])),
            Ok(answer(vec![])),
            Ok(answer(vec![row("openai", false, false)])),
            Ok(answer(vec![row("embedding", true, true)])),
        ];
        for f in failures {
            let (e, why) = decide(f.clone());
            assert_eq!(e, builtin(), "{f:?}");
            assert!(why.is_some_and(|w| !w.is_empty()), "{f:?} says why");
        }
    }

    #[test]
    fn a_name_is_checked_by_its_kind() {
        let e = builtin();
        for ok in ["vllm", "vllm:b", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness", "embedding"] {
            assert_eq!(check(&e, ok), Ok(()), "{ok}");
        }
        for bad in ["tei", "Vllm", "openai", "vllm2", "cloud-anthropic", "", "vllm:B"] {
            let msg = check(&e, bad).expect_err(bad);
            assert!(msg.contains("is not an engine this gateway knows"), "{bad}: {msg}");
            assert!(msg.ends_with("vllm, vllm-secondary, ollama, llamacpp, airllm, reranker or harness"), "{msg}");
        }
        assert!(!check(&e, "tei").unwrap_err().contains("embedding"), "a removed engine is not offered");
    }

    /// The single CLI copy equals what the gateway serves today. The literal
    /// is pinned here, and the gateway's own table is read from its source.
    #[test]
    fn the_built_in_list_is_the_gateways_placeable_engines() {
        assert_eq!(BUILTIN_PLACEABLE, ["vllm", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness"]);
        assert_eq!(BUILTIN_REMOVED, ["embedding"]);
        let src = include_str!("../../gateway-rust/src/engine.rs");
        let (mut offered, mut removed) = (Vec::new(), Vec::new());
        for line in src.lines().map(str::trim).filter(|l| l.starts_with("d(Engine::")) {
            let cols: Vec<&str> = line.trim_start_matches("d(").trim_end_matches("),").split(", ").collect();
            let name = cols[1].trim_matches('"').to_string();
            match (cols[2], cols[3]) {
                ("true", "false") => offered.push(name),
                ("true", "true") => removed.push(name),
                _ => {}
            }
        }
        assert_eq!(offered, BUILTIN_PLACEABLE, "the gateway's placeable, not removed engines");
        assert_eq!(removed, BUILTIN_REMOVED, "the gateway's removed engines");
    }

    #[test]
    fn place_asks_the_gateway_once_before_its_first_request() {
        use crate::test_src::{fn_body, own_code};
        let own = own_code(include_str!("commands/cluster.rs"));
        let place = fn_body(&own, "pub fn cluster_place(");
        assert_eq!(place.matches("crate::engines::fetch(").count(), 1, "one ask per invocation");
        let ask = place.find("crate::engines::fetch(").unwrap();
        assert!(place.contains("crate::engines::check("));
        assert!(ask < place.find("get_json(").unwrap(), "before the first request of the command");
    }

    #[test]
    fn the_fetch_uses_a_tolerant_get_and_says_nothing_unless_verbose() {
        use crate::test_src::{fn_body, own_code};
        let own = own_code(include_str!("engines.rs"));
        let f = fn_body(&own, "pub fn fetch(");
        assert!(f.contains("get_json_try(") && !f.contains("fail("), "a failed ask is no error");
        assert!(f.contains("g.verbose"), "the fallback line is a -v line");
    }
}
