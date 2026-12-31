// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo cluster class {list|set|unset}` — model classes and aliases
//! The names an external consumer may send as
//! `model`, each an ORDERED list of `(node, backend, model)` candidates the
//! gateway fails over across.
//!
//! A class never restates a placement: `node/backend` with no `=model`
//! means "whatever `noo cluster place` declared there". `--degraded`
//! candidates answer only after every other candidate has failed.
//! `--pool` makes the non-degraded candidates peers: each request goes to
//! the least busy healthy one, so the class spreads across nodes instead
//! of queueing on the first (they may serve different models — declaring
//! the pool says they are interchangeable).
//! With nothing declared the gateway derives one class per
//! served model — `list` shows those too, marked `derived`. An undeclared
//! `chat-default` is `dynamic`: every live chat node, whatever its model,
//! ranked per request (quality, health, thermal, stalls, load). Declaring
//! `chat-default` replaces that with the operator's list.

use crate::args::{ArgError, Args};
use crate::http::{delete_json, get_json, put_json};
use crate::output::{fail, ExitCode};
use crate::ui::{self, Col, Glyph};
use crate::{Globals, Unhandled};

/// One `node/backend[=model]` word. The model is split off FIRST because an
/// HF id carries its own `/` (`host3/vllm=google/gemma-4-12B-it`).
pub(crate) fn parse_candidate(word: &str) -> Option<(String, String, Option<String>)> {
    let (target, model) = match word.split_once('=') {
        Some((t, m)) => (t, Some(m.trim()).filter(|m| !m.is_empty()).map(str::to_string)),
        None => (word, None),
    };
    let (node, backend) = target.split_once('/')?;
    let (node, backend) = (node.trim(), backend.trim());
    if node.is_empty() || backend.is_empty() || backend.contains('/') {
        return None;
    }
    Some((node.to_string(), backend.to_string(), model))
}

/// Why `backend` cannot be a class candidate's backend key: `<kind>` (the
/// default lane, and the running lanes of the kind serving its model) or `<kind>:<lane>`, a
/// lane being 1-12 lowercase letters or digits and never `secondary`.
pub(crate) fn candidate_key_error(backend: &str) -> Option<String> {
    crate::backend_key::parse(backend).err().map(|e| {
        format!(
            "'{backend}' is not <kind> or <kind>:<lane> ({e:?}); a lane is 1-12 lowercase letters or digits and not 'secondary' (e.g. host6/vllm:b)"
        )
    })
}

/// A candidate as `class list` shows it: `node/backend=model`, the lane
/// inside the backend (`host6/vllm:b=...`), and the requests the gateway has
/// open to it when there are any.
pub(crate) fn candidate_cell(node: &str, backend: &str, model: &str, in_flight: u64) -> String {
    if in_flight > 0 {
        format!("{node}/{backend}={model} ({in_flight} in flight)")
    } else {
        format!("{node}/{backend}={model}")
    }
}

/// The PUT body for `class set`: positional candidates first (non-degraded,
/// in order), then every `--degraded` one, then the aliases.
pub(crate) fn set_body(
    candidates: &[(String, String, Option<String>)],
    degraded: &[(String, String, Option<String>)],
    aliases: &[String],
    pool: bool,
) -> serde_json::Value {
    let mut list = Vec::with_capacity(candidates.len() + degraded.len());
    for (deg, group) in [(false, candidates), (true, degraded)] {
        for (node, backend, model) in group {
            let mut c = serde_json::json!({"node": node, "backend": backend, "degraded": deg});
            if let Some(m) = model {
                c["model"] = serde_json::json!(m);
            }
            list.push(c);
        }
    }
    serde_json::json!({"candidates": list, "aliases": aliases, "pool": pool})
}

/// `noo cluster class list`
pub fn cluster_class_list(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    let body = get_json(g, "/api/cluster/model-classes", true, 15);
    if g.json {
        println!("{body}");
        return Ok(0);
    }
    let empty = Vec::new();
    let classes = body["classes"].as_array().unwrap_or(&empty);
    println!("{}", ui::header("model classes", Some("what a consumer may send as `model`")));
    if classes.is_empty() {
        println!("{}", ui::muted("no classes — no node reports a chat backend"));
        ui::guide(&[("noo cluster status", "shows which nodes report backends")]);
        return Ok(0);
    }
    let dash = ui::dash();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut unplaced: Vec<(String, String, String, String)> = Vec::new();
    for c in classes {
        let name = c["name"].as_str().unwrap_or("?");
        let source = class_source(c);
        let cands = c["candidates"].as_array().unwrap_or(&empty);
        if cands.is_empty() {
            rows.push(vec![name.into(), source.into(), dash.into(), ui::muted("no candidates"), dash.into(), dash.into()]);
            continue;
        }
        for (i, cand) in cands.iter().enumerate() {
            let node = cand["node_id"].as_str().unwrap_or("?");
            let backend = cand["backend"].as_str().unwrap_or("?");
            let model = cand["model"].as_str().unwrap_or("");
            let status = cand["status"].as_str().unwrap_or("?");
            let healthy = cand["healthy"].as_bool().unwrap_or(false);
            let health = cand["health"].as_str().unwrap_or("");
            let degraded = cand["degraded"].as_bool().unwrap_or(false);
            let busy = cand["in_flight"].as_u64().unwrap_or(0);
            if status == "unplaced" {
                unplaced.push((name.into(), node.into(), backend.into(), model.into()));
            }
            let status_cell = match status {
                "placed" => ui::good("placed"),
                "available" => ui::good("available"),
                _ => ui::bad("unplaced"),
            };
            let health_cell = if status == "unplaced" {
                ui::muted(if health.is_empty() { "skipped at routing" } else { health })
            } else if healthy {
                ui::good("healthy")
            } else {
                ui::warn(if health.is_empty() { "unhealthy" } else { health })
            };
            rows.push(vec![
                if i == 0 { name.to_string() } else { String::new() },
                if i == 0 { source.to_string() } else { String::new() },
                format!("{i}{}", if degraded { " (degraded)" } else { "" }),
                candidate_cell(node, backend, model, busy),
                status_cell,
                health_cell,
            ]);
        }
    }
    print!(
        "{}",
        ui::table(
            &[Col::left("class"), Col::left("source"), Col::right("#"), Col::left("candidate"), Col::left("status"), Col::left("health")],
            &rows,
        )
    );
    println!("{}", ui::muted(&chat_default_line(classes)));
    let aliases = body["aliases"].as_array().unwrap_or(&empty);
    if !aliases.is_empty() {
        println!("{}", ui::section("aliases"));
        print!("{}", alias_rows(aliases));
    }
    if unplaced.is_empty() {
        ui::close_done("every declared candidate is placed or available");
    } else {
        for (class, node, backend, model) in &unplaced {
            println!("{}", ui::status_line(Glyph::Warn, &format!("{class}: {node}/{backend}={model} is neither running nor pulled on {node} — skipped at routing")));
        }
        ui::close_warned(&format!("{} unplaced candidate(s)", unplaced.len()));
        ui::guide(&[("noo cluster place <node> <backend> <model>", "places the model; or pull it on the node and the heartbeat will list it")]);
    }
    Ok(0)
}

/// The `source` column: `dynamic (all live chat nodes)` for the undeclared
/// chat-default, else declared / declared, pool / derived.
pub(crate) fn class_source(c: &serde_json::Value) -> &'static str {
    match (
        c["declared"].as_bool().unwrap_or(false),
        c["pool"].as_bool().unwrap_or(false),
        c["dynamic"].as_bool().unwrap_or(false),
    ) {
        (true, true, _) => "declared, pool",
        (true, false, _) => "declared",
        (false, _, true) => "dynamic (all live chat nodes)",
        _ => "derived",
    }
}

/// What an unpinned request (`default`, `auto`, no model) goes to.
pub(crate) fn chat_default_line(classes: &[serde_json::Value]) -> String {
    match classes.iter().find(|c| c["name"].as_str() == Some("chat-default")) {
        Some(c) if c["declared"].as_bool() == Some(true) => {
            "chat-default: declared — unpinned chat goes only to the candidates above (noo cluster class unset chat-default for every live chat node)".into()
        }
        Some(c) if c["dynamic"].as_bool() == Some(true) => {
            "chat-default: dynamic (all live chat nodes) — ranked per request by model size, health, thermal, stalls and load".into()
        }
        Some(_) => "chat-default: derived".into(),
        None => "chat-default: no live chat node".into(),
    }
}

/// What `noo cluster class set` was asked for.
pub(crate) struct ClassSetArgs {
    class: String,
    words: Vec<String>,
    degraded_words: Vec<String>,
    aliases: Vec<String>,
    pool: bool,
}

pub(crate) fn parse_class_set_with(a: &mut Args) -> Result<ClassSetArgs, ArgError> {
    let pool = a.flag(&["--pool"]);
    let degraded_words = a.values(&["--degraded"])?;
    let aliases = a.values(&["--alias"])?;
    let mut positional = a.positionals()?;
    if positional.is_empty() {
        return Err(ArgError::new("missing <class>"));
    }
    let class = positional.remove(0);
    Ok(ClassSetArgs { class, words: positional, degraded_words, aliases, pool })
}

/// `noo cluster class set <class> <node>/<backend>[=<model>]... [--degraded ...]... [--alias <name>]... [--pool]`
///
/// `<backend>` is an engine kind or `<kind>:<lane>`: `host6/vllm` covers every
/// vLLM lane running on `host6`, `host6/vllm:b` names that lane alone.
pub fn cluster_class_set(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let ClassSetArgs { class, words, degraded_words, aliases, pool } = parse_class_set_with(&mut Args::new(args))?;
    let (class, words) = (&class, &words[..]);
    if words.is_empty() {
        fail(g.json, ExitCode::Usage, "no_candidates",
            "a class needs at least one candidate: noo cluster class set <class> <node>/<backend>[=<model>]...", None);
    }
    let parse_all = |ws: &[String]| -> Vec<(String, String, Option<String>)> {
        ws.iter()
            .map(|w| {
                let parsed = parse_candidate(w).unwrap_or_else(|| {
                    fail(g.json, ExitCode::Usage, "bad_candidate",
                        &format!("'{w}' is not <node>/<backend>[=<model>] (e.g. host6/ollama=gemma4:12b)"), None)
                });
                if let Some(why) = candidate_key_error(&parsed.1) {
                    fail(g.json, ExitCode::Usage, "class_backend_key_invalid", &format!("{w}: {why}"), None);
                }
                parsed
            })
            .collect()
    };
    let candidates = parse_all(words);
    let degraded = parse_all(&degraded_words);
    let body = set_body(&candidates, &degraded, &aliases, pool);
    let resp = put_json(g, &format!("/api/cluster/model-classes/{}", super::urlencode(class)), &body, true, 15);
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    ui::done(&format!(
        "{class}: {} candidate(s){}{}{} declared — routing picks it up within 30 s",
        candidates.len(),
        if pool { " sharing the load" } else { "" },
        if degraded.is_empty() { String::new() } else { format!(" + {} degraded", degraded.len()) },
        if aliases.is_empty() { String::new() } else { format!(", aliases {}", aliases.join(", ")) },
    ));
    if let Some(note) = spelling_note(class, &resp) {
        println!("{}", ui::status_line(Glyph::Bullet, &note));
    }
    ui::guide(&[("noo cluster class list", "shows every candidate's placement and health")]);
    Ok(0)
}

/// The one note line `class set` prints when the name it was given differs
/// only by case from the spelling the gateway advertises (the one its nodes
/// serve). The gateway names it in the response (`advertised_as`); an older
/// gateway names none and the CLI says nothing.
pub(crate) fn spelling_note(typed: &str, resp: &serde_json::Value) -> Option<String> {
    let adv = resp["advertised_as"].as_str()?;
    if adv != typed.trim() && adv.eq_ignore_ascii_case(typed.trim()) {
        Some(format!("advertised as {adv} (the spelling its nodes serve); requests match it in any case"))
    } else {
        None
    }
}

/// The alias block of `class list`. An alias is what a consumer sends as
/// `model`, so it prints exactly as declared (`default`, not `Default`):
/// `kv_verbatim`, never the Title-Casing `kv`.
fn alias_rows(aliases: &[serde_json::Value]) -> String {
    let rows: Vec<(&str, String)> = aliases
        .iter()
        .map(|a| {
            (
                a["alias"].as_str().unwrap_or("?"),
                format!(
                    "→ {}{}",
                    a["class"].as_str().unwrap_or("?"),
                    if a["builtin"].as_bool().unwrap_or(false) {
                        "  (built in)"
                    } else if a["purpose"].as_bool().unwrap_or(false) {
                        "  (purpose)"
                    } else {
                        ""
                    }
                ),
            )
        })
        .collect();
    ui::kv_verbatim(&rows)
}

/// `noo cluster class unset <class>`
pub fn cluster_class_unset(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let [class] = args else { return Err(Unhandled) };
    if class.starts_with('-') {
        return Err(Unhandled);
    }
    let resp = delete_json(g, &format!("/api/cluster/model-classes/{}", super::urlencode(class)), true, 15);
    if g.json {
        println!("{resp}");
        return Ok(0);
    }
    ui::done(&format!("{class}: declaration removed — the derived class of its model, if any, takes over"));
    Ok(0)
}

/// `noo cluster prefer [<purpose> <model|class> | <purpose> --clear]` —
/// the purpose preferences (i145): which model a stack purpose (`knowledge`,
/// `graph`, `decision`) tries first. Bare, it lists them; with a target it points the
/// purpose's alias there (the mesh still answers behind it); `--clear` puts
/// the purpose back on every live chat node.
pub fn cluster_prefer(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    match args {
        [] => prefer_list(g),
        [purpose, flag] if flag == "--clear" => {
            let resp = delete_json(g, &format!("/api/cluster/model-aliases/{}", super::urlencode(purpose)), true, 15);
            if g.json {
                println!("{resp}");
                return Ok(0);
            }
            ui::done(&format!("{purpose}: no preference — any live chat node answers"));
            Ok(0)
        }
        [purpose, target] if !purpose.starts_with('-') && !target.starts_with('-') => {
            let resp = put_json(
                g,
                &format!("/api/cluster/model-aliases/{}", super::urlencode(purpose)),
                &serde_json::json!({"class": target}),
                true,
                15,
            );
            if g.json {
                println!("{resp}");
                return Ok(0);
            }
            ui::done(&format!("{purpose}: prefers {target} — the mesh answers behind it; routing picks it up within 30 s"));
            if let Some(note) = resp["note"].as_str() {
                println!("{}", ui::status_line(Glyph::Warn, note));
            }
            ui::guide(&[("noo cluster prefer", "lists every purpose and what it prefers")]);
            Ok(0)
        }
        _ => Err(Unhandled),
    }
}

fn prefer_list(g: &Globals) -> Result<i32, Unhandled> {
    let body = get_json(g, "/api/cluster/model-classes", true, 15);
    if g.json {
        let purposes: Vec<&serde_json::Value> =
            body["aliases"].as_array().map(|a| a.iter().filter(|x| x["purpose"].as_bool() == Some(true)).collect()).unwrap_or_default();
        println!("{}", serde_json::json!({"purposes": purposes}));
        return Ok(0);
    }
    println!("{}", ui::header("model preferences", Some("what each stack purpose tries first; the mesh answers behind it")));
    let rows = prefer_rows(&body);
    if rows.is_empty() {
        println!("{}", ui::muted("this gateway reports no purposes (it predates them)"));
        return Ok(0);
    }
    print!("{}", ui::kv_verbatim(&rows.iter().map(|(k, v)| (k.as_str(), v.clone())).collect::<Vec<_>>()));
    ui::guide(&[
        ("noo cluster prefer <purpose> <model|class>", "prefers a model for one purpose"),
        ("noo cluster embedding-space list", "shows the embedding models (one per space, never a fallback)"),
    ]);
    Ok(0)
}

/// `(purpose, "→ target (state)")` for every purpose alias.
pub(crate) fn prefer_rows(body: &serde_json::Value) -> Vec<(String, String)> {
    let empty = Vec::new();
    let classes = body["classes"].as_array().unwrap_or(&empty);
    let served = |name: &str| classes.iter().any(|c| c["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)));
    body["aliases"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|a| a["purpose"].as_bool() == Some(true))
        .map(|a| {
            let p = a["alias"].as_str().unwrap_or("?").to_string();
            let c = a["class"].as_str().unwrap_or("?");
            let v = if c == "chat-default" {
                "→ chat-default (no preference: any live chat node)".to_string()
            } else if served(c) {
                format!("→ {c}, then the mesh")
            } else {
                format!("→ {c} (nothing serves it now: the mesh answers)")
            };
            (p, v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{alias_rows, candidate_cell, candidate_key_error, chat_default_line, class_source, parse_candidate, prefer_rows, set_body, spelling_note};

    #[test]
    fn prefer_rows_say_what_each_purpose_tries_first() {
        let body = serde_json::json!({
            "classes": [{"name": "chat-default"}, {"name": "gemma4:26b"}],
            "aliases": [
                {"alias": "default", "class": "chat-default", "builtin": true, "purpose": false},
                {"alias": "knowledge", "class": "gemma4:26b", "builtin": false, "purpose": true},
                {"alias": "graph", "class": "chat-default", "builtin": false, "purpose": true},
                {"alias": "big", "class": "qwen3:32b", "builtin": false, "purpose": true}
            ]
        });
        let rows = prefer_rows(&body);
        assert_eq!(rows.len(), 3, "only purposes: {rows:?}");
        assert_eq!(rows[0], ("knowledge".to_string(), "→ gemma4:26b, then the mesh".to_string()));
        assert!(rows[1].1.contains("no preference"));
        assert!(rows[2].1.contains("nothing serves it now"));
    }

    #[test]
    fn chat_default_says_dynamic_or_declared() {
        let dynamic = serde_json::json!({"name": "chat-default", "declared": false, "pool": false, "dynamic": true});
        let declared = serde_json::json!({"name": "chat-default", "declared": true, "pool": false, "dynamic": false});
        let model = serde_json::json!({"name": "gemma4:12b", "declared": false, "pool": false, "dynamic": false});
        assert_eq!(class_source(&dynamic), "dynamic (all live chat nodes)");
        assert_eq!(class_source(&declared), "declared");
        assert_eq!(class_source(&model), "derived");
        assert!(chat_default_line(&[dynamic, model.clone()]).starts_with("chat-default: dynamic (all live chat nodes)"));
        assert!(chat_default_line(&[declared]).starts_with("chat-default: declared"));
        assert_eq!(chat_default_line(&[model]), "chat-default: no live chat node");
    }

    /// `noo cluster class list` printed `Default` / `Auto`; a consumer sends
    /// `default` / `auto`.
    #[test]
    fn aliases_print_exactly_as_declared() {
        let aliases = vec![
            serde_json::json!({"alias": "default", "class": "chat-default", "builtin": true}),
            serde_json::json!({"alias": "auto", "class": "chat-default", "builtin": true}),
            serde_json::json!({"alias": "gemma4:12b-Any", "class": "chat-default", "builtin": false}),
            serde_json::json!({"alias": "knowledge", "class": "chat-default", "builtin": false, "purpose": true}),
        ];
        let out = alias_rows(&aliases);
        assert!(out.lines().any(|l| l.contains("knowledge") && l.contains("(purpose)")), "{out}");
        let keys: Vec<&str> = out.lines().map(|l| l.split_whitespace().next().unwrap_or("")).collect();
        // Strip any styling escape the key may carry.
        let plain: Vec<String> = keys.iter().map(|k| {
            let mut s = String::new();
            let mut esc = false;
            for c in k.chars() {
                if esc { if c.is_ascii_alphabetic() { esc = false; } } else if c == '\x1b' { esc = true; } else { s.push(c); }
            }
            s
        }).collect();
        assert_eq!(plain, ["default", "auto", "gemma4:12b-Any", "knowledge"], "{out}");
        assert!(!out.contains("Default") && !out.contains("Auto"), "{out}");
        assert!(out.contains("→ chat-default  (built in)"), "{out}");
    }

    #[test]
    fn a_candidate_word_splits_node_backend_and_an_hf_model_with_its_own_slash() {
        assert_eq!(parse_candidate("host3/vllm"), Some(("host3".into(), "vllm".into(), None)));
        assert_eq!(parse_candidate("host6/ollama=gemma4:12b"), Some(("host6".into(), "ollama".into(), Some("gemma4:12b".into()))));
        assert_eq!(
            parse_candidate("host3/vllm=google/gemma-4-12B-it-qat-w4a16-ct"),
            Some(("host3".into(), "vllm".into(), Some("google/gemma-4-12B-it-qat-w4a16-ct".into())))
        );
        assert_eq!(parse_candidate("host3"), None, "no backend");
        assert_eq!(parse_candidate("/vllm"), None);
        assert_eq!(parse_candidate("host3/vllm="), Some(("host3".into(), "vllm".into(), None)), "an empty model is no model");
    }

    /// The round trip the operator will run: positional candidates in order,
    /// degraded ones after, model only where given.
    #[test]
    fn the_set_body_keeps_order_and_marks_degraded_last() {
        let cands = vec![
            parse_candidate("host3/vllm").unwrap(),
            parse_candidate("host6/ollama=gemma4:12b").unwrap(),
        ];
        let degraded = vec![parse_candidate("host8/ollama").unwrap()];
        let body = set_body(&cands, &degraded, &["gemma4:12b-any".to_string()], false);
        let list = body["candidates"].as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["node"], "host3");
        assert_eq!(list[0]["backend"], "vllm");
        assert!(list[0].get("model").is_none(), "NULL model = the placement's");
        assert_eq!(list[0]["degraded"], false);
        assert_eq!(list[1]["model"], "gemma4:12b");
        assert_eq!(list[2]["node"], "host8");
        assert_eq!(list[2]["degraded"], true);
        assert_eq!(body["aliases"][0], "gemma4:12b-any");
        assert_eq!(body["pool"], false);
    }

    /// The note appears only on a case-only difference.
    #[test]
    fn the_spelling_note_appears_only_on_a_case_only_difference() {
        let same = serde_json::json!({"class": "org/model-12b-it", "advertised_as": "org/model-12b-it"});
        assert_eq!(spelling_note("org/model-12b-it", &same), None);
        let case = serde_json::json!({"class": "org/model-12b-it", "advertised_as": "org/model-12B-it"});
        let note = spelling_note("org/model-12b-it", &case).expect("note");
        assert!(note.contains("org/model-12B-it"), "{note}");
        let other = serde_json::json!({"class": "fast", "advertised_as": "fast"});
        assert_eq!(spelling_note("fast", &other), None);
        assert_eq!(spelling_note("Fast", &serde_json::json!({"advertised_as": "something-else"})), None, "not a case difference");
        assert_eq!(spelling_note("fast", &serde_json::json!({"ok": true})), None, "an older gateway names none");
    }

    /// A lane key is a candidate's backend: parsed whole, sent whole, shown whole.
    #[test]
    fn a_lane_candidate_parses_travels_and_prints_with_its_lane() {
        assert_eq!(parse_candidate("host6/vllm:b"), Some(("host6".into(), "vllm:b".into(), None)));
        assert_eq!(
            parse_candidate("host6/vllm:b=google/gemma-4-12B-it"),
            Some(("host6".into(), "vllm:b".into(), Some("google/gemma-4-12B-it".into())))
        );
        let cands = vec![parse_candidate("host6/vllm").unwrap(), parse_candidate("host6/vllm:b=m").unwrap()];
        let body = set_body(&cands, &[], &[], true);
        assert_eq!(body["candidates"][0]["backend"], "vllm");
        assert_eq!(body["candidates"][1]["backend"], "vllm:b");
        assert_eq!(body["candidates"][1]["model"], "m");
        assert_eq!(candidate_key_error("vllm"), None);
        assert_eq!(candidate_key_error("vllm:b"), None);
        assert_eq!(candidate_key_error("ollama:gpu2"), None, "the kind is the gateway's to judge");
        for bad in ["vllm:", ":b", "vllm:B", "vllm:b:c", "vllm:secondary", "vllm:thirteenchars1"] {
            let why = candidate_key_error(bad).unwrap_or_else(|| panic!("{bad} is malformed"));
            assert!(why.contains(bad) && why.contains("<kind>:<lane>"), "{why}");
        }
        // One row per lane, each with its own count.
        assert_eq!(candidate_cell("host6", "vllm", "m", 0), "host6/vllm=m");
        assert_eq!(candidate_cell("host6", "vllm:b", "m", 2), "host6/vllm:b=m (2 in flight)");
    }

    /// `--pool` reaches the PUT body; without it the class fails over in order.
    #[test]
    fn the_set_body_carries_the_pool_flag() {
        let cands = vec![parse_candidate("host3/vllm").unwrap(), parse_candidate("host6/ollama=gemma4:12b").unwrap()];
        assert_eq!(set_body(&cands, &[], &[], true)["pool"], true);
    }
}
