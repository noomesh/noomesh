// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Bounded pages for the list-shaped tools on `/mcp/user` and `/mcp/operator`.
//!
//! A list tool answers with one page: `limit` rows (the tool's default when
//! the argument is absent, never more than its maximum), starting at `offset`
//! where the tool pages. The limit lives at the DOOR: the REST routes keep
//! returning what they return, so the web UI and the CLI see no change.
//!
//! When rows were left out, the result says so in three places:
//! - `_meta` on the tool result: `truncated: true`, `returned`, `total` (only
//!   when the route returned every row, so the count costs nothing) and
//!   `next` (the argument that fetches the rest). `_meta` is used for every
//!   tool, objects and bare arrays alike, so the payload's type and keys never
//!   change;
//! - a second text block with one human sentence, for a client that ignores
//!   `_meta`;
//! - the rows themselves, cut to the page.
//!
//! A result that was not cut is byte-identical to the route's answer: no
//! extra field, no second block, no reordering.

use std::cmp::Ordering;

use serde_json::{json, Map, Value};

use crate::mcp_external::{execute_spec, unknown_args, ToolSpec};

/// Where the rows are in the route's answer.
#[derive(Clone, Copy)]
pub(crate) enum Rows {
    /// The answer is the array.
    Bare,
    /// The answer is an object holding the array under this key.
    Key(&'static str),
}

/// How a page is cut.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Paging {
    /// The route returns every row; the door cuts `offset..offset+limit` out
    /// of them, so the tool takes `limit` and `offset` and knows the total.
    Offset,
    /// The route takes `limit` itself and keeps the newest rows. The door
    /// asks for one more than it will show, which is how it knows more
    /// exist. No `offset`, no total.
    RouteLimit,
}

/// One bounded tool.
pub(crate) struct Bound {
    pub(crate) tool: &'static str,
    pub(crate) default: usize,
    pub(crate) max: usize,
    pub(crate) rows: Rows,
    pub(crate) paging: Paging,
    /// Fields that order the rows before a window is cut from them. Empty
    /// (the rule): the route's own order is meaningful and deterministic
    /// (SQL ORDER BY, a sorted list) and the window is cut from it as
    /// returned. Set only where the route's order is nondeterministic
    /// (HashMap iteration), so two pages never overlap.
    pub(crate) order: &'static [&'static str],
    /// A count field in the answer that is kept equal to the rows shown.
    pub(crate) count_key: Option<&'static str>,
}

/// Order each route returns, and what the door does with it:
/// - `noo_graph_neighbors`: `ORDER BY depth, edge_id::text` (`repo/graph.rs`), kept.
/// - `noo_prompt_skills_list`: sorted by name in `scan_all_skills`, kept.
/// - `noo_heartbeat_list_tasks`: `ORDER BY name` (`routes/intelligence.rs`), kept.
/// - `noo_job_list`: `created_at` descending, kept (the route windows it).
/// - `noo_models_cached`: HashMap iteration, so the door orders by `name`.
/// - `noo_channel_list_recipients`: HashMap iteration, so the door orders by `user_id`.
///
/// Every bounded tool. The manifests declare `limit` (and `offset` for
/// `Paging::Offset`) with these maxima and say the default in the
/// description; a test holds the three together.
pub(crate) const BOUNDS: &[Bound] = &[
    Bound {
        tool: "noo_graph_neighbors",
        default: 50,
        max: 500,
        rows: Rows::Bare,
        paging: Paging::Offset,
        order: &[],
        count_key: None,
    },
    Bound {
        tool: "noo_models_cached",
        default: 100,
        max: 500,
        rows: Rows::Key("models"),
        paging: Paging::Offset,
        order: &["name"],
        count_key: None,
    },
    Bound {
        tool: "noo_prompt_skills_list",
        default: 50,
        max: 500,
        rows: Rows::Key("skills"),
        paging: Paging::Offset,
        order: &[],
        count_key: None,
    },
    Bound {
        tool: "noo_heartbeat_list_tasks",
        default: 50,
        max: 500,
        rows: Rows::Key("tasks"),
        paging: Paging::Offset,
        order: &[],
        count_key: None,
    },
    Bound {
        tool: "noo_channel_list_recipients",
        default: 100,
        max: 500,
        rows: Rows::Key("recipients"),
        paging: Paging::Offset,
        order: &["user_id"],
        count_key: None,
    },
    Bound {
        tool: "noo_job_list",
        default: 50,
        max: 200,
        rows: Rows::Key("jobs"),
        paging: Paging::RouteLimit,
        order: &[],
        count_key: Some("count"),
    },
];

pub(crate) fn bound(tool: &str) -> Option<&'static Bound> {
    BOUNDS.iter().find(|b| b.tool == tool)
}

/// The page a call asked for, after defaults and the maximum.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) limit: usize,
    pub(crate) offset: usize,
}

fn int_arg(args: &Map<String, Value>, key: &str) -> Result<Option<i64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be a whole number")),
    }
}

/// Read `limit` and `offset`. An absent `limit` is the tool's default, one
/// above the maximum is clamped to it, and one below 1 is refused (a zero or
/// negative page is never what a caller meant).
pub(crate) fn window(b: &Bound, args: &Map<String, Value>) -> Result<Window, String> {
    let limit = match int_arg(args, "limit")? {
        None => b.default,
        Some(n) if n < 1 => {
            return Err(format!("limit must be at least 1 (default {}, max {})", b.default, b.max));
        }
        Some(n) => usize::try_from(n).unwrap_or(b.max).min(b.max),
    };
    let offset = match int_arg(args, "offset")? {
        None => 0,
        Some(n) if n < 0 => return Err("offset must be 0 or more".to_string()),
        Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
    };
    Ok(Window { limit, offset })
}

/// The arguments the route sees: the door's own `limit` and `offset` are
/// taken out; a route that pages itself gets `limit + 1`.
pub(crate) fn route_args(b: &Bound, w: &Window, args: &Map<String, Value>) -> Map<String, Value> {
    let mut out = args.clone();
    out.remove("limit");
    out.remove("offset");
    if b.paging == Paging::RouteLimit {
        out.insert("limit".to_string(), json!(w.limit + 1));
    }
    out
}

/// What was left out of a result.
#[derive(Debug)]
pub(crate) struct Truncation {
    pub(crate) returned: usize,
    pub(crate) total: Option<usize>,
    pub(crate) next: Option<Value>,
    pub(crate) note: String,
}

impl Truncation {
    /// The machine-readable half, for the result's `_meta`.
    pub(crate) fn meta(&self) -> Value {
        let mut m = json!({ "truncated": true, "returned": self.returned });
        if let Some(t) = self.total {
            m["total"] = json!(t);
        }
        if let Some(n) = &self.next {
            m["next"] = n.clone();
        }
        m
    }
}

fn rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        Value::Array(_) => 4,
        Value::Object(_) => 5,
    }
}

fn value_cmp(a: Option<&Value>, b: Option<&Value>) -> Ordering {
    static NULL: Value = Value::Null;
    let (a, b) = (a.unwrap_or(&NULL), b.unwrap_or(&NULL));
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64().partial_cmp(&y.as_f64()).unwrap_or(Ordering::Equal),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        _ => rank(a).cmp(&rank(b)).then_with(|| a.to_string().cmp(&b.to_string())),
    }
}

fn order_cmp(keys: &[&str], a: &Value, b: &Value) -> Ordering {
    for k in keys {
        let o = value_cmp(a.get(*k), b.get(*k));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

fn rows_of<'a>(b: &Bound, v: &'a mut Value) -> Option<&'a mut Vec<Value>> {
    match b.rows {
        Rows::Bare => v.as_array_mut(),
        Rows::Key(k) => v.get_mut(k)?.as_array_mut(),
    }
}

/// What `trim` did to the rows: the total when it is known, how many are
/// left, and whether more exist beyond them.
struct Trimmed {
    total: Option<usize>,
    returned: usize,
    more: bool,
}

/// Cut the rows to the page. `None`: nothing to cut, the rows are untouched.
fn trim(b: &Bound, w: &Window, rows: &mut Vec<Value>) -> Option<Trimmed> {
    match b.paging {
        Paging::RouteLimit => {
            if rows.len() <= w.limit {
                return None;
            }
            rows.truncate(w.limit);
            Some(Trimmed { total: None, returned: rows.len(), more: true })
        }
        Paging::Offset => {
            let total = rows.len();
            if total <= w.limit && w.offset == 0 {
                return None;
            }
            if !b.order.is_empty() {
                rows.sort_by(|x, y| order_cmp(b.order, x, y));
            }
            let start = w.offset.min(total);
            let end = start.saturating_add(w.limit).min(total);
            let page: Vec<Value> = rows.drain(start..end).collect();
            *rows = page;
            Some(Trimmed { total: Some(total), returned: rows.len(), more: end < total })
        }
    }
}

/// Cut the route's answer to the page and say what was left out. An answer
/// that is not the expected shape (an error body, an empty search) and an
/// answer that fits are returned untouched with no truncation.
pub(crate) fn cut(b: &Bound, w: &Window, mut v: Value) -> (Value, Option<Truncation>) {
    let trimmed = match rows_of(b, &mut v) {
        Some(rows) => trim(b, w, rows),
        None => None,
    };
    let Some(t) = trimmed else { return (v, None) };
    if let (Some(key), Some(obj)) = (b.count_key, v.as_object_mut()) {
        obj.insert(key.to_string(), json!(t.returned));
    }
    if !t.more {
        return (v, None);
    }
    let truncation = match b.paging {
        Paging::Offset => {
            let next_offset = w.offset + t.returned;
            Truncation {
                returned: t.returned,
                total: t.total,
                next: Some(json!({ "offset": next_offset })),
                note: format!(
                    "{} of {} rows shown (rows {}-{}); pass offset={} for the next page, or limit (max {}) for bigger pages",
                    t.returned,
                    t.total.unwrap_or(0),
                    w.offset + 1,
                    next_offset,
                    next_offset,
                    b.max
                ),
            }
        }
        Paging::RouteLimit => {
            let (next, note) = if w.limit < b.max {
                (
                    Some(json!({ "limit": b.max })),
                    format!("{} rows shown and more exist; pass limit (max {}) for more", t.returned, b.max),
                )
            } else {
                (
                    None,
                    format!("{} rows shown and more exist; {} is the most one call returns", t.returned, b.max),
                )
            };
            Truncation { returned: t.returned, total: None, next, note }
        }
    };
    (v, Some(truncation))
}

/// Run a manifest tool, bounded when it is one of [`BOUNDS`]. Any other tool
/// is `execute_spec` unchanged.
pub(crate) async fn execute_bounded(
    spec: &ToolSpec,
    args: &Map<String, Value>,
    auth: (String, String),
) -> Result<(Value, Option<Truncation>), String> {
    let Some(b) = bound(&spec.name) else {
        return execute_spec(spec, args, auth).await.map(|v| (v, None));
    };
    if let Some(e) = unknown_args(spec, args) {
        return Err(e);
    }
    let w = window(b, args)?;
    let sent = route_args(b, &w, args);
    let v = execute_spec(spec, &sent, auth).await?;
    Ok(cut(b, &w, v))
}

/// The MCP result for a tool's payload: the payload as the first text block,
/// and when rows were left out, the sentence as a second block and the
/// machine-readable facts in `_meta`.
pub(crate) fn content(v: &Value, truncation: Option<&Truncation>) -> Value {
    let mut blocks = vec![json!({ "type": "text", "text": crate::mcp_protocol::compact(v) })];
    let mut out = json!({ "isError": false });
    if let Some(t) = truncation {
        blocks.push(json!({ "type": "text", "text": t.note }));
        out["_meta"] = t.meta();
    }
    out["content"] = Value::Array(blocks);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    fn rows(n: usize) -> Vec<Value> {
        // Deliberately not in key order, so a cut that does not sort is seen.
        (0..n).rev().map(|i| json!({ "name": format!("m{i:04}"), "i": i })).collect()
    }

    fn shaped(b: &Bound, rows: Vec<Value>) -> Value {
        match b.rows {
            Rows::Bare => Value::Array(rows),
            Rows::Key(k) => json!({ k: rows, "other": "kept" }),
        }
    }

    fn shown(b: &Bound, v: &Value) -> Vec<Value> {
        match b.rows {
            Rows::Bare => v.as_array().cloned().unwrap_or_default(),
            Rows::Key(k) => v[k].as_array().cloned().unwrap_or_default(),
        }
    }

    /// A row the way each tool's route shapes it, ordered by the tool's own
    /// sort fields so the tests can read the page back by position.
    fn row(b: &Bound, i: usize) -> Value {
        let mut m = Map::new();
        for (n, k) in b.order.iter().enumerate() {
            // Zero-padded strings sort like the number; the numeric key
            // (`depth`) is a small number repeated, with an id after it.
            if *k == "depth" {
                m.insert((*k).into(), json!(i / 1000));
            } else if n == 0 || b.order.len() == 1 {
                m.insert((*k).into(), json!(format!("k{i:05}")));
            } else {
                m.insert((*k).into(), json!(format!("id{i:05}")));
            }
        }
        if b.order.is_empty() {
            // Route-ordered tool: names run against the row order, so a
            // door that re-sorted by name would be seen.
            m.insert("name".into(), json!(format!("z{:05}", 99_999 - i)));
        }
        m.insert("i".into(), json!(i));
        Value::Object(m)
    }

    fn fixture(b: &Bound, n: usize) -> Value {
        // A tool the door orders gets rows in reverse, so only the sort puts
        // them right; a route-ordered tool gets them as its route returns them.
        if b.order.is_empty() {
            shaped(b, (0..n).map(|i| row(b, i)).collect())
        } else {
            shaped(b, (0..n).rev().map(|i| row(b, i)).collect())
        }
    }

    fn offset_bounds() -> impl Iterator<Item = &'static Bound> {
        BOUNDS.iter().filter(|b| b.paging == Paging::Offset)
    }

    #[test]
    fn no_limit_means_the_tools_default() {
        for b in BOUNDS {
            let w = window(b, &args(json!({}))).unwrap();
            assert_eq!(w, Window { limit: b.default, offset: 0 }, "{}", b.tool);
            let w = window(b, &args(json!({ "limit": null }))).unwrap();
            assert_eq!(w.limit, b.default, "{}", b.tool);
        }
    }

    #[test]
    fn an_explicit_limit_is_honoured_and_clamped_to_the_maximum() {
        for b in BOUNDS {
            assert_eq!(window(b, &args(json!({ "limit": 7 }))).unwrap().limit, 7, "{}", b.tool);
            assert_eq!(window(b, &args(json!({ "limit": 1 }))).unwrap().limit, 1, "{}", b.tool);
            assert_eq!(window(b, &args(json!({ "limit": b.max }))).unwrap().limit, b.max, "{}", b.tool);
            assert_eq!(window(b, &args(json!({ "limit": b.max + 1 }))).unwrap().limit, b.max, "{}", b.tool);
            assert_eq!(window(b, &args(json!({ "limit": 1_000_000 }))).unwrap().limit, b.max, "{}", b.tool);
        }
    }

    #[test]
    fn a_zero_or_negative_limit_is_refused_with_the_bounds_in_the_message() {
        for b in BOUNDS {
            for bad in [json!(0), json!(-1), json!(-500)] {
                let e = window(b, &args(json!({ "limit": bad }))).unwrap_err();
                assert!(e.contains("limit must be at least 1"), "{}: {e}", b.tool);
                assert!(e.contains(&format!("default {}, max {}", b.default, b.max)), "{}: {e}", b.tool);
            }
            // Not a whole number.
            for bad in [json!("5"), json!(2.5), json!(true)] {
                let e = window(b, &args(json!({ "limit": bad }))).unwrap_err();
                assert!(e.contains("whole number"), "{}: {e}", b.tool);
            }
        }
        assert!(window(&BOUNDS[0], &args(json!({ "offset": -1 }))).unwrap_err().contains("offset"));
        assert!(window(&BOUNDS[0], &args(json!({ "offset": "x" }))).unwrap_err().contains("whole number"));
    }

    #[test]
    fn the_route_sees_neither_limit_nor_offset_unless_it_pages_itself() {
        for b in BOUNDS {
            let a = args(json!({ "limit": 3, "offset": 2, "keep": "me" }));
            let w = window(b, &a).unwrap();
            let sent = route_args(b, &w, &a);
            assert_eq!(sent.get("keep"), Some(&json!("me")), "{}", b.tool);
            assert!(!sent.contains_key("offset"), "{}", b.tool);
            match b.paging {
                Paging::Offset => assert!(!sent.contains_key("limit"), "{}", b.tool),
                Paging::RouteLimit => assert_eq!(sent.get("limit"), Some(&json!(4)), "{}: one more than shown", b.tool),
            }
            // The default is asked for too, so the route's own default never decides.
            let none = args(json!({}));
            let sent = route_args(b, &window(b, &none).unwrap(), &none);
            if b.paging == Paging::RouteLimit {
                assert_eq!(sent.get("limit"), Some(&json!(b.default + 1)), "{}", b.tool);
            }
        }
    }

    #[test]
    fn a_result_under_the_limit_is_untouched_byte_for_byte() {
        for b in BOUNDS {
            let w = window(b, &args(json!({}))).unwrap();
            for n in [0, 1, b.default] {
                let v = fixture(b, n);
                let before = crate::mcp_protocol::compact(&v);
                let (out, t) = cut(b, &w, v);
                assert!(t.is_none(), "{} n={n}", b.tool);
                assert_eq!(crate::mcp_protocol::compact(&out), before, "{} n={n}", b.tool);
            }
        }
    }

    #[test]
    fn a_cut_result_carries_the_facts_and_the_note_and_keeps_the_payload_shape() {
        for b in offset_bounds() {
            let w = window(b, &args(json!({ "limit": 5 }))).unwrap();
            let (out, t) = cut(b, &w, fixture(b, 12));
            let t = t.unwrap_or_else(|| panic!("{} not truncated", b.tool));
            assert_eq!(shown(b, &out).len(), 5, "{}", b.tool);
            assert_eq!(t.returned, 5);
            assert_eq!(t.total, Some(12));
            assert_eq!(t.next, Some(json!({ "offset": 5 })));
            assert_eq!(t.meta(), json!({ "truncated": true, "returned": 5, "total": 12, "next": { "offset": 5 } }));
            assert!(t.note.starts_with("5 of 12 rows shown"), "{}", t.note);
            assert!(t.note.contains("offset=5"), "{}", t.note);
            // The payload keeps its type and its other keys.
            assert_eq!(out.is_array(), matches!(b.rows, Rows::Bare), "{}", b.tool);
            if matches!(b.rows, Rows::Key(_)) {
                assert_eq!(out["other"], "kept", "{}", b.tool);
            }
            // The first page is the first rows in the tool's order.
            let first: Vec<i64> = shown(b, &out).iter().map(|r| r["i"].as_i64().unwrap()).collect();
            assert_eq!(first, vec![0, 1, 2, 3, 4], "{}", b.tool);
        }
    }

    #[test]
    fn pages_follow_each_other_without_overlap_or_gap() {
        for b in offset_bounds() {
            let mut seen: Vec<i64> = Vec::new();
            let mut offset = 0usize;
            let mut pages = 0;
            loop {
                let a = args(json!({ "limit": 4, "offset": offset }));
                let w = window(b, &a).unwrap();
                let (out, t) = cut(b, &w, fixture(b, 10));
                seen.extend(shown(b, &out).iter().map(|r| r["i"].as_i64().unwrap()));
                pages += 1;
                match t {
                    Some(t) => {
                        offset = t.next.as_ref().unwrap()["offset"].as_u64().unwrap() as usize;
                        assert_eq!(offset, seen.len(), "{}: next continues where the page ended", b.tool);
                    }
                    None => break,
                }
                assert!(pages < 10, "{}: never ends", b.tool);
            }
            assert_eq!(pages, 3, "{}", b.tool);
            assert_eq!(seen, (0..10).collect::<Vec<i64>>(), "{}", b.tool);
        }
    }

    #[test]
    fn the_last_page_and_a_page_past_the_end_say_nothing_more() {
        for b in offset_bounds() {
            let w = window(b, &args(json!({ "limit": 4, "offset": 8 }))).unwrap();
            let (out, t) = cut(b, &w, fixture(b, 10));
            assert!(t.is_none(), "{}", b.tool);
            assert_eq!(shown(b, &out).len(), 2, "{}", b.tool);
            let w = window(b, &args(json!({ "limit": 4, "offset": 50 }))).unwrap();
            let (out, t) = cut(b, &w, fixture(b, 10));
            assert!(t.is_none(), "{}", b.tool);
            assert!(shown(b, &out).is_empty(), "{}", b.tool);
        }
    }

    #[test]
    fn a_route_that_pages_itself_is_cut_to_the_limit_and_says_the_total_is_unknown() {
        let b = bound("noo_job_list").unwrap();
        let w = window(b, &args(json!({ "limit": 3 }))).unwrap();
        // The route was asked for 4 and returned 4: one more than shown.
        let v = json!({ "jobs": [{"id": 4}, {"id": 3}, {"id": 2}, {"id": 1}], "count": 4 });
        let (out, t) = cut(b, &w, v);
        let t = t.unwrap();
        assert_eq!(out["jobs"], json!([{"id": 4}, {"id": 3}, {"id": 2}]), "newest first, as the route sent them");
        assert_eq!(out["count"], 3, "count says what is shown");
        assert_eq!(t.total, None);
        assert_eq!(t.meta(), json!({ "truncated": true, "returned": 3, "next": { "limit": 200 } }));
        assert!(t.note.starts_with("3 rows shown and more exist"), "{}", t.note);
        // At the maximum there is nothing bigger to ask for.
        let w = window(b, &args(json!({ "limit": 200 }))).unwrap();
        let many: Vec<Value> = (0..201).map(|i| json!({ "id": i })).collect();
        let (out, t) = cut(b, &w, json!({ "jobs": many, "count": 201 }));
        let t = t.unwrap();
        assert_eq!(out["jobs"].as_array().unwrap().len(), 200);
        assert_eq!(t.next, None);
        assert!(t.note.contains("200 is the most one call returns"), "{}", t.note);
        // Exactly `limit` rows: nothing was cut, the answer is the route's own.
        let w = window(b, &args(json!({ "limit": 3 }))).unwrap();
        let v = json!({ "jobs": [{"id": 3}, {"id": 2}, {"id": 1}], "count": 3 });
        let (out, t) = cut(b, &w, v.clone());
        assert!(t.is_none());
        assert_eq!(out, v);
    }

    #[test]
    fn an_answer_that_is_not_the_expected_shape_is_left_alone() {
        for b in BOUNDS {
            let w = Window { limit: 1, offset: 0 };
            for v in [json!({ "error": "nope" }), json!("text"), json!(null), json!({ "elsewhere": [1, 2, 3] })] {
                let (out, t) = cut(b, &w, v.clone());
                // A bare-array tool treats an object as not-its-shape; a keyed tool does the same.
                assert!(t.is_none(), "{}", b.tool);
                assert_eq!(out, v, "{}", b.tool);
            }
        }
    }

    #[test]
    fn the_content_block_is_the_old_payload_alone_unless_truncated() {
        let v = json!([{ "a": 1 }]);
        let c = content(&v, None);
        assert_eq!(c["isError"], false);
        assert_eq!(c["content"].as_array().unwrap().len(), 1);
        assert_eq!(c["content"][0]["text"], crate::mcp_protocol::compact(&v));
        assert!(c.get("_meta").is_none());

        let t = Truncation { returned: 1, total: Some(9), next: Some(json!({ "offset": 1 })), note: "1 of 9 rows shown".into() };
        let c = content(&v, Some(&t));
        assert_eq!(c["content"].as_array().unwrap().len(), 2);
        assert_eq!(c["content"][0]["text"], crate::mcp_protocol::compact(&v), "the payload block does not change");
        assert_eq!(c["content"][1]["text"], "1 of 9 rows shown");
        assert_eq!(c["_meta"]["truncated"], true);
        assert_eq!(c["_meta"]["returned"], 1);
        assert_eq!(c["_meta"]["total"], 9);
        assert_eq!(c["_meta"]["next"], json!({ "offset": 1 }));
        // The door's elapsed time joins the same `_meta`.
        let c = crate::mcp_protocol::with_elapsed(c, 5);
        assert_eq!(c["_meta"]["elapsed_ms"], 5);
        assert_eq!(c["_meta"]["truncated"], true);
    }

    #[test]
    fn a_route_ordered_tool_is_windowed_over_the_routes_order_not_resorted() {
        for b in offset_bounds().filter(|b| b.order.is_empty()) {
            // Names descend alphabetically while rows ascend by `i`.
            let mut seen = Vec::new();
            let mut offset = 0;
            loop {
                let w = window(b, &args(json!({ "limit": 4, "offset": offset }))).unwrap();
                let (out, t) = cut(b, &w, fixture(b, 10));
                seen.extend(shown(b, &out).iter().map(|r| r["i"].as_i64().unwrap()));
                match t {
                    Some(t) => offset += t.returned,
                    None => break,
                }
            }
            assert_eq!(seen, (0..10).collect::<Vec<i64>>(), "{}: the route's first rows first", b.tool);
        }
    }

    #[test]
    fn hashmap_backed_tools_are_deterministic_across_shuffled_input() {
        let tools: Vec<&Bound> = offset_bounds().filter(|b| !b.order.is_empty()).collect();
        let names: Vec<&str> = tools.iter().map(|b| b.tool).collect();
        assert_eq!(names, vec!["noo_models_cached", "noo_channel_list_recipients"]);
        for b in tools {
            let ascending = |n: usize| -> Vec<Value> { (0..n).map(|i| row(b, i)).collect() };
            let mut shuffled = ascending(9);
            shuffled.reverse();
            shuffled.rotate_left(4);
            for offset in [0usize, 4, 8] {
                let w = window(b, &args(json!({ "limit": 4, "offset": offset }))).unwrap();
                let (a, _) = cut(b, &w, shaped(b, ascending(9)));
                let (c, _) = cut(b, &w, shaped(b, shuffled.clone()));
                assert_eq!(a, c, "{} offset {offset}", b.tool);
            }
        }
    }

    #[test]
    fn sorting_is_stable_across_types_and_missing_keys() {
        let mut v = [
            json!({ "depth": 2, "edge_id": "b" }),
            json!({ "depth": 1, "edge_id": "z" }),
            json!({ "edge_id": "a" }),
            json!({ "depth": 1, "edge_id": "a" }),
        ];
        v.sort_by(|a, b| order_cmp(&["depth", "edge_id"], a, b));
        let ids: Vec<&str> = v.iter().map(|r| r["edge_id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec!["a", "a", "z", "b"], "a missing key sorts first, numbers by value");
    }

    #[test]
    fn the_unsorted_unpaged_answer_is_not_reordered_when_nothing_is_cut() {
        // Rows in reverse order under the limit stay in the route's order.
        let b = bound("noo_models_cached").unwrap();
        let w = window(b, &args(json!({}))).unwrap();
        let v = shaped(b, rows(5));
        let (out, t) = cut(b, &w, v.clone());
        assert!(t.is_none());
        assert_eq!(out, v);
    }

    // ── the manifests hold the same numbers as BOUNDS ──

    fn manifest_tool(raw: &str, name: &str) -> Option<Value> {
        let m: Value = serde_json::from_str(raw).expect("manifest parses");
        m["tools"].as_array().unwrap().iter().find(|t| t["name"] == name).cloned()
    }

    #[test]
    fn the_manifests_declare_the_limit_and_the_offset_these_bounds_apply() {
        let local = include_str!("../mcp-tools-local.json");
        let user = include_str!("../mcp-tools.json");
        for b in BOUNDS {
            let mut found = 0;
            for raw in [local, user] {
                let Some(t) = manifest_tool(raw, b.tool) else { continue };
                found += 1;
                let props = &t["input_schema"]["properties"];
                let limit = &props["limit"];
                let int = &limit["anyOf"][0];
                assert_eq!(int["type"], "integer", "{}", b.tool);
                assert_eq!(int["minimum"], 1, "{}", b.tool);
                assert_eq!(int["maximum"], b.max, "{}", b.tool);
                let d = limit["description"].as_str().unwrap();
                assert!(d.contains(&format!("default {}, max {}", b.default, b.max)), "{}: {d}", b.tool);
                assert_eq!(props.get("offset").is_some(), b.paging == Paging::Offset, "{}", b.tool);
                // Door arguments only: the door must accept what it declares.
                let spec: crate::mcp_external::ToolSpec = serde_json::from_value(t.clone()).unwrap();
                assert!(unknown_args(&spec, &args(json!({ "limit": 5 }))).is_none(), "{}", b.tool);
            }
            assert!(found >= 1, "{} is in no manifest", b.tool);
        }
    }

    /// `noo_inference_batch_status` is paged by its route (`limit`, `offset`,
    /// and `truncated`/`returned`/`total`/`next` in the answer), so it has no
    /// row in [`BOUNDS`]: a door window over a route that pages would strip the
    /// route's own `limit` and `offset` and cut its page a second time. The
    /// manifests declare the route's numbers, and the door passes the answer
    /// through untouched.
    #[test]
    fn the_batch_status_tool_is_paged_by_its_route_not_cut_again_by_the_door() {
        assert!(bound("noo_inference_batch_status").is_none(), "a door bound would cut the route's page again");
        let local = include_str!("../mcp-tools-local.json");
        let user = include_str!("../mcp-tools.json");
        for raw in [local, user] {
            let t = manifest_tool(raw, "noo_inference_batch_status").expect("the status tool is on both doors");
            let props = &t["input_schema"]["properties"];
            let limit = &props["limit"]["anyOf"][0];
            assert_eq!(limit["minimum"], 1);
            assert_eq!(limit["maximum"], crate::inference_batch::MAX_PAGE);
            let d = props["limit"]["description"].as_str().unwrap();
            assert!(d.contains(&format!("default {}, max {}", crate::inference_batch::DEFAULT_PAGE, crate::inference_batch::MAX_PAGE)), "{d}");
            assert!(props.get("offset").is_some() && props.get("after_done").is_some() && props.get("wait").is_some());
            let spec: crate::mcp_external::ToolSpec = serde_json::from_value(t.clone()).unwrap();
            assert!(unknown_args(&spec, &args(json!({ "batch_id": "b", "limit": 5, "offset": 10, "after_done": 1, "wait": 0 }))).is_none());
            // The route's own paging reaches the route: the door sends limit and offset on.
            let (path, consumed) = crate::mcp_external::build_path(&spec, &args(json!({ "batch_id": "b", "limit": 5, "offset": 10 }))).unwrap();
            assert_eq!(path, "/api/inference/batches/b");
            let rest = crate::mcp_external::remaining_args(&spec, &args(json!({ "batch_id": "b", "limit": 5, "offset": 10 })), &consumed);
            assert_eq!(rest.get("limit"), Some(&json!(5)));
            assert_eq!(rest.get("offset"), Some(&json!(10)));
        }
    }

    #[test]
    fn bounds_name_each_tool_once_and_defaults_fit_under_maxima() {
        for (i, b) in BOUNDS.iter().enumerate() {
            assert!(b.default >= 1 && b.default <= b.max, "{}", b.tool);
            assert!(BOUNDS[i + 1..].iter().all(|o| o.tool != b.tool), "{} twice", b.tool);
            if b.paging == Paging::RouteLimit {
                // The door asks the route for one more than it shows; the
                // route's own cap (500) must not hide that row.
                assert!(b.max < 500, "{}", b.tool);
                assert!(b.order.is_empty(), "{}: the route orders it", b.tool);
            } else {
                assert!(b.count_key.is_none(), "{}", b.tool);
            }
        }
    }

    #[test]
    fn both_doors_run_list_tools_through_the_bound() {
        let ext = include_str!("mcp_external.rs");
        let call = crate::test_src::fn_body(ext, "async fn call_tool(");
        assert!(call.contains("execute_bounded("), "the user door must bound list tools");
        let local = include_str!("mcp_local.rs");
        let d = crate::test_src::fn_body(local, "async fn dispatch(");
        assert!(d.contains("execute_bounded(spec"), "the operator door must bound list tools");
        assert!(d.contains("door_limits::content("), "the operator door must report what it cut");
        let h = crate::test_src::fn_body(ext, "async fn handle_rpc(");
        assert!(h.contains("door_limits::content("), "the user door must report what it cut");
    }
}
