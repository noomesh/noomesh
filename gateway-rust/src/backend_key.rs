// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC
//! A backend key, split into its KIND and its LANE.
//!
//! A node runs engines of a kind (`vllm`, `ollama`, `llamacpp`, ...). The
//! backend string every record carries is that kind for the default lane
//! (`vllm`, every row there is today) and `<kind>:<lane>` for a named lane
//! (`vllm:b`). The key rides in the existing backend string, so anything that
//! counts, remembers or holds per backend keeps working on the whole key.
//!
//! Contract:
//! - one separator, `:`; at most one per key; both parts non-empty;
//! - a lane name matches `^[a-z0-9]{1,12}$` and is not `secondary`
//!   (`vllm-secondary` is a kind of its own);
//! - code that asks "is this a vLLM?" asks [`is_kind`] / [`kind_of`], never
//!   `== "vllm"`; code that asks "is this the same backend?" compares whole
//!   keys;
//! - a malformed key has no kind: [`kind_of`] returns the whole string, which
//!   no engine is named, so it matches nothing;
//! - a container, host, directory or volume name derives from kind and lane
//!   (via [`parse`]), never from the raw key.
//!
//! The Go twin is `node-agent-go/internal/backendkey`; the two case tables
//! (`PARSE_CASES` here, `parseCases` there) are kept textually parallel.

/// The kind/lane separator.
pub const SEP: char = ':';
/// A lane name that is not available (`vllm-secondary` is its own kind).
pub const RESERVED_LANE: &str = "secondary";
/// The longest lane name.
pub const MAX_LANE_LEN: usize = 12;

/// Why a key is not `<kind>` or `<kind>:<lane>`.
#[allow(dead_code)] // read by the next slice's validators; asserted in tests
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The key is empty.
    Empty,
    /// Nothing before the separator.
    EmptyKind,
    /// Nothing after the separator.
    EmptyLane,
    /// More than one separator.
    TooManySeparators,
    /// The lane is not `^[a-z0-9]{1,12}$`, or is `secondary`.
    InvalidLane,
}

/// Whether `name` can be a lane name: `^[a-z0-9]{1,12}$`, not `secondary`.
#[allow(dead_code)] // used by parse; a later slice's validators call it directly
pub fn valid_lane(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_LANE_LEN
        && name != RESERVED_LANE
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// `key` as (kind, lane): the lane is `None` for the default lane.
pub fn parse(key: &str) -> Result<(&str, Option<&str>), KeyError> {
    if key.is_empty() {
        return Err(KeyError::Empty);
    }
    let Some((kind, lane)) = key.split_once(SEP) else {
        return Ok((key, None));
    };
    if lane.contains(SEP) {
        return Err(KeyError::TooManySeparators);
    }
    if kind.is_empty() {
        return Err(KeyError::EmptyKind);
    }
    if lane.is_empty() {
        return Err(KeyError::EmptyLane);
    }
    if !valid_lane(lane) {
        return Err(KeyError::InvalidLane);
    }
    Ok((kind, Some(lane)))
}

/// The engine kind of `key`. A malformed key has no kind: the whole string
/// comes back, so it equals no engine name.
pub fn kind_of(key: &str) -> &str {
    parse(key).map_or(key, |(kind, _)| kind)
}

/// The lane of `key`: `None` for the default lane and for a malformed key.
#[allow(dead_code)] // the lane readers arrive with the lane slices
pub fn lane_of(key: &str) -> Option<&str> {
    parse(key).ok().and_then(|(_, lane)| lane)
}

/// Whether `key` is a (well-formed) key of engine kind `kind`, any lane.
pub fn is_kind(key: &str, kind: &str) -> bool {
    kind_of(key) == kind
}

/// Whether `key` runs the pinned vLLM image: kind `vllm` or `vllm-secondary`.
pub fn is_vllm(key: &str) -> bool {
    is_kind(key, "vllm") || is_kind(key, "vllm-secondary")
}

/// The key of `kind` on `lane` (`None`: the default lane, the bare kind).
#[allow(dead_code)] // the writers arrive with the lane slices
pub fn join(kind: &str, lane: Option<&str>) -> String {
    match lane {
        None => kind.to_string(),
        Some(lane) => format!("{kind}{SEP}{lane}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (key, parse result). Kept textually parallel to `parseCases` in
    /// node-agent-go/internal/backendkey/backendkey_test.go.
    type Case = (&'static str, Result<(&'static str, Option<&'static str>), KeyError>);
    const PARSE_CASES: &[Case] = &[
        ("vllm", Ok(("vllm", None))),
        ("vllm-secondary", Ok(("vllm-secondary", None))),
        ("ollama", Ok(("ollama", None))),
        ("vllm:b", Ok(("vllm", Some("b")))),
        ("llamacpp:gpu2", Ok(("llamacpp", Some("gpu2")))),
        ("vllm:abcdefghijkl", Ok(("vllm", Some("abcdefghijkl")))),
        ("", Err(KeyError::Empty)),
        ("vllm:", Err(KeyError::EmptyLane)),
        (":b", Err(KeyError::EmptyKind)),
        (":", Err(KeyError::EmptyKind)),
        ("vllm:b:c", Err(KeyError::TooManySeparators)),
        ("vllm::b", Err(KeyError::TooManySeparators)),
        ("vllm:B", Err(KeyError::InvalidLane)),
        ("vllm:b-c", Err(KeyError::InvalidLane)),
        ("vllm:b c", Err(KeyError::InvalidLane)),
        ("vllm:secondary", Err(KeyError::InvalidLane)),
        ("vllm:thirteenchars1", Err(KeyError::InvalidLane)),
        ("vllm:abcdefghijklm", Err(KeyError::InvalidLane)),
    ];

    #[test]
    fn parse_cases() {
        for (key, want) in PARSE_CASES {
            assert_eq!(&parse(key), want, "parse({key:?})");
        }
    }

    #[test]
    fn kind_of_a_malformed_key_is_the_whole_string() {
        for (key, want) in PARSE_CASES {
            let expect = match want {
                Ok((kind, _)) => kind,
                Err(_) => key,
            };
            assert_eq!(kind_of(key), *expect, "kind_of({key:?})");
        }
        for bad in ["vllm:", ":b", "vllm:b:c", "vllm:B", "vllm:secondary", "vllm:thirteenchars1"] {
            assert!(!is_kind(bad, "vllm"), "{bad:?} matches no engine");
            assert!(!is_vllm(bad), "{bad:?} is no vLLM");
            assert_eq!(lane_of(bad), None, "{bad:?} has no lane");
        }
    }

    #[test]
    fn lane_of_and_is_kind() {
        assert_eq!(lane_of("vllm"), None);
        assert_eq!(lane_of("vllm:b"), Some("b"));
        assert!(is_kind("vllm", "vllm"));
        assert!(is_kind("vllm:b", "vllm"));
        assert!(!is_kind("vllm:b", "ollama"));
        assert!(!is_kind("vllm-secondary", "vllm"), "vllm-secondary is a kind of its own");
        assert!(is_vllm("vllm") && is_vllm("vllm:b") && is_vllm("vllm-secondary"));
        assert!(!is_vllm("ollama") && !is_vllm("ollama:b") && !is_vllm(""));
    }

    #[test]
    fn join_round_trips() {
        assert_eq!(join("vllm", None), "vllm");
        assert_eq!(join("vllm", Some("b")), "vllm:b");
        for (key, want) in PARSE_CASES {
            if let Ok((kind, lane)) = want {
                assert_eq!(join(kind, *lane), *key);
            }
        }
    }

    #[test]
    fn valid_lane_names() {
        for ok in ["a", "b", "gpu2", "0", "abcdefghijkl"] {
            assert!(valid_lane(ok), "{ok:?}");
        }
        for bad in ["", "secondary", "B", "a-b", "a_b", "a b", "abcdefghijklm", "é"] {
            assert!(!valid_lane(bad), "{bad:?}");
        }
    }

    /// Three representative kind sites: a lane key of a kind takes the branch
    /// of that kind, an unrelated key does not.
    #[test]
    fn a_lane_key_drives_its_kinds_branch() {
        use crate::{chat_context, harness_fit, placement_fit, routes::cluster};
        // chat_context::reads_window (vLLM and llama.cpp read an engine window)
        assert!(chat_context::reads_window("vllm:b") && chat_context::reads_window("llamacpp:b"));
        assert!(!chat_context::reads_window("ollama:b") && !chat_context::reads_window("vllm:B"));
        // placement_fit::{is_vllm, splits_across_gpus}
        assert!(placement_fit::splits_across_gpus("ollama:b") && placement_fit::splits_across_gpus("llamacpp:b"));
        assert!(!placement_fit::splits_across_gpus("vllm:b") && !placement_fit::splits_across_gpus("ollama:"));
        // routes::cluster: the vLLM CPU refusal and the image variable
        let node = serde_json::json!({});
        assert!(cluster::validate_target("vllm:b", Some("cpu"), &node).is_err());
        assert!(cluster::validate_target("vllm", Some("cpu"), &node).is_err());
        assert!(cluster::validate_target("ollama:b", Some("cpu"), &node).is_ok());
        let get = |k: &str| (k == "VLLM_IMAGE").then(|| "x/y:1@sha256:bb".to_string());
        assert_eq!(cluster::backend_image_ref("vllm:b", &get).as_deref(), Some("x/y:1@sha256:bb"));
        assert_eq!(cluster::backend_image_ref("ollama:b", &get), None);
        assert_eq!(cluster::backend_image_ref("vllm:", &get), None, "a malformed key names no engine");
        // harness_fit: the window keys an engine kind reads
        let win = harness_fit::chat_window("vllm:b", &serde_json::json!({"VLLM_MAX_MODEL_LEN": "16384"}), None, &serde_json::Value::Null, 0);
        assert_eq!(win.map(|w| w.tokens), Some(16384));
        assert_eq!(harness_fit::chat_window("ollama:b", &serde_json::json!({"VLLM_MAX_MODEL_LEN": "16384"}), None, &serde_json::Value::Null, 0).map(|w| w.tokens), None);
        // backend_metrics: a lane of vLLM is scraped, another kind is not
        let row = |b: &str| ("n".to_string(), b.to_string(), None, "chat".to_string());
        let t = crate::backend_metrics::targets(&[row("vllm:b"), row("ollama:b"), row("vllm")]);
        assert_eq!(t, vec![("n".to_string(), "vllm".to_string()), ("n".to_string(), "vllm:b".to_string())]);
    }

    /// The sites that ask "which engine is this?" go through this module. A
    /// comparison of a backend variable with an engine name in these bodies is
    /// the drift this guards; the sites that name a container, port or door
    /// stay exact and are listed in `EXACT_SITES`.
    #[test]
    fn engine_kind_sites_use_the_helper() {
        use crate::test_src::{fn_body, own_code};
        // (file source, fn marker) of every site that asks for the KIND.
        let kind_sites: &[(&str, &str)] = &[
            (include_str!("chat_context.rs"), "pub fn reads_window("),
            (include_str!("harness_fit.rs"), "fn window_keys("),
            (include_str!("placement_fit.rs"), "pub fn splits_across_gpus("),
            (include_str!("placement_fit.rs"), "fn is_vllm("),
            (include_str!("backend_metrics.rs"), "pub fn targets("),
            (include_str!("routes/cluster.rs"), "pub(crate) fn backend_image_ref("),
            (include_str!("routes/cluster.rs"), "pub(crate) fn validate_target("),
            (include_str!("routes/cluster.rs"), "pub(crate) fn is_vllm_backend("),
            (include_str!("routes/cluster.rs"), "pub(crate) fn validate_vllm_gpus("),
            (include_str!("coordinator/backend.rs"), "let inference_types = ["),
            // The per-card ledger and the legacy node pin read the kind and the lane.
            (include_str!("placement_fit.rs"), "pub fn card_ledger("),
            (include_str!("placement_fit.rs"), "fn held_positions("),
            (include_str!("routes/inference.rs"), "pub(crate) fn pick_chat_backend("),
            (include_str!("routes/inference.rs"), "fn running_keys_of_kind<"),
            (include_str!("routes/inference.rs"), "fn native_vllm_candidates("),
        ];
        // The exact-name shapes a kind site must not contain.
        let exact = |body: &str| -> Vec<String> {
            let mut hits = Vec::new();
            for engine in ["vllm", "vllm-secondary", "ollama", "llamacpp"] {
                for pat in [format!("== \"{engine}\""), format!("!= \"{engine}\""), format!("matches!(backend, \"{engine}\"")] {
                    if body.contains(&pat) {
                        hits.push(pat);
                    }
                }
            }
            hits
        };
        for (src, marker) in kind_sites {
            let code = own_code(src);
            if *marker == "let inference_types = [" {
                // not a fn: the line that reads the list
                let at = code.find("inference_types.contains(").expect("the kind filter is there");
                assert!(code[at..].starts_with("inference_types.contains(&crate::backend_key::kind_of("), "the filter reads the kind");
                continue;
            }
            let body = fn_body(&code, marker);
            assert!(exact(body).is_empty(), "{marker} compares a backend with an engine name: {:?}", exact(body));
        }
        // These take the kind through the helper.
        let code = own_code(include_str!("routes/cluster.rs"));
        for marker in ["pub(crate) fn backend_image_ref(", "pub(crate) fn validate_target(", "pub(crate) fn validate_vllm_gpus(", "pub(crate) fn is_vllm_backend("] {
            assert!(fn_body(&code, marker).contains("crate::backend_key::"), "{marker} asks the helper");
        }
    }

    /// The sites that map a backend to a container, a port, a door or an
    /// operator's input stay on the exact key until the lane slices give them
    /// a lane-aware name. Naming them here keeps the list visible.
    #[test]
    fn identity_and_naming_sites_stay_exact() {
        use crate::test_src::{fn_body, own_code};
        let cfg = own_code(include_str!("config.rs"));
        assert!(fn_body(&cfg, "pub fn backend_port(").contains("\"vllm\" | \"vllm-secondary\" => Some(8000)"));
        let cl = own_code(include_str!("routes/cluster.rs"));
        // The class candidate's backend is an operator's input: its KIND must
        // be an inference kind (a lane of one is a candidate), never the raw
        // string compared with the names.
        assert!(cl.contains("const CLASS_BACKEND_KINDS: [&str; 4] = [\"vllm\", \"vllm-secondary\", \"ollama\", \"llamacpp\"];"));
        assert!(cl.contains("CLASS_BACKEND_KINDS.contains(&crate::backend_key::kind_of(backend))"));
        assert!(!cl.contains("matches!(backend, \"vllm\" | \"vllm-secondary\" | \"ollama\" | \"llamacpp\")"));
        let chat = own_code(include_str!("chat_context.rs"));
        assert!(chat.contains("pub const STACK_BACKEND_CONTAINERS"));
        // Sites that deliberately do not apply to lanes (lanes are vLLM only):
        // the static last-resort backend is an Ollama or the configured default,
        // an operator's `--backend` override of the auto plan names an engine, and
        // a user job names an engine kind.
        let be = own_code(include_str!("coordinator/backend.rs"));
        assert!(fn_body(&be, "pub(crate) fn placed_chat_model(").contains("backend == default_backend || backend == \"ollama\""));
        assert!(fn_body(&cl, "fn apply_override(").contains("ov == \"vllm\""));
        // The native-start health table names the default lane's port: identity.
        assert!(fn_body(&cl, "fn backend_health(").contains("\"vllm\" => Some((8000, \"/health\"))"));
        let adm = own_code(include_str!("routes/admin.rs"));
        assert!(adm.contains("const USER_JOB_BACKENDS: &[&str] = &[\"vllm\", \"ollama\", \"llamacpp\"];"));
    }
}
