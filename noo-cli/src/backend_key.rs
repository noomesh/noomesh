// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC
//! A backend key, split into its KIND and its LANE (the CLI's copy of
//! `gateway-rust/src/backend_key.rs`; read its doc comment for the contract).
//! `<kind>` is the default lane, `<kind>:<lane>` a named one, the lane
//! matching `^[a-z0-9]{1,12}$` and never `secondary`. Code asking "is this a
//! vLLM?" asks [`is_kind`] / [`is_vllm`]; a malformed key has no kind and
//! matches no engine. The case table in the tests is kept textually parallel
//! to the gateway's and the node agent's.

/// The kind/lane separator.
pub const SEP: char = ':';
/// A lane name that is not available (`vllm-secondary` is its own kind).
pub const RESERVED_LANE: &str = "secondary";
/// The longest lane name.
pub const MAX_LANE_LEN: usize = 12;

/// Why a key is not `<kind>` or `<kind>:<lane>`.
#[allow(dead_code)] // asserted in tests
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

#[cfg(test)]
mod tests {
    use super::*;

    /// (key, parse result). Kept textually parallel to `parseCases` in
    /// node-agent-go/internal/backendkey/backendkey_test.go and gateway-rust/src/backend_key.rs.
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
        }
    }

    /// Representative kind sites in `commands/cluster_tune.rs`: a lane key of
    /// a kind takes that kind's branch, an unrelated key does not.
    #[test]
    fn a_lane_key_drives_its_kinds_branch() {
        use crate::commands::cluster_tune::{runs_on_cpu_regardless, target_env};
        use serde_json::json;
        assert!(runs_on_cpu_regardless("llamacpp:b", "gpu", &json!({})));
        assert!(runs_on_cpu_regardless("llamacpp", "gpu", &json!({})));
        assert!(!runs_on_cpu_regardless("ollama:b", "gpu", &json!({})));
        assert!(!runs_on_cpu_regardless("llamacpp:", "gpu", &json!({})), "a malformed key names no engine");
        assert_eq!(target_env("llamacpp:b", "cpu", &json!({})), target_env("llamacpp", "cpu", &json!({})));
        assert!(!target_env("llamacpp:b", "cpu", &json!({})).is_empty());
        assert!(target_env("vllm:b", "cpu", &json!({})).is_empty());
    }

    /// The tuning sites ask the helper, not an engine name.
    #[test]
    fn tune_sites_use_the_helper() {
        use crate::test_src::{fn_body, own_code};
        let code = own_code(include_str!("commands/cluster_tune.rs"));
        for marker in ["fn is_vllm(", "pub fn runs_on_cpu_regardless(", "pub fn target_env("] {
            let body = fn_body(&code, marker);
            assert!(body.contains("crate::backend_key::"), "{marker} asks the helper");
            for engine in ["vllm", "vllm-secondary", "llamacpp", "ollama"] {
                for op in ["==", "!="] {
                    let pat = format!("{op} \"{engine}\"");
                    assert!(!body.contains(&pat), "{marker} compares a backend with {engine}");
                }
            }
        }
    }

    const ENGINES: [&str; 4] = ["vllm", "vllm-secondary", "llamacpp", "ollama"];

    /// What a function body does with an engine name that the helpers should do:
    /// `==`/`!=` against one (either side, with or without `Some(..)`), a
    /// `matches!(..)` naming one, and `starts_with("<engine>")` on anything.
    fn engine_name_offences(body: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in ENGINES {
            let mut pats: Vec<String> = Vec::new();
            for op in ["==", "!="] {
                pats.push(format!("{op} \"{e}\""));
                pats.push(format!("\"{e}\" {op}"));
                pats.push(format!("{op} Some(\"{e}\")"));
            }
            pats.push(format!("starts_with(\"{e}"));
            for pat in pats {
                if body.contains(&pat) {
                    out.push(format!("compares or prefix-tests an engine name: {pat}"));
                }
            }
        }
        let mut rest = body;
        while let Some(at) = rest.find("matches!(") {
            let tail = &rest[at..];
            // The macro's arguments end at the line's closing `)`; a multi-line
            // macro is read to the end of its statement.
            let end = [tail.find(";\n"), tail.find(")\n")].into_iter().flatten().min().unwrap_or(tail.len());
            let call = &tail[..end];
            for e in ENGINES {
                if call.contains(&format!("\"{e}\"")) {
                    out.push(format!("matches! names an engine: {e}"));
                }
            }
            rest = &tail["matches!(".len()..];
        }
        out
    }

    /// The verify and status sites that ask "is this a vLLM?" ask the helper:
    /// each calls the helper it should and none compares a backend variable with
    /// an engine name, matches one with `matches!`, or prefix-tests one.
    #[test]
    fn verify_and_status_sites_use_the_helper() {
        use crate::test_src::{fn_body, own_code};
        let verify = own_code(include_str!("commands/cluster_verify.rs"));
        let cluster = own_code(include_str!("commands/cluster.rs"));
        // (source, function marker, the helper calls it must make)
        let sites: &[(&str, &str, &[&str])] = &[
            (verify.as_str(), "pub(crate) fn vllm_placements(", &["crate::backend_key::is_vllm"]),
            (verify.as_str(), "pub(crate) fn card_placements(", &["crate::backend_key::is_vllm", "crate::backend_key::lane_of"]),
            (verify.as_str(), "pub(crate) fn lane_health_checks(", &["crate::backend_key::is_vllm", "crate::backend_key::lane_of"]),
            (verify.as_str(), "pub(crate) fn gpu_cards_check(", &["crate::backend_key::kind_of", "crate::backend_key::lane_of"]),
            (verify.as_str(), "pub(crate) fn backend_doors_check_with(", &["crate::backend_key::kind_of"]),
            (verify.as_str(), "pub(crate) fn default_chat_check(", &["crate::backend_key::is_vllm"]),
            (cluster.as_str(), "pub(crate) fn shows_cards(", &["crate::backend_key::lane_of"]),
            (cluster.as_str(), "pub(crate) fn vllm_asked_on_cpu(", &["crate::backend_key::is_vllm"]),
            (cluster.as_str(), "pub(crate) fn status_cards(", &[]),
        ];
        for (code, marker, helpers) in sites {
            let body = fn_body(code, marker);
            for h in *helpers {
                assert!(body.contains(h), "{marker} must call {h}");
            }
            let bad = engine_name_offences(body);
            assert!(bad.is_empty(), "{marker}: {bad:?}");
        }
        let doc = fn_body(verify.as_str(), "pub(crate) fn vllm_compute_check(");
        assert!(doc.contains("n[\"vllm_placements\"]"), "the compute row reads the helper-built list");
    }

    /// The guard rejects the text these two sites had before they took a lane
    /// as a vLLM, and passes their text now: proved on fixtures of the old text.
    #[test]
    fn the_guard_rejects_the_old_text_of_the_converted_sites() {
        // `vllm_placements` as it was: a `matches!` naming both default engines.
        let old_vllm_placements = r#"pub(crate) fn vllm_placements(placements: &Value) -> Vec<String> {
    placements.as_array().map(|a| {
        a.iter()
            .filter(|p| matches!(p["backend"].as_str(), Some("vllm" | "vllm-secondary")) && p["desired_state"] != "stopped")
            .map(|p| String::new())
            .collect()
    }).unwrap_or_default()
}"#;
        // `default_chat_check`'s GPU test as it was: a prefix test on the key.
        let old_default_chat = r#"    let is_gpu = |c: &Value| c["gpu"].as_bool().unwrap_or(false) || c["backend"].as_str().is_some_and(|b| b.starts_with("vllm"));"#;
        assert!(!engine_name_offences(old_vllm_placements).is_empty(), "the old vllm_placements passes the guard");
        assert!(!engine_name_offences(old_default_chat).is_empty(), "the old default_chat_check passes the guard");
        // The other shapes, one each.
        for bad in [
            r#"if b == "vllm" {}"#, r#"if "ollama" != b {}"#, r#"x.as_deref() == Some("llamacpp")"#,
            "let k = matches!(b,\n \"vllm\" | \"vllm-secondary\");\n", r#"b.starts_with("vllm-")"#,
        ] {
            assert!(!engine_name_offences(bad).is_empty(), "{bad}");
        }
        // The code as it is now.
        let own = crate::test_src::own_code(include_str!("commands/cluster_verify.rs"));
        for marker in ["pub(crate) fn vllm_placements(", "pub(crate) fn default_chat_check("] {
            let body = crate::test_src::fn_body(&own, marker);
            assert!(engine_name_offences(body).is_empty(), "{marker}");
        }
        // A role test that names no engine is not an offence.
        assert!(engine_name_offences(r#"matches!(role, "" | "chat")"#).is_empty());
    }

    #[test]
    fn is_kind_and_is_vllm() {
        assert!(is_kind("vllm", "vllm") && is_kind("vllm:b", "vllm") && !is_kind("vllm:b", "ollama"));
        assert!(!is_kind("vllm-secondary", "vllm"), "vllm-secondary is a kind of its own");
        assert!(is_vllm("vllm") && is_vllm("vllm:b") && is_vllm("vllm-secondary"));
        assert!(!is_vllm("ollama") && !is_vllm("ollama:b") && !is_vllm(""));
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
}
