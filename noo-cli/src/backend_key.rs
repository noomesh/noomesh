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

    /// The verify and status sites that ask "is this a vLLM?" ask the helper:
    /// none compares a backend variable with an engine name.
    #[test]
    fn verify_and_status_sites_use_the_helper() {
        use crate::test_src::{fn_body, own_code};
        let verify = own_code(include_str!("commands/cluster_verify.rs"));
        let cluster = own_code(include_str!("commands/cluster.rs"));
        let sites: &[(&str, &str, bool)] = &[
            (verify.as_str(), "pub(crate) fn vllm_placements(", true),
            (verify.as_str(), "pub(crate) fn card_placements(", true),
            (verify.as_str(), "pub(crate) fn lane_health_checks(", true),
            (verify.as_str(), "pub(crate) fn gpu_cards_check(", true),
            (verify.as_str(), "pub(crate) fn backend_doors_check_with(", true),
            (cluster.as_str(), "pub(crate) fn shows_cards(", true),
            (cluster.as_str(), "pub(crate) fn status_cards(", false),
        ];
        for (code, marker, helper) in sites {
            let body = fn_body(code, marker);
            if *helper {
                assert!(body.contains("crate::backend_key::"), "{marker} asks the helper");
            }
            for engine in ["vllm", "vllm-secondary", "llamacpp", "ollama"] {
                for op in ["==", "!="] {
                    let pat = format!("{op} \"{engine}\"");
                    assert!(!body.contains(&pat), "{marker} compares a backend with {engine}");
                }
            }
        }
        let doc = fn_body(verify.as_str(), "pub(crate) fn vllm_compute_check(");
        assert!(doc.contains("n[\"vllm_placements\"]"), "the compute row reads the helper-built list");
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
