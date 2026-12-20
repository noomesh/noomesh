// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC
//! The engine registry: every backend kind the gateway knows, written once.
//!
//! [`backend_key`] splits a key into kind and lane. This module says what a
//! kind IS: one [`Descriptor`] per [`Engine`], holding what the engine can do
//! (serve chat, take a user's job, expose vLLM metrics, ...). A feature asks
//! "can this engine do X?" through the functions here; it does not keep its
//! own list of names. The lists that used to sit at each use site are derived
//! from this table, with the same members each had.
//!
//! The registry is a sibling of `backend_key` and not part of it: the key
//! contract is mirrored by the node agent's `backendkey` package, and the
//! descriptor is gateway-only data that later slices grow (a GPU hold, card
//! pinning, a VRAM estimate).
//!
//! Two kinds of question, kept apart because the sites that ask them differ:
//! - by KEY (`serves_chat`, `exposes_vllm_metrics`, [`Engine::from_key`]): a
//!   lane of a kind is that kind (`vllm:b` serves chat as `vllm` does), and a
//!   malformed key is no engine;
//! - by NAME (`is_user_job_backend`, `is_agent_probed`, `is_probe_backend`):
//!   the sites take an operator's or a user's word for an engine and have
//!   always matched it exactly, so `vllm:b` is not `vllm` there.
//!
//! Where two sites' sets differ today the difference is a capability of its
//! own, named for what the site decides, and the test module pins every old
//! literal beside its derived list.

use crate::backend_key;

/// The refusal code of a placement naming an engine this gateway does not know.
pub const ENGINE_UNKNOWN: &str = "engine_unknown";

/// A backend kind the gateway knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Vllm,
    VllmSecondary,
    Ollama,
    Llamacpp,
    Airllm,
    /// The cross-encoder placement (`noo cluster place <node> reranker`).
    Reranker,
    /// The node harness placement (a host service, not an inference engine).
    Harness,
    /// The retired TEI embedding engine: a stop still passes, a new placement
    /// is refused by `routes::cluster::removed_engine_refusal`.
    Embedding,
    /// An OpenAI-compatible endpoint that is not on a node: only the harness
    /// probe names it, and it is never placed.
    Openai,
}

/// What an engine can do. One per [`Engine`], in [`Engine::ALL`] order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    pub engine: Engine,
    /// The kind as it appears in a backend key.
    pub name: &'static str,
    /// A placement of this kind can be declared on a node.
    pub placeable: bool,
    /// Placeable only to be wound down: a stop passes, a new placement does
    /// not. A removed engine is not named as a known engine in a refusal.
    pub removed: bool,
    /// May serve chat: a class candidate may name it, and the chat resolver
    /// and the class table scan its lanes.
    pub serves_chat: bool,
    /// A user account may name it as a job's preferred backend (exact name).
    pub user_job_backend: bool,
    /// The node-dispatch health check probes it through the node agent
    /// (exact name).
    pub agent_probed: bool,
    /// Its `/metrics` page is vLLM's exposition, so the gateway scrapes it.
    pub exposes_vllm_metrics: bool,
    /// `harness probe --backend` accepts it (exact name).
    pub harness_probe_wire: bool,
}

const fn d(
    engine: Engine,
    name: &'static str,
    placeable: bool,
    removed: bool,
    serves_chat: bool,
    user_job_backend: bool,
    agent_probed: bool,
    exposes_vllm_metrics: bool,
    harness_probe_wire: bool,
) -> Descriptor {
    Descriptor { engine, name, placeable, removed, serves_chat, user_job_backend, agent_probed, exposes_vllm_metrics, harness_probe_wire }
}

/// The table, indexed by `Engine as usize`: the order of [`Engine::ALL`], and
/// the order every derived list comes out in.
const TABLE: [Descriptor; 9] = [
    //                                    placeable removed chat   job    probed metrics wire
    d(Engine::Vllm, "vllm", true, false, true, true, true, true, true),
    d(Engine::VllmSecondary, "vllm-secondary", true, false, true, false, false, true, false),
    d(Engine::Ollama, "ollama", true, false, true, true, true, false, true),
    d(Engine::Llamacpp, "llamacpp", true, false, true, true, true, false, true),
    d(Engine::Airllm, "airllm", true, false, false, false, false, false, false),
    d(Engine::Reranker, "reranker", true, false, false, false, false, false, false),
    d(Engine::Harness, "harness", true, false, false, false, false, false, false),
    d(Engine::Embedding, "embedding", true, true, false, false, false, false, false),
    d(Engine::Openai, "openai", false, false, false, false, false, false, true),
];

impl Engine {
    /// Every engine, in registry order.
    pub const ALL: [Engine; 9] = [
        Engine::Vllm,
        Engine::VllmSecondary,
        Engine::Ollama,
        Engine::Llamacpp,
        Engine::Airllm,
        Engine::Reranker,
        Engine::Harness,
        Engine::Embedding,
        Engine::Openai,
    ];

    pub fn descriptor(self) -> &'static Descriptor {
        &TABLE[self as usize]
    }

    pub fn name(self) -> &'static str {
        self.descriptor().name
    }

    /// The engine called exactly `name`.
    pub fn from_name(name: &str) -> Option<Engine> {
        Engine::ALL.iter().copied().find(|e| e.name() == name)
    }

    /// The engine of a backend key (`vllm`, `vllm:b`). A malformed key is no
    /// engine.
    pub fn from_key(key: &str) -> Option<Engine> {
        backend_key::parse(key).ok().and_then(|(kind, _)| Engine::from_name(kind))
    }
}

/// The names of the engines `pred` holds for, in registry order.
fn names_where(pred: impl Fn(&Descriptor) -> bool) -> Vec<&'static str> {
    TABLE.iter().filter(|d| pred(d)).map(|d| d.name).collect()
}

/// The kinds that may serve chat.
pub fn chat_kinds() -> Vec<&'static str> {
    names_where(|d| d.serves_chat)
}

/// Whether the key's kind may serve chat (any lane; a malformed key: no).
pub fn serves_chat(key: &str) -> bool {
    Engine::from_key(key).is_some_and(|e| e.descriptor().serves_chat)
}

/// The kinds scraped for vLLM metrics.
pub fn metrics_kinds() -> Vec<&'static str> {
    names_where(|d| d.exposes_vllm_metrics)
}

/// Whether the key's kind exposes vLLM's metrics (any lane).
pub fn exposes_vllm_metrics(key: &str) -> bool {
    Engine::from_key(key).is_some_and(|e| e.descriptor().exposes_vllm_metrics)
}

/// The backends a user account may prefer for a job.
pub fn user_job_backends() -> Vec<&'static str> {
    names_where(|d| d.user_job_backend)
}

/// Whether `name` is exactly a backend a user account may prefer.
pub fn is_user_job_backend(name: &str) -> bool {
    Engine::from_name(name).is_some_and(|e| e.descriptor().user_job_backend)
}

/// Whether `name` is exactly a backend the node-dispatch health check probes.
pub fn is_agent_probed(name: &str) -> bool {
    Engine::from_name(name).is_some_and(|e| e.descriptor().agent_probed)
}

/// The values `harness probe --backend` accepts.
pub fn probe_backends() -> Vec<&'static str> {
    names_where(|d| d.harness_probe_wire)
}

/// Whether `name` is exactly a `harness probe --backend` value.
pub fn is_probe_backend(name: &str) -> bool {
    Engine::from_name(name).is_some_and(|e| e.descriptor().harness_probe_wire)
}

/// The engines a placement may name, as a refusal lists them: placeable and
/// not removed.
pub fn known_engines() -> Vec<&'static str> {
    names_where(|d| d.placeable && !d.removed)
}

/// `a, b or c`.
pub fn or_list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_string(),
        [head @ .., last] => format!("{} or {last}", head.join(", ")),
    }
}

/// Whether a placement may name the engine of `key`. `Err` is the message of
/// the refusal: it names the key and the engines that are known. The key is
/// expected to be well formed already (`lane_devices::check_key` runs first);
/// a malformed one is refused here as well, as an engine of no name.
pub fn check_placeable(key: &str) -> Result<Engine, String> {
    match Engine::from_key(key) {
        Some(e) if e.descriptor().placeable => Ok(e),
        _ => Err(format!(
            "'{}' is not an engine this gateway knows: place one of {} (a backend key is <engine> or <engine>:<lane>)",
            backend_key::kind_of(key),
            known_engines().join(", ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The literals each list was before it was derived. They stay here so a
    // change to a membership shows up as a change to a line of this file.
    const OLD_INFERENCE_TYPES: [&str; 4] = ["vllm", "vllm-secondary", "ollama", "llamacpp"];
    const OLD_CLASS_BACKEND_KINDS: [&str; 4] = ["vllm", "vllm-secondary", "ollama", "llamacpp"];
    const OLD_USER_JOB_BACKENDS: &[&str] = &["vllm", "ollama", "llamacpp"];
    const OLD_METRICS_BACKENDS: &[&str] = &["vllm", "vllm-secondary"];
    const OLD_PROBE_BACKENDS: [&str; 4] = ["vllm", "llamacpp", "ollama", "openai"];
    const OLD_AGENT_PROBED: [&str; 3] = ["vllm", "llamacpp", "ollama"];

    /// Keys of every shape the sites see: each engine bare and with a lane,
    /// unknown kinds, and malformed keys.
    fn sample_keys() -> Vec<String> {
        let mut keys: Vec<String> = Engine::ALL.iter().flat_map(|e| [e.name().to_string(), format!("{}:b", e.name())]).collect();
        for k in ["", ":", "vllm:", ":b", "vllm:b:c", "vllm:B", "vllm:secondary", "tei", "cloud-openai", "Vllm", "vllm ", "ollama-embed"] {
            keys.push(k.to_string());
        }
        keys
    }

    #[test]
    fn the_registry_covers_every_engine_the_code_accepts() {
        // Every kind the gateway accepts today, by name: dropping one is a
        // change to this list.
        let expected = ["vllm", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness", "embedding", "openai"];
        let names: Vec<&str> = Engine::ALL.iter().map(|e| e.name()).collect();
        assert_eq!(names, expected);
        for (i, e) in Engine::ALL.iter().enumerate() {
            assert_eq!(*e as usize, i, "{e:?}: the table is indexed by the enum");
            assert_eq!(TABLE[i].engine, *e, "{e:?}: its own descriptor");
            assert_eq!(Engine::from_name(e.name()), Some(*e));
            assert_eq!(Engine::from_key(e.name()), Some(*e));
            assert_eq!(Engine::from_key(&format!("{}:b", e.name())), Some(*e), "{e:?} on a lane");
        }
        assert_eq!(TABLE.len(), Engine::ALL.len());
    }

    #[test]
    fn a_name_that_is_no_engine_is_none() {
        for k in ["", ":", "vllm:", ":b", "vllm:b:c", "vllm:B", "vllm:secondary", "tei", "Vllm", "vllm ", "ollama-embed"] {
            assert_eq!(Engine::from_key(k), None, "{k:?}");
            assert_eq!(Engine::from_name(k), None, "{k:?}");
        }
    }

    #[test]
    fn each_derived_list_equals_the_literal_it_replaced() {
        assert_eq!(chat_kinds(), OLD_INFERENCE_TYPES, "coordinator::classes INFERENCE_TYPES");
        assert_eq!(chat_kinds(), OLD_CLASS_BACKEND_KINDS, "routes::cluster CLASS_BACKEND_KINDS");
        assert_eq!(chat_kinds(), ["vllm", "vllm-secondary", "ollama", "llamacpp"], "coordinator::backend inference_types");
        assert_eq!(user_job_backends(), OLD_USER_JOB_BACKENDS, "routes::admin USER_JOB_BACKENDS");
        assert_eq!(metrics_kinds(), OLD_METRICS_BACKENDS, "backend_metrics METRICS_BACKENDS");
        let mut probe = probe_backends();
        probe.sort_unstable();
        let mut old = OLD_PROBE_BACKENDS.to_vec();
        old.sort_unstable();
        assert_eq!(probe, old, "harness::probe --backend");
        let mut agent: Vec<&str> = Engine::ALL.iter().map(|e| e.descriptor()).filter(|d| d.agent_probed).map(|d| d.name).collect();
        agent.sort_unstable();
        let mut old = OLD_AGENT_PROBED.to_vec();
        old.sort_unstable();
        assert_eq!(agent, old, "autonomy_evaluators node-dispatch probe");
    }

    #[test]
    fn each_predicate_answers_as_the_literal_check_it_replaced() {
        for key in sample_keys() {
            let kind = backend_key::kind_of(&key);
            assert_eq!(serves_chat(&key), OLD_INFERENCE_TYPES.contains(&kind), "serves_chat({key:?})");
            assert_eq!(serves_chat(&key), OLD_CLASS_BACKEND_KINDS.contains(&kind), "class kind {key:?}");
            assert_eq!(exposes_vllm_metrics(&key), OLD_METRICS_BACKENDS.contains(&kind), "metrics {key:?}");
            // The exact-name sites never read a lane: `vllm:b` is not `vllm`.
            assert_eq!(is_user_job_backend(&key), OLD_USER_JOB_BACKENDS.contains(&key.as_str()), "user job {key:?}");
            assert_eq!(is_probe_backend(&key), OLD_PROBE_BACKENDS.contains(&key.as_str()), "probe {key:?}");
            assert_eq!(is_agent_probed(&key), matches!(key.as_str(), "vllm" | "llamacpp" | "ollama"), "agent probe {key:?}");
        }
    }

    /// Where two sites' sets differ today. Each is a question for review, not
    /// a decision made here.
    #[test]
    fn the_known_disagreements_are_pinned_as_they_are() {
        // Chat sites accept vllm-secondary; the user-job and node-dispatch
        // probe sites do not.
        assert!(serves_chat("vllm-secondary") && !is_user_job_backend("vllm-secondary") && !is_agent_probed("vllm-secondary"));
        // Lanes: kind sites take `vllm:b`, exact-name sites refuse it.
        assert!(serves_chat("vllm:b") && !is_user_job_backend("vllm:b") && !is_agent_probed("vllm:b"));
        // Metrics: only the vLLM kinds, though llama.cpp and Ollama serve chat.
        assert!(exposes_vllm_metrics("vllm") && exposes_vllm_metrics("vllm-secondary") && !exposes_vllm_metrics("llamacpp"));
        // The harness probe takes `openai`, which no placement site knows.
        assert!(is_probe_backend("openai") && !serves_chat("openai") && Engine::from_name("openai").is_some_and(|e| !e.descriptor().placeable));
        // airllm is placeable and in no chat list.
        assert!(Engine::Airllm.descriptor().placeable && !serves_chat("airllm"));
    }

    #[test]
    fn a_known_engine_is_placeable_bare_or_on_a_lane() {
        for e in Engine::ALL {
            let d = e.descriptor();
            for key in [e.name().to_string(), format!("{}:b", e.name())] {
                assert_eq!(check_placeable(&key).is_ok(), d.placeable, "{key}");
            }
        }
        for key in ["vllm", "vllm:b", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness", "embedding"] {
            assert_eq!(check_placeable(key).map(Engine::name), Ok(Engine::from_key(key).unwrap().name()), "{key}");
        }
    }

    #[test]
    fn an_unknown_engine_is_refused_with_the_engines_it_could_have_been() {
        for key in ["tei", "rhaddon", "vllm2", "Vllm", "openai", "openai:b", "cloud-anthropic", "ollama-embed", "vllm:", ""] {
            let msg = check_placeable(key).expect_err(key);
            assert!(msg.contains(&format!("'{}'", backend_key::kind_of(key))), "{key}: {msg}");
            for known in ["vllm", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness"] {
                assert!(msg.contains(known), "{key}: {msg} names {known}");
            }
            assert!(!msg.contains("embedding"), "{key}: the removed engine is not offered: {msg}");
        }
        assert_eq!(
            known_engines(),
            ["vllm", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "harness"],
            "what a refusal lists"
        );
    }

    #[test]
    fn a_removed_engine_is_still_placeable_so_a_stop_reaches_its_own_refusal() {
        assert_eq!(check_placeable("embedding"), Ok(Engine::Embedding));
        assert!(!known_engines().contains(&"embedding"));
    }

    #[test]
    fn or_list_reads_as_the_messages_it_replaced() {
        assert_eq!(or_list(&chat_kinds()), "vllm, vllm-secondary, ollama or llamacpp");
        assert_eq!(or_list(&["a"]), "a");
        assert_eq!(or_list(&["a", "b"]), "a or b");
        assert_eq!(or_list(&[]), "");
    }

    #[test]
    fn the_harness_probe_accepts_exactly_its_wires() {
        let args = |b: &str| vec!["--kind".to_string(), "copilot".to_string(), "--backend".to_string(), b.to_string()];
        for b in probe_backends() {
            match crate::harness::probe::parse_args(&args(b)) {
                Ok(a) => assert_eq!(a.backend.as_deref(), Some(b)),
                Err(e) => assert!(!e.contains("--backend must be"), "{b} is refused: {e}"),
            }
        }
        for b in ["anthropic", "vllm-secondary", "airllm", "vllm:b", "OpenAI"] {
            let e = crate::harness::probe::parse_args(&args(b)).expect_err(b);
            assert!(e.contains("--backend must be vllm, llamacpp, ollama or openai"), "{b}: {e}");
            for named in probe_backends() {
                assert!(e.contains(named), "{b}: the message names {named}: {e}");
            }
        }
    }

    #[test]
    fn a_user_job_names_only_the_exact_user_backends() {
        let p = serde_json::json!({});
        for b in OLD_USER_JOB_BACKENDS.iter().copied() {
            assert!(crate::routes::admin::user_submit_refusal("inference", &p, Some(b), None, None, false).is_ok(), "{b}");
        }
        for b in ["vllm-secondary", "vllm:b", "airllm", "tensorrt"] {
            match crate::routes::admin::user_submit_refusal("inference", &p, Some(b), None, None, false) {
                Err(crate::routes::AppError::BadRequest(m)) => assert!(m.contains("one of: vllm, ollama, llamacpp"), "{b}: {m}"),
                other => panic!("{b}: {other:?}"),
            }
        }
    }

    /// REPORTS, never fails: where production code outside this module still
    /// compares a name with an engine. The decision on the guard (proposal 69,
    /// point 4) is warnings for one release, then a failing check; when that
    /// release has shipped this test asserts the count is zero apart from an
    /// allow-list that only shrinks. Run with `--nocapture` to read the lines.
    #[test]
    fn engine_name_comparisons_outside_the_registry_are_reported() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(rd) = std::fs::read_dir(dir) else { return };
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);
        let engines = ["vllm", "vllm-secondary", "ollama", "llamacpp"];
        let mut hits = 0usize;
        let mut by_file: Vec<(String, usize)> = Vec::new();
        for path in files {
            if path.file_name().is_some_and(|n| n == "engine.rs") {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(&path) else { continue };
            let code = crate::test_src::own_code(&src);
            let n = code
                .lines()
                .filter(|l| engines.iter().any(|e| l.contains(&format!("== \"{e}\"")) || l.contains(&format!("!= \"{e}\"")) || l.contains(&format!("starts_with(\"{e}"))))
                .count();
            if n > 0 {
                hits += n;
                by_file.push((path.strip_prefix(&root).unwrap_or(&path).display().to_string(), n));
            }
        }
        by_file.sort();
        eprintln!("engine-name comparisons outside engine.rs (warning only for one release): {hits}");
        for (f, n) in by_file {
            eprintln!("  {f}: {n}");
        }
    }
}
