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
//! A capability belongs to the engine KIND. An instance of an engine (a
//! backend key, `<engine>` or `<engine>:<lane>`, on some node) differs from
//! another only in where it is and what it holds, so every question about a
//! key is answered by its kind: `vllm:b` serves chat, is a job backend a user
//! may prefer and is health-probed as `vllm` is, and a malformed key is no
//! engine ([`Engine::from_key`]).
//!
//! The one question asked of a bare NAME is `is_probe_backend`: it validates a
//! `harness probe --backend` value, a wire word of that command and not a key.
//!
//! Where an engine's descriptor says no to one capability its siblings say yes
//! to, the line in the table carries the reason.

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
    /// A decision model's own server: it takes a text and a list of options
    /// and answers with a probability per option, in no chat shape.
    Decider,
    /// The node harness placement (a host service, not an inference engine).
    Harness,
    /// The retired TEI embedding engine: a stop still passes, a new placement
    /// is refused by `routes::cluster::removed_engine_refusal`.
    Embedding,
    /// An OpenAI-compatible endpoint that is not on a node: only the harness
    /// probe names it, and it is never placed.
    Openai,
}

/// How an engine's answer is held to a list of choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstrainedChoice {
    /// It cannot be.
    No,
    /// By a JSON schema a chat request carries (`response_format`).
    JsonSchema,
    /// The engine picks from the options it was given and says how probable
    /// each is. It is asked on the decision wire, never on a chat one.
    Native,
}

impl ConstrainedChoice {
    /// The value as the engines route shows it.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConstrainedChoice::No => "none",
            ConstrainedChoice::JsonSchema => "json_schema",
            ConstrainedChoice::Native => "native",
        }
    }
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
    /// A user account may name it, or a lane of it, as a job's preferred
    /// backend.
    pub user_job_backend: bool,
    /// The node-dispatch health check probes it, or a lane of it, through the
    /// node agent.
    pub agent_probed: bool,
    /// Its `/metrics` page is vLLM's exposition, so the gateway scrapes it.
    pub exposes_vllm_metrics: bool,
    /// `harness probe --backend` accepts it (exact name).
    pub harness_probe_wire: bool,
    /// Whether an answer can be limited to a list of choices, and how. Says
    /// what the request can ask for; a caller still checks the answer.
    pub constrained_choice: ConstrainedChoice,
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
    constrained_choice: ConstrainedChoice,
) -> Descriptor {
    Descriptor { engine, name, placeable, removed, serves_chat, user_job_backend, agent_probed, exposes_vllm_metrics, harness_probe_wire, constrained_choice }
}

// The three values, short enough for a table row.
const NO: ConstrainedChoice = ConstrainedChoice::No;
const SCHEMA: ConstrainedChoice = ConstrainedChoice::JsonSchema;
const NATIVE: ConstrainedChoice = ConstrainedChoice::Native;

/// The table, indexed by `Engine as usize`: the order of [`Engine::ALL`], and
/// the order every derived list comes out in.
const TABLE: [Descriptor; 10] = [
    // Constrained choice: the node agent forwards `response_format` to every
    // engine that serves chat (as it is, or as Ollama's `format`). The decider
    // is asked on its own wire. The others serve no chat schema: AirLLM has no
    // known one, the reranker, harness and embedding kinds answer no chat
    // request, and `openai` is only a probe wire with no known engine behind
    // it.
    //                                    placeable removed chat   job    probed metrics wire constrained
    d(Engine::Vllm, "vllm", true, false, true, true, true, true, true, SCHEMA),
    // Not probed: the probe names the backend in `X-Noo-Backend`, and the node
    // agent's inference proxy honours that hint only for a kind it has a port
    // for (`BackendPorts` has no `vllm-secondary`), so the probe would reach
    // some other backend and report this one reachable.
    d(Engine::VllmSecondary, "vllm-secondary", true, false, true, true, false, true, false, SCHEMA),
    d(Engine::Ollama, "ollama", true, false, true, true, true, false, true, SCHEMA),
    d(Engine::Llamacpp, "llamacpp", true, false, true, true, true, false, true, SCHEMA),
    d(Engine::Airllm, "airllm", true, false, false, false, false, false, false, NO),
    d(Engine::Reranker, "reranker", true, false, false, false, false, false, false, NO),
    // Not placeable: the node agent speaks the decider's wire and has no
    // container of it to start, so a placement would never run.
    d(Engine::Decider, "decider", false, false, false, false, false, false, false, NATIVE),
    d(Engine::Harness, "harness", true, false, false, false, false, false, false, NO),
    d(Engine::Embedding, "embedding", true, true, false, false, false, false, false, NO),
    d(Engine::Openai, "openai", false, false, false, false, false, false, true, NO),
];

impl Engine {
    /// Every engine, in registry order.
    pub const ALL: [Engine; 10] = [
        Engine::Vllm,
        Engine::VllmSecondary,
        Engine::Ollama,
        Engine::Llamacpp,
        Engine::Airllm,
        Engine::Reranker,
        Engine::Decider,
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

/// Whether the key's kind is a backend a user account may prefer for a job
/// (any lane; a malformed key: no).
pub fn is_user_job_backend(key: &str) -> bool {
    Engine::from_key(key).is_some_and(|e| e.descriptor().user_job_backend)
}

/// Whether the key's kind is probed by the node-dispatch health check (any
/// lane; a malformed key: no).
pub fn is_agent_probed(key: &str) -> bool {
    Engine::from_key(key).is_some_and(|e| e.descriptor().agent_probed)
}

/// The values `harness probe --backend` accepts.
pub fn probe_backends() -> Vec<&'static str> {
    names_where(|d| d.harness_probe_wire)
}

/// Whether `name` is exactly a `harness probe --backend` value.
pub fn is_probe_backend(name: &str) -> bool {
    Engine::from_name(name).is_some_and(|e| e.descriptor().harness_probe_wire)
}

/// Whether the key's kind can hold an answer to a list of choices (any lane; a
/// malformed key: no).
pub fn has_constrained_choice(key: &str) -> bool {
    Engine::from_key(key).is_some_and(|e| e.descriptor().constrained_choice != ConstrainedChoice::No)
}

/// Whether the key's kind answers on the decision wire, with a probability per
/// option (any lane; a malformed key: no). Such an engine takes no chat
/// request.
pub fn is_native_choice(key: &str) -> bool {
    Engine::from_key(key).is_some_and(|e| e.descriptor().constrained_choice == ConstrainedChoice::Native)
}

/// The engines a placement may name whose answers can be held to a list of
/// choices: what a refusal for want of one lists.
pub fn constrained_choice_engines() -> Vec<&'static str> {
    names_where(|d| d.placeable && !d.removed && d.constrained_choice != ConstrainedChoice::No)
}

/// The candidates whose engine can hold an answer to a list of choices, in the
/// order given. `key` reads a candidate's backend key.
pub fn with_constrained_choice<T>(mut candidates: Vec<T>, key: impl Fn(&T) -> &str) -> Vec<T> {
    candidates.retain(|c| has_constrained_choice(key(c)));
    candidates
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

/// The registry as the read-only engines route serves it: `schema` says which
/// shape this is (it grows by adding fields, never by changing one), and each
/// engine carries its name and every capability of its [`Descriptor`] under
/// the field names of the struct. `constrained_choice` is the yes or no, and
/// `constrained_choice_kind` says how. A client derives "may be placed" as
/// `placeable && !removed`, the rule of [`known_engines`].
pub fn registry_json() -> serde_json::Value {
    let engines: Vec<serde_json::Value> = TABLE
        .iter()
        .map(|d| {
            serde_json::json!({
                "name": d.name,
                "placeable": d.placeable,
                "removed": d.removed,
                "serves_chat": d.serves_chat,
                "user_job_backend": d.user_job_backend,
                "agent_probed": d.agent_probed,
                "exposes_vllm_metrics": d.exposes_vllm_metrics,
                "harness_probe_wire": d.harness_probe_wire,
                "constrained_choice": d.constrained_choice != ConstrainedChoice::No,
                "constrained_choice_kind": d.constrained_choice.as_str(),
            })
        })
        .collect();
    serde_json::json!({ "schema": 1, "engines": engines })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The literals each list was before it was derived. They stay here so a
    // change to a membership shows up as a change to a line of this file.
    const OLD_INFERENCE_TYPES: [&str; 4] = ["vllm", "vllm-secondary", "ollama", "llamacpp"];
    const OLD_CLASS_BACKEND_KINDS: [&str; 4] = ["vllm", "vllm-secondary", "ollama", "llamacpp"];
    const OLD_USER_JOB_BACKENDS: &[&str] = &["vllm", "ollama", "llamacpp"];
    /// The kinds a user may prefer now: the old three plus `vllm-secondary`.
    const USER_JOB_KINDS: [&str; 4] = ["vllm", "vllm-secondary", "ollama", "llamacpp"];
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
        let expected = ["vllm", "vllm-secondary", "ollama", "llamacpp", "airllm", "reranker", "decider", "harness", "embedding", "openai"];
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
        // Same members as the old literal, plus vllm-secondary (a kind of one
        // capability set with vllm for the job it can take).
        let mut kinds = user_job_backends();
        kinds.retain(|k| *k != "vllm-secondary");
        assert_eq!(kinds, OLD_USER_JOB_BACKENDS, "routes::admin USER_JOB_BACKENDS");
        assert_eq!(user_job_backends(), USER_JOB_KINDS);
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
            // By kind, any lane: `vllm:b` is `vllm`; a malformed key is no kind.
            let well_formed = backend_key::parse(&key).is_ok();
            assert_eq!(is_user_job_backend(&key), well_formed && USER_JOB_KINDS.contains(&kind), "user job {key:?}");
            assert_eq!(is_agent_probed(&key), well_formed && OLD_AGENT_PROBED.contains(&kind), "agent probe {key:?}");
            // The one name check left: a `harness probe --backend` wire word.
            assert_eq!(is_probe_backend(&key), OLD_PROBE_BACKENDS.contains(&key.as_str()), "probe {key:?}");
        }
    }

    /// The rule: a capability belongs to the engine kind, so every instance of
    /// a kind (bare or on any lane, on any node) has the same capabilities.
    /// This replaces the pin of the old exact-name differences. What still
    /// differs between KINDS is deliberate and named here.
    #[test]
    fn every_instance_of_a_kind_has_the_capabilities_of_its_kind() {
        for e in Engine::ALL {
            for lane in ["b", "gpu1", "0"] {
                let key = format!("{}:{lane}", e.name());
                let d = e.descriptor();
                assert_eq!(serves_chat(&key), d.serves_chat, "{key} chat");
                assert_eq!(is_user_job_backend(&key), d.user_job_backend, "{key} user job");
                assert_eq!(is_agent_probed(&key), d.agent_probed, "{key} probed");
                assert_eq!(exposes_vllm_metrics(&key), d.exposes_vllm_metrics, "{key} metrics");
                assert_eq!(serves_chat(e.name()), serves_chat(&key), "{key}");
                assert_eq!(is_user_job_backend(e.name()), is_user_job_backend(&key), "{key}");
                assert_eq!(is_agent_probed(e.name()), is_agent_probed(&key), "{key}");
                assert_eq!(exposes_vllm_metrics(e.name()), exposes_vllm_metrics(&key), "{key}");
            }
        }
        // vllm-secondary takes a user's job exactly as vllm does.
        assert!(is_user_job_backend("vllm") && is_user_job_backend("vllm:b") && is_user_job_backend("vllm-secondary") && is_user_job_backend("vllm-secondary:b"));
        // The one capability it does not share: the health probe cannot yet
        // reach it (see the table).
        assert!(is_agent_probed("vllm") && is_agent_probed("vllm:b") && !is_agent_probed("vllm-secondary"));
        // Differences between kinds that remain on purpose:
        // metrics: only the vLLM kinds, though llama.cpp and Ollama serve chat.
        assert!(exposes_vllm_metrics("vllm") && exposes_vllm_metrics("vllm-secondary") && !exposes_vllm_metrics("llamacpp"));
        // The harness probe takes `openai`, which no placement site knows.
        assert!(is_probe_backend("openai") && !serves_chat("openai") && Engine::from_name("openai").is_some_and(|e| !e.descriptor().placeable));
        // airllm is placeable and in no chat list.
        assert!(Engine::Airllm.descriptor().placeable && !serves_chat("airllm"));
    }

    #[test]
    fn a_lane_or_secondary_is_a_job_backend_and_a_lane_is_probed_but_other_kinds_are_neither() {
        for k in ["vllm", "vllm:b", "vllm:gpu1", "vllm-secondary", "vllm-secondary:b", "ollama", "llamacpp"] {
            assert!(is_user_job_backend(k), "{k}");
        }
        for k in ["vllm", "vllm:b", "vllm:gpu1", "ollama", "llamacpp"] {
            assert!(is_agent_probed(k), "{k}");
        }
        for k in ["airllm", "airllm:b", "reranker", "reranker:b", "harness", "embedding", "openai", "tei", "", "vllm:", ":b", "vllm:b:c", "vllm:B", "Vllm"] {
            assert!(!is_user_job_backend(k), "{k:?} job");
            assert!(!is_agent_probed(k), "{k:?} probe");
        }
    }

    /// Every engine is named with its value: a new engine, or a changed value,
    /// is a change to this list.
    #[test]
    fn every_engine_states_its_constrained_choice() {
        let stated = [
            ("vllm", "json_schema"),
            ("vllm-secondary", "json_schema"),
            ("ollama", "json_schema"),
            ("llamacpp", "json_schema"),
            ("airllm", "none"),
            ("reranker", "none"),
            ("decider", "native"),
            ("harness", "none"),
            ("embedding", "none"),
            ("openai", "none"),
        ];
        let table: Vec<(&str, &str)> = Engine::ALL.iter().map(|e| (e.name(), e.descriptor().constrained_choice.as_str())).collect();
        assert_eq!(table, stated);
        for (name, kind) in stated {
            for key in [name.to_string(), format!("{name}:b")] {
                assert_eq!(has_constrained_choice(&key), kind != "none", "{key}");
                assert_eq!(is_native_choice(&key), kind == "native", "{key}");
            }
        }
        for k in ["", ":", "vllm:", ":b", "vllm:b:c", "vllm:B", "Vllm", "rhaddon", "cloud-openai", "decider:", "Decider"] {
            assert!(!has_constrained_choice(k) && !is_native_choice(k), "{k:?} is no engine");
        }
    }

    /// A decider answers decisions and nothing else: no list a chat, a job, a
    /// probe or a metrics reader takes its engines from has it. It has no
    /// container to start, so no placement and no refusal names it.
    #[test]
    fn a_decider_is_only_a_decision_engine() {
        for key in ["decider", "decider:b"] {
            assert!(has_constrained_choice(key) && is_native_choice(key), "{key}");
            assert!(!serves_chat(key) && !is_user_job_backend(key) && !is_agent_probed(key), "{key}");
            assert!(!exposes_vllm_metrics(key) && !is_probe_backend(key), "{key}");
            assert!(check_placeable(key).is_err(), "{key}");
        }
        for list in [chat_kinds(), user_job_backends(), metrics_kinds(), probe_backends(), known_engines(), constrained_choice_engines()] {
            assert!(!list.contains(&"decider"), "{list:?}");
        }
    }

    #[test]
    fn a_candidate_without_constrained_choice_is_skipped() {
        let all = vec![(1, "airllm"), (2, "ollama"), (3, "rhaddon"), (4, "vllm:b"), (5, "reranker"), (6, "llamacpp"), (7, "vllm:")];
        let kept = with_constrained_choice(all, |c| c.1);
        assert_eq!(kept, [(2, "ollama"), (4, "vllm:b"), (6, "llamacpp")], "the rest are dropped and the order is kept");
        assert!(with_constrained_choice(vec![(1, "airllm"), (2, "openai")], |c| c.1).is_empty(), "none left is an empty list");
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
    fn a_user_job_names_an_inference_kind_or_a_lane_of_one() {
        let p = serde_json::json!({});
        for b in ["vllm", "ollama", "llamacpp", "vllm-secondary", "vllm:b", "vllm:gpu1", "vllm-secondary:b"] {
            assert!(crate::routes::admin::user_submit_refusal("inference", &p, Some(b), None, None, false).is_ok(), "{b}");
        }
        for b in ["airllm", "tensorrt", "reranker", "harness", "embedding", "openai", "vllm:", "vllm:b:c", "Vllm"] {
            match crate::routes::admin::user_submit_refusal("inference", &p, Some(b), None, None, false) {
                Err(crate::routes::AppError::BadRequest(m)) => assert!(m.contains("one of: vllm, vllm-secondary, ollama, llamacpp"), "{b}: {m}"),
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
