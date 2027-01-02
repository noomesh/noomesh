// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `GET /api/cluster/engines`: the engine registry, read-only.
//!
//! What `noo cluster place` validates an engine name against. The body names
//! no node, no account and no secret: it is the compiled-in table of
//! `crate::engine`, the same for every caller.

use axum::Json;
use serde_json::Value;

/// GET /api/cluster/engines: the engines this gateway knows, each with its
/// name and capabilities, under a `schema` number. A user-tier account does
/// not reach it (a GET under `/api/cluster` outside the user read list is the
/// operator tier's), the same gate as `/api/cluster/model-classes`.
pub(crate) async fn engines_get() -> Json<Value> {
    Json(crate::engine::registry_json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{known_engines, ConstrainedChoice, Engine};

    #[tokio::test]
    async fn the_route_serves_every_registry_engine_with_its_descriptor_values() {
        let Json(body) = engines_get().await;
        assert_eq!(body["schema"], 1);
        let rows = body["engines"].as_array().expect("engines is a list");
        assert_eq!(rows.len(), Engine::ALL.len());
        for (row, e) in rows.iter().zip(Engine::ALL) {
            let d = e.descriptor();
            assert_eq!(row["name"], d.name);
            assert_eq!(row["placeable"], d.placeable, "{}", d.name);
            assert_eq!(row["removed"], d.removed, "{}", d.name);
            assert_eq!(row["serves_chat"], d.serves_chat, "{}", d.name);
            assert_eq!(row["user_job_backend"], d.user_job_backend, "{}", d.name);
            assert_eq!(row["agent_probed"], d.agent_probed, "{}", d.name);
            assert_eq!(row["exposes_vllm_metrics"], d.exposes_vllm_metrics, "{}", d.name);
            assert_eq!(row["harness_probe_wire"], d.harness_probe_wire, "{}", d.name);
            assert_eq!(row["constrained_choice"], d.constrained_choice != ConstrainedChoice::No, "{}", d.name);
            assert_eq!(row["constrained_choice_kind"], d.constrained_choice.as_str(), "{}", d.name);
            assert_eq!(row.as_object().unwrap().len(), 10, "{}: name, eight capabilities and how the last is held", d.name);
        }
    }

    /// The rule a client applies to the rows is the registry's own list.
    #[tokio::test]
    async fn placeable_and_not_removed_is_the_known_engines() {
        let Json(body) = engines_get().await;
        let placeable: Vec<&str> = body["engines"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["placeable"] == true && r["removed"] == false)
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(placeable, known_engines());
    }

    #[test]
    fn the_route_is_registered_once_and_is_read_only() {
        let cluster = include_str!("cluster.rs");
        assert_eq!(cluster.matches("\"/api/cluster/engines\"").count(), 1);
        assert!(cluster.contains("\"/api/cluster/engines\", get(super::engines::engines_get)"));
        let own = crate::test_src::own_code(include_str!("engines.rs"));
        assert!(!own.contains("State(") && !own.contains("AppState"), "the registry needs no state");
    }
}
