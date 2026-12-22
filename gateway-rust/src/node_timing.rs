// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `node_timing` in noomesh.yaml: node agent timings set once, here on the
//! controller, and delivered to every node.
//!
//! Delivery is desired-config (`GET /api/cluster/nodes/{id}/desired-config`),
//! the answer each node agent already fetches on every reconcile pass: its
//! `node_timing` key always carries every setting, the default where the file
//! names none. The agent applies them in the pass that fetched them, with no
//! restart, and checks the same limits again
//! (`node-agent-go/internal/reconcile/node_timing.go`). A write through the
//! config API also asks every node for a pass at once.
//!
//! Only the keys in [`SETTINGS`] are ever sent, each a whole number of
//! seconds within its limits, so the section cannot carry anything else to a
//! node. A value outside its limits, or a key that is not a setting, is refused
//! by name: a write answers 422 and nothing is stored, and one already in the
//! file is logged at start and not delivered (nodes get a setting's default).
//! Null is "not set" for any key, so a stray one can be taken out.
//!
//! The section is read from the live document (`AppState::config_yaml`), not
//! from the typed `AppConfig`: a write applies without a gateway restart, and
//! a value of the wrong type cannot fail the whole file.

use serde_json::Value;

/// The section's name in noomesh.yaml, and its key in desired-config.
pub(crate) const SECTION: &str = "node_timing";

/// One setting, in whole seconds.
struct Setting {
    key: &'static str,
    default: u64,
    lowest: u64,
    highest: u64,
}

/// Every setting there is. The defaults and limits are the agent's own
/// (`leftoverGrace`, `defaultInterval` and the limits in its
/// `reconcile/node_timing.go`).
const SETTINGS: &[Setting] = &[
    // How long a backend container the adopted runtime replaced is kept
    // before the agent removes it. Three consecutive passes are always needed
    // as well; that is not a setting.
    Setting { key: "leftover_grace_secs", default: 600, lowest: 120, highest: 86400 },
    // How often a reconcile pass runs when no event asks for one. The highest
    // is the default: a setting only brings the fallback pass sooner.
    Setting { key: "reconcile_every_secs", default: 300, lowest: 30, highest: 300 },
];

impl Setting {
    /// The value to use for `v`, or why it is refused.
    fn check(&self, v: &Value) -> Result<u64, String> {
        match v.as_u64() {
            Some(n) if (self.lowest..=self.highest).contains(&n) => Ok(n),
            _ => Err(format!(
                "{SECTION}.{} out of range: {v} (allowed {} to {} whole seconds)",
                self.key, self.lowest, self.highest
            )),
        }
    }
}

/// Everything in `section` that is refused, by name: a setting's value with its
/// range, then a key that is not a setting with the ones that are. Null, for
/// the section or for any key, is "not set".
fn refusals(section: &Value) -> Vec<String> {
    match section {
        Value::Null => Vec::new(),
        Value::Object(m) => {
            let set = || m.iter().filter(|(_, v)| !v.is_null());
            let known = |key: &str| SETTINGS.iter().find(|s| s.key == key);
            let values = set().filter_map(|(k, v)| known(k).and_then(|s| s.check(v).err()));
            let strays = set().filter(|(k, _)| known(k).is_none()).map(|(k, _)| {
                let names: Vec<&str> = SETTINGS.iter().map(|s| s.key).collect();
                format!("{SECTION}.{k} is not a setting (the settings are {})", names.join(" and "))
            });
            values.chain(strays).collect()
        }
        other => vec![format!("{SECTION} is not an object of settings: {other}")],
    }
}

/// The refusal, if a write to `section` sets a timing outside its limits or a
/// key that is not a setting. The config routes call it before anything is
/// written.
pub(crate) fn write_refused(section: &str, body: &Value) -> Option<String> {
    if section != SECTION {
        return None;
    }
    refusals(body).into_iter().next()
}

/// What the file already holds that is refused, for the log at start.
pub(crate) fn load_refusals(config: &Value) -> Vec<String> {
    config.get(SECTION).map(refusals).unwrap_or_default()
}

/// What desired-config carries: every setting, the default for one that is not
/// set or is refused.
pub(crate) fn delivered(config: &Value) -> Value {
    let section = config.get(SECTION);
    SETTINGS
        .iter()
        .map(|s| {
            let secs = section.and_then(|m| m.get(s.key)).and_then(|v| s.check(v).ok()).unwrap_or(s.default);
            (s.key.to_string(), Value::from(secs))
        })
        .collect::<serde_json::Map<String, Value>>()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shipped() -> Value {
        json!({"leftover_grace_secs": 600, "reconcile_every_secs": 300})
    }

    /// No section, an empty one and nulls are the shipped defaults, sent in
    /// full. Mutation: change a default.
    #[test]
    fn nothing_set_delivers_the_defaults() {
        for c in [
            json!({}),
            json!({"node_timing": {}}),
            json!({"node_timing": null}),
            json!({"node_timing": {"leftover_grace_secs": null}}),
        ] {
            assert_eq!(delivered(&c), shipped(), "{c}");
            assert!(load_refusals(&c).is_empty(), "{c}");
        }
    }

    /// The path of `noo config set node_timing '<json>'`: written as YAML, read
    /// back as the live document, delivered. The delivered text is the one the
    /// agent's `TestADeliveredTimingIsInForceAndReported` applies.
    #[test]
    fn a_set_value_is_delivered_and_the_other_keeps_its_default() {
        let read_back = |section: Value| -> Value {
            let text = serde_yaml::to_string(&json!({"node_timing": section})).expect("yaml text");
            let y: serde_yaml::Value = serde_yaml::from_str(&text).expect("parses");
            serde_json::to_value(y).expect("json")
        };
        let both = delivered(&read_back(json!({"leftover_grace_secs": 120, "reconcile_every_secs": 30})));
        assert_eq!(both.to_string(), r#"{"leftover_grace_secs":120,"reconcile_every_secs":30}"#);
        assert_eq!(
            delivered(&read_back(json!({"reconcile_every_secs": 60}))),
            json!({"leftover_grace_secs": 600, "reconcile_every_secs": 60})
        );
    }

    /// Mutation: move a limit, or name the wrong key.
    #[test]
    fn a_write_outside_the_limits_is_refused_by_name_with_the_range() {
        let refused = |key: &str, v: Value| {
            let mut one = serde_json::Map::new();
            one.insert(key.to_string(), v);
            write_refused(SECTION, &Value::Object(one))
        };
        assert_eq!(
            refused("leftover_grace_secs", json!(119)).as_deref(),
            Some("node_timing.leftover_grace_secs out of range: 119 (allowed 120 to 86400 whole seconds)")
        );
        assert_eq!(
            refused("reconcile_every_secs", json!(301)).as_deref(),
            Some("node_timing.reconcile_every_secs out of range: 301 (allowed 30 to 300 whole seconds)")
        );
        for v in [json!(86401), json!(0), json!(-1), json!(150.5), json!("180"), json!(true), json!([])] {
            assert!(refused("leftover_grace_secs", v.clone()).is_some(), "{v}");
        }
        assert!(refused("reconcile_every_secs", json!(29)).is_some());
        for (key, v) in [("leftover_grace_secs", 120), ("leftover_grace_secs", 86400), ("reconcile_every_secs", 30), ("reconcile_every_secs", 300)] {
            assert_eq!(refused(key, json!(v)), None, "{key} {v}");
        }
        // Null takes a setting back; the section must be an object; another
        // section is not this check's business.
        assert_eq!(refused("leftover_grace_secs", Value::Null), None);
        assert!(write_refused(SECTION, &json!(5)).is_some());
        assert_eq!(write_refused("alerts", &json!({"leftover_grace_secs": 1})), None);
    }

    /// A refused value already in the file is named for the log and never
    /// delivered: its default is, and the good one beside it stands.
    #[test]
    fn a_refused_value_in_the_file_is_named_and_never_delivered() {
        let c = json!({"node_timing": {"leftover_grace_secs": 5, "reconcile_every_secs": 60}});
        assert_eq!(load_refusals(&c), ["node_timing.leftover_grace_secs out of range: 5 (allowed 120 to 86400 whole seconds)"]);
        assert_eq!(delivered(&c), json!({"leftover_grace_secs": 600, "reconcile_every_secs": 60}));
        let c = json!({"node_timing": "soon"});
        assert_eq!(load_refusals(&c).len(), 1);
        assert_eq!(delivered(&c), shipped());
    }

    /// Nothing but the settings is delivered, whatever else the file's section
    /// holds; each other key is named for the log at start.
    #[test]
    fn only_the_settings_reach_a_node() {
        let c = json!({"node_timing": {"models_dir": "/etc", "leftover_grace_sec": 120, "reconcile_every_secs": 60}});
        assert_eq!(delivered(&c), json!({"leftover_grace_secs": 600, "reconcile_every_secs": 60}));
        let mut named = load_refusals(&c);
        named.sort();
        assert_eq!(named, [
            "node_timing.leftover_grace_sec is not a setting (the settings are leftover_grace_secs and reconcile_every_secs)",
            "node_timing.models_dir is not a setting (the settings are leftover_grace_secs and reconcile_every_secs)",
        ]);
    }

    /// A key that is not a setting is refused, also beside a good one; null
    /// takes a stored one out. Mutation: drop the stray keys from `refusals`,
    /// or refuse a null one.
    #[test]
    fn a_key_that_is_not_a_setting_is_refused_unless_it_is_null() {
        let why = write_refused(SECTION, &json!({"reconcile_every_secs": 60, "leftover_grace_sec": 120}));
        assert_eq!(
            why.as_deref(),
            Some("node_timing.leftover_grace_sec is not a setting (the settings are leftover_grace_secs and reconcile_every_secs)")
        );
        assert_eq!(write_refused(SECTION, &json!({"leftover_grace_sec": null, "reconcile_every_secs": 60})), None);
    }

    /// Desired-config carries the live document's settings, both config write
    /// routes check before writing and then ask the nodes for a pass only when
    /// what is delivered changed, and what the file holds that is refused is
    /// logged at start. Source pins: an accepted write needs a config file, a
    /// database and nodes.
    #[test]
    fn the_settings_are_wired_to_delivery_both_write_routes_and_the_start() {
        let cluster = crate::test_src::own_code(include_str!("routes/cluster.rs"));
        assert!(cluster.contains("body[crate::node_timing::SECTION] = crate::node_timing::delivered(&*state.config_yaml.read().await);"));
        let settings = crate::test_src::own_code(include_str!("routes/settings.rs"));
        for f in ["async fn config_update_section(", "async fn settings_update("] {
            let h = crate::test_src::fn_body(&settings, f);
            let check = h.find("crate::node_timing::write_refused(").unwrap_or_else(|| panic!("{f} checks the limits"));
            let before = h
                .find("let timing_before = crate::node_timing::delivered(&*state.config_yaml.read().await);")
                .unwrap_or_else(|| panic!("{f} reads what is delivered before the write"));
            let write = h.find("mutate_config(").unwrap_or_else(|| panic!("{f} writes"));
            let nudge = h
                .find("if crate::node_timing::delivered(&config) != timing_before {\n        super::cluster::nudge_every_node(&state).await;")
                .unwrap_or_else(|| panic!("{f} asks for a pass when it changed"));
            assert!(check < before && before < write && write < nudge, "{f}");
        }
        assert!(crate::test_src::own_code(include_str!("main.rs")).contains("crate::node_timing::load_refusals(&yaml)"));
    }
}
