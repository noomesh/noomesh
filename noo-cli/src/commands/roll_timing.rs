// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `roll_timing` in the install's noomesh.yaml: how long the node phase of a
//! roll holds a node back for the others of its groups
//! ([`super::roll_stagger`]), and how long the staged nodes then have to
//! report.
//!
//! The section has the shape of `node_timing` (the gateway's
//! `node_timing.rs`): whole seconds, each within a range, null is "not set",
//! and a value outside its range or a key that is not a setting is refused by
//! name. Its one reader is this CLI, so the CLI holds the ranges: `noo config
//! set roll_timing` is checked before the write is sent, and `noo upgrade`
//! checks what the file holds before it stages anything. The file is read once
//! per roll; no restart is involved.
//!
//! Like `cluster.postgres_memory`, it is never an environment variable. A roll
//! that runs with a value other than the default says so once
//! ([`for_roll`]).

use std::path::Path;

use serde_json::Value;

/// The section's name in noomesh.yaml.
pub(crate) const SECTION: &str = "roll_timing";

/// One setting, in whole seconds.
struct Setting {
    key: &'static str,
    default: u64,
    lowest: u64,
    highest: u64,
}

/// How long a node is held back for another one to report applying. The
/// controller asks a node to fetch as soon as its bundle is staged; the lowest
/// leaves that fetch one more tick of the node's own timer (about 100 s).
const APPLY: Setting = Setting { key: "apply_wait_secs", default: super::roll_stagger::APPLY_BUDGET_SECS, lowest: 120, highest: 7200 };

/// How long it is then held back for that node to serve. The lowest is one
/// interval of the controller's reachability probe (120 s) and two heartbeats:
/// a node counts as back only on a probe made after it was staged, so under
/// that the wait would run out on nodes that are well.
const SERVE: Setting = Setting { key: "serve_wait_secs", default: super::roll_stagger::SERVING_BUDGET_SECS, lowest: 180, highest: 7200 };

/// How long the staged nodes have to report applying, once all are staged. A
/// node that has not reported by then counts as failed, so the lowest is past
/// the point where the wait says a node has not fetched yet
/// ([`super::provision::SLOW_TIMER_WARN_SECS`], 150 s).
const REPORT: Setting = Setting { key: "report_wait_secs", default: 600, lowest: 180, highest: 7200 };

/// Every setting there is.
const SETTINGS: [&Setting; 3] = [&APPLY, &SERVE, &REPORT];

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

    /// The value `section` gives, the default when it gives none.
    fn read(&self, section: &Value) -> Result<u64, String> {
        match section.get(self.key) {
            None | Some(Value::Null) => Ok(self.default),
            Some(v) => self.check(v),
        }
    }
}

/// The waits of one roll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RollTiming {
    /// How long a node is held back until a pending one reports applying, or
    /// for a member of its groups that is away without having been staged.
    pub apply_wait_secs: u64,
    /// How long it is held back after that report until the group is served.
    pub serve_wait_secs: u64,
    /// How long the staged nodes have to report applying, from when the last
    /// of them was staged; the same again for a second round, and for the
    /// Macs restaged with their leaves.
    pub report_wait_secs: u64,
}

impl Default for RollTiming {
    fn default() -> RollTiming {
        RollTiming { apply_wait_secs: APPLY.default, serve_wait_secs: SERVE.default, report_wait_secs: REPORT.default }
    }
}

impl RollTiming {
    /// The timing `section` (the section's own value) sets, or why it is
    /// refused.
    fn from_section(section: &Value) -> Result<RollTiming, String> {
        match section {
            Value::Null => return Ok(RollTiming::default()),
            Value::Object(m) => {
                if let Some((k, _)) = m.iter().find(|(k, v)| !v.is_null() && SETTINGS.iter().all(|s| s.key != k.as_str())) {
                    let names: Vec<&str> = SETTINGS.iter().map(|s| s.key).collect();
                    return Err(format!("{SECTION}.{k} is not a setting (the settings are {})", names.join(", ")));
                }
            }
            other => return Err(format!("{SECTION} is not an object of settings: {other}")),
        }
        Ok(RollTiming {
            apply_wait_secs: APPLY.read(section)?,
            serve_wait_secs: SERVE.read(section)?,
            report_wait_secs: REPORT.read(section)?,
        })
    }

    /// The timing a noomesh.yaml text sets. A text without the section, or
    /// one that does not parse, sets none, as for the other settings the CLI
    /// reads there.
    fn from_yaml(yaml: &str) -> Result<RollTiming, String> {
        let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(yaml) else { return Ok(RollTiming::default()) };
        let Some(section) = doc.get(SECTION) else { return Ok(RollTiming::default()) };
        let section = serde_json::to_value(section).map_err(|e| format!("{SECTION} is not an object of settings: {e}"))?;
        RollTiming::from_section(&section)
    }

    /// The settings that are not at their default: (key, value, default).
    fn changed(&self) -> Vec<(&'static str, u64, u64)> {
        [(&APPLY, self.apply_wait_secs), (&SERVE, self.serve_wait_secs), (&REPORT, self.report_wait_secs)]
            .into_iter()
            .filter(|(s, secs)| *secs != s.default)
            .map(|(s, secs)| (s.key, secs, s.default))
            .collect()
    }

    /// The line for a roll that does not run on the defaults.
    fn line(&self) -> Option<String> {
        let changed = self.changed();
        if changed.is_empty() {
            return None;
        }
        let list: Vec<String> = changed.iter().map(|(k, secs, default)| format!("{k} {secs} s (default {default} s)")).collect();
        Some(format!("{SECTION} in noomesh.yaml sets this roll's waits: {}", list.join(", ")))
    }

    /// The `--json` row for the same: every wait in force, and which of them
    /// are not the default.
    fn json(&self) -> Option<Value> {
        let changed: Vec<&str> = self.changed().iter().map(|(k, _, _)| *k).collect();
        (!changed.is_empty()).then(|| serde_json::json!({ SECTION: {
            "apply_wait_secs": self.apply_wait_secs,
            "serve_wait_secs": self.serve_wait_secs,
            "report_wait_secs": self.report_wait_secs,
            "not_default": changed,
        }}))
    }
}

/// The timing of a roll that starts now, from the noomesh.yaml at `path` (the
/// defaults without one), with the one line it prints when a wait is not the
/// default: the row with `json`, else the words. `Err` is why the roll is
/// refused.
pub(crate) fn for_roll(path: &Path, json: bool) -> Result<(RollTiming, Option<String>), String> {
    let timing = RollTiming::from_yaml(&std::fs::read_to_string(path).unwrap_or_default())
        .map_err(|why| format!("roll refused: {why}"))?;
    let said = if json { timing.json().map(|row| row.to_string()) } else { timing.line() };
    Ok((timing, said))
}

/// The refusal, if `noo config set <section> <body>` would write a roll timing
/// that a roll refuses. Another section is not this check's business.
pub(crate) fn write_refused(section: &str, body: &Value) -> Option<String> {
    if section != SECTION {
        return None;
    }
    RollTiming::from_section(body).err()
}

/// A bound in words: `15 min`, or `200 s` when it is not whole minutes.
pub(crate) fn wait_words(secs: u64) -> String {
    if secs.is_multiple_of(60) { format!("{} min", secs / 60) } else { format!("{secs} s") }
}

/// [`wait_words`], short: `10m`, or `200s`.
pub(crate) fn wait_short(secs: u64) -> String {
    if secs.is_multiple_of(60) { format!("{}m", secs / 60) } else { format!("{secs}s") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// No section, an empty one, nulls and a text that does not parse are the
    /// shipped waits, and nothing is said. Mutation: change a default.
    #[test]
    fn nothing_set_is_the_shipped_waits_and_says_nothing() {
        for yaml in ["", "cluster:\n  monitoring: lean\n", "roll_timing:\n", "roll_timing: {}\n", "roll_timing:\n  apply_wait_secs: null\n", "a: [\n"] {
            let t = RollTiming::from_yaml(yaml).expect("nothing to refuse");
            assert_eq!((t.apply_wait_secs, t.serve_wait_secs, t.report_wait_secs), (600, 900, 600), "{yaml:?}");
            assert_eq!((t.line(), t.json()), (None, None), "{yaml:?}");
        }
        for json in [false, true] {
            assert_eq!(for_roll(Path::new("/nonexistent/noomesh.yaml"), json), Ok((RollTiming::default(), None)));
        }
    }

    /// Each key sets its own wait and leaves the others. Mutation: read
    /// `APPLY` for `report_wait_secs` in `from_section`.
    #[test]
    fn a_set_value_is_read_and_the_others_keep_their_default() {
        let read = |yaml: &str| RollTiming::from_yaml(yaml).map(|t| (t.apply_wait_secs, t.serve_wait_secs, t.report_wait_secs));
        assert_eq!(read("roll_timing:\n  apply_wait_secs: 120\n"), Ok((120, 900, 600)));
        assert_eq!(read("roll_timing:\n  serve_wait_secs: 200\n"), Ok((600, 200, 600)));
        assert_eq!(read("roll_timing:\n  report_wait_secs: 180\n"), Ok((600, 900, 180)));
        assert_eq!(read("roll_timing:\n  apply_wait_secs: 7200\n  serve_wait_secs: 180\n"), Ok((7200, 180, 600)));
    }

    /// A roll that is not on the defaults says which wait differs, in the line
    /// and in the row. Mutation: drop the `filter` in `changed`.
    #[test]
    fn only_a_wait_that_is_not_the_default_is_said() {
        let t = RollTiming { serve_wait_secs: 200, ..RollTiming::default() };
        assert_eq!(t.line().as_deref(), Some("roll_timing in noomesh.yaml sets this roll's waits: serve_wait_secs 200 s (default 900 s)"));
        assert_eq!(t.json(), Some(json!({"roll_timing": {"apply_wait_secs": 600, "serve_wait_secs": 200, "report_wait_secs": 600, "not_default": ["serve_wait_secs"]}})));
        let all = RollTiming { apply_wait_secs: 120, serve_wait_secs: 200, report_wait_secs: 180 };
        assert_eq!(all.json().unwrap()["roll_timing"]["not_default"], json!(["apply_wait_secs", "serve_wait_secs", "report_wait_secs"]));
    }

    /// Out of range, not whole seconds, a key that is not a setting and a
    /// section that is not an object are refused by name, in the file and in a
    /// write. Mutation: lower a `lowest`, or drop the unknown-key check.
    #[test]
    fn a_value_outside_its_range_is_refused_by_name() {
        assert_eq!(
            RollTiming::from_yaml("roll_timing:\n  apply_wait_secs: 119\n"),
            Err("roll_timing.apply_wait_secs out of range: 119 (allowed 120 to 7200 whole seconds)".to_string())
        );
        assert_eq!(
            RollTiming::from_yaml("roll_timing:\n  serve_wait_secs: 179\n"),
            Err("roll_timing.serve_wait_secs out of range: 179 (allowed 180 to 7200 whole seconds)".to_string())
        );
        assert_eq!(
            RollTiming::from_yaml("roll_timing:\n  report_wait_secs: 179\n"),
            Err("roll_timing.report_wait_secs out of range: 179 (allowed 180 to 7200 whole seconds)".to_string())
        );
        for v in [json!(0), json!(7201), json!(-1), json!(200.5), json!("200"), json!(true)] {
            for key in ["apply_wait_secs", "serve_wait_secs", "report_wait_secs"] {
                let mut one = serde_json::Map::new();
                one.insert(key.to_string(), v.clone());
                let why = write_refused(SECTION, &Value::Object(one)).unwrap_or_else(|| panic!("{key} {v} is taken"));
                assert!(why.starts_with(&format!("roll_timing.{key} out of range: {v} ")), "{why}");
            }
        }
        assert_eq!(
            write_refused(SECTION, &json!({"apply_wait": 200})).as_deref(),
            Some("roll_timing.apply_wait is not a setting (the settings are apply_wait_secs, serve_wait_secs, report_wait_secs)")
        );
        assert!(write_refused(SECTION, &json!(200)).is_some());
        assert_eq!(write_refused(SECTION, &json!({"apply_wait_secs": 120, "apply_wait": null})), None);
        assert_eq!(write_refused("alerts", &json!({"apply_wait_secs": 1})), None);
    }

    #[test]
    fn a_bound_is_said_in_minutes_when_it_is_whole_minutes() {
        assert_eq!((wait_words(900).as_str(), wait_words(120).as_str(), wait_words(200).as_str()), ("15 min", "2 min", "200 s"));
        assert_eq!((wait_short(600).as_str(), wait_short(200).as_str()), ("10m", "200s"));
    }
}
