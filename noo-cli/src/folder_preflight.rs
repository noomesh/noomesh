// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo upgrade`'s check of the folders in the install's `noomesh.yaml`: does
//! every entry the next start mounts follow the folder rule
//! ([`crate::folder_entry`])? The start stops on one that does not, so the
//! upgrade says so first, before anything changes.
//!
//! Which entries count is the renderer's own answer
//! (`launch_render::refused_entries`). As with a `.env` that cannot be read
//! (`env_reading`), a file that cannot be read or parsed refuses nothing here.

use std::path::Path;

use crate::commands::launch_render::{refused_entries, RefusedEntry};
use crate::output::{fail_with, ExitCode};
use crate::Globals;

const HINT: &str = "correct the `host` or `mount` of each of these entries in that file, under `watched_folders.folders` or `workspace` \
    (docs/reference/config.md, 'The rule for a folder entry'); then run the upgrade again";

/// Refuse the upgrade while the `noomesh.yaml` of the install the CLI targets,
/// or of the standalone install, has an entry the start would stop on.
pub(crate) fn refuse_if_an_entry_is_refused(g: &Globals) {
    for path in noomesh_yamls() {
        let found = refused_in(&path);
        if !found.is_empty() {
            fail_with(g.json, ExitCode::Generic, "folder_entry_refused", &message(&path, &found), Some(HINT), fields(&found));
        }
    }
}

/// Say which folders in use `allowed_folders` does not cover, in the words of
/// the start. The upgrade goes on.
pub(crate) fn warn_of_folders_outside_the_list() {
    for path in noomesh_yamls() {
        for line in outside_in(&path) {
            crate::ui::say_err(&line);
        }
    }
}

fn outside_in(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    crate::allowed_folders::lines(&crate::allowed_folders::warnings_in(&text))
}

/// The `noomesh.yaml` of the install the CLI targets, and the standalone
/// install's when that is another.
fn noomesh_yamls() -> Vec<std::path::PathBuf> {
    let targeted = crate::envfile::repo_root().join("noomesh.yaml");
    let standalone = crate::envfile::standalone_home().map(|root| root.join("noomesh.yaml")).filter(|p| *p != targeted);
    std::iter::once(targeted).chain(standalone).collect()
}

fn refused_in(path: &Path) -> Vec<RefusedEntry> {
    std::fs::read_to_string(path).map(|text| refused_entries(&text)).unwrap_or_default()
}

/// The refusal: a first line, then the renderer's sentence for each entry.
fn message(path: &Path, found: &[RefusedEntry]) -> String {
    let entries = match found.len() {
        1 => "1 folder entry does not follow the folder rule".to_string(),
        n => format!("{n} folder entries do not follow the folder rule"),
    };
    let named: Vec<String> = found.iter().map(|r| format!("\n  {}", r.sentence())).collect();
    format!("{}: {entries} — the stack was not changed{}", path.display(), named.concat())
}

/// The refusal's own field of the `--json` object.
fn fields(found: &[RefusedEntry]) -> serde_json::Map<String, serde_json::Value> {
    let entries: Vec<serde_json::Value> = found.iter().map(|r| serde_json::json!({"entry": r.entry, "reason": r.why})).collect();
    let mut out = serde_json::Map::new();
    out.insert("entries".into(), entries.into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::launch_render::render_override;
    use serde_json::{json, Value};

    /// `doc` as YAML text, its characters outside ASCII written as escapes, so
    /// a reader gets each value back exactly.
    fn yaml(doc: &Value) -> String {
        let escaped = |c: char| if c.is_ascii() { c.to_string() } else { format!("\\u{:04x}", c as u32) };
        doc.to_string().chars().map(escaped).collect()
    }

    /// The upgrade refuses exactly when the start would stop, with the start's
    /// own sentence first, for every row of the shared case table in each
    /// place. Mutation: check a section that is off, skip one that is on, or
    /// walk the file here a second way.
    #[test]
    fn it_refuses_exactly_what_the_renderer_refuses() {
        let table: Value = serde_json::from_str(include_str!("../../tests/fixtures/folder_entry_cases.json")).expect("json");
        for case in table["cases"].as_array().expect("cases") {
            let mut value = case["value"].as_str().expect("a value").to_string();
            let pad_to = case["pad_to"].as_u64().unwrap_or(0) as usize;
            value.extend(std::iter::repeat_n('a', pad_to.saturating_sub(value.len())));
            let refused = case["refused"].is_string();
            let mut entry = json!({"host": "/srv/docs", "mount": "/user-dirs/docs"});
            entry[case["field"].as_str().expect("a field")] = json!(value);
            let mut workspace = entry.clone();
            workspace["enabled"] = json!(true);
            let mut off = entry.clone();
            off["enabled"] = json!(false);
            // A workspace without a host is one that is not set up.
            let workspace_refused = refused && workspace["host"] != json!("");
            for (place, doc, want) in [
                ("a folder", json!({"watched_folders": {"enabled": true, "folders": [entry]}}), refused),
                ("the workspace", json!({"workspace": workspace}), workspace_refused),
                ("a folder of a section that is off", json!({"watched_folders": {"enabled": false, "folders": [entry]}}), false),
                ("a workspace that is off", json!({"workspace": off}), false),
                ("a folder as plain text", json!({"watched_folders": {"enabled": true, "folders": [value]}}), false),
            ] {
                let text = yaml(&doc);
                let found = refused_entries(&text);
                assert_eq!(!found.is_empty(), want, "{place}: {}", case["name"]);
                let start = render_override(&text).err();
                assert_eq!(start, found.first().map(|r| (65, r.sentence())), "{place}: {}", case["name"]);
            }
        }
    }

    /// Every refused entry is named, not the first alone; a file that is not
    /// there or does not parse refuses nothing.
    #[test]
    fn each_refused_entry_has_its_line_and_its_json_object() {
        let dir = std::env::temp_dir().join(format!("noo-folder-preflight-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("noomesh.yaml");
        let _ = std::fs::remove_file(&path);
        assert!(refused_in(&path).is_empty(), "no file");
        for text in ["watched_folders: {enabled: \n", "", "workspace: {enabled: true, host: /srv/ws, mount: /workspace}\n"] {
            std::fs::write(&path, text).unwrap();
            assert!(refused_in(&path).is_empty(), "{text:?}");
        }
        let folders = "watched_folders: {enabled: true, folders: [{host: /srv/a, mount: /user-dirs/a}, {host: docs, mount: /user-dirs/b}]}\n";
        std::fs::write(&path, format!("{folders}workspace: {{enabled: true, host: /srv/ws, mount: /data}}\n")).unwrap();
        let found = refused_in(&path);
        let _ = std::fs::remove_dir_all(&dir);

        let text = message(Path::new("/srv/x/noomesh.yaml"), &found);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "/srv/x/noomesh.yaml: 2 folder entries do not follow the folder rule — the stack was not changed",
                "  noomesh.yaml, watched_folders.folders entry 2: host must be an absolute path, starting with '/': \"docs\"",
                "  noomesh.yaml, workspace: mount must be /user-dirs/<name> or /workspace, or a folder below one of them: \"/data\"",
            ]
        );
        assert!(message(&path, &found[..1]).contains(": 1 folder entry does not follow the folder rule — "));
        assert_eq!(
            Value::Object(fields(&found)),
            json!({"entries": [
                {"entry": "watched_folders.folders entry 2", "reason": "host must be an absolute path, starting with '/': \"docs\""},
                {"entry": "workspace", "reason": "mount must be /user-dirs/<name> or /workspace, or a folder below one of them: \"/data\""},
            ]})
        );
        assert!(HINT.contains("then run the upgrade again") && !HINT.contains("--"), "no flag skips it");
    }

    /// Mutation: drop the call, or let it end the upgrade. The folders in use
    /// that the list does not cover are named, and nothing is refused.
    #[test]
    fn a_folder_outside_the_list_is_a_warning() {
        let dir = crate::private_tmp::Dir::new("noo-folder-warning").expect("a folder");
        let path = dir.path().join("noomesh.yaml");
        assert!(outside_in(&path).is_empty(), "no file");
        std::fs::write(&path, "workspace: {enabled: true, host: /srv/noo-preflight-test/ws, mount: /workspace}\n").unwrap();
        let said = outside_in(&path);
        assert!(said.len() == 2 && said[0].contains("`noo folders allow /srv/noo-preflight-test/ws --write`"), "{said:?}");
        assert!(refused_in(&path).is_empty());

        let src = crate::test_src::own_code(include_str!("commands/upgrade.rs"));
        let up = crate::test_src::fn_body(&src, "pub fn upgrade(");
        let refusal = up.find("folder_preflight::refuse_if_an_entry_is_refused(g);").expect("the refusal");
        let warning = up.find("folder_preflight::warn_of_folders_outside_the_list();").expect("the warning");
        assert!(refusal < warning && !up[refusal..warning].contains('}'), "in the same block");
        let own = crate::test_src::own_code(include_str!("folder_preflight.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn warn_of_folders_outside_the_list(");
        assert!(body.contains("outside_in(&path)") && !body.contains("fail") && !body.contains("exit"), "{body}");
    }

    /// `fail_with` ends the process, so the order is read, not run: the check
    /// is before the channel step, both ways into the stack stage, and so the
    /// one place that moves the release pin.
    #[test]
    fn the_check_comes_before_the_stack_stage_and_the_pin() {
        let own = crate::test_src::own_code(include_str!("folder_preflight.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn refuse_if_an_entry_is_refused(");
        assert!(body.contains("refused_in(&path)") && body.contains("fail_with(g.json,") && body.contains("\"folder_entry_refused\""), "{body}");

        let src = crate::test_src::own_code(include_str!("commands/upgrade.rs"));
        let up = crate::test_src::fn_body(&src, "pub fn upgrade(");
        let guard = up.find("if !check_only {\n        crate::env_reading::").expect("the checks' block");
        let call = "crate::folder_preflight::refuse_if_an_entry_is_refused(g);";
        let check = guard + up[guard..].find(call).expect("the check");
        assert!(!up[guard..check].contains('}'), "in the same block: every form but `--check`");
        for later in ["if stage2 {", "super::channel::request(&chan)", "super::channel::run(", "swap_binary(", "run_fleet_stages("] {
            assert!(check < up.find(later).expect(later), "the check comes before {later}");
        }
        assert_eq!(src.matches("move_pin(g,").count(), 1);
        assert!(crate::test_src::fn_body(&src, "fn upgrade_stack(").contains("move_pin(g,"), "the stack stage alone moves the pin");
    }
}
