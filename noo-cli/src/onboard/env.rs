// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `.env` read / update / sectioned-write — the load-bearing, pure part of the
//! wizard. Faithful port of `onboard/helpers.py::_update_env`/`_read_env_key`
//! and `step_environment.py`'s sectioned writer so re-runs stay idempotent and
//! the key names + file format match Python byte-for-byte.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Read the whole `.env` into an ordered list of `(key, value)` pairs,
/// skipping comments/blanks. A line is taken apart by
/// `envfile::env_assignment`, so the key is the one the CLI loads, an
/// `export ` before it left out. Later duplicate keys win on lookup but order
/// of first appearance is preserved. The value is the line's own text, quotes
/// and comment included, so a file written from it says what it said:
/// `envfile::env_value` gives the value it stands for.
pub fn read_env_pairs(path: &Path) -> Vec<(String, String)> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    content.lines().filter_map(crate::envfile::env_assignment).map(|(k, raw)| (k.to_string(), raw.trim().to_string())).collect()
}

/// Merge existing pairs into a map keyed by name (last value wins), preserving
/// first-seen order for the "Other" section of the sectioned writer.
pub fn env_map(path: &Path) -> (BTreeMap<String, String>, Vec<String>) {
    let mut map = BTreeMap::new();
    let mut order = Vec::new();
    for (k, v) in read_env_pairs(path) {
        if !map.contains_key(&k) {
            order.push(k.clone());
        }
        map.insert(k, v);
    }
    (map, order)
}

/// Give `k` the value `v` in an [`env_map`]: as the text `envfile::env_text`
/// writes for it, or, when the line there has that value already, as it is.
pub fn put(map: &mut BTreeMap<String, String>, order: &mut Vec<String>, k: &str, v: &str) -> Result<(), String> {
    if map.get(k).is_some_and(|text| crate::envfile::env_value(text) == v) {
        return Ok(());
    }
    let text = crate::envfile::env_text(v)?;
    if map.insert(k.to_string(), text).is_none() {
        order.push(k.to_string());
    }
    Ok(())
}

/// The secret-class values [`read_env_pairs`] has for `keys`, as the last line
/// of each has them, a ` #` included. They go into the encrypted store, which
/// has no comments: what stands behind a ` #` may be part of the secret.
pub fn last_texts(pairs: &[(String, String)], keys: &[String]) -> Vec<(String, String)> {
    keys.iter().filter_map(|key| pairs.iter().rev().find(|(k, _)| k == key).cloned()).collect()
}

/// Read a single key, by the rule the CLI loads `.env` with
/// (`envfile::dotenv_last`). `''` when absent.
pub fn read_env_key(path: &Path, key: &str) -> String {
    std::fs::read_to_string(path).ok().and_then(|text| crate::envfile::dotenv_last(&text, key)).unwrap_or_default()
}

/// Delete every `KEY=…` line. A BLANKED slot is not enough for a retired
/// flag: the launcher's refusal greps `^KEY=` and matches `KEY=` too.
/// Returns whether anything was removed.
pub fn remove_env_key(path: &Path, key: &str) -> std::io::Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let content = std::fs::read_to_string(path)?;
    let eq = format!("{key}=");
    let sp = format!("{key} =");
    let kept: Vec<&str> = content
        .lines()
        .filter(|l| { let s = l.trim_start(); !(s.starts_with(&eq) || s.starts_with(&sp)) })
        .collect();
    let removed = kept.len() != content.lines().count();
    if removed {
        let mut out = kept.join("\n");
        out.push('\n');
        std::fs::write(path, out)?;
    }
    Ok(removed)
}

/// The retired-.env-key list: `KEY|what replaced it`, `#` comments. One
/// file, `scripts/retired-env-keys`, read by the launcher's WARN and by
/// `noo onboard --only env`.
pub fn parse_retired_keys(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('|'))
        .map(|(k, n)| (k.trim().to_string(), n.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

/// The list as shipped: the copy embedded in this binary, else the checkout's.
pub fn retired_env_keys() -> Vec<(String, String)> {
    let embedded = crate::onboard::standalone::STANDALONE_ASSETS.iter()
        .find(|(rel, _, _)| *rel == "scripts/retired-env-keys")
        .and_then(|(_, bytes, _)| std::str::from_utf8(bytes).ok().map(str::to_string));
    let text = embedded
        .or_else(|| std::fs::read_to_string(crate::envfile::repo_root().join("scripts/retired-env-keys")).ok())
        .unwrap_or_default();
    parse_retired_keys(&text)
}

/// Which of `retired` the `.env` at `path` still sets (a `KEY=` line).
pub fn retired_keys_set(path: &Path, retired: &[(String, String)]) -> Vec<(String, String)> {
    let Ok(content) = std::fs::read_to_string(path) else { return Vec::new() };
    retired.iter()
        .filter(|(k, _)| content.lines().any(|l| {
            let s = l.trim_start();
            s.starts_with(&format!("{k}=")) || s.starts_with(&format!("{k} ="))
        }))
        .cloned()
        .collect()
}

/// Back `.env` up as `.env.bak_<ts>` (same directory, same permissions), then
/// delete every line of the given keys. Returns the backup path. Touches
/// nothing else — never `secrets/env.sops`.
pub fn remove_retired_keys(path: &Path, keys: &[String], ts: &str) -> std::io::Result<PathBuf> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| ".env".into());
    let backup = path.with_file_name(format!("{name}.bak_{ts}"));
    std::fs::copy(path, &backup)?;
    for k in keys {
        remove_env_key(path, k)?;
    }
    Ok(backup)
}

/// Update or append `key=value` in place, preserving all other lines: every
/// line that assigns `key` is replaced; appends if there is none; writes
/// joined with `\n` + a trailing newline. The value is written with
/// `envfile::env_text`, so [`read_env_key`] and compose read it back as given.
pub fn update_env_key(path: &Path, key: &str, value: &str) -> std::io::Result<()> {
    let value = crate::envfile::env_text(value).map_err(|why| std::io::Error::new(std::io::ErrorKind::InvalidInput, why))?;
    if !path.exists() {
        return std::fs::write(path, format!("{key}={value}\n"));
    }
    let content = std::fs::read_to_string(path)?;
    let mut found = false;
    let mut new_lines: Vec<String> = Vec::new();
    for line in content.lines() {
        if crate::envfile::env_line_sets(line, key) {
            new_lines.push(format!("{key}={value}"));
            found = true;
        } else {
            new_lines.push(line.to_string());
        }
    }
    if !found {
        new_lines.push(format!("{key}={value}"));
    }
    let mut body = new_lines.join("\n");
    body.push('\n');
    std::fs::write(path, body)
}

/// Section layout matching `step_environment.py`'s `sections` list exactly.
const SECTIONS: &[(&str, &[&str])] = &[
    (
        "Node identity",
        &[
            "NODE_ID", "NODE_IP", "CLUSTER_MODE", "NODE_TIER", "GPU_MODEL", "VRAM_GB",
            "CONTROLLER_URL", "IS_ARM",
        ],
    ),
    ("Storage", &["NOO_DATA_ROOT"]),
    (
        "Backend settings",
        &[
            "VLLM_MODEL", "GPU_MEM_UTIL", "LLAMACPP_MODEL", "N_GPU_LAYERS", "N_CTX",
            "AIRLLM_MODEL", "MAX_VRAM_GB",
        ],
    ),
    ("Monitoring", &["GRAFANA_PASSWORD", "NOO_GRAFANA_BIND_ADDR"]),
    (
        "API keys",
        &["HF_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"],
    ),
    (
        "Channels",
        &[
            "TELEGRAM_BOT_TOKEN", "WHATSAPP_TOKEN",
            "WHATSAPP_PHONE_ID", "WHATSAPP_VERIFY_TOKEN", "WHATSAPP_APP_SECRET",
            "NGROK_DOMAIN", "GOOGLE_CHAT_KEY_FILE",
            "GOOGLE_CHAT_CREDENTIALS", "GOOGLE_CHAT_PROJECT_ID",
            "GOOGLE_CHAT_BEARER_TOKEN",
        ],
    ),
];

/// Render the sectioned `.env` body from a merged key→value map, matching
/// `step_environment.py`'s writer: header with a timestamp, grouped sections
/// (only non-empty keys emitted), then an "Other" block for anything left, in
/// first-seen order. `now` is the `%Y-%m-%d %H:%M:%S` stamp (injectable for
/// deterministic tests).
pub fn render_sectioned(
    merged: &BTreeMap<String, String>,
    order: &[String],
    now: &str,
) -> String {
    let mut lines: Vec<String> = vec![
        "# Noomesh Node Configuration".to_string(),
        format!("# Generated by 'noo onboard' on {now}"),
        String::new(),
    ];
    let mut written: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (section_name, keys) in SECTIONS {
        let mut section_lines: Vec<String> = Vec::new();
        for k in *keys {
            if let Some(v) = merged.get(*k) {
                if !v.is_empty() {
                    section_lines.push(format!("{k}={v}"));
                    written.insert((*k).to_string());
                }
            }
        }
        if !section_lines.is_empty() {
            lines.push(format!("# {section_name}"));
            lines.extend(section_lines);
            lines.push(String::new());
        }
    }
    // Remaining keys not placed in a section, in first-seen order.
    let mut remaining: Vec<String> = Vec::new();
    for k in order {
        if written.contains(k) {
            continue;
        }
        if let Some(v) = merged.get(k) {
            if !v.is_empty() {
                remaining.push(format!("{k}={v}"));
            }
        }
    }
    if !remaining.is_empty() {
        lines.push("# Other".to_string());
        lines.extend(remaining);
        lines.push(String::new());
    }
    let mut body = lines.join("\n");
    body.push('\n');
    body
}

#[cfg(test)]
mod tests {
    #[test]
    fn remove_env_key_deletes_set_and_blank_lines() {
        let d = std::env::temp_dir().join(format!("noo-rek-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let f = d.join(".env");
        std::fs::write(&f, "A=1\nNOO_TRELLION_ENABLED=1\nB=2\nNOO_TRELLION_ENABLED=\n").unwrap();
        assert!(super::remove_env_key(&f, "NOO_TRELLION_ENABLED").unwrap());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "A=1\nB=2\n");
        assert!(!super::remove_env_key(&f, "NOO_TRELLION_ENABLED").unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    use super::*;

    #[test]
    fn retired_keys_are_listed_offered_and_removed_with_a_backup() {
        let list = parse_retired_keys("# c\nTELEGRAM_ALLOWED_USERS|it admits nobody\n\nOLD_KEY|gone\n");
        assert_eq!(list.len(), 2);
        // The shipped file parses and names the launcher's known key.
        let shipped = parse_retired_keys(include_str!("../../../scripts/retired-env-keys"));
        assert!(shipped.iter().any(|(k, n)| k == "TELEGRAM_ALLOWED_USERS" && n.contains("noo security user link")));

        let p = tmp();
        std::fs::write(&p, "A=1\nTELEGRAM_ALLOWED_USERS=123\n# OLD_KEY=commented\nB=2\n").unwrap();
        let set = retired_keys_set(&p, &list);
        assert_eq!(set.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["TELEGRAM_ALLOWED_USERS"]);
        let bak = remove_retired_keys(&p, &["TELEGRAM_ALLOWED_USERS".to_string()], "1790000000").unwrap();
        assert!(bak.file_name().unwrap().to_string_lossy() == ".env.bak_1790000000", "{bak:?}");
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "A=1\nTELEGRAM_ALLOWED_USERS=123\n# OLD_KEY=commented\nB=2\n");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "A=1\n# OLD_KEY=commented\nB=2\n");
        assert!(retired_keys_set(&p, &list).is_empty());
    }

    fn tmp() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("paienv-{}-{}", std::process::id(), rand_suffix()));
        std::fs::create_dir_all(&p).unwrap();
        p.join(".env")
    }
    fn rand_suffix() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[test]
    fn update_creates_when_missing() {
        let p = tmp();
        update_env_key(&p, "FOO", "bar").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "FOO=bar\n");
    }

    #[test]
    fn update_is_idempotent_inplace() {
        let p = tmp();
        std::fs::write(&p, "A=1\nFOO=old\nB=2\n").unwrap();
        update_env_key(&p, "FOO", "new").unwrap();
        // FOO replaced in place, A/B untouched, order preserved.
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "A=1\nFOO=new\nB=2\n");
        // Running again with the same value is a no-op on content.
        update_env_key(&p, "FOO", "new").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "A=1\nFOO=new\nB=2\n");
    }

    #[test]
    fn update_appends_new_key() {
        let p = tmp();
        std::fs::write(&p, "A=1\n").unwrap();
        update_env_key(&p, "B", "2").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "A=1\nB=2\n");
    }

    #[test]
    fn update_matches_spaced_form() {
        let p = tmp();
        std::fs::write(&p, "FOO = x\n").unwrap();
        update_env_key(&p, "FOO", "y").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "FOO=y\n");
    }

    #[test]
    fn read_key_and_pairs() {
        let p = tmp();
        std::fs::write(&p, "# c\nA=1\n\nB=two \n").unwrap();
        assert_eq!(read_env_key(&p, "A"), "1");
        assert_eq!(read_env_key(&p, "B"), "two");
        assert_eq!(read_env_key(&p, "MISSING"), "");
        let pairs = read_env_pairs(&p);
        assert_eq!(pairs, vec![("A".into(), "1".into()), ("B".into(), "two".into())]);
    }

    /// The loader's rule for the value; the pairs keep the line's own text.
    #[test]
    fn a_key_is_read_by_the_loaders_rule_and_the_pairs_keep_the_text() {
        let d = crate::private_tmp::dir("noo-env-read").unwrap();
        let p = d.join(".env");
        std::fs::write(&p, "A=1\nB = two\nexport C=\"3\"\nA=4 # c\n").unwrap();
        assert_eq!(read_env_key(&p, "A"), "4", "the last line, without its comment");
        assert_eq!(read_env_key(&p, "B"), "two");
        assert_eq!(read_env_key(&p, "C"), "3");
        assert_eq!(env_map(&p).0.get("A").map(String::as_str), Some("4 # c"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What `update_env_key` and `upsert_env` write, `read_env_key` returns.
    #[test]
    fn a_written_value_is_read_back_whatever_it_holds() {
        let d = crate::private_tmp::dir("noo-env-round").unwrap();
        let p = d.join(".env");
        for value in ["v", "a # b", "a=b", "it's \"so\" # b", "\"a\"", " a "] {
            std::fs::write(&p, "A=1\nexport K=old\n").unwrap();
            update_env_key(&p, "K", value).unwrap();
            assert_eq!(read_env_key(&p, "K"), value);
            assert_eq!(std::fs::read_to_string(&p).unwrap().lines().count(), 2, "{value:?} took the line's place");
            std::fs::write(&p, "A=1\nK=x\nexport K=old\n").unwrap();
            crate::onboard::standalone::upsert_env(&d, "K", value).unwrap();
            assert_eq!(read_env_key(&p, "K"), value);
            assert_eq!(std::fs::read_to_string(&p).unwrap().lines().count(), 2, "{value:?} is there once");
            std::fs::remove_file(&p).unwrap();
            update_env_key(&p, "K", value).unwrap();
            assert_eq!(read_env_key(&p, "K"), value, "a new file");
        }
        std::fs::write(&p, "K=1\n").unwrap();
        assert!(update_env_key(&p, "K", "a\nB=2").is_err() && crate::onboard::standalone::upsert_env(&d, "K", "a\nB=2").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "K=1\n", "an unwritable value changes nothing");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A re-run keeps the lines it does not change as they are, and a new value
    /// is read back as given.
    #[test]
    fn a_merged_map_keeps_the_text_of_a_value_that_stays() {
        let d = crate::private_tmp::dir("noo-env-put").unwrap();
        let p = d.join(".env");
        std::fs::write(&p, "NODE_ID=n1 # mine\nNODE_IP='${ADDR}'\nX=${Y}\nNODE_TIER=1\n").unwrap();
        let (mut map, mut order) = env_map(&p);
        for (k, v) in [("NODE_ID", "n1"), ("NODE_IP", "${ADDR}"), ("NODE_TIER", "2"), ("NEW", "a # b")] {
            put(&mut map, &mut order, k, v).unwrap();
        }
        assert!(put(&mut map, &mut order, "NEWER", "a\nb").is_err());
        assert_eq!(order, ["NODE_ID", "NODE_IP", "X", "NODE_TIER", "NEW"]);
        std::fs::write(&p, render_sectioned(&map, &order, "now")).unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        for line in ["NODE_ID=n1 # mine", "NODE_IP='${ADDR}'", "X=${Y}", "NODE_TIER=2"] {
            assert!(body.lines().any(|l| l == line), "{line}: {body}");
        }
        assert_eq!(read_env_key(&p, "NEW"), "a # b");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An `export` line is its key's line: a re-run changes that one, and the
    /// new value is the one in force.
    #[test]
    fn an_export_line_is_its_keys_line_in_a_merged_map() {
        let d = crate::private_tmp::dir("noo-env-export").unwrap();
        let p = d.join(".env");
        std::fs::write(&p, "export NODE_ID=old\nexport\tNODE_IP=\"192.0.2.1\" # c\nexport X=1\nexported=2\n").unwrap();
        let (mut map, mut order) = env_map(&p);
        assert_eq!(order, ["NODE_ID", "NODE_IP", "X", "exported"]);
        put(&mut map, &mut order, "NODE_ID", "new").unwrap();
        put(&mut map, &mut order, "NODE_IP", "192.0.2.1").unwrap();
        let body = render_sectioned(&map, &order, "now");
        let lines: Vec<&str> = body.lines().filter(|l| l.contains('=')).collect();
        assert_eq!(lines, ["NODE_ID=new", "NODE_IP=\"192.0.2.1\" # c", "X=1", "exported=2"], "one line for each key");
        std::fs::write(&p, &body).unwrap();
        for (key, value) in [("NODE_ID", "new"), ("NODE_IP", "192.0.2.1"), ("X", "1"), ("exported", "2")] {
            assert_eq!(read_env_key(&p, key), value, "{body}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A secret on its way into the store is not shortened.
    #[test]
    fn a_secret_is_carried_with_all_its_text() {
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        let pairs = [pair("A_PASSWORD", "old"), pair("B", "1"), pair("A_PASSWORD", "one # two")];
        assert_eq!(last_texts(&pairs, &["A_PASSWORD".to_string()]), [pair("A_PASSWORD", "one # two")]);
        let own = crate::test_src::own_code(include_str!("steps.rs"));
        assert!(crate::test_src::fn_body(&own, "fn carry_plaintext_into_store(").contains("env::last_texts(&pairs, &keys)"));
    }

    #[test]
    fn sectioned_groups_and_other() {
        let mut m = BTreeMap::new();
        m.insert("NODE_ID".to_string(), "n1".to_string());
        m.insert("NODE_TIER".to_string(), "1".to_string());
        m.insert("NOO_JWT_SECRET".to_string(), "sek".to_string());
        m.insert("EMPTY".to_string(), "".to_string());
        let order = vec![
            "NODE_ID".to_string(),
            "NODE_TIER".to_string(),
            "NOO_JWT_SECRET".to_string(),
            "EMPTY".to_string(),
        ];
        let out = render_sectioned(&m, &order, "2026-01-01 00:00:00");
        assert!(out.starts_with("# Noomesh Node Configuration\n# Generated by 'noo onboard' on 2026-01-01 00:00:00\n\n"));
        assert!(out.contains("# Node identity\nNODE_ID=n1\nNODE_TIER=1\n"));
        // Unsectioned key lands in Other; empty value is dropped.
        assert!(out.contains("# Other\nNOO_JWT_SECRET=sek\n"));
        assert!(!out.contains("EMPTY="));
        assert!(out.ends_with('\n'));
    }
}
