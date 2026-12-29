// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo upgrade`'s check of the install's `.env`: does every key have the
//! value by compose's rules (`envfile::env_value`) that it has when the first
//! line for the key counts and quotes are only trimmed off its ends? The two
//! readings agree on an ordinary file. Where they do not, the operator says
//! which value is meant, by editing the line, before a roll acts on either.
//!
//! What is printed is the names of the keys and why, never a value.

use std::path::Path;

use crate::envfile::{env_assignment, env_pairs, env_value};
use crate::output::{fail_with, ExitCode};
use crate::Globals;

const HINT: &str = "edit the file so that each of these keys has one line, without `export`, holding exactly the intended value: \
    remove the trailing comment, or put a value that contains ` #` or a quote in one pair of quotes; then run the upgrade again";

/// A key with a different value under each reading.
#[derive(Debug, PartialEq)]
struct Differs {
    key: String,
    reasons: Vec<&'static str>,
}

/// Refuse the upgrade while a key of the `.env` the CLI loads, or of the
/// standalone install's own, has a different value under each reading.
pub(crate) fn refuse_if_it_differs(g: &Globals) {
    let roots = std::iter::once(crate::envfile::repo_root()).chain(crate::envfile::standalone_home());
    for path in roots.map(|root| root.join(".env")) {
        let found = std::fs::read_to_string(&path).map(|text| differing(&text)).unwrap_or_default();
        if !found.is_empty() {
            fail_with(g.json, ExitCode::Generic, "env_reading_differs", &message(&path, &found), Some(HINT), fields(&found));
        }
    }
}

fn message(path: &Path, found: &[Differs]) -> String {
    let keys = match found.len() {
        1 => "1 key changes its value".to_string(),
        n => format!("{n} keys change their value"),
    };
    let named: Vec<String> = found.iter().map(|d| format!("{} ({})", d.key, d.reasons.join(", "))).collect();
    format!("{}: {keys} with this noo, which reads the file by docker compose's rules: {} — the stack was not changed", path.display(), named.join("; "))
}

/// The refusal's own field of the `--json` object.
fn fields(found: &[Differs]) -> serde_json::Map<String, serde_json::Value> {
    let keys: Vec<serde_json::Value> = found.iter().map(|d| serde_json::json!({"key": d.key, "reasons": d.reasons})).collect();
    let mut out = serde_json::Map::new();
    out.insert("keys".into(), keys.into());
    out
}

/// The keys of `.env` text whose value is not the same under both readings.
fn differing(text: &str) -> Vec<Differs> {
    let text = without_continuation_lines(text);
    env_pairs(&text)
        .into_iter()
        .filter(|(key, value)| is_a_name(key) && first_line_value(&text, key) != Some(value.as_str()))
        .map(|(key, _)| Differs { reasons: reasons(&text, &key), key })
        .collect()
}

/// Is `key` a name compose accepts? It refuses a file with any other, and what
/// stands before such a `=` may be text of a value.
fn is_a_name(key: &str) -> bool {
    key.chars().all(|c| c.is_alphanumeric() || "_.-[]".contains(c))
}

/// Why the two readings of `key` are not the same, in words.
fn reasons(text: &str, key: &str) -> Vec<&'static str> {
    let lines: Vec<(&str, &str)> =
        text.lines().filter_map(|line| env_assignment(line).filter(|(k, _)| *k == key).map(|(_, raw)| (line, raw))).collect();
    let mut why = Vec::new();
    if let Some(&(_, raw)) = lines.last() {
        let value = env_value(raw);
        if outer_quotes_value(raw) != value {
            // The line's text without its comment.
            let bare = raw.match_indices(" #").map(|(at, _)| &raw[..at]).find(|cut| env_value(cut) == value).unwrap_or(raw);
            if bare.len() < raw.len() {
                why.push("a trailing comment");
            }
            if outer_quotes_value(bare) != value {
                why.push("quotes");
            }
        }
    }
    if lines.len() > 1 {
        why.push("two lines for this key");
    }
    if lines.iter().any(|(line, _)| !outer_quotes_line(line).is_some_and(|(k, _)| k == key)) {
        why.push("an export prefix");
    }
    why
}

/// The value of `key` when its first line counts and quotes are only trimmed
/// off the ends of the text. For this check alone: `envfile::dotenv_last` is
/// how the CLI reads a key.
fn first_line_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().filter_map(outer_quotes_line).find(|(k, _)| *k == key).map(|(_, value)| value)
}

fn outer_quotes_line(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let (key, raw) = line.strip_prefix("export ").unwrap_or(line).split_once('=')?;
    let key = key.trim();
    (!key.is_empty()).then(|| (key, outer_quotes_value(raw)))
}

fn outer_quotes_value(raw: &str) -> &str {
    raw.trim().trim_matches('"').trim_matches('\'')
}

/// `text` without the further lines of a quoted value that goes over several:
/// they are part of that value, so nothing in them is the name of a key.
fn without_continuation_lines(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept = String::with_capacity(text.len() + 1);
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        kept.push_str(line);
        kept.push('\n');
        at += 1;
        if let Some(quote) = env_assignment(line).and_then(|(_, raw)| open_quote(raw)) {
            // A quote nothing closes opens nothing.
            at += lines[at..].iter().position(|later| closes(later, quote)).map_or(0, |end| end + 1);
        }
    }
    kept
}

/// The quote the text after `KEY=` starts with, when it does not close there.
fn open_quote(raw: &str) -> Option<char> {
    let mut chars = raw.trim().chars();
    let quote = chars.next().filter(|c| matches!(c, '"' | '\''))?;
    (!closes(chars.as_str(), quote)).then_some(quote)
}

/// Does `text` hold a `quote` with no backslash before it?
fn closes(text: &str, quote: char) -> bool {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == quote {
            return true;
        }
        if c == '\\' {
            chars.next();
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(String, Vec<&'static str>)> {
        differing(text).into_iter().map(|d| (d.key, d.reasons)).collect()
    }

    #[test]
    fn each_reason_is_named_for_its_key() {
        for (text, reasons) in [
            ("K=red # blue\n", vec!["a trailing comment"]),
            ("K=\"red\" # blue\n", vec!["a trailing comment"]),
            ("K='red' # it's blue\r\n", vec!["a trailing comment"]),
            ("K=\"'red'\"\n", vec!["quotes"]),
            ("K=say \"red\"\n", vec!["quotes"]),
            ("K=\"say \\\"red\\\" now\"\n", vec!["quotes"]),
            ("K=\"red\" blue\n", vec!["quotes"]),
            ("K=\"'red'\" # blue\n", vec!["a trailing comment", "quotes"]),
            ("K=red\nK=blue\n", vec!["two lines for this key"]),
            ("K=red\nexport K=blue\n", vec!["two lines for this key"]),
            ("K=red # c\nK=red\n", vec!["two lines for this key"]),
            ("K=red\nK=\n", vec!["two lines for this key"]),
            ("K=red\nK=blue # c\n", vec!["a trailing comment", "two lines for this key"]),
            ("export\tK=red\n", vec!["an export prefix"]),
            ("K=red\nexport\tK=blue\n", vec!["two lines for this key", "an export prefix"]),
        ] {
            assert_eq!(found(&format!("A=1\n{text}B=2\n")), [("K".to_string(), reasons)], "{text:?}");
        }
    }

    /// Nothing to refuse: the forms both readings agree on, and what the CLI
    /// writes, a value with a ` #` in it included.
    #[test]
    fn an_ordinary_file_is_not_refused() {
        for text in [
            "",
            "# K=1 # c\n\nK=v\nL = v \nexport M=v\r\nN=\n",
            "K=\"v\"\nL='v'\nM=\"a # b\"\nN='a # b'\nO=\"it's\"\nP=\" a \"\n",
            "K=a#b\nL=a=b\nM=two words\nN=https://127.0.0.1:8080/#/x\nO=${HOME}/x\nP=a\\b\n",
            "K=v\nK=v\nexport K=\"v\"\n",
            "NOO_INSTALL_MODE=dist\nNOO_SECRETS_BACKEND=sops\nNOO_IMAGE_TAG=v1.2.3\nNOO_HOST_GID=1001\nPOSTGRES_PASSWORD=\nNOO_DATA_ROOT=/var/lib/noo\n",
        ] {
            assert!(found(text).is_empty(), "{text:?}");
        }
        for value in ["v", "a # b", "#a", " a ", "$a # b", "it's # b", "/srv/a b"] {
            let line = format!("K={}\n", crate::envfile::env_text(value).unwrap());
            assert!(found(&line).is_empty(), "what the CLI writes: {line}");
        }
    }

    /// The other lines of a value over several are not read for keys: a name
    /// taken from one would be a piece of the value.
    #[test]
    fn a_line_inside_a_value_is_never_named() {
        assert!(found("K=\"first\nblue==\"\nL=1\n").is_empty());
        assert_eq!(found("K='first\nred=1 # c\nblue=\"2\" # c'\nL=1 # c\n"), [("L".to_string(), vec!["a trailing comment"])]);
        assert_eq!(found("K='tis\nL=1 # c\n"), [("L".to_string(), vec!["a trailing comment"])], "a quote nothing closes");
        assert!(found("red/blue+=1 # c\nred blue=1 # c\n").is_empty(), "not a name");
    }

    /// The refusal as it is printed: names and reasons, a secret's like any
    /// other's, and no text of a value.
    #[test]
    fn the_refusal_names_keys_and_never_a_value() {
        let one = differing("NODE_ID=red # blue\n");
        assert_eq!(
            message(Path::new("/srv/x/.env"), &one),
            "/srv/x/.env: 1 key changes its value with this noo, which reads the file by docker compose's rules: \
             NODE_ID (a trailing comment) — the stack was not changed"
        );
        let two = differing("NODE_ID=red # blue\nA_PASSWORD=green\nA_PASSWORD='\"white\"'\nB=black\n");
        let text = message(Path::new("/srv/x/.env"), &two);
        assert!(text.contains("2 keys change their value") && text.contains("NODE_ID (a trailing comment); A_PASSWORD (two lines for this key)"), "{text}");
        let json = serde_json::Value::Object(fields(&two));
        assert_eq!(
            json,
            serde_json::json!({"keys": [
                {"key": "NODE_ID", "reasons": ["a trailing comment"]},
                {"key": "A_PASSWORD", "reasons": ["two lines for this key"]},
            ]})
        );
        for part in ["red", "blue", "green", "white", "black"] {
            assert!(!format!("{text}{json}{HINT}").contains(part), "{part}");
        }
        assert!(HINT.contains("then run the upgrade again") && !HINT.contains("--"), "no flag skips it");
    }

    /// `fail_with` ends the process, so the order is read, not run: the check
    /// is before both ways into the stack stage, and before each step of
    /// `upgrade` that writes `.env`.
    #[test]
    fn the_check_comes_before_the_stack_stage_and_any_write_to_env() {
        let own = crate::test_src::own_code(include_str!("env_reading.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn refuse_if_it_differs(");
        assert!(body.contains("differing(&text)") && body.contains("fail_with(") && body.contains("\"env_reading_differs\""), "{body}");

        let src = crate::test_src::own_code(include_str!("commands/upgrade.rs"));
        let up = crate::test_src::fn_body(&src, "pub fn upgrade(");
        let check = up.find("if !check_only {\n        crate::env_reading::refuse_if_it_differs(g);").expect("the check");
        for later in ["if stage2 {", "migrate_legacy_base_registry(", "super::channel::request(&chan)", "super::channel::run(", "swap_binary(", "\"sync-assets\"", "run_fleet_stages("] {
            assert!(check < up.find(later).expect(later), "the check comes before {later}");
        }
        assert_eq!(up.matches("run_fleet_stages(").count() + 1, src.matches("run_fleet_stages(").count(), "only `upgrade` starts the stages");
        assert_eq!(src.matches("upgrade_stack(g,").count(), 1);
        assert!(crate::test_src::fn_body(&src, "fn run_fleet_stages(").contains("upgrade_stack(g,"), "and they alone the stack roll");
    }
}
