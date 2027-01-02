// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The rule for a folder entry's `host` and `mount`: a `watched_folders.folders`
//! entry and the `workspace` section of `noomesh.yaml`.
//!
//! - both are absolute paths of at most [`MAX_LEN`] bytes, with no white space
//!   at either end, no control character or line separator, no `$`, no `:` and
//!   no `..` segment;
//! - a mount is `/user-dirs/<name>` or `/workspace`, or a folder below one of
//!   them, and has no `.` segment.
//!
//! Every writer of an entry asks this rule, and so does the renderer of
//! `docker-compose.override.yml`. The gateway and noo-cli are binary crates
//! that share no code, so this file is in both, byte for byte
//! (`tests/test_folder_entry_copies.py`), and each runs every row of
//! `tests/fixtures/folder_entry_cases.json`.

/// The longest host or mount, in bytes.
const MAX_LEN: usize = 1024;

/// What is wrong with an entry's `host`, as a sentence that names the field
/// and the rule. `None` when it follows the rule.
pub(crate) fn host_problem(host: &str) -> Option<String> {
    path_problem("host", host)
}

/// What is wrong with an entry's `mount`. `None` when it follows the rule.
pub(crate) fn mount_problem(mount: &str) -> Option<String> {
    if let Some(why) = path_problem("mount", mount) {
        return Some(why);
    }
    let mut segments = mount.split('/').filter(|s| !s.is_empty());
    let placed = match segments.next() {
        Some("workspace") => true,
        Some("user-dirs") => segments.next().is_some(),
        _ => false,
    };
    if !placed || mount.split('/').any(|s| s == ".") {
        return Some(format!("mount must be /user-dirs/<name> or /workspace, or a folder below one of them: {}", shown(mount)));
    }
    None
}

/// The first thing wrong with an entry, `host` first.
pub(crate) fn entry_problem(host: &str, mount: &str) -> Option<String> {
    host_problem(host).or_else(|| mount_problem(mount))
}

fn path_problem(field: &str, path: &str) -> Option<String> {
    let rule = if path.is_empty() {
        return Some(format!("{field} is empty: it must be an absolute path"));
    } else if path.len() > MAX_LEN {
        format!("is longer than {MAX_LEN} bytes")
    } else if path.trim() != path {
        "must not start or end with white space".to_string()
    } else if path.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        "must not contain a control character or a line break".to_string()
    } else if path.contains('$') {
        "must not contain '$'".to_string()
    } else if path.contains(':') {
        "must not contain ':' (a Windows folder is written as WSL sees it, C:\\Users\\me as /mnt/c/Users/me)".to_string()
    } else if !path.starts_with('/') {
        "must be an absolute path, starting with '/'".to_string()
    } else if path.split('/').any(|s| s == "..") {
        "must not contain a '..' segment".to_string()
    } else {
        return None;
    };
    Some(format!("{field} {rule}: {}", shown(path)))
}

/// `path` for a message: quoted and escaped on one line, at most 80 characters.
fn shown(path: &str) -> String {
    let mut head: String = path.chars().take(80).collect();
    if head.len() < path.len() {
        head.push('…');
    }
    format!("{head:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutation: drop any one condition of the rule.
    #[test]
    fn every_shared_case_holds() {
        // Read when the test runs: the table is a test file, not part of the build.
        let path = crate::test_support::repo_file("tests/fixtures/folder_entry_cases.json");
        let text = std::fs::read_to_string(path).expect("the table is read");
        let table: serde_json::Value = serde_json::from_str(&text).expect("the table parses");
        let cases = table["cases"].as_array().expect("a list of cases");
        assert!(cases.len() >= 40, "{} cases", cases.len());
        for case in cases {
            let name = case["name"].as_str().expect("a name");
            let mut path = case["value"].as_str().expect("a value").to_string();
            while (path.len() as u64) < case["pad_to"].as_u64().unwrap_or(0) {
                path.push('a');
            }
            let field = case["field"].as_str().expect("a field");
            let (alone, in_entry) = match field {
                "host" => (host_problem(&path), entry_problem(&path, "/user-dirs/docs")),
                "mount" => (mount_problem(&path), entry_problem("/srv/docs", &path)),
                other => panic!("{name}: no field {other}"),
            };
            assert_eq!(alone, in_entry, "{name}");
            match case["refused"].as_str() {
                None => assert_eq!(alone, None, "{name}"),
                Some(rule) => {
                    let why = alone.unwrap_or_else(|| panic!("{name}: accepted"));
                    assert!(why.starts_with(field) && why.contains(rule), "{name}: {why}");
                    assert_eq!(why.lines().count(), 1, "{name}: {why}");
                    assert!(!why.chars().any(char::is_control), "{name}: {why}");
                }
            }
        }
    }

    /// A long value is cut in the sentence, not printed whole.
    #[test]
    fn a_sentence_shows_the_start_of_a_long_value() {
        let why = host_problem(&format!("/{}", "a".repeat(5000))).expect("too long");
        assert!(why.len() < 200, "{why}");
    }
}
