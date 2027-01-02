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
//! And the rule for `allowed_folders`, the list of folders the mesh may use:
//! entries of `{name, path, write}`, where `path` follows the host rule and is
//! not too wide ([`allowed_path_rule`]). These functions compare text. What
//! needs the disk (symbolic links, the product's own folders) is checked where
//! the disk is, by noo-cli on the controller.
//!
//! Every writer of an entry asks this rule, and so does the renderer of
//! `docker-compose.override.yml`. The gateway and noo-cli are binary crates
//! that share no code, so this file is in both, byte for byte
//! (`tests/test_folder_entry_copies.py`), and each runs every row of
//! `tests/fixtures/folder_entry_cases.json`.

use serde_json::Value;

/// The longest host or mount, in bytes.
const MAX_LEN: usize = 1024;

/// Folders of the operating system: neither they nor anything below them is
/// an allowed folder. `/opt` and `/var` have their own rule.
const SYSTEM_FOLDERS: &[&str] =
    &["bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "proc", "root", "run", "sbin", "snap", "sys", "tmp", "usr"];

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

/// One entry of `allowed_folders`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AllowedFolder {
    pub name: String,
    /// Without a doubled or trailing '/'.
    pub path: String,
    /// Whether an agent may write there. Left out of an entry, it is false.
    pub write: bool,
}

/// What `allowed_folders` says about a folder in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cover {
    Listed,
    /// Listed for reading, and used for writing.
    ReadOnly,
    NotListed,
}

/// The list in a whole `noomesh.yaml`: `None` when it has none.
pub(crate) fn listed_folders(config: &Value) -> Result<Option<Vec<AllowedFolder>>, String> {
    match config.get("allowed_folders") {
        None | Some(Value::Null) => Ok(None),
        Some(section) => allowed_folders(section).map(Some),
    }
}

/// The entries of an `allowed_folders` section, or what is wrong with it.
pub(crate) fn allowed_folders(section: &Value) -> Result<Vec<AllowedFolder>, String> {
    let rows = section.as_array().ok_or("allowed_folders must be a list of {name, path, write} entries")?;
    let mut list: Vec<AllowedFolder> = Vec::new();
    for (at, row) in rows.iter().enumerate() {
        let entry = allowed_folder(row).map_err(|why| format!("allowed_folders[{at}]: {why}"))?;
        if list.iter().any(|e| e.name == entry.name) {
            return Err(format!("allowed_folders[{at}]: name is used by another entry: {}", shown(&entry.name)));
        }
        list.push(entry);
    }
    Ok(list)
}

fn allowed_folder(row: &Value) -> Result<AllowedFolder, String> {
    let fields = row.as_object().ok_or("an entry has a name, a path and write")?;
    if let Some(other) = fields.keys().find(|k| !matches!(k.as_str(), "name" | "path" | "write")) {
        return Err(format!("an entry has a name, a path and write, not {}", shown(other)));
    }
    let text = |key: &str| fields.get(key).and_then(Value::as_str).ok_or_else(|| format!("{key} must be text"));
    let (name, path) = (text("name")?, text("path")?);
    if let Some(why) = name_problem(name).or_else(|| allowed_path_problem(path)) {
        return Err(why);
    }
    let write = match fields.get("write") {
        None => false,
        Some(v) => v.as_bool().ok_or("write must be true or false")?,
    };
    Ok(AllowedFolder { name: name.to_string(), path: format!("/{}", parts(path).join("/")), write })
}

/// What is wrong with the name of an allowed folder.
pub(crate) fn name_problem(name: &str) -> Option<String> {
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if plain && !matches!(name, "" | "." | "..") {
        return None;
    }
    Some(format!("name must be letters, digits, '.', '_' and '-': {}", shown(name)))
}

/// What is wrong with the path of an allowed folder.
pub(crate) fn allowed_path_problem(path: &str) -> Option<String> {
    allowed_path_rule(path).map(|rule| sentence("path", &rule, path))
}

/// The rule `path` does not follow as an allowed folder, worded to come after
/// the path. `None` when it follows all of them.
pub(crate) fn allowed_path_rule(path: &str) -> Option<String> {
    if path.starts_with("\\\\") {
        return Some("must be a folder of this machine (mount the share, and use the folder it is mounted at, such as /mnt/share)".into());
    }
    if let Some(rule) = path_rule(path) {
        return Some(rule);
    }
    let parts = parts(path);
    if parts.contains(&".") {
        return Some("must not contain a '.' segment".into());
    }
    let rule = match parts.as_slice() {
        [] => "is the whole filesystem",
        [first, ..] if SYSTEM_FOLDERS.contains(first) => "is in a system folder",
        ["var", "lib", "noo", _, ..] => return hidden_rule(&parts),
        ["opt"] | ["var", ..] => "is in a system folder",
        ["home" | "Users"] => "holds every home folder",
        ["home" | "Users", _] => "is a whole home folder (use the folders inside it)",
        ["mnt"] => "holds every mounted drive",
        ["mnt", drive] if is_drive(drive) => "is a whole drive (use the folders inside it)",
        ["mnt", drive, users] if is_drive(drive) && users.eq_ignore_ascii_case("users") => "holds every home folder",
        ["mnt", drive, users, _] if is_drive(drive) && users.eq_ignore_ascii_case("users") => {
            "is a whole home folder (use the folders inside it)"
        }
        _ => return hidden_rule(&parts),
    };
    Some(rule.into())
}

fn hidden_rule(parts: &[&str]) -> Option<String> {
    parts.iter().any(|p| p.starts_with('.')).then(|| "is a hidden folder, or is inside one".to_string())
}

/// A Windows drive as WSL mounts it: one letter.
fn is_drive(name: &str) -> bool {
    name.len() == 1 && name.chars().all(|c| c.is_ascii_alphabetic())
}

fn parts(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// Whether `path` is `folder` or below it, compared part by part.
pub(crate) fn inside(path: &str, folder: &str) -> bool {
    parts(path).starts_with(&parts(folder))
}

/// What `list` says about `path`, used for writing or only for reading. In two
/// listed folders, one that may be written is enough.
pub(crate) fn cover(list: &[AllowedFolder], path: &str, write: bool) -> Cover {
    let mut found = Cover::NotListed;
    for entry in list.iter().filter(|e| inside(path, &e.path)) {
        if entry.write || !write {
            return Cover::Listed;
        }
        found = Cover::ReadOnly;
    }
    found
}

/// What `noomesh.yaml` puts to use: a folder of this machine that is mounted
/// into the containers, or a path inside the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InUse {
    /// The setting that names it: `watched_folders.folders`, `workspace.host`
    /// or `tools.allowed_paths`.
    pub setting: &'static str,
    /// The folder of this machine; `None` when no folder is mounted at `mount`.
    pub host: Option<String>,
    /// The path inside the container.
    pub mount: String,
    pub write: bool,
}

/// Every folder the sections of `config` that are on put to use, and every
/// container path they name that is at or below no such folder's mount.
pub(crate) fn folders_in_use(config: &Value) -> Vec<InUse> {
    let on = |section: &str| config.get(section).filter(|s| s.get("enabled").is_some_and(truthy));
    let mut used: Vec<InUse> = Vec::new();
    let mut inner: Vec<(&'static str, &str)> = Vec::new();
    let watched = on("watched_folders").and_then(|s| s.get("folders")).and_then(Value::as_array);
    for entry in watched.into_iter().flatten() {
        let text = |key: &str| entry.get(key).and_then(Value::as_str);
        match (entry.as_str(), text("host"), text("mount")) {
            (Some(path), _, _) => inner.push(("watched_folders.folders", path)),
            (None, Some(host), Some(mount)) => used.push(InUse {
                setting: "watched_folders.folders",
                host: Some(host.to_string()),
                mount: mount.to_string(),
                write: entry.get("writable").is_some_and(truthy),
            }),
            _ => {}
        }
    }
    if let Some(workspace) = on("workspace") {
        let text = |key: &str| workspace.get(key).and_then(Value::as_str);
        // An empty host is a workspace that is not set up.
        if let (Some(host), Some(mount)) = (text("host").filter(|h| !h.is_empty()), text("mount")) {
            used.push(InUse { setting: "workspace.host", host: Some(host.to_string()), mount: mount.to_string(), write: true });
        }
    }
    let paths = config.get("tools").and_then(|t| t.get("allowed_paths")).and_then(Value::as_array);
    for path in paths.into_iter().flatten().filter_map(Value::as_str) {
        inner.push(("tools.allowed_paths", path));
    }
    for (setting, path) in inner {
        if !path.is_empty() && !used.iter().any(|u| inside(path, &u.mount)) {
            used.push(InUse { setting, host: None, mount: path.to_string(), write: false });
        }
    }
    used
}

/// Whether a switch of `noomesh.yaml` is on, by the launcher's rule.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(on) => *on,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// The warning for a container path in use that no folder is mounted at. The
/// list holds folders of this machine, so nothing can be added for it.
pub(crate) fn container_path_warning(setting: &str, path: &str) -> String {
    format!(
        "{} in {setting} is a path inside the container, and no folder of this machine is mounted there. \
         It stops being used in the next release. Use a folder of allowed_folders instead.",
        shown(path)
    )
}

/// The warning for a folder in use, or `None` when the list covers it. `rule`
/// is why the folder cannot be listed, when it cannot.
pub(crate) fn outside_warning(host: &str, write: bool, cover: Cover, rule: Option<String>) -> Option<String> {
    let (state, end) = match cover {
        Cover::Listed => return None,
        Cover::ReadOnly => ("is in allowed_folders for reading only, and it is used for writing", "Writing there stops"),
        Cover::NotListed => ("is not in allowed_folders", "It stops being used"),
    };
    let next = match rule {
        Some(rule) => format!("It cannot be added: it {rule}."),
        None => format!("To add it: `{}`.", allow_command(host, write)),
    };
    let named = if host.chars().any(char::is_control) { shown(host) } else { host.to_string() };
    Some(format!("{named} {state}. {end} in the next release. {next}"))
}

/// The command that puts `path` on the list.
pub(crate) fn allow_command(path: &str, write: bool) -> String {
    let plain = path.chars().all(|c| c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ',' | '@' | '%' | '='));
    let word = if plain { path.to_string() } else { format!("'{}'", path.replace('\'', "'\\''")) };
    format!("noo folders allow {word}{}", if write { " --write" } else { "" })
}

fn path_problem(field: &str, path: &str) -> Option<String> {
    path_rule(path).map(|rule| sentence(field, &rule, path))
}

fn sentence(field: &str, rule: &str, path: &str) -> String {
    if path.is_empty() {
        return format!("{field} {rule}");
    }
    format!("{field} {rule}: {}", shown(path))
}

fn path_rule(path: &str) -> Option<String> {
    let rule = if path.is_empty() {
        "is empty: it must be an absolute path".to_string()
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
    Some(rule)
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

    /// Mutation: drop any one condition of the allowed-folder rule.
    #[test]
    fn every_shared_allowed_case_holds() {
        let path = crate::test_support::repo_file("tests/fixtures/folder_entry_cases.json");
        let text = std::fs::read_to_string(path).expect("the table is read");
        let table: Value = serde_json::from_str(&text).expect("the table parses");
        let cases = table["allowed"].as_array().expect("a list of cases");
        assert!(cases.len() >= 40, "{} cases", cases.len());
        for case in cases {
            let name = case["name"].as_str().expect("a name");
            let field = case["field"].as_str().expect("a field");
            let value = case["value"].as_str().expect("a value");
            let (alone, row) = match field {
                "name" => (name_problem(value), serde_json::json!({"name": value, "path": "/srv/docs"})),
                "path" => (allowed_path_problem(value), serde_json::json!({"name": "docs", "path": value})),
                other => panic!("{name}: no field {other}"),
            };
            let listed = allowed_folders(&serde_json::json!([row]));
            match case["refused"].as_str() {
                None => {
                    assert_eq!(alone, None, "{name}");
                    assert_eq!(listed.map(|l| l.len()), Ok(1), "{name}");
                }
                Some(rule) => {
                    let why = alone.unwrap_or_else(|| panic!("{name}: accepted"));
                    assert!(why.starts_with(field) && why.contains(rule), "{name}: {why}");
                    assert_eq!(why.lines().count(), 1, "{name}: {why}");
                    assert!(!why.chars().any(char::is_control), "{name}: {why}");
                    assert_eq!(listed, Err(format!("allowed_folders[0]: {why}")), "{name}");
                }
            }
        }
    }

    fn folder(name: &str, path: &str, write: bool) -> AllowedFolder {
        AllowedFolder { name: name.into(), path: path.into(), write }
    }

    /// Mutations: read a missing `write` as true; take a second entry of the
    /// same name; take an unknown field.
    #[test]
    fn a_list_is_read_entry_by_entry() {
        let list = allowed_folders(&serde_json::json!([
            {"name": "docs", "path": "/srv//docs/"},
            {"name": "work", "path": "/srv/work", "write": true},
            {"name": "old", "path": "/srv/old", "write": false},
        ]));
        assert_eq!(list, Ok(vec![folder("docs", "/srv/docs", false), folder("work", "/srv/work", true), folder("old", "/srv/old", false)]));
        for (section, want) in [
            (serde_json::json!({"name": "docs", "path": "/srv/docs"}), "must be a list"),
            (serde_json::json!(null), "must be a list"),
            (serde_json::json!(["/srv/docs"]), "allowed_folders[0]: an entry has"),
            (serde_json::json!([{"name": "docs"}]), "path must be text"),
            (serde_json::json!([{"path": "/srv/docs"}]), "name must be text"),
            (serde_json::json!([{"name": "docs", "path": "/srv/docs", "write": "yes"}]), "write must be true or false"),
            (serde_json::json!([{"name": "docs", "path": "/srv/docs", "mode": "rw"}]), "not \"mode\""),
            (serde_json::json!([{"name": "a", "path": "/srv/a"}, {"name": "a", "path": "/srv/b"}]), "allowed_folders[1]: name is used"),
        ] {
            let why = allowed_folders(&section).expect_err("refused");
            assert!(why.contains(want), "{section}: {why}");
        }
        assert_eq!(listed_folders(&serde_json::json!({"workspace": {}})), Ok(None));
        assert_eq!(listed_folders(&serde_json::json!({"allowed_folders": null})), Ok(None));
        assert_eq!(listed_folders(&serde_json::json!({"allowed_folders": []})), Ok(Some(vec![])));
        assert!(listed_folders(&serde_json::json!({"allowed_folders": "/srv"})).is_err());
    }

    /// Mutations: compare the text of the paths; ignore `write`; let the last
    /// listed folder decide.
    #[test]
    fn a_folder_is_covered_by_the_folders_it_is_inside() {
        for (path, holder, want) in [
            ("/srv/docs", "/srv/docs", true),
            ("/srv/docs/", "/srv//docs", true),
            ("/srv/docs/a/b", "/srv/docs", true),
            ("/srv/docs2", "/srv/docs", false),
            ("/srv", "/srv/docs", false),
            ("/srv/Docs", "/srv/docs", false),
        ] {
            assert_eq!(inside(path, holder), want, "{path} in {holder}");
        }
        let list = [folder("out", "/srv/docs/out", true), folder("docs", "/srv/docs", false)];
        for (path, write, want) in [
            ("/srv/docs/a", false, Cover::Listed),
            ("/srv/docs/a", true, Cover::ReadOnly),
            ("/srv/docs/out/a", true, Cover::Listed),
            ("/srv/docs2", false, Cover::NotListed),
            ("/srv/docs2", true, Cover::NotListed),
        ] {
            assert_eq!(cover(&list, path, write), want, "{path} {write}");
        }
        assert_eq!(cover(&[], "/srv/docs", false), Cover::NotListed);
    }

    /// Mutations: count a section that is off; drop one of the three settings;
    /// report a container path that is a folder's mount, or is below one.
    #[test]
    fn what_is_in_use_comes_from_the_sections_that_are_on() {
        let config = serde_json::json!({
            "watched_folders": {"enabled": true, "folders": [
                {"host": "/srv/docs", "mount": "/user-dirs/docs"},
                {"host": "/srv/out", "mount": "/user-dirs/out", "writable": true},
                "/user-dirs/docs/a",
                "/user-dirs/old",
            ]},
            "workspace": {"enabled": true, "host": "/srv/ws", "mount": "/workspace"},
            "tools": {"allowed_paths": ["/workspace", "/workspace/a", "/workspaces", "/data", "/data/x", ""]},
        });
        let used: Vec<(&str, Option<String>, String, bool)> =
            folders_in_use(&config).into_iter().map(|u| (u.setting, u.host, u.mount, u.write)).collect();
        let folder = |setting, host: &str, mount: &str, write| (setting, Some(host.to_string()), mount.to_string(), write);
        let inner = |setting, mount: &str| (setting, None, mount.to_string(), false);
        assert_eq!(
            used,
            [
                folder("watched_folders.folders", "/srv/docs", "/user-dirs/docs", false),
                folder("watched_folders.folders", "/srv/out", "/user-dirs/out", true),
                folder("workspace.host", "/srv/ws", "/workspace", true),
                inner("watched_folders.folders", "/user-dirs/old"),
                inner("tools.allowed_paths", "/workspaces"),
                inner("tools.allowed_paths", "/data"),
            ]
        );
        for off in [
            serde_json::json!({}),
            serde_json::json!({"workspace": {"host": "/srv/ws", "mount": "/workspace"}}),
            serde_json::json!({"workspace": {"enabled": true, "host": "", "mount": "/workspace"}}),
            serde_json::json!({"watched_folders": {"enabled": false, "folders": [{"host": "/srv/a", "mount": "/user-dirs/a"}, "/user-dirs/b"]}}),
            serde_json::json!({"tools": {"allowed_paths": []}}),
        ] {
            assert!(folders_in_use(&off).is_empty(), "{off}");
        }
        let said = container_path_warning("tools.allowed_paths", "/data");
        assert!(said.starts_with("\"/data\" in tools.allowed_paths is a path inside the container"), "{said}");
    }

    #[test]
    fn a_warning_names_the_folder_and_the_command() {
        assert_eq!(outside_warning("/srv/docs", true, Cover::Listed, None), None);
        assert_eq!(
            outside_warning("/srv/docs", false, Cover::NotListed, None).as_deref(),
            Some("/srv/docs is not in allowed_folders. It stops being used in the next release. To add it: `noo folders allow /srv/docs`.")
        );
        let read_only = outside_warning("/srv/my docs", true, Cover::ReadOnly, None).expect("a warning");
        assert!(read_only.contains("Writing there stops in the next release"), "{read_only}");
        assert!(read_only.ends_with("`noo folders allow '/srv/my docs' --write`."), "{read_only}");
        let wide = outside_warning("/home/alice", true, Cover::NotListed, allowed_path_rule("/home/alice")).expect("a warning");
        assert!(wide.contains("cannot be added: it is a whole home folder") && !wide.contains("noo folders"), "{wide}");
        assert_eq!(allow_command("/srv/it's", false), "noo folders allow '/srv/it'\\''s'");
    }

    /// A long value is cut in the sentence, not printed whole.
    #[test]
    fn a_sentence_shows_the_start_of_a_long_value() {
        let why = host_problem(&format!("/{}", "a".repeat(5000))).expect("too long");
        assert!(why.len() < 200, "{why}");
    }
}
