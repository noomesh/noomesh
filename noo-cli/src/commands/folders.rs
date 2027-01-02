// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo folders …`: the list of folders the mesh may use, `allowed_folders` in
//! the controller's `noomesh.yaml`.
//!
//! The folders are on the controller's disk, so the commands run there: they
//! read the install's own `noomesh.yaml` and check a folder on the disk
//! ([`crate::allowed_folders`]). The list is written through the gateway, as
//! the person who is signed in, and the gateway takes it from an admin person
//! only.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::allowed_folders::{check, protected, resolve, State, Used, REVIEW};
use crate::folder_entry::{inside, name_problem, AllowedFolder, Cover};
use crate::http::{detail_of, remote_error_message, request_answer};
use crate::onboard::prompt::{stdin_is_tty, Asker, PlainUi};
use crate::output::{fail, ExitCode};
use crate::ui::{self, Col};
use crate::{Globals, Unhandled};

const ROUTE: &str = "/api/config/allowed_folders";

/// This install's `noomesh.yaml`, and its folders.
struct Local {
    path: PathBuf,
    config: Value,
}

impl Local {
    fn read(g: &Globals) -> Local {
        let path = crate::envfile::repo_root().join("noomesh.yaml");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            let msg = format!("cannot read {}: {e}", path.display());
            fail(g.json, ExitCode::Generic, "no_config", &msg, Some("run this on the controller, as the user that owns the install"))
        });
        let config = serde_yaml::from_str(&text).unwrap_or_else(|e| {
            fail(g.json, ExitCode::Generic, "config_unreadable", &format!("{} does not parse: {e}", path.display()), None)
        });
        Local { path, config }
    }

    /// The state with `list` in place of the file's own.
    fn with(&self, list: &[AllowedFolder]) -> Result<State, String> {
        let mut config = self.config.clone();
        if !config.is_object() {
            config = json!({});
        }
        config["allowed_folders"] = rows(list);
        State::read(&config, &protected(&config))
    }

    fn state(&self, g: &Globals) -> State {
        State::read(&self.config, &protected(&self.config)).unwrap_or_else(|why| {
            let hint = "correct the entry in that file (docs/reference/config.md, 'allowed_folders')";
            fail(g.json, ExitCode::Generic, "list_unreadable", &format!("{}: {why}", self.path.display()), Some(hint))
        })
    }

    /// Write `list` through the gateway. The gateway must be the one that
    /// holds this file: the folders were checked on this machine.
    fn write(&self, g: &Globals, before: &[AllowedFolder], list: &[AllowedFolder]) {
        let held = match request_answer(g, "GET", ROUTE, None, true, 10) {
            Ok(held) => held,
            Err((404, _)) => json!([]),
            Err((status, text)) => refused(g, status, &text),
        };
        if crate::folder_entry::allowed_folders(&held).as_deref() != Ok(before) {
            let msg = format!("the gateway holds another list than {}: nothing was written", self.path.display());
            let hint = "run this on the controller of that gateway; after an edit of the file by hand, restart the gateway first";
            fail(g.json, ExitCode::Generic, "another_list", &msg, Some(hint));
        }
        if let Err((status, text)) = request_answer(g, "PUT", ROUTE, Some(&rows(list)), true, 10) {
            refused(g, status, &text);
        }
    }
}

fn refused(g: &Globals, status: u16, text: &str) -> ! {
    if status == 403 {
        fail(g.json, ExitCode::AuthFailed, "forbidden", &detail_of(status, text), None);
    }
    fail(g.json, ExitCode::RemoteError, "remote_error", &remote_error_message(status, ROUTE, text), None)
}

fn rows(list: &[AllowedFolder]) -> Value {
    list.iter().map(|e| json!({"name": e.name, "path": e.path, "write": e.write})).collect()
}

fn access(write: bool) -> &'static str {
    if write {
        "read and write"
    } else {
        "read only"
    }
}

/// `noo folders list`: the list, and the folders in use that it does not cover.
pub fn folders_list(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    let state = Local::read(g).state(g);
    if g.json {
        println!("{}", list_json(&state));
        return Ok(0);
    }
    let list = state.list.as_deref().unwrap_or_default();
    println!("{}", ui::header("allowed folders", Some(&format!("{} listed", list.len()))));
    if list.is_empty() {
        println!("  {}", ui::muted("no folder is listed"));
    } else {
        let cells: Vec<Vec<String>> = list.iter().map(|e| vec![e.name.clone(), access(e.write).to_string(), e.path.clone()]).collect();
        print!("{}", ui::table(&[Col::left("name"), Col::left("access"), Col::left("folder")], &cells));
    }
    say_warnings(&state);
    Ok(0)
}

/// The `--json` object of `list`. `listed` is false when `noomesh.yaml` has no
/// list at all.
fn list_json(state: &State) -> Value {
    let outside: Vec<Value> = state
        .used
        .iter()
        .filter(|u| u.cover != Cover::Listed)
        .map(|u| {
            json!({
                "setting": u.folder.setting,
                "host": u.folder.host,
                "mount": u.folder.mount,
                "write": u.folder.write,
                "reason": u.rule,
                "command": u.command(),
            })
        })
        .collect();
    json!({
        "listed": state.list.is_some(),
        "folders": rows(state.list.as_deref().unwrap_or_default()),
        "outside": outside,
        "warnings": state.warnings(),
    })
}

/// The warnings of `state`, and the command that goes through them.
fn say_warnings(state: &State) {
    let warnings = state.warnings();
    for line in &warnings {
        ui::warned(line);
    }
    if !warnings.is_empty() {
        ui::guide(&[(REVIEW, "go through the folders in use one by one")]);
    }
}

/// `noo folders allow <path> [--write] [--name <name>]`. The entry is as the
/// command says: without `--write`, a listed folder becomes read only.
pub fn folders_allow(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let Some((path, write, name)) = allow_args(args) else { return Err(Unhandled) };
    if let Some(why) = name.as_deref().and_then(name_problem) {
        fail(g.json, ExitCode::Generic, "name_refused", &why, None);
    }
    let local = Local::read(g);
    let state = local.state(g);
    let real = check(&path, &protected(&local.config)).unwrap_or_else(|rule| {
        fail(g.json, ExitCode::Generic, "folder_refused", &format!("{path} cannot be allowed: it {rule}"), None)
    });
    let before = state.list.clone().unwrap_or_default();
    let name = name.or_else(|| before.iter().find(|e| e.path == real).map(|e| e.name.clone()));
    let (list, name) = match name {
        Some(name) => (with_entry(&before, &name, &real, write), name),
        None => {
            let name = free_name(&before, &suggested_name(&real, &state.used));
            (with_entry(&before, &name, &real, write), name)
        }
    };
    let list = list.unwrap_or_else(|why| fail(g.json, ExitCode::Generic, "name_taken", &why, None));
    local.write(g, &before, &list);
    if g.json {
        let warnings = local.with(&list).map(|s| s.warnings()).unwrap_or_default();
        println!("{}", json!({"name": name, "path": real, "write": write, "folders": rows(&list), "warnings": warnings}));
        return Ok(0);
    }
    ui::done(&format!("allowed {real} ({name}, {})", access(write)));
    ui::say(&ui::note("The mesh may read everything in it, and knowledge users may see it under their own rules."));
    if write {
        ui::say(&ui::note("An agent may write there without asking each time."));
    }
    if !Path::new(&real).is_dir() {
        ui::warned(&format!("{real} does not exist yet"));
    }
    ui::guide(&[("noo folders list", "the list, and the folders in use that are not on it")]);
    Ok(0)
}

fn allow_args(args: &[String]) -> Option<(String, bool, Option<String>)> {
    let (mut path, mut write, mut name) = (None, false, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--write" => write = true,
            "--name" => name = Some(rest.next()?.clone()),
            a if a.starts_with("--name=") => name = Some(a["--name=".len()..].to_string()),
            a if a.starts_with('-') || path.is_some() => return None,
            a => path = Some(a.to_string()),
        }
    }
    Some((path?, write, name))
}

/// `list` with `path` on it as `name`. `Err` when another folder has the name.
fn with_entry(list: &[AllowedFolder], name: &str, path: &str, write: bool) -> Result<Vec<AllowedFolder>, String> {
    if let Some(other) = list.iter().find(|e| e.name == name && e.path != path) {
        return Err(format!("the name {name} is {}'s: pass another --name", other.path));
    }
    let entry = AllowedFolder { name: name.to_string(), path: path.to_string(), write };
    let mut out = list.to_vec();
    match out.iter_mut().find(|e| e.path == path) {
        Some(held) => *held = entry,
        None => out.push(entry),
    }
    Ok(out)
}

/// A name for the folder `real`: the last part of the `/user-dirs/<name>` it is
/// mounted at today, else its own last part, in the letters a name may have.
fn suggested_name(real: &str, used: &[Used]) -> String {
    let mounted = used.iter().find_map(|u| {
        let same = resolve(Path::new(u.folder.host.as_deref()?)).is_ok_and(|p| p == Path::new(real));
        u.folder.mount.strip_prefix("/user-dirs/").filter(|_| same)
    });
    let last = mounted.unwrap_or(real).trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    let name: String = last.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' }).collect();
    match name_problem(&name) {
        None => name,
        Some(_) => "folder".to_string(),
    }
}

/// `name`, or the first of `name-2`, `name-3`, … that no entry has.
fn free_name(list: &[AllowedFolder], name: &str) -> String {
    let taken = |n: &str| list.iter().any(|e| e.name == n);
    let mut free = name.to_string();
    let mut at = 2;
    while taken(&free) {
        free = format!("{name}-{at}");
        at += 1;
    }
    free
}

/// `noo folders remove <name|path>`.
pub fn folders_remove(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    let [which] = args else { return Err(Unhandled) };
    if which.starts_with('-') {
        return Err(Unhandled);
    }
    let local = Local::read(g);
    let before = local.state(g).list.unwrap_or_default();
    let Some(gone) = find_entry(&before, which) else {
        fail(g.json, ExitCode::Generic, "not_listed", &format!("no allowed folder has the name or the path {which}"), Some("noo folders list"))
    };
    let list: Vec<AllowedFolder> = before.iter().filter(|e| e.name != gone.name).cloned().collect();
    local.write(g, &before, &list);
    let after = local.with(&list);
    if g.json {
        let warnings = after.map(|s| s.warnings()).unwrap_or_default();
        println!("{}", json!({"removed": rows(std::slice::from_ref(gone)), "folders": rows(&list), "warnings": warnings}));
        return Ok(0);
    }
    ui::done(&format!("removed {} ({}) from the allowed folders", gone.path, gone.name));
    if let Ok(state) = after {
        say_warnings(&state);
    }
    Ok(0)
}

/// The entry `which` names: its name, or its path as listed or through a link.
fn find_entry<'a>(list: &'a [AllowedFolder], which: &str) -> Option<&'a AllowedFolder> {
    let same = |path: &str| inside(path, which) && inside(which, path);
    list.iter().find(|e| e.name == which).or_else(|| {
        let real = which.starts_with('/').then(|| resolve(Path::new(which)).ok()).flatten();
        list.iter().find(|e| which.starts_with('/') && (same(&e.path) || real.as_deref() == Some(Path::new(&e.path))))
    })
}

/// `noo folders review`: each folder in use that the list does not cover, one
/// question each. The list is written once, at the end; stopping before that
/// changes nothing.
pub fn folders_review(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    if !args.is_empty() {
        return Err(Unhandled);
    }
    if g.json || !stdin_is_tty() {
        let msg = "this asks a question for each folder, so it needs a terminal and has no --json form";
        fail(g.json, ExitCode::Usage, "needs_a_terminal", msg, Some("noo folders list"));
    }
    let local = Local::read(g);
    let state = local.state(g);
    println!("{}", ui::header("folders in use", None));
    for line in &state.changed {
        ui::warned(line);
    }
    let before = state.list.clone().unwrap_or_default();
    let asker = Asker { non_interactive: false, ui: &PlainUi };
    let checked = |path: &str| check(path, &protected(&local.config));
    let list = review(&state, &before, &checked, &|question| asker.confirm(question, false));
    if list == before {
        ui::done("nothing to write: the list is as it was");
        return Ok(0);
    }
    println!("{}", ui::section("the new list"));
    for e in &list {
        println!("{}", ui::item(&format!("{}: {} ({})", e.name, e.path, access(e.write))));
    }
    if !asker.confirm("Write this list?", true) {
        ui::warned("nothing was written");
        return Ok(0);
    }
    local.write(g, &before, &list);
    ui::done(&format!("{} allowed folders written", list.len()));
    Ok(0)
}

/// The list after a question for each folder in use that `before` does not
/// cover. A folder that cannot be listed is said and not asked about.
fn review(
    state: &State,
    before: &[AllowedFolder],
    checked: &dyn Fn(&str) -> Result<String, String>,
    ask: &dyn Fn(&str) -> bool,
) -> Vec<AllowedFolder> {
    let mut list = before.to_vec();
    let mut seen: Vec<(String, bool)> = Vec::new();
    for used in state.used.iter().filter(|u| u.cover != Cover::Listed) {
        let real = match (&used.folder.host, &used.rule) {
            (Some(host), None) => checked(host).ok(),
            _ => None,
        };
        let (Some(host), Some(real)) = (&used.folder.host, real) else {
            if let Some(line) = used.warning() {
                ui::warned(&line);
            }
            continue;
        };
        let write = used.folder.write;
        if seen.contains(&(real.clone(), write)) || crate::folder_entry::cover(&list, &real, write) == Cover::Listed {
            continue;
        }
        seen.push((real.clone(), write));
        if !ask(&format!("Allow {host} ({}), in use by {}?", access(write), used.folder.setting)) {
            ui::warned(&format!("{host} stops being used by {} in the next release", used.folder.setting));
            continue;
        }
        let held = list.iter().find(|e| e.path == real).map(|e| e.name.clone());
        let name = held.unwrap_or_else(|| free_name(&list, &suggested_name(&real, &state.used)));
        if let Ok(next) = with_entry(&list, &name, &real, write) {
            list = next;
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, path: &str, write: bool) -> AllowedFolder {
        AllowedFolder { name: name.into(), path: path.into(), write }
    }

    fn state(config: Value) -> State {
        State::read(&config, &[]).expect("a state")
    }

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn allow_takes_one_path_and_its_flags() {
        let ok = |words: &[&str]| allow_args(&args(words)).expect("taken");
        assert_eq!(ok(&["/srv/a"]), ("/srv/a".into(), false, None));
        assert_eq!(ok(&["/srv/a", "--write", "--name", "docs"]), ("/srv/a".into(), true, Some("docs".into())));
        assert_eq!(ok(&["--name=docs", "/srv/a"]), ("/srv/a".into(), false, Some("docs".into())));
        for words in [&[][..], &["--write"], &["/srv/a", "/srv/b"], &["/srv/a", "--read"], &["/srv/a", "--name"]] {
            assert!(allow_args(&args(words)).is_none(), "{words:?}");
        }
    }

    /// Mutations: add a second entry for a listed folder; keep the access it
    /// had; take a name another folder has.
    #[test]
    fn an_entry_is_added_or_set() {
        let list = [entry("docs", "/srv/docs", true)];
        assert_eq!(with_entry(&list, "docs", "/srv/docs", false), Ok(vec![entry("docs", "/srv/docs", false)]));
        assert_eq!(with_entry(&list, "papers", "/srv/docs", true), Ok(vec![entry("papers", "/srv/docs", true)]));
        assert_eq!(with_entry(&list, "b", "/srv/b", false), Ok(vec![list[0].clone(), entry("b", "/srv/b", false)]));
        let why = with_entry(&list, "docs", "/srv/b", false).expect_err("taken");
        assert!(why.contains("/srv/docs") && why.contains("--name"), "{why}");
    }

    #[test]
    fn a_name_comes_from_the_mount_then_from_the_folder() {
        let s = state(json!({"watched_folders": {"enabled": true, "folders": [
            {"host": "/srv/noo-folders-test/a", "mount": "/user-dirs/Notes"},
            {"host": "/srv/noo-folders-test/b", "mount": "/workspace/b"},
        ]}}));
        assert_eq!(suggested_name("/srv/noo-folders-test/a", &s.used), "Notes");
        assert_eq!(suggested_name("/srv/noo-folders-test/b", &s.used), "b");
        assert_eq!(suggested_name("/srv/My notes", &[]), "My-notes");
        let list = [entry("docs", "/srv/a", false), entry("docs-2", "/srv/b", false)];
        assert_eq!(free_name(&list, "docs"), "docs-3");
        assert_eq!(free_name(&list, "b"), "b");
    }

    #[test]
    fn an_entry_is_found_by_its_name_or_its_path() {
        let list = [entry("docs", "/srv/docs", false), entry("docs2", "/srv/docs2", false)];
        for (which, want) in [
            ("docs", Some("docs")),
            ("/srv/docs2/", Some("docs2")),
            ("/srv/docs", Some("docs")),
            ("/srv", None),
            ("/srv/docs/a", None),
            ("srv/docs", None),
        ] {
            assert_eq!(find_entry(&list, which).map(|e| e.name.as_str()), want, "{which}");
        }
    }

    /// Mutations: add a folder without a yes; ask about one the list covers or
    /// one that cannot be listed; ask twice about the same folder.
    #[test]
    fn a_review_adds_what_was_answered_yes() {
        let s = state(json!({
            "allowed_folders": [{"name": "kept", "path": "/srv/kept", "write": true}],
            "watched_folders": {"enabled": true, "folders": [
                {"host": "/srv/kept/a", "mount": "/user-dirs/a"},
                {"host": "/srv/yes", "mount": "/user-dirs/yes"},
                {"host": "/srv/yes", "mount": "/user-dirs/again"},
                {"host": "/srv/no", "mount": "/user-dirs/no"},
                {"host": "/home/alice", "mount": "/user-dirs/alice"},
                "/user-dirs/old",
            ]},
            "workspace": {"enabled": true, "host": "/srv/ws", "mount": "/workspace"},
        }));
        let before = s.list.clone().expect("a list");
        let asked = std::cell::RefCell::new(Vec::new());
        let list = review(&s, &before, &|p| Ok(p.to_string()), &|q| {
            asked.borrow_mut().push(q.to_string());
            !q.contains("/srv/no ")
        });
        assert_eq!(list, [before[0].clone(), entry("yes", "/srv/yes", false), entry("ws", "/srv/ws", true)]);
        assert_eq!(
            asked.into_inner(),
            [
                "Allow /srv/yes (read only), in use by watched_folders.folders?",
                "Allow /srv/no (read only), in use by watched_folders.folders?",
                "Allow /srv/ws (read and write), in use by workspace.host?",
            ]
        );
        assert_eq!(review(&s, &before, &|p| Ok(p.to_string()), &|_| false), before);
    }

    #[test]
    fn the_json_list_has_the_folders_and_what_is_outside() {
        let out = list_json(&state(json!({"workspace": {"enabled": true, "host": "/srv/ws", "mount": "/workspace"}})));
        assert_eq!((&out["listed"], &out["folders"]), (&json!(false), &json!([])));
        assert_eq!(
            out["outside"],
            json!([{
                "setting": "workspace.host", "host": "/srv/ws", "mount": "/workspace", "write": true, "reason": null,
                "command": "noo folders allow /srv/ws --write",
            }])
        );
        assert_eq!(out["warnings"].as_array().map(Vec::len), Some(1));
        let out = list_json(&state(json!({"allowed_folders": [{"name": "a", "path": "/srv/a"}]})));
        assert_eq!(out["folders"], json!([{"name": "a", "path": "/srv/a", "write": false}]));
        assert_eq!((&out["listed"], &out["outside"]), (&json!(true), &json!([])));
    }

    /// The list is written after the last question, and only to the gateway
    /// that holds the list the questions were about.
    #[test]
    fn a_write_comes_last_and_after_the_held_list_is_compared() {
        let own = crate::test_src::own_code(include_str!("folders.rs"));
        let body = crate::test_src::fn_body(&own, "pub fn folders_review(");
        assert_eq!(body.matches("local.write(").count(), 1);
        assert!(body.find("asker.confirm(\"Write this list?\"") < body.find("local.write("), "{body}");
        let write = crate::test_src::fn_body(&own, "fn write(");
        let (get, compare, put) = (write.find("\"GET\""), write.find("!= Ok(before)"), write.find("\"PUT\""));
        assert!(get.is_some() && get < compare && compare < put, "{write}");
    }
}
