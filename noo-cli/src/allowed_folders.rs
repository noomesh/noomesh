// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `allowed_folders` against the disk: may a folder be on the list, and does
//! the list cover every folder `noomesh.yaml` puts to use?
//!
//! The text rule and the comparison with the list are
//! [`crate::folder_entry`]'s, shared with the gateway. What needs the
//! controller's disk is here: symbolic links are followed before a path is
//! compared, and the product's own folders are compared by what they are on
//! disk, not only by name.
//!
//! The launcher's start, `noo cluster verify` and `noo upgrade` print
//! [`warnings_in`]. It refuses nothing and changes nothing.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::folder_entry::{
    allow_command, allowed_path_rule, container_path_warning, cover, folders_in_use, listed_folders, outside_warning, AllowedFolder, Cover,
    InUse,
};

/// The command that goes through the folders in use one by one.
pub(crate) const REVIEW: &str = "noo folders review";

/// How long the folders in use have to answer before they are left unchecked.
const ANSWER_SECS: u64 = 5;

/// Which folders around a protected one are refused with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The folder itself and any folder that holds it.
    Around,
    /// Those, and every folder inside it.
    Whole,
}

/// A folder the product or the person keeps for itself.
#[derive(Debug, Clone)]
pub(crate) struct Protected {
    pub what: &'static str,
    pub path: PathBuf,
    pub reach: Reach,
}

/// The protected folders that no setting names.
struct Places {
    home: PathBuf,
    install: PathBuf,
    pki: PathBuf,
    backups: PathBuf,
    /// The files the secret store's key is, or would be, in.
    keys: Vec<PathBuf>,
    docker: Vec<PathBuf>,
}

/// Folders of the data root's services that `STORAGE_SUBDIRS` does not name.
const OTHER_SERVICE_DIRS: &[&str] = &["claude-config", "alertmanager-data"];

/// The settings that place one storage folder somewhere else.
const STORAGE_SETTINGS: &[(&str, &str)] = &[
    ("MODELS_DIR", "the model folder"),
    ("IMAGES_DIR", "the image folder"),
    ("HF_CACHE_DIR", "the model cache"),
    ("OLLAMA_DATA_DIR", "Ollama's folder"),
    ("NOO_PG_DATA", "the database folder"),
    ("MCP_FILES_DIR", "the file folder of the MCP servers"),
];

/// The protected folders of this controller. `config` is its `noomesh.yaml`,
/// whose `compose_env` may place storage.
pub(crate) fn protected(config: &Value) -> Vec<Protected> {
    let env = |key: &str| {
        let placed = || config.get("compose_env")?.get(key)?.as_str().map(str::to_string);
        std::env::var(key).ok().filter(|v| !v.trim().is_empty()).or_else(placed)
    };
    let mut docker = vec![PathBuf::from("/var/lib/docker"), PathBuf::from("/var/lib/containerd")];
    let daemon = std::fs::read_to_string("/etc/docker/daemon.json").ok().and_then(|t| serde_json::from_str::<Value>(&t).ok());
    docker.extend(daemon.and_then(|d| d["data-root"].as_str().map(PathBuf::from)));
    let places = Places {
        home: PathBuf::from(std::env::var("HOME").unwrap_or_default()),
        install: crate::envfile::repo_root(),
        pki: crate::pki::pki_dir(),
        backups: crate::commands::secrets::backup_dir(),
        keys: vec![crate::age_key::path(), crate::age_key::default_path()],
        docker,
    };
    protected_in(&env, places)
}

fn protected_in(env: &dyn Fn(&str) -> Option<String>, places: Places) -> Vec<Protected> {
    let data = env("NOO_DATA_ROOT").unwrap_or_else(|| crate::commands::data_root::DEFAULT_DATA_ROOT.to_string());
    let data = PathBuf::from(data.trim());
    let state = PathBuf::from(crate::commands::at_rest_volume::resolve_state_root(env));
    let whole = |what, path| Protected { what, path, reach: Reach::Whole };
    let mut list = vec![
        Protected { what: "your home folder", path: places.home, reach: Reach::Around },
        Protected { what: "the data root", path: data.clone(), reach: Reach::Around },
        whole("the install folder", places.install),
        whole("the certificate folder", places.pki),
        whole("the backup folder", places.backups),
    ];
    for dir in crate::onboard::STORAGE_SUBDIRS.iter().chain(OTHER_SERVICE_DIRS) {
        list.push(whole("a service's data folder", data.join(dir)));
    }
    if state != data {
        list.push(whole("the state folder", state));
    }
    for key in &places.keys {
        list.extend(key.parent().map(|dir| whole("the folder of the secret store's key", dir.to_path_buf())));
    }
    list.extend(places.docker.into_iter().map(|dir| whole("Docker's folder", dir)));
    for (key, what) in STORAGE_SETTINGS {
        list.extend(env(key).map(|dir| whole(what, PathBuf::from(dir.trim()))));
    }
    list.retain(|p| p.path.is_absolute());
    list
}

/// `path` with every symbolic link followed. The part that does not exist yet
/// is added to its nearest existing parent. `Err` is worded to come after the
/// path.
pub(crate) fn resolve(path: &Path) -> Result<PathBuf, String> {
    let mut existing = path.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(mut real) => {
                real.extend(rest.iter().rev());
                return Ok(real);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // The link itself is there, so it is no folder that is yet to come.
                if std::fs::symlink_metadata(&existing).is_ok() {
                    return Err(format!("cannot be followed ({} is a link that leads nowhere)", existing.display()));
                }
                let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
                    return Err(format!("cannot be followed ({e})"));
                };
                rest.push(name);
                existing.pop();
            }
            Err(e) => return Err(format!("cannot be followed ({e})")),
        }
    }
}

/// [`resolve`] as text.
fn resolve_text(path: &str) -> Result<String, String> {
    let real = resolve(Path::new(path))?;
    Ok(real.to_str().ok_or("has a name that is not text")?.to_string())
}

/// The folder `path` leads to, when it may be on the list. `Err` is the rule it
/// does not follow, worded to come after the path.
pub(crate) fn check(path: &str, protected: &[Protected]) -> Result<String, String> {
    if let Some(rule) = allowed_path_rule(path) {
        return Err(rule);
    }
    let real = resolve_text(path)?;
    if let Some(rule) = allowed_path_rule(&real) {
        return Err(format!("leads to {real}, and that {rule}"));
    }
    disk_rule(Path::new(&real), protected).map_or(Ok(real), Err)
}

/// The rule the resolved folder `real` does not follow as it is on disk.
fn disk_rule(real: &Path, protected: &[Protected]) -> Option<String> {
    if std::fs::metadata(real).is_ok_and(|m| !m.is_dir()) {
        return Some("is not a folder".into());
    }
    protected.iter().find_map(|p| {
        let at = resolve(&p.path).unwrap_or_else(|_| p.path.clone());
        let (holds, held) = (within(&at, real), within(real, &at));
        let how = match (holds, held) {
            (true, true) => "is",
            (true, false) => "holds",
            (false, true) if p.reach == Reach::Whole => "is inside",
            _ => return None,
        };
        Some(format!("{how} {} ({})", p.what, p.path.display()))
    })
}

/// Whether `path` is `folder` or below it: by name, or because one of the
/// folders above `path` is the same folder on disk under another name.
fn within(path: &Path, folder: &Path) -> bool {
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    path.starts_with(folder) || id(folder).is_some_and(|f| path.ancestors().any(|p| id(p) == Some(f)))
}

/// A folder in use, and what the list says about it.
#[derive(Debug, Clone)]
pub(crate) struct Used {
    pub folder: InUse,
    pub cover: Cover,
    /// Why the folder cannot be listed, for one the list does not cover.
    pub rule: Option<String>,
}

impl Used {
    /// The warning, or `None` for a folder the list covers.
    pub(crate) fn warning(&self) -> Option<String> {
        match &self.folder.host {
            Some(host) => outside_warning(host, self.folder.write, self.cover, self.rule.clone()),
            None => Some(container_path_warning(self.folder.setting, &self.folder.mount)),
        }
    }

    /// The command that lists the folder, when it can be listed.
    pub(crate) fn command(&self) -> Option<String> {
        let host = self.folder.host.as_ref().filter(|_| self.cover != Cover::Listed && self.rule.is_none())?;
        Some(allow_command(host, self.folder.write))
    }
}

/// The list, the folders in use, and the listed folders that are not as the
/// list says.
#[derive(Debug)]
pub(crate) struct State {
    /// `None` when `noomesh.yaml` has no list.
    pub list: Option<Vec<AllowedFolder>>,
    pub used: Vec<Used>,
    pub changed: Vec<String>,
}

impl State {
    /// `Err` is what is wrong with the list.
    pub(crate) fn read(config: &Value, protected: &[Protected]) -> Result<State, String> {
        let list = listed_folders(config)?;
        let entries = list.as_deref().unwrap_or_default();
        let used = folders_in_use(config).into_iter().map(|folder| used(folder, entries, protected)).collect();
        let changed = entries.iter().filter_map(|e| changed(e, protected)).collect();
        Ok(State { list, used, changed })
    }

    /// Every warning, each once.
    pub(crate) fn warnings(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for line in self.used.iter().filter_map(Used::warning).chain(self.changed.iter().cloned()) {
            if !out.contains(&line) {
                out.push(line);
            }
        }
        out
    }
}

fn used(folder: InUse, entries: &[AllowedFolder], protected: &[Protected]) -> Used {
    let Some(host) = folder.host.clone() else {
        return Used { folder, cover: Cover::NotListed, rule: None };
    };
    // The list holds resolved paths, so the folder is followed first. One that
    // cannot be followed is on no list.
    let cover = resolve_text(&host).map_or(Cover::NotListed, |real| cover(entries, &real, folder.write));
    let rule = if cover == Cover::Listed { None } else { check(&host, protected).err() };
    Used { folder, cover, rule }
}

/// What is no longer as the entry says, as a sentence.
fn changed(entry: &AllowedFolder, protected: &[Protected]) -> Option<String> {
    let start = format!("allowed_folders entry {} ({})", entry.name, entry.path);
    match check(&entry.path, protected) {
        Err(rule) => Some(format!("{start} {rule}.")),
        Ok(real) if real != entry.path => Some(format!("{start} now leads to {real}. To list that folder: `{}`.", allow_command(&real, entry.write))),
        Ok(real) if !Path::new(&real).is_dir() => Some(format!("{start} does not exist.")),
        Ok(_) => None,
    }
}

/// What to say about the folders in use in `noomesh.yaml`'s text. Nothing for
/// text that does not parse: the start says so itself.
pub(crate) fn warnings_in(text: &str) -> Vec<String> {
    let Ok(config) = serde_yaml::from_str::<Value>(text) else { return Vec::new() };
    // A folder on storage that does not answer would hold the start here.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(State::read(&config, &protected(&config)).map(|s| s.warnings()));
    });
    match rx.recv_timeout(Duration::from_secs(ANSWER_SECS)) {
        Ok(Ok(warnings)) => warnings,
        Ok(Err(why)) => vec![format!("{why}. The list counts for nothing until the entry is corrected.")],
        Err(_) => vec![format!("The folders in use did not answer in {ANSWER_SECS} s, so they were not compared with allowed_folders.")],
    }
}

/// The lines the start and `noo upgrade` print: each warning, then the command
/// that goes through them. None when there is nothing to say.
pub(crate) fn lines(warnings: &[String]) -> Vec<String> {
    if warnings.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = warnings.iter().map(|w| format!("WARNING: {w}")).collect();
    out.push(format!("To go through the folders in use one by one: {REVIEW}"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A folder of this test's own, with its links followed.
    fn scratch() -> (crate::private_tmp::Dir, PathBuf) {
        let dir = crate::private_tmp::Dir::new("noo-allowed").expect("a folder");
        let real = std::fs::canonicalize(dir.path()).expect("resolved");
        (dir, real)
    }

    fn mkdir(path: &Path) -> PathBuf {
        std::fs::create_dir_all(path).expect("a folder");
        path.to_path_buf()
    }

    fn whole(path: &Path) -> Protected {
        Protected { what: "the key folder", path: path.to_path_buf(), reach: Reach::Whole }
    }

    fn text(path: &Path) -> String {
        path.to_str().expect("text").to_string()
    }

    fn entry(path: &Path, write: bool) -> AllowedFolder {
        AllowedFolder { name: "docs".into(), path: text(path), write }
    }

    fn in_use(host: &Path, write: bool) -> InUse {
        InUse { setting: "workspace.host", host: Some(text(host)), mount: "/workspace".into(), write }
    }

    /// Mutations: refuse only the folder itself; drop "holds"; drop "is inside".
    #[test]
    fn a_folder_that_is_holds_or_is_inside_a_protected_one_is_refused() {
        let (_dir, root) = scratch();
        let keys = mkdir(&root.join("a/keys"));
        let inner = mkdir(&keys.join("old"));
        let beside = mkdir(&root.join("a/keys2"));
        let all = [whole(&keys)];
        for (path, want) in [(&keys, "is the key folder"), (&root.join("a"), "holds the key folder"), (&inner, "is inside the key folder")] {
            let why = disk_rule(path, &all).unwrap_or_default();
            assert!(why.starts_with(want), "{}: {why:?}", path.display());
        }
        assert_eq!(disk_rule(&beside, &all), None);
        // A folder that is yet to come is judged by its name.
        assert!(disk_rule(&keys.join("new"), &all).is_some());
        let around = [Protected { reach: Reach::Around, ..whole(&root.join("a")) }];
        assert_eq!(disk_rule(&keys, &around), None, "a folder inside the data root");
        assert!(disk_rule(&root.join("a"), &around).is_some() && disk_rule(&root, &around).is_some());
    }

    /// Mutation: compare the names alone. A protected folder reached through a
    /// link is the same folder.
    #[test]
    fn a_protected_folder_is_known_by_what_it_is_on_disk() {
        let (_dir, root) = scratch();
        let keys = mkdir(&root.join("keys"));
        let link = root.join("link");
        std::os::unix::fs::symlink(&keys, &link).expect("a link");
        assert!(disk_rule(&keys, &[whole(&link)]).is_some(), "the protected path is a link");
        assert!(within(&link, &keys) && within(&link.join("x"), &keys), "the path is a link");
        assert!(!within(&root, &keys));
    }

    /// Mutations: take a link that leads nowhere for a folder yet to come; stop
    /// at a part that does not exist.
    #[test]
    fn links_are_followed_and_a_missing_end_is_kept() {
        let (_dir, root) = scratch();
        let docs = mkdir(&root.join("docs"));
        std::os::unix::fs::symlink(&docs, root.join("link")).expect("a link");
        std::os::unix::fs::symlink(root.join("gone"), root.join("dangling")).expect("a link");
        assert_eq!(resolve(&root.join("link")), Ok(docs.clone()));
        assert_eq!(resolve(&root.join("link/a/b")), Ok(docs.join("a/b")));
        for path in ["dangling", "dangling/a"] {
            let why = resolve(&root.join(path)).expect_err(path);
            assert!(why.contains("leads nowhere"), "{why}");
        }
    }

    /// Mutation: run the text rule on the path as it was given alone.
    #[test]
    fn the_rule_is_asked_about_the_folder_a_path_leads_to() {
        assert!(check("/etc", &[]).is_err());
        assert!(check("/", &[]).is_err());
        let gone = "/srv/noo-allowed-folders-test/not-there";
        assert_eq!(check(gone, &[]), Ok(gone.to_string()));
        assert!(check(gone, &[whole(Path::new("/srv/noo-allowed-folders-test"))]).is_err());
        // The folders a test can make are below /tmp, which the text rule
        // refuses, so the order of the two questions is read, not run.
        let own = crate::test_src::own_code(include_str!("allowed_folders.rs"));
        let body = crate::test_src::fn_body(&own, "pub(crate) fn check(");
        let (given, followed) = (body.find("allowed_path_rule(path)"), body.find("allowed_path_rule(&real)"));
        assert!(given.is_some() && given < body.find("resolve_text(path)") && body.find("resolve_text(path)") < followed, "{body}");
    }

    /// Mutations: compare before the links are followed, either way round;
    /// count a folder listed for reading as one to write to.
    #[test]
    fn a_folder_in_use_is_compared_where_it_leads() {
        let (_dir, root) = scratch();
        let (docs, docs2) = (mkdir(&root.join("docs")), mkdir(&root.join("docs2")));
        let (to_docs, out) = (root.join("to-docs"), docs.join("out"));
        std::os::unix::fs::symlink(&docs, &to_docs).expect("a link");
        std::os::unix::fs::symlink(&docs2, &out).expect("a link");
        std::os::unix::fs::symlink(root.join("gone"), docs.join("dangling")).expect("a link");
        let list = [entry(&docs, false)];
        for (host, write, want) in [
            (&docs, false, Cover::Listed),
            (&to_docs, false, Cover::Listed),
            (&docs, true, Cover::ReadOnly),
            (&docs2, false, Cover::NotListed),
            (&out, false, Cover::NotListed),
            (&docs.join("dangling"), false, Cover::NotListed),
        ] {
            let used = used(in_use(host, write), &list, &[]);
            assert_eq!(used.cover, want, "{}", host.display());
            assert_eq!(used.warning().is_some(), want != Cover::Listed, "{}", host.display());
        }
    }

    /// Mutation: drop any one of the folders.
    #[test]
    fn every_folder_of_the_product_is_protected() {
        let env = |key: &str| match key {
            "NOO_DATA_ROOT" => Some("/srv/noo/".to_string()),
            "NOO_STATE_ROOT" => Some("/srv/state".to_string()),
            "MODELS_DIR" => Some("/srv/models".to_string()),
            "MCP_FILES_DIR" => Some("/srv/files".to_string()),
            "IMAGES_DIR" => Some("relative".to_string()),
            _ => None,
        };
        let at = |p: &str| PathBuf::from(p);
        let places = || Places {
            home: at("/home/alice"),
            install: at("/srv/install"),
            pki: at("/srv/pki"),
            backups: at("/srv/backups"),
            keys: vec![at("/srv/age/keys.txt")],
            docker: vec![at("/srv/docker")],
        };
        let all = protected_in(&env, places());
        let why = |path: &str| disk_rule(Path::new(path), &all);
        for path in [
            "/home/alice", "/srv/noo", "/srv/noo/postgres", "/srv/noo/models/x", "/srv/noo/claude-config", "/srv/state", "/srv/state/a",
            "/srv/install/a", "/srv/pki", "/srv/pki/nodes", "/srv/backups", "/srv/age", "/srv/age/old", "/srv/docker/volumes", "/srv/models",
            "/srv/files/a", "/srv",
        ] {
            assert!(why(path).is_some(), "{path}");
        }
        for path in ["/home/alice/Documents", "/srv/noo/ai-workspace", "/srv/documents", "/srv/pki2"] {
            assert_eq!(why(path), None, "{path}");
        }
        // With no state root of its own, the state is in the data root.
        let plain = protected_in(&|_| None, places());
        assert!(disk_rule(Path::new("/var/lib/noo/redis"), &plain).is_some());
        assert_eq!(disk_rule(Path::new("/var/lib/noo/ai-workspace"), &plain), None);
    }

    /// A controller with only a workspace: one warning, with the command; its
    /// container path in `tools.allowed_paths` adds none. Listed for writing,
    /// it has none.
    #[test]
    fn a_workspace_that_is_not_listed_has_one_warning() {
        let host = "/srv/noo-allowed-folders-test/ai-workspace";
        let mut config = json!({
            "workspace": {"enabled": true, "host": host, "mount": "/workspace"},
            "watched_folders": {"enabled": false, "folders": [{"host": "/srv/a", "mount": "/user-dirs/a"}]},
            "tools": {"allowed_paths": ["/workspace"]},
        });
        let state = State::read(&config, &[]).expect("a state");
        assert_eq!(
            state.warnings(),
            [format!("{host} is not in allowed_folders. It stops being used in the next release. To add it: `noo folders allow {host} --write`.")]
        );
        assert_eq!(state.used[0].command(), Some(format!("noo folders allow {host} --write")));
        assert!(state.list.is_none());

        config["allowed_folders"] = json!([{"name": "ws", "path": host}]);
        let state = State::read(&config, &[]).expect("a state");
        let said = state.warnings().join("\n");
        assert!(said.contains("for reading only") && said.contains("entry ws") && said.contains("does not exist"), "{said}");

        config["allowed_folders"] = json!([{"name": "ws", "path": host, "write": true}]);
        let state = State::read(&config, &[]).expect("a state");
        assert!(state.used.iter().all(|u| u.warning().is_none() && u.command().is_none()), "{state:?}");

        config["allowed_folders"] = json!([{"name": "ws", "path": "/"}]);
        assert!(State::read(&config, &[]).is_err());
    }

    /// The same folder in two places is said once; a folder that cannot be
    /// listed has its rule and no command.
    #[test]
    fn each_warning_is_said_once() {
        let folder = json!({"host": "/home/alice", "mount": "/user-dirs/alice"});
        let config = json!({"watched_folders": {"enabled": true, "folders": [folder, folder, "/user-dirs/old"]}});
        let state = State::read(&config, &[]).expect("a state");
        let said = state.warnings();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("a whole home folder") && !said[0].contains("noo folders"), "{said:?}");
        assert!(said[1].contains("/user-dirs/old"), "{said:?}");
        assert!(state.used.iter().all(|u| u.command().is_none()));
    }

    #[test]
    fn the_printed_lines_end_with_the_review_command() {
        assert!(lines(&[]).is_empty());
        assert_eq!(lines(&["a.".into()]), ["WARNING: a.", "To go through the folders in use one by one: noo folders review"]);
        assert!(warnings_in("workspace: {enabled: \n").is_empty(), "text that does not parse");
        assert!(warnings_in("heartbeat: {}\n").is_empty());
        let broken = warnings_in("allowed_folders: /srv\n");
        assert!(broken.len() == 1 && broken[0].starts_with("allowed_folders must be a list"), "{broken:?}");
    }
}
