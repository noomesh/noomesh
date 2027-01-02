// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Native `local_files` tool — file I/O on operator-configured mounts.
//!
//! Port of the Python `FileExecutor` (`gateway/tools_executor.py`), which
//! ran in trellion behind `worker.tool.generic`. That seam cost four live
//! defects in one afternoon: quote-token corruption, mounts
//! present in only one container, an RPC envelope that hid failures, and
//! a full approval round-trip per missing-content retry. Running natively
//! puts zero hops between the exec-approval gate and the write.
//!
//! Behavior parity notes (deviations are deliberate and listed):
//! - actions `read` / `write` / `list` match the Python executor byte-for
//!   byte on messages; `save` is accepted as an alias of `write` and
//!   `append` is implemented (both were "Unknown action" errors in Python
//!   even though the pre-gate validator already accepted them — models
//!   emit them, so failing after approval wasted an approval).
//!   Risk classification is unaffected: anything that isn't read/list/find
//!   classifies High (`security.rs`), so `save`/`append` still gate.
//! - the read allow-list is the operator's DECLARED roots and nothing
//!   else. Python (and this port R10) also added the
//!   process temp dir and the gateway cwd; the gateway's cwd is `/app`,
//!   which in the shipped image holds `noomesh.yaml`, the compose
//!   override, `prompts/`, `skills/`, `/app/pki` and the Google service
//!   account key when one is configured — so `local_files{read,
//!   "/app/pki/<key>"}` was a read of the gateway's own secrets that no
//!   operator ever declared. Both implicit roots are gone; an install
//!   that declares no roots can read nothing, which is the right
//!   failure. `denied_roots()` is the second lock: those paths stay
//!   unreachable even if an operator declares `/` or `/app` itself.
//!
//! Links: a path is resolved, and the resolved path is what the roots and
//! `denied_roots()` are compared with. So a link may be read through, or be
//! a folder on the way, when it ends inside the roots. A write never goes
//! through a link at the file itself, and a link that does not resolve is
//! refused for every action. The resolved path is then opened from `/` one
//! component at a time without following a link, and the action works on
//! that open file or directory.

use std::ffi::{CString, OsStr};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::config::AppConfig;

/// Read/write policy resolved from config once per call. Separate from
/// `AppConfig` so tests can construct one against a tempdir directly.
#[derive(Debug, Clone)]
pub struct FilePolicy {
    /// Read allow-list (reads, lists). Writable roots are implicitly
    /// readable because `get_file_allowed_paths` includes them upstream.
    pub allowed: Vec<PathBuf>,
    /// Write allow-list: watched folders flagged `writable: true` + the
    /// workspace mount.
    pub writable: Vec<PathBuf>,
    /// Workspace mount, when configured — bare-root writes are redirected
    /// into `<workspace>/requested/` (operator convention, 2026-08-09).
    pub workspace_root: Option<PathBuf>,
}

impl FilePolicy {
    /// Mirror of Python `get_file_allowed_paths()` + the `FileExecutor`
    /// constructor defaults.
    pub fn from_config(cfg: &AppConfig) -> Self {
        // ONLY what the operator declared: `tools.allowed_paths`, the
        // watched-folder mounts and the workspace. No temp dir, no cwd
        // — see the module header.
        let mut allowed: Vec<PathBuf> = Vec::new();
        for p in &cfg.tools.allowed_paths {
            if !p.is_empty() {
                allowed.push(PathBuf::from(p));
            }
        }
        if cfg.watched_folders.enabled {
            for f in &cfg.watched_folders.folders {
                allowed.push(PathBuf::from(f.mount_path()));
            }
        }
        let ws = cfg.workspace.path();
        let workspace_root = if ws.is_empty() {
            None
        } else {
            allowed.push(PathBuf::from(&ws));
            Some(PathBuf::from(&ws))
        };

        let mut writable: Vec<PathBuf> = cfg
            .watched_folders
            .folders
            .iter()
            .filter_map(|f| match f {
                crate::config::FolderEntry::Detailed { mount, writable: true, .. } => {
                    Some(PathBuf::from(mount))
                }
                _ => None,
            })
            .collect();
        if let Some(root) = &workspace_root {
            writable.push(root.clone());
        }

        Self { allowed, writable, workspace_root }
    }
}

/// Resolve a path the way Python's `Path.resolve()` does for prefix
/// checks: canonicalize the deepest EXISTING ancestor (following
/// symlinks), then re-append the non-existent tail. A `..` in the tail is
/// rejected outright — the sanitizer upstream already blocks traversal
/// patterns, and nothing legitimate writes through one. A link that does not
/// resolve is refused: it is there, so it is no part of the tail.
fn resolve_for_check(path: &Path) -> Result<PathBuf, String> {
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "Access denied: {} contains parent-directory components",
            path.display()
        ));
    }
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(canon) => {
                let mut out = canon;
                for seg in tail.iter().rev() {
                    out.push(seg);
                }
                return Ok(out);
            }
            Err(_) if is_link(&existing) => {
                return Err(format!(
                    "Access denied: {} goes through a link that does not resolve",
                    path.display()
                ));
            }
            Err(_) => match (existing.parent(), existing.file_name()) {
                (Some(parent), Some(name)) => {
                    tail.push(name.to_os_string());
                    existing = parent.to_path_buf();
                }
                // Ran out of components without finding anything real
                // (relative path whose head doesn't exist) — use as-is.
                _ => return Ok(path.to_path_buf()),
            },
        }
    }
}

/// Is `path` itself a link, whether or not its target exists? Asked of the
/// plain components: with a trailing slash the file system would answer for
/// the target.
fn is_link(path: &Path) -> bool {
    let plain: PathBuf = path.components().collect();
    std::fs::symlink_metadata(plain).is_ok_and(|m| m.file_type().is_symlink())
}

/// Paths `local_files` may never touch, whatever the operator declared.
///
/// The allow-list is the control ( removed the implicit
/// `/app` and temp-dir roots that made this reachable in the first
/// place); this is the belt behind the braces, for the operator who
/// declares `/` or `/app` in `tools.allowed_paths` — which is itself a
/// GATED config section, but a gate is not a wall. Reads of the
/// gateway's own configuration, prompts, skills and keys are impossible
/// by construction, not by policy.
///
/// `/app` is the gateway's working directory in the shipped image
/// (`noomesh.yaml`, `docker-compose.override.yml`, `prompts/`,
/// `skills/`, `pki/`, the Google service-account key). `/tls` is the PKI
/// mount every service gets read-only. `/run/secrets` is where compose
/// and swarm drop secret files.
const DENIED_PREFIXES: &[&str] = &[
    "/app",
    "/run/secrets",
    "/tls",
    "/etc/shadow",
    "/etc/ssl/private",
    "/proc/self/environ",
];

/// [`DENIED_PREFIXES`] plus the PKI directory this process was actually
/// pointed at — `NOO_PKI_DIR` when set, else the directory holding
/// `NOO_TLS_CA` / `NOO_TLS_KEY`. A deployment that mounts the CA
/// somewhere other than `/tls` is covered without editing the constant.
pub fn denied_roots() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = DENIED_PREFIXES.iter().map(PathBuf::from).collect();
    if let Some(dir) = crate::tls::pki_dir() {
        out.push(dir);
    }
    let key_cert = ["NOO_TLS_KEY", "NOO_TLS_CERT"]
        .iter()
        .filter_map(|v| std::env::var(v).ok().map(|f| PathBuf::from(f.trim())));
    for file in crate::tls::ca_path().into_iter().chain(key_cert) {
        if let Some(parent) = file.parent() {
            if !parent.as_os_str().is_empty() && parent != Path::new("/") {
                out.push(parent.to_path_buf());
            }
        }
    }
    out
}

/// Is this resolved path inside a denied root? Checked on the RESOLVED
/// path, so a symlink from a declared root into `/app/pki` is caught —
/// `resolve_for_check` canonicalises the deepest existing ancestor.
fn is_denied(resolved: &Path) -> bool {
    is_under_any(resolved, &denied_roots())
}

fn is_under_any(resolved: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        let root = root.canonicalize().unwrap_or_else(|_| root.clone());
        resolved.starts_with(&root)
    })
}

/// Resolve `path` and hold the result to the policy: inside an allowed root
/// and outside every denied one. Every path the tool uses comes from here, a
/// caller's path and a redirected one alike.
fn permitted(policy: &FilePolicy, path: &Path) -> Result<PathBuf, String> {
    let resolved = resolve_for_check(path)?;
    // One message for both on purpose: the model learns "not yours", not the
    // shape of the gateway's own layout.
    if is_denied(&resolved) || !is_under_any(&resolved, &policy.allowed) {
        return Err(format!(
            "Access denied: {} is outside allowed directories",
            path.display()
        ));
    }
    Ok(resolved)
}

/// [`permitted`], for a path that is written: the file itself is no link.
fn permitted_to_write(policy: &FilePolicy, path: &Path) -> Result<PathBuf, String> {
    let resolved = permitted(policy, path)?;
    if is_link(path) {
        return Err(format!(
            "Write denied: {} is a link, and a write never goes through a link",
            path.display()
        ));
    }
    Ok(resolved)
}

/// Where a write to `path` goes: the resolved file to open, and the path to
/// show. Changes nothing on disk.
fn write_target(policy: &FilePolicy, path: &Path) -> Result<(PathBuf, PathBuf), String> {
    let resolved = permitted_to_write(policy, path)?;
    // Workspace convention: ad-hoc files land in requested/, not the
    // workspace root. Only bare-root writes are redirected — an explicit
    // subdirectory (research/, activity/, …) is respected as chosen.
    let shown = match &policy.workspace_root {
        Some(root) if resolved.parent() == Some(root.as_path()) => {
            let name = resolved
                .file_name()
                .ok_or_else(|| format!("Write denied: {} has no file name", path.display()))?;
            root.join("requested").join(name)
        }
        _ => resolved,
    };
    let target = permitted_to_write(policy, &shown)?;
    if !is_under_any(&target, &policy.writable) {
        return Err(format!(
            "Write denied: {} is not in a writable directory. \
             Toggle the directory to writable via the dashboard first.",
            shown.display()
        ));
    }
    Ok((target, shown))
}

/// How a directory on the way is opened. `O_PATH` asks for search permission
/// only, which is what a lookup by path asks for.
#[cfg(target_os = "linux")]
const DIR_FLAGS: libc::c_int = libc::O_DIRECTORY | libc::O_PATH;
#[cfg(not(target_os = "linux"))]
const DIR_FLAGS: libc::c_int = libc::O_DIRECTORY;
/// Modes of a new file and a new directory, before the umask.
const FILE_MODE: libc::c_uint = 0o666;
const DIR_MODE: libc::mode_t = 0o777;

/// Open `name` in the open directory `dir`. A link there is not followed: the
/// open fails.
fn open_at(dir: &OwnedFd, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let name = CString::new(name.as_bytes())?;
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a valid dirfd and NUL-terminated name; the result is checked.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, FILE_MODE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened descriptor this function owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Make the directory `name` in `dir`. One that is already there is fine.
fn make_dir_at(dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: a valid dirfd and NUL-terminated name; the result is checked.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), DIR_MODE) } == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        e => Err(e),
    }
}

/// Open the directory `resolved` from `/` down, one component at a time. A
/// resolved path holds no link, so a link met here is not the path that was
/// checked, and the open fails. `create` makes the missing directories.
fn open_dir(resolved: &Path, create: bool) -> io::Result<OwnedFd> {
    if !resolved.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an absolute path"));
    }
    let mut dir: OwnedFd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(DIR_FLAGS)
        .open("/")?
        .into();
    for c in resolved.components() {
        let name = match c {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a resolved path")),
        };
        dir = match open_at(&dir, name, DIR_FLAGS) {
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                make_dir_at(&dir, name)?;
                open_at(&dir, name, DIR_FLAGS)?
            }
            opened => opened?,
        };
    }
    Ok(dir)
}

/// Open the file `resolved` in its directory, opened by [`open_dir`].
fn open_file(resolved: &Path, flags: libc::c_int, create_parents: bool) -> io::Result<std::fs::File> {
    let (Some(parent), Some(name)) = (resolved.parent(), resolved.file_name()) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"));
    };
    let dir = open_dir(parent, create_parents)?;
    Ok(std::fs::File::from(open_at(&dir, name, flags)?))
}

fn read_resolved(resolved: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_file(resolved, libc::O_RDONLY, false)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn write_resolved(resolved: &Path, content: &[u8], append: bool) -> io::Result<()> {
    let mode = if append { libc::O_APPEND } else { libc::O_TRUNC };
    open_file(resolved, libc::O_WRONLY | libc::O_CREAT | mode, true)?.write_all(content)
}

/// The path that lists the open directory `dir`, which is `resolved`.
#[cfg(target_os = "linux")]
fn listing_path(dir: &OwnedFd, _resolved: &Path) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}
/// No path names an open directory here: `resolved`, which [`open_dir`] has
/// just walked.
#[cfg(not(target_os = "linux"))]
fn listing_path(_dir: &OwnedFd, resolved: &Path) -> PathBuf {
    resolved.to_path_buf()
}

/// The entries of the open directory `dir`: is it a directory, and its name.
fn entries_of(dir: &OwnedFd, resolved: &Path) -> io::Result<Vec<(bool, String)>> {
    let listing = std::fs::read_dir(listing_path(dir, resolved))?;
    Ok(listing
        .map_while(Result::ok)
        .map(|entry| {
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            (is_dir, entry.file_name().to_string_lossy().into_owned())
        })
        .collect())
}

fn failed(e: impl std::fmt::Display) -> String {
    format!("File operation failed: {e}")
}

/// Run file I/O off the async threads.
async fn blocking<T: Send + 'static>(
    op: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    match tokio::task::spawn_blocking(op).await {
        Ok(done) => done,
        Err(e) => Err(failed(e)),
    }
}

/// Max chars returned by `read` before truncation — matches Python.
const READ_TRUNCATE_CHARS: usize = 50_000;
/// Max directory entries listed — matches Python.
const LIST_LIMIT: usize = 100;

/// Would this `local_files` write land inside the operator's writable
/// allow-list? The answer is [`write_target`]'s, which `run()`'s write arm
/// uses too. Used by the risk classifier: a write the policy already
/// authorizes needs no per-call human approval (a user who has approved the workspace or
/// the task does not have to approve each time). Anything unparseable or unresolvable
/// answers `false` — unknown stays gated.
pub fn write_targets_writable(policy: &FilePolicy, args: &Value) -> bool {
    let Some(path_str) = args
        .get("path")
        .and_then(|p| p.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    write_target(policy, Path::new(path_str)).is_ok()
}

/// Execute one `local_files` action. `Ok` is the success output text,
/// `Err` the error message — the caller maps these onto `ToolResult`
/// success/error exactly like every other native tool.
pub async fn run(policy: &FilePolicy, args: &Value) -> Result<String, String> {
    let action = args
        .get("action")
        .and_then(|a| a.as_str())
        .unwrap_or("read")
        .trim()
        .to_lowercase();
    let path_str = args
        .get("path")
        .and_then(|p| p.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "No path provided".to_string())?
        .to_string();

    // Small models name the write payload inconsistently — same alias set
    // as the Python executor and the pre-gate validator (#597).
    let content = ["content", "text", "contents", "data", "body", "file_content"]
        .iter()
        .filter_map(|k| args.get(*k).and_then(|v| v.as_str()))
        .next()
        .map(str::to_string);

    let file_path = PathBuf::from(&path_str);

    match action.as_str() {
        "read" => {
            let resolved = permitted(policy, &file_path)?;
            let bytes = blocking(move || {
                read_resolved(&resolved).map_err(|e| match e.kind() {
                    io::ErrorKind::NotFound => format!("File not found: {path_str}"),
                    _ => failed(e),
                })
            })
            .await?;
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if text.chars().count() > READ_TRUNCATE_CHARS {
                text = text.chars().take(READ_TRUNCATE_CHARS).collect::<String>()
                    + "\n... (truncated)";
            }
            Ok(text)
        }

        "write" | "save" | "append" => {
            let (target, display_path) = write_target(policy, &file_path)?;
            let content = content
                .ok_or_else(|| "No content provided for write operation".to_string())?;

            let append = action == "append";
            let verb = if append { "File appended" } else { "File written" };
            let written_len = content.len();
            blocking(move || write_resolved(&target, content.as_bytes(), append).map_err(failed))
                .await?;

            // Report workspace-relative ("requested/foo.txt") — that is
            // the name the operator sees in their synced folder.
            let display = policy
                .workspace_root
                .as_ref()
                .and_then(|root| display_path.strip_prefix(root).ok())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| display_path.display().to_string());
            Ok(format!("{verb}: {display} ({written_len} bytes)"))
        }

        "list" => {
            let resolved = permitted(policy, &file_path)?;
            let mut entries = blocking(move || {
                let dir = open_dir(&resolved, false)
                    .map_err(|_| format!("Not a directory: {path_str}"))?;
                entries_of(&dir, &resolved).map_err(failed)
            })
            .await?;
            entries.sort_by(|a, b| a.1.cmp(&b.1));
            entries.truncate(LIST_LIMIT);
            let output = entries
                .iter()
                .map(|(d, name)| format!("{} {}", if *d { "[D]" } else { "[F]" }, name))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(if output.is_empty() {
                "(empty directory)".to_string()
            } else {
                output
            })
        }

        other => {
            permitted(policy, &file_path)?;
            Err(format!(
                "Unknown action: {other}. Use 'read', 'write', or 'list'"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::symlink;

    fn policy(root: &Path) -> FilePolicy {
        FilePolicy {
            allowed: vec![root.to_path_buf()],
            writable: vec![root.to_path_buf()],
            workspace_root: Some(root.to_path_buf()),
        }
    }

    fn tmproot(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lf_test_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// PINNED by design: a write inside the writable
    /// allow-list is pre-authorized — the classifier consumes this to skip
    /// the per-call approval. Outside, unparseable, or traversing paths
    /// all answer false and stay gated.
    #[test]
    fn write_targets_writable_scoping() {
        let root = tmproot("scoped");
        let p = policy(&root);

        // Inside a workspace subdirectory → authorized.
        let inside = root.join("research/report.md");
        assert!(write_targets_writable(&p, &json!({"action":"write","path":inside})));
        // Bare-root write redirects into requested/ — still authorized.
        let bare = root.join("note.txt");
        assert!(write_targets_writable(&p, &json!({"action":"write","path":bare})));
        // Outside every root → not authorized (and run() refuses it too).
        assert!(!write_targets_writable(&p, &json!({"action":"write","path":"/etc/passwd"})));
        // Traversal in the tail is rejected by the resolver → false.
        let sneaky = root.join("research/../../escape.md");
        assert!(!write_targets_writable(&p, &json!({"action":"write","path":sneaky})));
        // No path at all → false.
        assert!(!write_targets_writable(&p, &json!({"action":"write"})));
    }

    #[tokio::test]
    async fn write_then_read_roundtrip() {
        let root = tmproot("rw");
        let p = policy(&root);
        let path = root.join("sub").join("a.txt");
        let out = run(&p, &json!({"action": "write", "path": path, "content": "hello"}))
            .await
            .unwrap();
        assert!(out.starts_with("File written:"), "{out}");
        assert!(out.contains("(5 bytes)"), "{out}");
        let text = run(&p, &json!({"action": "read", "path": path})).await.unwrap();
        assert_eq!(text, "hello");
    }

    #[tokio::test]
    async fn bare_workspace_root_write_redirects_to_requested() {
        let root = tmproot("redirect");
        let p = policy(&root);
        let out = run(
            &p,
            &json!({"action": "write", "path": root.join("note.txt"), "content": "x"}),
        )
        .await
        .unwrap();
        assert!(out.contains("requested"), "{out}");
        assert!(root.join("requested/note.txt").is_file());
        // An explicit subdirectory is respected as chosen.
        let out2 = run(
            &p,
            &json!({"action": "write", "path": root.join("research/r.md"), "content": "y"}),
        )
        .await
        .unwrap();
        assert!(!out2.contains("requested"), "{out2}");
        assert!(root.join("research/r.md").is_file());
    }

    #[tokio::test]
    async fn content_aliases_accepted_and_save_append_work() {
        let root = tmproot("alias");
        let p = policy(&root);
        let path = root.join("d/al.txt");
        // gemma has sent all of these for the same field (#597)
        run(&p, &json!({"action": "save", "path": path, "text": "ab"})).await.unwrap();
        let out = run(&p, &json!({"action": "append", "path": path, "body": "cd"}))
            .await
            .unwrap();
        assert!(out.starts_with("File appended:"), "{out}");
        let text = run(&p, &json!({"action": "read", "path": path})).await.unwrap();
        assert_eq!(text, "abcd");
    }

    #[tokio::test]
    async fn denials_match_python_messages() {
        let root = tmproot("deny");
        let p = FilePolicy {
            allowed: vec![root.clone()],
            writable: vec![], // nothing writable
            workspace_root: None,
        };
        let err = run(&p, &json!({"action": "read", "path": "/etc/passwd"}))
            .await
            .unwrap_err();
        assert!(err.starts_with("Access denied:"), "{err}");

        let err = run(
            &p,
            &json!({"action": "write", "path": root.join("x.txt"), "content": "no"}),
        )
        .await
        .unwrap_err();
        assert!(err.starts_with("Write denied:"), "{err}");
        assert!(err.contains("dashboard"), "{err}");

        let p2 = policy(&root);
        let err = run(&p2, &json!({"action": "write", "path": root.join("sub/y.txt")}))
            .await
            .unwrap_err();
        assert_eq!(err, "No content provided for write operation");

        let err = run(&p2, &json!({"action": "read", "path": root.join("missing.txt")}))
            .await
            .unwrap_err();
        assert!(err.starts_with("File not found:"), "{err}");

        let err = run(&p2, &json!({"action": "explode", "path": root.join("z")}))
            .await
            .unwrap_err();
        assert!(err.starts_with("Unknown action: explode"), "{err}");
    }

    #[tokio::test]
    async fn parent_dir_components_rejected_even_inside_allowed_root() {
        let root = tmproot("dotdot");
        let p = policy(&root);
        let sneaky = root.join("sub/../../../etc/passwd");
        let err = run(&p, &json!({"action": "read", "path": sneaky})).await.unwrap_err();
        assert!(err.contains("parent-directory"), "{err}");
    }

    /// the read allow-list is the operator's declared
    /// roots ONLY. Before this, `from_config` seeded it with the process
    /// temp dir and the gateway cwd — and the gateway's cwd is `/app`,
    /// which holds `noomesh.yaml`, `prompts/`, `skills/` and `/app/pki`.
    /// The test fails on the old code: with no declared roots the old
    /// policy still had two, and a read under the temp dir succeeded.
    #[tokio::test]
    async fn no_declared_roots_means_no_readable_roots() {
        let cfg = crate::config::AppConfig::default();
        let p = FilePolicy::from_config(&cfg);
        assert!(
            p.allowed.is_empty(),
            "a default config declares no file roots, so none are readable: {:?}",
            p.allowed
        );

        // Concretely: a file the OLD implicit roots covered.
        let probe = std::env::temp_dir().join(format!("lf_r10_{}.txt", std::process::id()));
        std::fs::write(&probe, "secret").unwrap();
        let err = run(&p, &json!({"action": "read", "path": probe}))
            .await
            .unwrap_err();
        assert!(err.starts_with("Access denied:"), "{err}");
        let _ = std::fs::remove_file(&probe);
    }

    /// Belt and braces for R10: even an operator who declares `/` (or
    /// `/app` itself) in `tools.allowed_paths` cannot make the gateway's
    /// own configuration, PKI or secret mounts readable.
    #[tokio::test]
    async fn denied_roots_refuse_even_when_the_operator_declares_slash() {
        let p = FilePolicy {
            allowed: vec![PathBuf::from("/")],
            writable: vec![PathBuf::from("/")],
            workspace_root: None,
        };
        for path in [
            "/app/noomesh.yaml",
            "/app/pki/gateway/gateway.key",
            "/app/prompts/system.md",
            "/run/secrets/db-password",
            "/tls/ca.crt",
            "/etc/shadow",
        ] {
            let err = run(&p, &json!({"action": "read", "path": path}))
                .await
                .unwrap_err();
            assert!(
                err.starts_with("Access denied:"),
                "{path} must be denied, got: {err}"
            );
            assert!(
                !write_targets_writable(&p, &json!({"action": "write", "path": path})),
                "{path} must never pre-authorize a write"
            );
        }
        // A path NOT on the deny-list under the same declared root still
        // works — otherwise this test would pass on a policy that denies
        // everything.
        let probe = std::env::temp_dir().join(format!("lf_deny_ok_{}.txt", std::process::id()));
        std::fs::write(&probe, "ok").unwrap();
        assert_eq!(
            run(&p, &json!({"action": "read", "path": &probe})).await.unwrap(),
            "ok"
        );
        let _ = std::fs::remove_file(&probe);
    }

    /// The PKI directory this process was actually pointed at is denied
    /// too, not just the literal `/tls` default.
    #[test]
    fn denied_roots_pick_up_the_configured_pki_dir() {
        let prev = std::env::var("NOO_PKI_DIR").ok();
        std::env::set_var("NOO_PKI_DIR", "/srv/mesh-pki");
        assert!(denied_roots().contains(&PathBuf::from("/srv/mesh-pki")));
        match prev {
            Some(v) => std::env::set_var("NOO_PKI_DIR", v),
            None => std::env::remove_var("NOO_PKI_DIR"),
        }
    }

    #[tokio::test]
    async fn list_marks_dirs_and_files() {
        let root = tmproot("list");
        let p = policy(&root);
        std::fs::create_dir_all(root.join("ls/inner")).unwrap();
        std::fs::write(root.join("ls/f.txt"), "x").unwrap();
        let out = run(&p, &json!({"action": "list", "path": root.join("ls")}))
            .await
            .unwrap();
        assert_eq!(out, "[F] f.txt\n[D] inner");
        let err = run(&p, &json!({"action": "list", "path": root.join("ls/f.txt")}))
            .await
            .unwrap_err();
        assert!(err.starts_with("Not a directory:"), "{err}");
    }

    /// An empty workspace and an empty folder beside it, outside every root.
    fn workspace_and_outside(name: &str) -> (PathBuf, PathBuf) {
        let base = tmproot(name).canonicalize().unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        let (ws, outside) = (base.join("ws"), base.join("outside"));
        std::fs::create_dir_all(ws.join("d")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        (ws, outside)
    }

    async fn refusal(p: &FilePolicy, action: &str, path: &Path) -> String {
        match run(p, &json!({"action": action, "path": path, "content": "new"})).await {
            Err(why) => why,
            Ok(out) => panic!("{action} {} went through: {out}", path.display()),
        }
    }

    fn classified_writable(p: &FilePolicy, path: &Path) -> bool {
        write_targets_writable(p, &json!({"action": "write", "path": path}))
    }

    #[tokio::test]
    async fn a_link_that_does_not_resolve_is_refused_and_nothing_is_created() {
        let (ws, outside) = workspace_and_outside("dangling");
        let p = policy(&ws);
        for (link, target) in [("out", outside.join("new.txt")), ("in", ws.join("d/new.txt"))] {
            let link = ws.join("d").join(link);
            symlink(&target, &link).unwrap();
            for action in ["write", "save", "append", "read", "list"] {
                let why = refusal(&p, action, &link).await;
                assert!(why.starts_with("Access denied:") && why.ends_with("does not resolve"), "{action}: {why}");
            }
            // As a folder on the way.
            let why = refusal(&p, "write", &link.join("x.txt")).await;
            assert!(why.ends_with("does not resolve"), "{why}");
            assert!(!classified_writable(&p, &link));
            assert!(!target.exists(), "{} was created", target.display());
        }
    }

    #[test]
    fn a_link_is_seen_with_a_trailing_slash_too() {
        let (ws, outside) = workspace_and_outside("slash");
        let link = ws.join("l");
        symlink(outside.join("none"), &link).unwrap();
        assert!(is_link(&link));
        assert!(is_link(Path::new(&format!("{}/", link.display()))));
        assert!(!is_link(&ws) && !is_link(&ws.join("none")));
    }

    #[tokio::test]
    async fn a_link_to_a_file_outside_is_neither_read_nor_written() {
        let (ws, outside) = workspace_and_outside("file_out");
        let p = policy(&ws);
        let file = outside.join("f.txt");
        std::fs::write(&file, "theirs").unwrap();
        let link = ws.join("d/l.txt");
        symlink(&file, &link).unwrap();
        for action in ["read", "write", "append"] {
            let why = refusal(&p, action, &link).await;
            assert!(why.ends_with("is outside allowed directories"), "{action}: {why}");
        }
        assert!(!classified_writable(&p, &link));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "theirs");
    }

    #[tokio::test]
    async fn a_link_that_stays_inside_is_read_and_never_written_through() {
        let (ws, _) = workspace_and_outside("file_in");
        let p = policy(&ws);
        let file = ws.join("d/f.txt");
        std::fs::write(&file, "mine").unwrap();
        let link = ws.join("d/l.txt");
        symlink(&file, &link).unwrap();
        assert_eq!(run(&p, &json!({"action": "read", "path": link})).await.unwrap(), "mine");
        for action in ["write", "append"] {
            let why = refusal(&p, action, &link).await;
            assert!(why.starts_with("Write denied:") && why.contains("is a link"), "{action}: {why}");
        }
        assert!(!classified_writable(&p, &link));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
    }

    #[tokio::test]
    async fn a_linked_folder_on_the_way_is_followed_only_inside_the_roots() {
        let (ws, outside) = workspace_and_outside("middle");
        let p = policy(&ws);
        std::fs::write(outside.join("f.txt"), "theirs").unwrap();
        symlink(&outside, ws.join("out")).unwrap();
        for (action, path) in [
            ("read", "out/f.txt"),
            ("write", "out/f.txt"),
            ("write", "out/new/x.txt"),
            ("list", "out"),
        ] {
            let why = refusal(&p, action, &ws.join(path)).await;
            assert!(why.ends_with("is outside allowed directories"), "{action} {path}: {why}");
        }
        assert!(!outside.join("new").exists());
        assert_eq!(std::fs::read_to_string(outside.join("f.txt")).unwrap(), "theirs");

        symlink(ws.join("d"), ws.join("in")).unwrap();
        let path = ws.join("in/new/x.txt");
        run(&p, &json!({"action": "write", "path": path, "content": "x"})).await.unwrap();
        assert_eq!(std::fs::read_to_string(ws.join("d/new/x.txt")).unwrap(), "x");
        assert_eq!(run(&p, &json!({"action": "read", "path": path})).await.unwrap(), "x");
        assert_eq!(run(&p, &json!({"action": "list", "path": ws.join("in")})).await.unwrap(), "[D] new");
    }

    /// The open follows no link, at the file or on the way, so what is used is
    /// what was checked.
    #[test]
    fn a_link_put_in_place_after_the_check_is_not_followed() {
        let (ws, outside) = workspace_and_outside("after_check");
        let p = policy(&ws);
        std::fs::write(outside.join("f.txt"), "theirs").unwrap();

        // At the file.
        let (file, _) = write_target(&p, &ws.join("d/f.txt")).unwrap();
        symlink(outside.join("f.txt"), &file).unwrap();
        assert!(read_resolved(&file).is_err());
        assert!(write_resolved(&file, b"new", false).is_err());
        assert!(write_resolved(&file, b"new", true).is_err());

        // On the way.
        std::fs::create_dir(ws.join("e")).unwrap();
        let (file, _) = write_target(&p, &ws.join("e/f.txt")).unwrap();
        let (deeper, _) = write_target(&p, &ws.join("e/new/f.txt")).unwrap();
        let dir = permitted(&p, &ws.join("e")).unwrap();
        std::fs::remove_dir(ws.join("e")).unwrap();
        symlink(&outside, ws.join("e")).unwrap();
        assert!(read_resolved(&file).is_err());
        assert!(write_resolved(&file, b"new", false).is_err());
        assert!(write_resolved(&deeper, b"new", false).is_err());
        assert!(open_dir(&dir, false).is_err());

        assert!(!outside.join("new").exists());
        assert_eq!(std::fs::read_to_string(outside.join("f.txt")).unwrap(), "theirs");
        assert!(open_dir(Path::new("d"), false).is_err(), "only an absolute path is walked");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_listing_is_of_the_directory_that_was_opened() {
        let (ws, outside) = workspace_and_outside("list_handle");
        std::fs::write(ws.join("d/mine.txt"), "").unwrap();
        std::fs::write(outside.join("theirs.txt"), "").unwrap();
        let resolved = ws.join("d");
        let dir = open_dir(&resolved, false).unwrap();
        std::fs::rename(&resolved, ws.join("moved")).unwrap();
        symlink(&outside, &resolved).unwrap();
        assert_eq!(entries_of(&dir, &resolved).unwrap(), [(false, "mine.txt".to_string())]);
    }

    #[tokio::test]
    async fn a_redirected_path_is_checked_like_a_callers_path() {
        let (ws, outside) = workspace_and_outside("redirect_link");
        let p = policy(&ws);
        let note = ws.join("note.txt");
        let requested = ws.join("requested");

        // The folder leads outside.
        symlink(&outside, &requested).unwrap();
        let why = refusal(&p, "write", &note).await;
        assert!(why.ends_with("requested/note.txt is outside allowed directories"), "{why}");
        assert!(!classified_writable(&p, &note));
        assert!(!outside.join("note.txt").exists());

        // The folder stays inside.
        std::fs::remove_file(&requested).unwrap();
        symlink(ws.join("d"), &requested).unwrap();
        run(&p, &json!({"action": "write", "path": note, "content": "x"})).await.unwrap();
        assert_eq!(std::fs::read_to_string(ws.join("d/note.txt")).unwrap(), "x");

        // The file in it is a link.
        std::fs::remove_file(&requested).unwrap();
        std::fs::create_dir(&requested).unwrap();
        symlink(ws.join("d/note.txt"), requested.join("note.txt")).unwrap();
        let why = refusal(&p, "append", &note).await;
        assert!(why.contains("requested/note.txt is a link"), "{why}");
        assert!(!classified_writable(&p, &note));
        assert_eq!(std::fs::read_to_string(ws.join("d/note.txt")).unwrap(), "x");
    }

    /// `/proc/self/environ` stands for every denied path: it exists wherever
    /// this runs. The roots here are `/`, so only the deny-list refuses.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_denied_path_is_refused_through_a_link_inside_the_roots() {
        let (ws, _) = workspace_and_outside("denied_link");
        let p = FilePolicy {
            allowed: vec![PathBuf::from("/")],
            writable: vec![PathBuf::from("/")],
            workspace_root: Some(ws.clone()),
        };
        symlink("/proc/self/environ", ws.join("d/file")).unwrap();
        symlink("/proc/self", ws.join("d/folder")).unwrap();
        symlink("/proc/self", ws.join("requested")).unwrap();
        for (action, path) in [
            ("read", "d/file"),
            ("write", "d/file"),
            ("read", "d/folder/environ"),
            ("write", "d/folder/environ"),
            // Redirected to requested/environ.
            ("write", "environ"),
        ] {
            let why = refusal(&p, action, &ws.join(path)).await;
            assert!(why.ends_with("is outside allowed directories"), "{action} {path}: {why}");
        }
    }
}
