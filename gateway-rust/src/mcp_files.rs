// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Files a bridged MCP server returns, kept for the account whose call
//! produced them.
//!
//! A tool result may name a file with an MCP `resource_link`. The bridge asks
//! the hosting node to open it under the server's own credentials (the node
//! checks the address is the server's own and sends nothing elsewhere), the
//! bytes stream through the controller into one private file, and the
//! caller's result carries a handle in place of the link. The caller fetches
//! the bytes from the user door with the same key that made the call.
//!
//! What this module guarantees, each pinned by a test below:
//!
//! - **The handle is an opaque id** (`mf_` plus 32 random hex digits). It is
//!   never derived from anything the server sent, and names no path and no
//!   node.
//! - **Access is structural.** Files sit in a directory named by a hash of the
//!   owning account. A fetch looks only in the CALLER's directory, so another
//!   account's id is "not found" exactly as an unknown or expired id is: one
//!   answer, no way to tell them apart. There is no role bypass here, so a
//!   narrowed identity can never be wider than the account itself.
//! - **Limits hold before and while bytes arrive.** A declared length over the
//!   per-file limit is refused before a file is created; an undeclared one is
//!   counted as it streams and cut off at the limit. A refused or failed
//!   transfer removes its partial file. Each transfer RESERVES its bytes in
//!   the account's budget before it starts and gives them back on every exit
//!   path, so two transfers cannot together exceed the account's total.
//! - **Bytes are opaque.** They are served as `application/octet-stream`, as
//!   an attachment, with `nosniff`, and are never rendered. A name the server
//!   supplies is reduced to `[A-Za-z0-9._-]` and only ever appears in the
//!   download header; it never touches a path.
//! - **Files expire and are deleted**, by the janitor below, together with
//!   stray partial files.
//! - **Nothing is world-readable**: account directories are 0700 and files
//!   0600, and the mode is read back after it is created; a directory that
//!   cannot keep a file private refuses the store and keeps nothing.
//!
//! The storage directory may be network storage. Nothing here assumes
//! `chown` works (a root-squashed export refuses it), and nothing changes the
//! mode or owner of the storage directory itself: only the account
//! directories and files made inside it. Every file is written under a
//! temporary name and renamed inside its own directory, which is atomic on
//! NFS. A `.nfs*` leftover that a network filesystem keeps for a file still
//! open elsewhere is not one of ours and is left alone.
//!
//! Logs carry ids and sizes, never content and never a server-supplied name.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::audit::{AuditEvent, AuditKind};

/// Where files are kept when nothing says otherwise: under the gateway's own
/// cache directory, which the launchers create and hand to the gateway's uid.
pub const DEFAULT_ROOT: &str = "/data/cache/mcp-files";

/// The environment value that points the gateway at the mounted storage
/// directory. Compose sets it to the in-container mount point only when the
/// operator has set `MCP_FILES_DIR`; unset or empty means [`DEFAULT_ROOT`].
pub const ROOT_ENV: &str = "NOO_MCP_FILES_DIR";

/// How often expired files are swept away.
pub const JANITOR_INTERVAL_SECS: u64 = 300;

/// A partial or unreferenced file older than this is removed by the janitor.
const ORPHAN_AGE_SECS: u64 = 60 * 60;

/// The most files one tool result may hand over.
pub const MAX_FILES_PER_CALL: usize = 4;

/// What one account may hold, and for how long.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Policy {
    pub file_bytes: u64,
    pub account_bytes: u64,
    pub account_inflight: usize,
    pub retain_secs: u64,
}

impl Policy {
    /// The shipped values (the `mcp_files` defaults).
    pub const DEFAULTS: Policy = Policy { file_bytes: 1 << 30, account_bytes: 20 << 30, account_inflight: 2, retain_secs: 7 * 24 * 3600 };

    fn from_config(c: &crate::config::McpFilesConfig) -> Policy {
        Policy {
            file_bytes: c.max_file_bytes(),
            account_bytes: c.max_account_bytes(),
            account_inflight: c.max_transfers(),
            retain_secs: c.retention_secs(),
        }
    }
}

/// Where files are kept and the policy they are kept under.
#[derive(Debug, Clone)]
pub struct Settings {
    pub root: PathBuf,
    pub policy: Policy,
}

impl Settings {
    /// From the config section and the mounted-directory value.
    pub fn new(cfg: &crate::config::McpFilesConfig, root: Option<&str>) -> Settings {
        let root = root.map(str::trim).filter(|r| !r.is_empty()).unwrap_or(DEFAULT_ROOT);
        Settings { root: PathBuf::from(root), policy: Policy::from_config(cfg) }
    }

    /// The settings this gateway runs with.
    pub fn current(state: &crate::state::AppState) -> Settings {
        Settings::new(&state.config.mcp_files, std::env::var(ROOT_ENV).ok().as_deref())
    }
}

/// The hours a policy keeps a file, for the text a person reads.
pub fn retain_hours(p: &Policy) -> u64 {
    p.retain_secs.div_ceil(3600)
}

/// The one refusal for a fetch that does not succeed, whatever the reason.
pub const NOT_FOUND: &str = "no such file for this account; it may have expired";

fn too_big(limit: u64) -> String {
    format!(
        "the file is larger than the {} MiB limit for one file; ask the tool for a smaller result",
        limit >> 20
    )
}

fn over_quota(p: &Policy) -> String {
    format!(
        "this account already holds as many returned files as it may ({} MiB); they are removed {} hours after they are made",
        p.account_bytes >> 20,
        retain_hours(p)
    )
}

fn not_private(what: &str) -> String {
    format!("the storage directory does not keep {what} private, so nothing was stored; ask the operator to check its permissions")
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// What is written beside a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Meta {
    pub owner: String,
    pub server: String,
    pub size: u64,
    pub sha256: String,
    pub expires_at: u64,
    /// The server's suggested name after [`safe_name`]; only ever used in the
    /// download header.
    pub name: Option<String>,
}

/// A stored file, as the caller is told about it.
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    pub id: String,
    pub size: u64,
    pub sha256: String,
}

/// The text that replaces a `resource_link` in the result the caller reads.
pub fn handle_text(s: &Stored, p: &Policy) -> String {
    format!(
        "[file {id}: {size} bytes, sha256 {sha}. Download it with GET /mcp/user?file={id} and the same key; it is kept for {h} hours]",
        id = s.id,
        size = s.size,
        sha = s.sha256,
        h = retain_hours(p)
    )
}

fn refused(why: &str) -> String {
    format!("[file not stored: {why}]")
}

/// A name the server suggested, reduced to what can sit in a header and name
/// nothing but itself: the part after the last separator, `[A-Za-z0-9._-]`
/// only, no leading dot, at most 64 characters. `None` when nothing is left.
pub fn safe_name(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')).take(64).collect();
    let cleaned = cleaned.trim_start_matches('.').to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// `mf_` and 32 lowercase hex digits: the only shape a handle has.
pub fn valid_id(id: &str) -> bool {
    id.len() == 35 && id.strip_prefix("mf_").is_some_and(|h| h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn new_id() -> String {
    format!("mf_{}", uuid::Uuid::new_v4().simple())
}

/// The directory that holds one account's files. The account name never
/// appears in a path: it is hashed.
pub fn owner_dir(root: &Path, owner: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(owner.as_bytes());
    let hash = hasher.finalize();
    root.join(format!("o_{}", hex::encode(&hash[..16])))
}

fn mode_of(m: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    m.mode() & 0o777
}

/// Make `dir` (and a missing parent) if it is not there. A directory made
/// here is 0700; one that already exists is left exactly as it is.
async fn make_dir(dir: &Path) -> Result<(), String> {
    tokio::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .await
        .map_err(|e| format!("the storage directory is not writable by the gateway: {e}"))
}

/// An account directory: made 0700 if missing, then read back. One that is
/// group- or world-accessible refuses the store (nothing is changed on it).
async fn account_dir(root: &Path, owner: &str) -> Result<PathBuf, String> {
    make_dir(root).await?;
    let dir = owner_dir(root, owner);
    make_dir(&dir).await?;
    let m = tokio::fs::metadata(&dir).await.map_err(|e| format!("the storage directory cannot be read: {e}"))?;
    if !m.is_dir() || mode_of(&m) & 0o077 != 0 {
        return Err(not_private("an account's files"));
    }
    Ok(dir)
}

/// A new file, 0600, read back. A file the directory made group- or
/// world-accessible is removed and the store refused.
async fn create_private(p: &Path) -> Result<tokio::fs::File, String> {
    let f = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .await
        .map_err(|e| format!("the storage directory is not writable by the gateway: {e}"))?;
    keep_only_if_private(f, p).await
}

/// The read-back of a file just made: one that is group- or world-accessible
/// is closed and removed, and the store refused. Separate from the open so a
/// test can hand it a file the directory made too open.
async fn keep_only_if_private(f: tokio::fs::File, p: &Path) -> Result<tokio::fs::File, String> {
    let m = f.metadata().await.map_err(|e| format!("the storage directory cannot be read: {e}"))?;
    if mode_of(&m) & 0o077 != 0 {
        drop(f);
        let _ = tokio::fs::remove_file(p).await;
        return Err(not_private("a file"));
    }
    Ok(f)
}

/// Whether files can be stored in `root` now: a probe file is made 0600 and
/// removed. Used at start and by the janitor's first look.
pub async fn probe(root: &Path) -> Result<(), String> {
    make_dir(root).await?;
    let p = root.join(format!(".probe-{}", uuid::Uuid::new_v4().simple()));
    let f = create_private(&p).await?;
    drop(f);
    let _ = tokio::fs::remove_file(&p).await;
    Ok(())
}

/// Whether the storage directory belongs to `euid` (the uid this gateway runs
/// as): `None` when its metadata could not be read.
fn owned_by(meta: Option<&std::fs::Metadata>, euid: u32) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    meta.map(|m| m.uid() == euid)
}

/// What `noo cluster verify` reads about the file store: counts and sizes
/// only, never an account or a file name. Read-only apart from [`probe`]'s own
/// file, which it removes. `owned` is whether the storage directory belongs to
/// the uid this gateway runs as (null when it cannot be read); an account
/// directory that is not 0700 is only counted.
pub async fn store_report(settings: &Settings) -> Value {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    store_report_as(settings, euid).await
}

/// [`store_report`] with `owned` judged against `euid`, the uid the
/// directory is expected to belong to.
async fn store_report_as(settings: &Settings, euid: u32) -> Value {
    let root = settings.root.as_path();
    let p = &settings.policy;
    let probed = probe(root).await;
    let usable = probed.is_ok();
    let reason = probed.err();
    let owned = owned_by(tokio::fs::metadata(root).await.ok().as_ref(), euid);
    let (mut accounts, mut open_accounts, mut held, mut largest) = (0u64, 0u64, 0u64, 0u64);
    if let Ok(mut rd) = tokio::fs::read_dir(root).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            if !e.file_name().to_string_lossy().starts_with("o_") {
                continue;
            }
            let Ok(m) = e.metadata().await else { continue };
            if !m.is_dir() {
                continue;
            }
            accounts += 1;
            if mode_of(&m) & 0o077 != 0 {
                open_accounts += 1;
            }
            let used = held_bytes(&e.path()).await;
            held = held.saturating_add(used);
            largest = largest.max(used);
        }
    }
    json!({
        "dir": root.display().to_string(),
        "usable": usable,
        "reason": reason,
        "owned": owned,
        "accounts": accounts,
        "accounts_not_private": open_accounts,
        "held_bytes": held,
        "largest_account_bytes": largest,
        "limits": {
            "file_bytes": p.file_bytes,
            "account_bytes": p.account_bytes,
            "retention_hours": retain_hours(p),
        },
    })
}

/// Bytes held (finished files only; files still arriving are counted by their
/// reservation).
async fn held_bytes(dir: &Path) -> u64 {
    let mut used = 0u64;
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return 0 };
    while let Ok(Some(e)) = rd.next_entry().await {
        if !e.file_name().to_string_lossy().ends_with(".bin") {
            continue;
        }
        if let Ok(m) = e.metadata().await {
            used = used.saturating_add(m.len());
        }
    }
    used
}

/// What this process has promised to transfers still arriving, per account
/// directory: how many, and how many bytes.
fn reservations() -> &'static Mutex<HashMap<PathBuf, (usize, u64)>> {
    static R: OnceLock<Mutex<HashMap<PathBuf, (usize, u64)>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A transfer's place in its account's budget. Taken before any file is made
/// and given back when this value is dropped, on every exit path including a
/// cancelled request.
struct Reservation {
    dir: PathBuf,
    bytes: u64,
}

impl Reservation {
    /// Take `bytes` of the account's budget, or say why not. `held` is what
    /// the account's finished files already use.
    fn take(dir: &Path, bytes: u64, held: u64, p: &Policy) -> Result<Reservation, String> {
        let mut map = reservations().lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(dir.to_path_buf()).or_insert((0, 0));
        if entry.0 >= p.account_inflight {
            return Err("this account already has files being received; try again when they finish".to_string());
        }
        if held.saturating_add(entry.1).saturating_add(bytes) > p.account_bytes {
            return Err(over_quota(p));
        }
        entry.0 += 1;
        entry.1 += bytes;
        Ok(Reservation { dir: dir.to_path_buf(), bytes })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut map = reservations().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&self.dir) {
            entry.0 = entry.0.saturating_sub(1);
            entry.1 = entry.1.saturating_sub(self.bytes);
            if entry.0 == 0 {
                map.remove(&self.dir);
            }
        }
    }
}

/// Stream `body` into a new private file for `owner`.
///
/// `declared` is the length the sender announced, when it did. A transfer
/// reserves that many bytes (the per-file limit when none was announced)
/// before any file is made. On any failure (a limit, a broken stream, a
/// length that does not match, a directory that cannot keep the file
/// private) the partial file is removed and the reason is returned; nothing
/// is left behind.
#[allow(clippy::too_many_arguments)]
pub async fn ingest_stream<S>(
    root: &Path,
    owner: &str,
    server: &str,
    name: Option<&str>,
    declared: Option<u64>,
    mut body: S,
    now: u64,
    policy: Policy,
) -> Result<Stored, String>
where
    S: Stream<Item = Result<Bytes, String>> + Unpin,
{
    if declared.is_some_and(|n| n > policy.file_bytes) {
        return Err(too_big(policy.file_bytes));
    }
    let dir = account_dir(root, owner).await?;
    let held = held_bytes(&dir).await;
    let reserve = declared.unwrap_or(policy.file_bytes);
    let _slot = Reservation::take(&dir, reserve, held, &policy)?;
    let id = new_id();
    let part = dir.join(format!("{id}.part"));
    let bin = dir.join(format!("{id}.bin"));
    let mut file = create_private(&part).await?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let outcome = async {
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            written += chunk.len() as u64;
            if written > reserve {
                return Err(if declared.is_some() { "the transfer sent more than it declared".to_string() } else { too_big(policy.file_bytes) });
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await.map_err(|e| format!("the controller cannot write the file: {e}"))?;
        }
        file.flush().await.map_err(|e| format!("the controller cannot write the file: {e}"))?;
        if declared.is_some_and(|n| n != written) {
            return Err("the transfer ended before the whole file arrived".to_string());
        }
        Ok::<(), String>(())
    }
    .await;
    drop(file);
    if let Err(e) = outcome {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(e);
    }
    let hash = hasher.finalize();
    let sha256 = hex::encode(&hash[..32]);
    if let Err(e) = tokio::fs::rename(&part, &bin).await {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(format!("the controller cannot keep the file: {e}"));
    }
    let meta = Meta {
        owner: owner.to_string(),
        server: server.to_string(),
        size: written,
        sha256: sha256.clone(),
        expires_at: now.saturating_add(policy.retain_secs),
        name: name.and_then(safe_name),
    };
    let tmp = dir.join(format!("{id}.tmp"));
    let meta_path = dir.join(format!("{id}.meta"));
    let wrote = async {
        let bytes = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
        let mut f = create_private(&tmp).await?;
        f.write_all(&bytes).await.map_err(|e| e.to_string())?;
        f.flush().await.map_err(|e| e.to_string())?;
        drop(f);
        tokio::fs::rename(&tmp, &meta_path).await.map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = wrote {
        let _ = tokio::fs::remove_file(&tmp).await;
        let _ = tokio::fs::remove_file(&bin).await;
        return Err(format!("the controller cannot keep the file: {e}"));
    }
    Ok(Stored { id, size: written, sha256 })
}

async fn read_meta(path: &Path) -> Option<Meta> {
    let bytes = tokio::fs::read(path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The caller's own, unexpired file, opened; `None` for everything else. The
/// lookup is in the caller's directory only, so a file that belongs to
/// someone else is indistinguishable from one that never existed.
pub async fn open_for(root: &Path, caller: &str, id: &str, now: u64) -> Option<(Meta, tokio::fs::File)> {
    if !valid_id(id) {
        return None;
    }
    let dir = owner_dir(root, caller);
    let meta = read_meta(&dir.join(format!("{id}.meta"))).await?;
    if meta.owner != caller || meta.expires_at <= now {
        return None;
    }
    let file = tokio::fs::File::open(dir.join(format!("{id}.bin"))).await.ok()?;
    Some((meta, file))
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, [(header::CACHE_CONTROL, "no-store")], Json(json!({ "error": NOT_FOUND }))).into_response()
}

/// The download: opaque bytes, forced to a download, never rendered.
pub fn download_response(id: &str, meta: &Meta, file: tokio::fs::File) -> Response {
    let name = meta.name.as_deref().and_then(safe_name).unwrap_or_else(|| id.to_string());
    let disposition = format!("attachment; filename=\"{name}\"");
    let stream = futures::stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 64 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(meta.size));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&disposition).unwrap_or(HeaderValue::from_static("attachment")));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert("content-security-policy", HeaderValue::from_static("sandbox"));
    if let Ok(v) = HeaderValue::from_str(&meta.sha256) {
        h.insert("x-noo-file-sha256", v);
    }
    resp
}

/// Serve `id` to `user` from `root`.
pub async fn serve_in(root: &Path, user: &str, id: &str, now: u64) -> Response {
    match open_for(root, user, id, now).await {
        Some((meta, file)) => download_response(id, &meta, file),
        None => not_found(),
    }
}

/// `GET /mcp/user?file=<id>`: the user door has already resolved `user` from
/// the presented key. Only the account that owns the file is served.
pub async fn serve(state: &crate::state::AppState, user: &str, id: &str) -> Response {
    let settings = Settings::current(state);
    match open_for(&settings.root, user, id, now_unix()).await {
        Some((meta, file)) => {
            crate::audit::record(
                &state.db,
                AuditEvent::new(AuditKind::McpExternalCall, user, "mcp_file_fetch")
                    .details(json!({ "server": meta.server, "file": id, "bytes": meta.size })),
            )
            .await;
            download_response(id, &meta, file)
        }
        None => not_found(),
    }
}

/// Take every `resource_link` in a tool result into the caller's storage and
/// replace each with text carrying its handle (or the reason it was not
/// kept). Other content is left as it is.
pub async fn adopt_links(settings: &Settings, link: &crate::node_link::NodeLink, user: Option<&str>, server: &str, mut body: Value) -> Value {
    let n = body.get("content").and_then(Value::as_array).map_or(0, Vec::len);
    let mut taken = 0usize;
    for i in 0..n {
        let item = body["content"][i].clone();
        if item.get("type").and_then(Value::as_str) != Some("resource_link") {
            continue;
        }
        let text = if taken >= MAX_FILES_PER_CALL {
            refused(&format!("a result may hand over at most {MAX_FILES_PER_CALL} files"))
        } else {
            taken += 1;
            store_one(settings, link, user, server, &item).await
        };
        body["content"][i] = json!({ "type": "text", "text": text });
    }
    body
}

async fn store_one(settings: &Settings, link: &crate::node_link::NodeLink, user: Option<&str>, server: &str, item: &Value) -> String {
    let Some(owner) = user else { return refused("no account is attached to this call") };
    let Some(uri) = item.get("uri").and_then(Value::as_str) else { return refused("the result named no address") };
    let name = item.get("name").and_then(Value::as_str).and_then(safe_name);
    let req = link
        .stream(reqwest::Method::POST, &format!("/api/mcp/{server}/fetch"))
        .json(&json!({ "uri": uri, "max_bytes": settings.policy.file_bytes }));
    let resp = match req.send().await {
        Ok(r) => r,
        Err(_) => return refused("the node did not answer the file request"),
    };
    if !resp.status().is_success() {
        let st = resp.status();
        let msg = resp
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(|s| s.chars().take(200).collect::<String>()))
            .unwrap_or_else(|| format!("HTTP {st}"));
        return refused(&msg);
    }
    let declared = resp.content_length();
    let body = Box::pin(resp.bytes_stream().map(|r| r.map_err(|e| e.to_string())));
    match ingest_stream(&settings.root, owner, server, name.as_deref(), declared, body, now_unix(), settings.policy).await {
        Ok(s) => {
            tracing::info!(server = %server, file = %s.id, bytes = s.size, "mcp_file_stored");
            handle_text(&s, &settings.policy)
        }
        Err(why) => {
            tracing::info!(server = %server, reason = %why, "mcp_file_refused");
            refused(&why)
        }
    }
}

/// What a sweep removed.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Swept {
    pub files: u64,
    pub bytes: u64,
}

async fn age_secs(p: &Path) -> u64 {
    tokio::fs::metadata(p)
        .await
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .map_or(0, |d| d.as_secs())
}

async fn remove_counted(p: &Path, out: &mut Swept) {
    let len = tokio::fs::metadata(p).await.map_or(0, |m| m.len());
    match tokio::fs::remove_file(p).await {
        Ok(()) => {
            out.files += 1;
            out.bytes += len;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "mcp_file_remove_failed"),
    }
}

async fn sweep_owner(dir: &Path, now: u64, out: &mut Swept) {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return };
    let mut names: Vec<String> = Vec::new();
    while let Ok(Some(e)) = rd.next_entry().await {
        names.push(e.file_name().to_string_lossy().to_string());
    }
    for name in &names {
        if let Some(id) = name.strip_suffix(".meta") {
            let live = read_meta(&dir.join(name)).await.is_some_and(|m| m.expires_at > now);
            if !live {
                remove_counted(&dir.join(format!("{id}.bin")), out).await;
                remove_counted(&dir.join(name), out).await;
            }
        } else if let Some(id) = name.strip_suffix(".bin") {
            if !names.contains(&format!("{id}.meta")) && age_secs(&dir.join(name)).await > ORPHAN_AGE_SECS {
                remove_counted(&dir.join(name), out).await;
            }
        } else if (name.ends_with(".part") || name.ends_with(".tmp")) && age_secs(&dir.join(name)).await > ORPHAN_AGE_SECS {
            remove_counted(&dir.join(name), out).await;
        }
        // Anything else is not ours (a network filesystem's `.nfs*` leftover
        // for a file still open elsewhere, say) and is left alone.
    }
}

/// Remove every expired file under `root`, plus partial files nothing is
/// writing, and any account directory left empty.
pub async fn sweep(root: &Path, now: u64) -> Swept {
    let mut out = Swept::default();
    let Ok(mut owners) = tokio::fs::read_dir(root).await else { return out };
    while let Ok(Some(o)) = owners.next_entry().await {
        if !o.file_name().to_string_lossy().starts_with("o_") {
            continue;
        }
        let dir = o.path();
        sweep_owner(&dir, now, &mut out).await;
        // Succeeds only when the directory is empty.
        let _ = tokio::fs::remove_dir(&dir).await;
    }
    out
}

/// The start-up line: where files are kept, whether that directory takes a
/// private file now, and the policy. At the level the answer deserves.
pub async fn report_at_start(settings: &Settings) {
    let p = &settings.policy;
    match probe(&settings.root).await {
        Ok(()) => tracing::info!(
            dir = %settings.root.display(),
            retention_hours = retain_hours(p),
            max_file_mib = p.file_bytes >> 20,
            max_account_mib = p.account_bytes >> 20,
            "mcp_files_storage: files a bridged server returns are kept here and the directory is writable"
        ),
        Err(why) => tracing::warn!(
            dir = %settings.root.display(),
            reason = %why,
            "mcp_files_storage: the directory for files a bridged server returns is NOT usable; such files are refused until it is"
        ),
    }
}

/// The janitor: expired files go on a timer, because expiry is the passing of
/// time and nothing else announces it.
pub fn spawn(state: Arc<crate::state::AppState>) {
    let first = Settings::current(&state);
    tokio::spawn(async move { report_at_start(&first).await });
    crate::managed_loop::ManagedLoop::new("mcp_files_janitor", JANITOR_INTERVAL_SECS)
        .immediate_first_tick()
        .spawn(state, |state| async move {
            let settings = Settings::current(&state);
            let s = sweep(&settings.root, now_unix()).await;
            if s.files > 0 {
                tracing::info!(files = s.files, bytes = s.bytes, "mcp_files_swept");
            }
            Ok(())
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    const SMALL: Policy = Policy { file_bytes: 10, account_bytes: 16, account_inflight: 2, retain_secs: 3600 };
    const BIG: Policy = Policy::DEFAULTS;
    const RETAIN: u64 = Policy::DEFAULTS.retain_secs;

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("noo-mcp-files-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn chunks(parts: &[&'static [u8]]) -> impl Stream<Item = Result<Bytes, String>> + Unpin {
        futures::stream::iter(parts.iter().map(|p| Ok::<Bytes, String>(Bytes::from_static(p))).collect::<Vec<_>>())
    }

    async fn put(root: &Path, owner: &str, name: Option<&str>, data: &'static [u8], now: u64) -> Stored {
        ingest_stream(root, owner, "srv_a", name, Some(data.len() as u64), chunks(&[data]), now, BIG).await.expect("stored")
    }

    fn all_files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out
    }

    async fn body_of(resp: Response) -> Vec<u8> {
        axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()
    }

    /// Mutation: make `owner_dir` ignore the owner (a constant name), or drop
    /// the `meta.owner != caller` check and key the directory by id alone.
    #[tokio::test]
    async fn another_account_cannot_fetch_and_the_owner_can() {
        let root = scratch("owner");
        let s = put(&root, "alice", None, b"secret bytes", 1000).await;
        assert!(open_for(&root, "bob", &s.id, 1001).await.is_none(), "another account must not read it");
        assert!(open_for(&root, "admin", &s.id, 1001).await.is_none(), "no role reads another account's file");
        let (meta, _f) = open_for(&root, "alice", &s.id, 1001).await.expect("owner reads it");
        assert_eq!(meta.size, 12);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: drop the `meta.owner != caller` check in `open_for`. The
    /// directory already separates accounts; this holds when a record that
    /// names another account is found in a caller's directory.
    #[tokio::test]
    async fn a_record_naming_another_account_is_not_served_from_this_one() {
        let root = scratch("recordowner");
        let s = put(&root, "alice", None, b"secret bytes", 1000).await;
        let meta_path = owner_dir(&root, "alice").join(format!("{}.meta", s.id));
        let mut meta: Meta = serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
        meta.owner = "bob".to_string();
        std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_none(), "a record that names another account is refused");
        let resp = serve_in(&root, "alice", &s.id, 1001).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: pass a role or an operator flag into `open_for`/`serve` and
    /// let it widen the lookup.
    #[test]
    fn the_lookup_takes_no_role_so_no_identity_is_wider_than_the_account() {
        let own = crate::test_src::own_code(include_str!("mcp_files.rs"));
        for f in ["pub async fn open_for(", "pub async fn serve(", "pub async fn serve_in("] {
            let body = crate::test_src::fn_body(&own, f);
            assert!(!body.to_lowercase().contains("role"), "{f} must not consult a role");
        }
        let door = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let get = crate::test_src::fn_body(&door, "async fn door_get(");
        assert!(get.contains("crate::mcp_files::serve(&state, &caller.user, &id)"), "the door serves only the key's own account");
        assert!(!get.contains("user_role"), "the door passes no role to the file lookup");
    }

    /// Mutation: answer unknown/expired/foreign with different statuses or
    /// bodies (say, 403 for a foreign id).
    #[tokio::test]
    async fn unknown_expired_foreign_and_malformed_ids_are_one_refusal() {
        let root = scratch("refusal");
        let s = put(&root, "alice", None, b"x", 1000).await;
        let expired_at = 1000 + RETAIN + 1;
        let cases: Vec<(&str, String, u64)> = vec![
            ("alice", format!("mf_{}", "0".repeat(32)), 1001),
            ("alice", s.id.clone(), expired_at),
            ("bob", s.id.clone(), 1001),
            ("alice", "../../etc/passwd".to_string(), 1001),
            ("alice", s.id.to_uppercase(), 1001),
        ];
        let mut seen: Vec<(u16, Vec<u8>)> = Vec::new();
        for (user, id, now) in cases {
            let resp = serve_in(&root, user, &id, now).await;
            let status = resp.status().as_u16();
            seen.push((status, body_of(resp).await));
        }
        assert!(seen.iter().all(|r| r.0 == 404), "{:?}", seen.iter().map(|r| r.0).collect::<Vec<_>>());
        assert!(seen.iter().all(|r| *r == seen[0]), "every refusal must be byte-identical");
        assert!(String::from_utf8_lossy(&seen[0].1).contains(NOT_FOUND));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: skip the declared-length check, or the running count, or
    /// leave the partial file in place on a refusal.
    #[tokio::test]
    async fn over_limit_is_refused_with_the_message_and_leaves_no_bytes() {
        let root = scratch("limit");
        // Declared too large: refused before any file exists.
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(11), chunks(&[b"x"]), 1000, SMALL).await.unwrap_err();
        assert!(e.contains("larger than the") && e.contains("limit for one file"), "{e}");
        assert!(all_files(&root).is_empty());
        // Undeclared, over the limit while streaming: cut off, partial removed.
        let e = ingest_stream(&root, "alice", "srv_a", None, None, chunks(&[b"123456", b"789012"]), 1000, SMALL).await.unwrap_err();
        assert!(e.contains("larger than the"), "{e}");
        assert!(all_files(&root).is_empty(), "a refused transfer leaves no partial file: {:?}", all_files(&root));
        // The per-account total.
        put_small(&root, b"12345678").await;
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(9), chunks(&[b"123456789"]), 1000, SMALL).await.unwrap_err();
        assert!(e.contains("already holds as many returned files"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    async fn put_small(root: &Path, data: &'static [u8]) {
        ingest_stream(root, "alice", "srv_a", None, Some(data.len() as u64), chunks(&[data]), 1000, SMALL).await.expect("stored");
    }

    /// Mutation: write straight to the final name, or skip the removal when
    /// the stream fails or the length does not match.
    #[tokio::test]
    async fn a_broken_or_short_transfer_leaves_nothing() {
        let root = scratch("broken");
        let failing = futures::stream::iter(vec![Ok::<Bytes, String>(Bytes::from_static(b"abc")), Err("connection reset".to_string())]);
        assert!(ingest_stream(&root, "alice", "srv_a", None, Some(6), failing, 1000, BIG).await.is_err());
        assert!(all_files(&root).is_empty());
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(6), chunks(&[b"abc"]), 1000, BIG).await.unwrap_err();
        assert!(e.contains("before the whole file arrived"), "{e}");
        assert!(all_files(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: skip the `expires_at > now` test in the sweep, or sweep
    /// only the metadata and leave the bytes.
    #[tokio::test]
    async fn expiry_removes_the_bytes() {
        let root = scratch("expiry");
        let s = put(&root, "alice", None, b"some bytes", 1000).await;
        assert_eq!(all_files(&root).len(), 2, "one .bin and one .meta");
        let kept = sweep(&root, 1000 + RETAIN - 1).await;
        assert_eq!(kept, Swept::default());
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_some());
        let gone = sweep(&root, 1000 + RETAIN + 1).await;
        assert_eq!(gone.files, 2);
        assert!(gone.bytes >= 10, "the bytes of the file are counted");
        assert!(all_files(&root).is_empty(), "no file remains: {:?}", all_files(&root));
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: build the id from the server's name, a counter, or a path;
    /// or put the stored path or a node address in the handle text.
    #[tokio::test]
    async fn the_handle_is_opaque_and_names_no_path_or_node() {
        let root = scratch("handle");
        let s = put(&root, "alice", Some("/var/lib/secret/report.bin"), b"abc", 1000).await;
        assert!(valid_id(&s.id), "{}", s.id);
        let text = handle_text(&s, &BIG);
        let root_s = root.to_string_lossy().to_string();
        for bad in [root_s.as_str(), "/data", "/var/lib", "http://", "https://", "report", "100.", "o_"] {
            assert!(!text.contains(bad), "{bad} in {text}");
        }
        assert!(text.contains(&format!("GET /mcp/user?file={}", s.id)));
        let other = put(&root, "alice", Some("/var/lib/secret/report.bin"), b"abc", 1000).await;
        assert_ne!(s.id, other.id, "ids are not derived from the name or the content");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn only_the_generated_shape_is_a_valid_id() {
        assert!(valid_id(&new_id()));
        for bad in ["", "mf_", "../mf_00000000000000000000000000000000", "mf_0000000000000000000000000000000G", "MF_00000000000000000000000000000000", "mf_000000000000000000000000000000000", "mf_0000000000000000000000000000000/"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    /// Mutation: drop `attachment`, `nosniff` or the opaque content type, or
    /// serve the server's own content type.
    #[tokio::test]
    async fn the_download_is_forced_and_never_rendered() {
        let root = scratch("headers");
        let s = put(&root, "alice", Some("page.html"), b"<script>alert(1)</script>", 1000).await;
        let resp = serve_in(&root, "alice", &s.id, 1001).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers().clone();
        assert_eq!(h[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(h[header::CONTENT_DISPOSITION], "attachment; filename=\"page.html\"");
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert!(h[header::CACHE_CONTROL].to_str().unwrap().contains("no-store"));
        assert_eq!(h[header::CONTENT_LENGTH], "25");
        assert_eq!(body_of(resp).await, b"<script>alert(1)</script>");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: join the server's name into the path, or put it in the
    /// header unreduced.
    #[tokio::test]
    async fn a_server_supplied_name_cannot_steer_storage_or_the_header() {
        assert_eq!(safe_name("../../etc/passwd"), Some("passwd".to_string()));
        assert_eq!(safe_name("..\\..\\win.ini"), Some("win.ini".to_string()));
        assert_eq!(safe_name("a\r\nSet-Cookie: x=1"), Some("aSet-Cookiex1".to_string()));
        assert_eq!(safe_name("...hidden"), Some("hidden".to_string()));
        assert_eq!(safe_name("/"), None);
        assert_eq!(safe_name("\r\n\t"), None);
        assert_eq!(safe_name(&"a".repeat(500)).map(|n| n.len()), Some(64));

        let root = scratch("name");
        let s = put(&root, "alice", Some("../../../etc/cron.d/x\r\nX-Evil: 1"), b"abc", 1000).await;
        for f in all_files(&root) {
            let rel = f.strip_prefix(&root).unwrap();
            let parts: Vec<_> = rel.components().collect();
            assert_eq!(parts.len(), 2, "every file is exactly <owner dir>/<file>: {rel:?}");
            let leaf = f.file_name().unwrap().to_string_lossy().to_string();
            assert!(leaf.starts_with(&s.id), "{leaf}");
        }
        let resp = serve_in(&root, "alice", &s.id, 1001).await;
        let d = resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().to_string();
        assert!(!d.contains('\r') && !d.contains('\n') && !d.contains('/') && !d.contains(".."), "{d}");
        assert_eq!(d, "attachment; filename=\"xX-Evil1\"");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: create directories or files with the default mode.
    #[tokio::test]
    async fn nothing_is_world_readable_on_disk() {
        let root = scratch("modes");
        let s = put(&root, "alice", None, b"abc", 1000).await;
        let dir = owner_dir(&root, "alice");
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        for ext in ["bin", "meta"] {
            let m = std::fs::metadata(dir.join(format!("{}.{ext}", s.id))).unwrap().mode() & 0o777;
            assert_eq!(m, 0o600, "{ext}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The account name never appears in a path.
    #[test]
    fn the_owner_directory_hides_the_account_name() {
        let d = owner_dir(Path::new("/r"), "alice/../bob");
        let leaf = d.file_name().unwrap().to_string_lossy().to_string();
        assert!(leaf.starts_with("o_") && leaf.len() == 34 && !leaf.contains("alice"), "{leaf}");
        assert_ne!(owner_dir(Path::new("/r"), "alice"), owner_dir(Path::new("/r"), "bob"));
    }

    /// The sweep also removes a stray partial file once it is old, and an
    /// account directory left empty.
    #[tokio::test]
    async fn the_sweep_keeps_a_live_file_and_removes_an_empty_account_directory() {
        let root = scratch("sweep");
        let s = put(&root, "alice", None, b"abc", 1000).await;
        let gone = put(&root, "bob", None, b"abc", 1000).await;
        let swept = sweep(&root, 1000 + RETAIN - 1).await;
        assert_eq!(swept, Swept::default());
        let _ = gone;
        let later = sweep(&root, 1000 + RETAIN + 1).await;
        assert_eq!(later.files, 4);
        assert!(!owner_dir(&root, "bob").exists(), "an emptied account directory is removed");
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    // ───────────────────────── settings and storage ─────────────────────────

    /// Mutation: ignore the environment value, or read the wrong default.
    #[test]
    fn a_configured_root_is_used_and_empty_means_the_default() {
        let cfg = crate::config::McpFilesConfig::default();
        assert_eq!(Settings::new(&cfg, Some("/mnt/store/mcp-files")).root, PathBuf::from("/mnt/store/mcp-files"));
        for none in [None, Some(""), Some("   ")] {
            assert_eq!(Settings::new(&cfg, none).root, PathBuf::from(DEFAULT_ROOT));
        }
        assert_eq!(Settings::new(&cfg, None).policy, Policy::DEFAULTS);
    }

    /// Mutation: leave the policy at the constants and ignore the section.
    #[test]
    fn the_policy_follows_the_configured_section() {
        let cfg: crate::config::McpFilesConfig =
            serde_yaml::from_str("retention_hours: 2\nmax_file_mib: 4\nmax_account_gib: 3\nmax_transfers: 5").unwrap();
        let p = Settings::new(&cfg, None).policy;
        assert_eq!((p.retain_secs, p.file_bytes, p.account_bytes, p.account_inflight), (7200, 4 << 20, 3 << 30, 5));
    }

    /// Mutation: hard-code the hours in the caller's text.
    #[test]
    fn the_caller_text_states_the_configured_retention() {
        let s = Stored { id: new_id(), size: 3, sha256: "ab".into() };
        assert!(handle_text(&s, &Policy::DEFAULTS).contains("kept for 168 hours"), "{}", handle_text(&s, &Policy::DEFAULTS));
        let two = Policy { retain_secs: 2 * 3600, ..Policy::DEFAULTS };
        assert!(handle_text(&s, &two).contains("kept for 2 hours"));
        let odd = Policy { retain_secs: 90 * 60, ..Policy::DEFAULTS };
        assert!(handle_text(&s, &odd).contains("kept for 2 hours"), "a part hour rounds up");
        assert!(over_quota(&two).contains("2 hours"));
    }

    /// Mutation: store a file's expiry from a constant instead of the policy.
    #[tokio::test]
    async fn a_file_expires_after_the_configured_retention() {
        let root = scratch("retention");
        let pol = Policy { retain_secs: 3600, ..BIG };
        let s = ingest_stream(&root, "alice", "srv_a", None, Some(1), chunks(&[b"x"]), 1000, pol).await.unwrap();
        assert!(open_for(&root, "alice", &s.id, 1000 + 3599).await.is_some());
        assert!(open_for(&root, "alice", &s.id, 1000 + 3600).await.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: ignore a failure to make the directory and carry on.
    #[tokio::test]
    async fn a_root_that_is_not_a_directory_refuses_the_store_and_keeps_nothing() {
        let base = scratch("unwritable");
        let root = base.join("not-a-directory");
        std::fs::write(&root, b"x").unwrap();
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(1), chunks(&[b"x"]), 1000, BIG).await.unwrap_err();
        assert!(e.contains("not writable by the gateway"), "{e}");
        assert!(probe(&root).await.is_err());
        assert_eq!(all_files(&base), vec![root.clone()], "nothing was made beside it");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Mutation: skip the mode check on the account directory.
    #[tokio::test]
    async fn an_account_directory_that_is_not_private_refuses_the_store_and_keeps_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("notprivate");
        let dir = owner_dir(&root, "alice");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(1), chunks(&[b"x"]), 1000, BIG).await.unwrap_err();
        assert!(e.contains("does not keep") && e.contains("private"), "{e}");
        assert!(all_files(&root).is_empty(), "{:?}", all_files(&root));
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755, "the directory is left exactly as it was");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: drop the mode read-back in `keep_only_if_private` (keep the
    /// file whatever its mode), or leave the file in place after refusing it.
    #[tokio::test]
    async fn a_new_file_the_directory_made_open_to_others_is_removed_and_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("readback");
        let open = root.join("open.bin");
        let private = root.join("private.bin");
        for p in [&open, &private] {
            std::fs::write(p, b"x").unwrap();
        }
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();

        let f = tokio::fs::OpenOptions::new().write(true).open(&open).await.unwrap();
        let e = keep_only_if_private(f, &open).await.unwrap_err();
        assert!(e.contains("does not keep a file private") && e.contains("nothing was stored"), "{e}");
        assert!(!open.exists(), "a file left open to others is removed");

        let f = tokio::fs::OpenOptions::new().write(true).open(&private).await.unwrap();
        keep_only_if_private(f, &private).await.expect("a private file is kept");
        assert!(private.exists(), "a private file stays");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The storage directory is owned only by the uid it belongs to: the
    /// directory's own uid reads `true`, any other uid `false`, and metadata
    /// that could not be read `None`. Mutation: compare anything but the
    /// directory's uid with the gateway's (every directory then reads owned).
    #[test]
    fn the_directory_is_owned_only_by_its_own_uid() {
        let root = scratch("owner");
        let meta = std::fs::metadata(&root).unwrap();
        let mine = meta.uid();
        assert_eq!(owned_by(Some(&meta), mine), Some(true), "the uid that made it owns it");
        assert_eq!(owned_by(Some(&meta), mine.wrapping_add(1)), Some(false), "another uid does not");
        assert_eq!(owned_by(Some(&meta), mine ^ 0x8000_0000), Some(false), "nor one far from it");
        assert_eq!(owned_by(None, mine), None, "unreadable metadata names no owner");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_store_report_counts_and_sizes_and_creates_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("report");
        let settings = Settings { root: root.clone(), policy: BIG };
        put(&root, "owner_a", None, b"hello", 1000).await;
        put(&root, "owner_a", None, b"abcdefghij", 1000).await;
        put(&root, "owner_b", None, b"xy", 1000).await;
        let mut before = all_files(&root);
        before.sort();

        let r = store_report(&settings).await;
        assert_eq!(r["usable"], true, "{r}");
        assert_eq!(r["reason"], Value::Null);
        assert_eq!(r["owned"], true, "a directory this process made is its own");
        assert_eq!(r["accounts"], 2);
        assert_eq!(r["accounts_not_private"], 0);
        assert_eq!(r["held_bytes"], 17);
        assert_eq!(r["largest_account_bytes"], 15);
        assert_eq!(r["limits"]["file_bytes"], BIG.file_bytes);
        assert_eq!(r["limits"]["account_bytes"], BIG.account_bytes);
        assert_eq!(r["limits"]["retention_hours"], retain_hours(&BIG));
        let mut shown = r.clone();
        shown.as_object_mut().unwrap().remove("dir");
        let text = shown.to_string();
        assert!(!text.contains("owner_a") && !text.contains("owner_b") && !text.contains(".bin") && !text.contains("o_"), "no account or file is named: {text}");

        let mut after = all_files(&root);
        after.sort();
        assert_eq!(before, after, "the report left exactly the files that were put");

        // An account directory that is not private is counted, not changed.
        let dir = owner_dir(&root, "owner_b");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = store_report(&settings).await;
        assert_eq!(r["accounts_not_private"], 1, "{r}");
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755, "the directory is left as it was");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The report's `owned` is the directory's owner compared with the uid
    /// it is given: the directory's own uid reads `true`, that uid plus one
    /// `false`, and nothing else in the report changes. Mutation: report
    /// `owned` without comparing the directory's owner with that uid.
    #[tokio::test]
    async fn the_store_report_compares_the_directory_owner_with_the_uid_it_is_given() {
        let root = scratch("reportowner");
        let settings = Settings { root: root.clone(), policy: BIG };
        put(&root, "owner_a", None, b"hello", 1000).await;
        let own = std::fs::metadata(&root).unwrap().uid();

        let mut as_owner = store_report_as(&settings, own).await;
        let mut as_other = store_report_as(&settings, own.wrapping_add(1)).await;
        assert_eq!(as_owner["owned"], true, "{as_owner}");
        assert_eq!(as_other["owned"], false, "{as_other}");
        as_owner.as_object_mut().unwrap().remove("owned");
        as_other.as_object_mut().unwrap().remove("owned");
        assert_eq!(as_owner, as_other, "only `owned` depends on the uid");
        assert_eq!(as_owner["accounts"], 1, "{as_owner}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_store_report_says_why_a_directory_is_not_usable() {
        let base = scratch("reportbad");
        let root = base.join("not-a-directory");
        std::fs::write(&root, b"x").unwrap();
        let r = store_report(&Settings { root: root.clone(), policy: BIG }).await;
        assert_eq!(r["usable"], false, "{r}");
        assert!(r["reason"].as_str().unwrap_or("").contains("not writable by the gateway"), "{r}");
        assert_eq!(all_files(&base), vec![root.clone()], "nothing was made beside it");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn the_start_probe_passes_on_a_good_directory_and_leaves_nothing() {
        let root = scratch("probe");
        probe(&root).await.expect("a writable directory passes");
        assert!(all_files(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: chmod, chown or set a mode on a directory that already
    /// exists (above the store's own account directories).
    #[test]
    fn nothing_changes_the_owner_or_mode_of_an_existing_directory() {
        let own = crate::test_src::own_code(include_str!("mcp_files.rs"));
        for bad in ["set_permissions", "chown", "chmod", "set_mode", "lchown"] {
            assert!(!own.contains(bad), "{bad} must not appear: the storage directory is not ours to change");
        }
    }

    fn age(p: &Path, secs: u64) {
        let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(secs)).unwrap();
    }

    /// Mutation: drop the age test (remove fresh partial files too) or never
    /// remove a stale one.
    #[tokio::test]
    async fn a_stale_partial_file_goes_and_a_fresh_one_stays() {
        let root = scratch("stale");
        let dir = owner_dir(&root, "alice");
        std::fs::create_dir_all(&dir).unwrap();
        let old_part = dir.join("mf_old.part");
        let old_tmp = dir.join("mf_old.tmp");
        let old_bin = dir.join("mf_orphan.bin");
        let fresh_part = dir.join("mf_fresh.part");
        let fresh_bin = dir.join("mf_freshorphan.bin");
        for f in [&old_part, &old_tmp, &old_bin, &fresh_part, &fresh_bin] {
            std::fs::write(f, b"bytes").unwrap();
        }
        for f in [&old_part, &old_tmp, &old_bin] {
            age(f, ORPHAN_AGE_SECS + 600);
        }
        let swept = sweep(&root, 1000).await;
        assert_eq!(swept.files, 3);
        assert!(!old_part.exists() && !old_tmp.exists() && !old_bin.exists(), "stale files are removed");
        assert!(fresh_part.exists() && fresh_bin.exists(), "a transfer that is still arriving is not touched");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: delete names the store did not make.
    #[tokio::test]
    async fn a_network_filesystem_leftover_is_left_alone() {
        let root = scratch("nfs");
        let s = put(&root, "alice", None, b"abc", 1000).await;
        let dir = owner_dir(&root, "alice");
        let leftover = dir.join(".nfs0000000000000abc00000001");
        std::fs::write(&leftover, b"held open elsewhere").unwrap();
        age(&leftover, 10 * ORPHAN_AGE_SECS);
        let swept = sweep(&root, 1000 + RETAIN + 1).await;
        assert_eq!(swept.files, 2, "only the file and its record");
        assert!(leftover.exists(), "a .nfs leftover is not ours to remove");
        assert!(dir.exists(), "the account directory stays while something is in it");
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    async fn wait_for_reservation(dir: &Path, want: bool) {
        for _ in 0..300 {
            let has = reservations().lock().unwrap().contains_key(dir);
            if has == want {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("reservation for {dir:?} never became {want}");
    }

    /// Mutation: count only finished files (no reservation), or release the
    /// reservation late.
    #[tokio::test]
    async fn two_transfers_cannot_together_exceed_the_account_total() {
        let root = scratch("race");
        let pol = Policy { file_bytes: 10, account_bytes: 12, account_inflight: 4, retain_secs: 3600 };
        let dir = owner_dir(&root, "alice");
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, String>>(4);
        let r2 = root.clone();
        let first = tokio::spawn(async move {
            ingest_stream(&r2, "alice", "srv_a", None, Some(8), tokio_stream::wrappers::ReceiverStream::new(rx), 1000, pol).await
        });
        wait_for_reservation(&dir, true).await;
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(8), chunks(&[b"12345678"]), 1000, pol).await.unwrap_err();
        assert!(e.contains("already holds as many"), "{e}");
        tx.send(Ok(Bytes::from_static(b"12345678"))).await.unwrap();
        drop(tx);
        first.await.unwrap().expect("the first transfer completes");
        wait_for_reservation(&dir, false).await;
        // 8 held: 4 more fits exactly, one byte over does not.
        ingest_stream(&root, "alice", "srv_a", None, Some(4), chunks(&[b"1234"]), 1000, pol).await.expect("fits");
        let e = ingest_stream(&root, "alice", "srv_a", None, Some(1), chunks(&[b"1"]), 1000, pol).await.unwrap_err();
        assert!(e.contains("already holds as many"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Mutation: leave the reservation in the map when the request is
    /// cancelled or fails.
    #[tokio::test]
    async fn a_reservation_is_given_back_on_every_exit_path() {
        let root = scratch("release");
        let dir = owner_dir(&root, "alice");
        let pol = Policy { file_bytes: 10, account_bytes: 100, account_inflight: 1, retain_secs: 3600 };
        // Failure: a broken stream.
        let failing = futures::stream::iter(vec![Err::<Bytes, String>("reset".to_string())]);
        assert!(ingest_stream(&root, "alice", "srv_a", None, None, failing, 1000, pol).await.is_err());
        assert!(!reservations().lock().unwrap().contains_key(&dir), "released after a failure");
        // Cancellation: the request is dropped mid-transfer.
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, String>>(1);
        let r2 = root.clone();
        let h = tokio::spawn(async move {
            ingest_stream(&r2, "alice", "srv_a", None, None, tokio_stream::wrappers::ReceiverStream::new(rx), 1000, pol).await
        });
        wait_for_reservation(&dir, true).await;
        // While it holds the one slot, a second transfer is refused.
        let e = ingest_stream(&root, "alice", "srv_a", None, None, chunks(&[b"x"]), 1000, pol).await.unwrap_err();
        assert!(e.contains("already has files being received"), "{e}");
        h.abort();
        let _ = h.await;
        drop(tx);
        wait_for_reservation(&dir, false).await;
        ingest_stream(&root, "alice", "srv_a", None, Some(1), chunks(&[b"x"]), 1000, pol).await.expect("the slot is free again");
        let _ = std::fs::remove_dir_all(&root);
    }
}
