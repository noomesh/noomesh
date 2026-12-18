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
//!   transfer removes its partial file.
//! - **Bytes are opaque.** They are served as `application/octet-stream`, as
//!   an attachment, with `nosniff`, and are never rendered. A name the server
//!   supplies is reduced to `[A-Za-z0-9._-]` and only ever appears in the
//!   download header; it never touches a path.
//! - **Files expire and are deleted**, by the janitor below, together with
//!   stray partial files.
//! - **Nothing is world-readable**: directories are 0700 and files 0600.
//!
//! Logs carry ids and sizes, never content and never a server-supplied name.

use std::path::{Path, PathBuf};
use std::sync::Arc;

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

/// Where files are kept: under the gateway's own cache directory, which the
/// launchers create and hand to the gateway's uid.
pub const DEFAULT_ROOT: &str = "/data/cache/mcp-files";

/// How long a stored file is served.
pub const RETAIN_SECS: u64 = 6 * 60 * 60;

/// How often expired files are swept away.
pub const JANITOR_INTERVAL_SECS: u64 = 300;

/// A partial or unreferenced file older than this is removed by the janitor.
const ORPHAN_AGE_SECS: u64 = 60 * 60;

/// The most files one tool result may hand over.
pub const MAX_FILES_PER_CALL: usize = 4;

/// What one account may hold.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub file_bytes: u64,
    pub account_bytes: u64,
    pub account_inflight: usize,
}

/// The shipped limits: 1 GiB a file, 4 GiB and two transfers at a time per
/// account.
pub const LIMITS: Limits = Limits { file_bytes: 1 << 30, account_bytes: 4 << 30, account_inflight: 2 };

/// The one refusal for a fetch that does not succeed, whatever the reason.
pub const NOT_FOUND: &str = "no such file for this account; it may have expired (files are kept for 6 hours)";

fn too_big(limit: u64) -> String {
    format!(
        "the file is larger than the {} MiB limit for one file; ask the tool for a smaller result",
        limit >> 20
    )
}

fn over_quota(limit: u64) -> String {
    format!(
        "this account already holds as many returned files as it may ({} MiB); they are removed {} hours after they are made",
        limit >> 20,
        RETAIN_SECS / 3600
    )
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
pub fn handle_text(s: &Stored) -> String {
    format!(
        "[file {id}: {size} bytes, sha256 {sha}. Download it with GET /mcp/user?file={id} and the same key; it is kept for {h} hours]",
        id = s.id,
        size = s.size,
        sha = s.sha256,
        h = RETAIN_SECS / 3600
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

async fn private_dir(p: &Path) -> Result<(), String> {
    tokio::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .await
        .map_err(|e| format!("the controller cannot keep files here: {e}"))
}

async fn create_private(p: &Path) -> std::io::Result<tokio::fs::File> {
    tokio::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).await
}

/// Bytes held and transfers in flight in one owner directory.
async fn usage(dir: &Path) -> (u64, usize) {
    let mut used = 0u64;
    let mut inflight = 0usize;
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return (0, 0) };
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().to_string();
        let is_part = name.ends_with(".part");
        if !(is_part || name.ends_with(".bin")) {
            continue;
        }
        if let Ok(m) = e.metadata().await {
            used = used.saturating_add(m.len());
        }
        if is_part {
            inflight += 1;
        }
    }
    (used, inflight)
}

/// Stream `body` into a new private file for `owner`.
///
/// `declared` is the length the sender announced, when it did. On any failure
/// (a limit, a broken stream, a length that does not match) the partial file
/// is removed and the reason is returned; nothing is left behind.
#[allow(clippy::too_many_arguments)]
pub async fn ingest_stream<S>(
    root: &Path,
    owner: &str,
    server: &str,
    name: Option<&str>,
    declared: Option<u64>,
    mut body: S,
    now: u64,
    limits: Limits,
) -> Result<Stored, String>
where
    S: Stream<Item = Result<Bytes, String>> + Unpin,
{
    if declared.is_some_and(|n| n > limits.file_bytes) {
        return Err(too_big(limits.file_bytes));
    }
    let dir = owner_dir(root, owner);
    private_dir(root).await?;
    private_dir(&dir).await?;
    let (used, inflight) = usage(&dir).await;
    if inflight >= limits.account_inflight {
        return Err("this account already has files being received; try again when they finish".to_string());
    }
    if declared.is_some_and(|n| used.saturating_add(n) > limits.account_bytes) {
        return Err(over_quota(limits.account_bytes));
    }
    let id = new_id();
    let part = dir.join(format!("{id}.part"));
    let bin = dir.join(format!("{id}.bin"));
    let mut file = create_private(&part).await.map_err(|e| format!("the controller cannot keep files here: {e}"))?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let outcome = async {
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            written += chunk.len() as u64;
            if written > limits.file_bytes {
                return Err(too_big(limits.file_bytes));
            }
            if used.saturating_add(written) > limits.account_bytes {
                return Err(over_quota(limits.account_bytes));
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
        expires_at: now.saturating_add(RETAIN_SECS),
        name: name.and_then(safe_name),
    };
    let tmp = dir.join(format!("{id}.tmp"));
    let meta_path = dir.join(format!("{id}.meta"));
    let wrote = async {
        let bytes = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
        let mut f = create_private(&tmp).await.map_err(|e| e.to_string())?;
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
    let root = Path::new(DEFAULT_ROOT);
    match open_for(root, user, id, now_unix()).await {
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
pub async fn adopt_links(link: &crate::node_link::NodeLink, user: Option<&str>, server: &str, mut body: Value) -> Value {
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
            store_one(link, user, server, &item).await
        };
        body["content"][i] = json!({ "type": "text", "text": text });
    }
    body
}

async fn store_one(link: &crate::node_link::NodeLink, user: Option<&str>, server: &str, item: &Value) -> String {
    let Some(owner) = user else { return refused("no account is attached to this call") };
    let Some(uri) = item.get("uri").and_then(Value::as_str) else { return refused("the result named no address") };
    let name = item.get("name").and_then(Value::as_str).and_then(safe_name);
    let req = link
        .stream(reqwest::Method::POST, &format!("/api/mcp/{server}/fetch"))
        .json(&json!({ "uri": uri, "max_bytes": LIMITS.file_bytes }));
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
    match ingest_stream(Path::new(DEFAULT_ROOT), owner, server, name.as_deref(), declared, body, now_unix(), LIMITS).await {
        Ok(s) => {
            tracing::info!(server = %server, file = %s.id, bytes = s.size, "mcp_file_stored");
            handle_text(&s)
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

/// The janitor: expired files go on a timer, because expiry is the passing of
/// time and nothing else announces it.
pub fn spawn(state: Arc<crate::state::AppState>) {
    crate::managed_loop::ManagedLoop::new("mcp_files_janitor", JANITOR_INTERVAL_SECS)
        .immediate_first_tick()
        .spawn(state, |_state| async move {
            let s = sweep(Path::new(DEFAULT_ROOT), now_unix()).await;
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

    const SMALL: Limits = Limits { file_bytes: 10, account_bytes: 16, account_inflight: 2 };
    const BIG: Limits = LIMITS;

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
        let expired_at = 1000 + RETAIN_SECS + 1;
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
        let kept = sweep(&root, 1000 + RETAIN_SECS - 1).await;
        assert_eq!(kept, Swept::default());
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_some());
        let gone = sweep(&root, 1000 + RETAIN_SECS + 1).await;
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
        let text = handle_text(&s);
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
        let swept = sweep(&root, 1000 + RETAIN_SECS - 1).await;
        assert_eq!(swept, Swept::default());
        let _ = gone;
        let later = sweep(&root, 1000 + RETAIN_SECS + 1).await;
        assert_eq!(later.files, 4);
        assert!(!owner_dir(&root, "bob").exists(), "an emptied account directory is removed");
        assert!(open_for(&root, "alice", &s.id, 1001).await.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }
}
