// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Reading what noo-hostd put in the host command spool (`/var/run/noo-spool`
//! here, `<root>/.noo-host-spool` on the host): a request's result, the
//! helper's heartbeat, a rebuild's log.
//!
//! The gateway and the `noo` CLI write in that directory too, for their
//! requests, so a name there does not say who wrote the file. A file is read
//! only when
//!
//! * it is a regular file, opened without following a link, in a spool that is
//!   not a link itself;
//! * it belongs to an account that noo-hostd runs as: the owner of the spool,
//!   root, or the owner of the mounted `noomesh.yaml`. The gateway's own
//!   account writes requests and none of these, so the last one does not count
//!   when it is that account;
//! * it has one name and neither its group nor everyone can write it: noo-hostd
//!   creates these files with mode 0644.
//!
//! All of it is read from the open file, not from its name. The CLI
//! (`noo-cli/src/spool_read.rs`) and noo-hostd's own package
//! (`node-agent-go/internal/hostd/spool_answer.go`) have the same rule; they
//! see the install directory itself and take its owner from there.

use std::ffi::CString;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

/// The most one of these files may hold.
const MAX_BYTES: u64 = 16 << 20;
/// Larger than any request.
const REQUEST_BYTES: u64 = 256 << 10;
/// How much of the end of a log is read. A log has no limit of its own.
const LOG_BYTES: u64 = 1 << 20;
/// Where noo-hostd says that it runs (`HeartbeatFile` in noo-hostd).
const HEARTBEAT_FILE: &str = "hostd.heartbeat.json";

/// Why a file of the spool gave nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unread {
    /// There is none.
    Absent,
    /// It is not one the gateway reads; the text names the file and the reason.
    Refused(String),
}

/// The heartbeat of the noo-hostd that serves `spool`.
pub(crate) fn heartbeat(spool: &Path) -> Result<Vec<u8>, Unread> {
    content(open(spool, HEARTBEAT_FILE)?, spool, HEARTBEAT_FILE, MAX_BYTES)
}

/// noo-hostd's result of the request `name`. One that names another request
/// ([`answers`]) is refused, as is one that is not JSON.
pub(crate) fn result(spool: &Path, name: &str) -> Result<Value, Unread> {
    let file = format!("{name}.result.json");
    let v = json(&content(open(spool, &file)?, spool, &file, MAX_BYTES)?, spool, &file)?;
    if !answers(&v, name) {
        return Err(refused(spool, &file, "is the result of another request"));
    }
    Ok(v)
}

/// Is `v`, a result, the answer to the request `name`? noo-hostd writes the
/// request's name into it. One without a name is from a helper of an earlier
/// release, which a roll can still have running here, and is taken. A later
/// release can stop taking those.
fn answers(v: &Value, name: &str) -> bool {
    v.get("request").is_none_or(|r| r.as_str() == Some(name))
}

/// A request in `spool`. Every account that may ask writes these, so who wrote
/// it is not judged here; noo-hostd does that when it takes one.
pub(crate) fn request(spool: &Path, file: &str) -> Result<Value, Unread> {
    let (_, f) = open_regular(spool, file)?;
    json(&content(f, spool, file, REQUEST_BYTES)?, spool, file)
}

/// The last lines of the log `name`, from at most its last [`LOG_BYTES`].
pub(crate) fn log_tail(spool: &Path, name: &str) -> Result<String, Unread> {
    log_tail_of(spool, name, LOG_BYTES)
}

fn log_tail_of(spool: &Path, name: &str, max: u64) -> Result<String, Unread> {
    let mut f = open(spool, name)?;
    let skip = f.metadata().map_err(|e| unread(spool, name, e))?.len().saturating_sub(max);
    f.seek(SeekFrom::Start(skip)).map_err(|e| unread(spool, name, e))?;
    let mut b = Vec::new();
    f.take(max).read_to_end(&mut b).map_err(|e| unread(spool, name, e))?;
    let text = String::from_utf8_lossy(&b);
    // A start inside the file is most likely inside a line, which is left out.
    Ok(match text.split_once('\n') {
        Some((_, rest)) if skip > 0 => rest.to_string(),
        _ => text.into_owned(),
    })
}

/// May the names in `spool` be listed? It is a directory and not a link.
pub(crate) fn listable(spool: &Path) -> Result<(), Unread> {
    open_dir(spool).map(|_| ())
}

/// The spool and the name of the request whose command file is `path`.
pub(crate) fn request_of(path: &str) -> Option<(PathBuf, String)> {
    let path = Path::new(path);
    let name = path.file_name()?.to_str()?.strip_suffix(".cmd.json")?;
    Some((path.parent()?.to_path_buf(), name.to_string()))
}

/// [`result`] after each of at most `looks` waits of `every`: the first that is
/// read, otherwise what the last look found.
pub(crate) async fn wait_result(spool: &Path, name: &str, looks: u32, every: Duration) -> Result<Value, Unread> {
    let mut last = Err(Unread::Absent);
    for _ in 0..looks {
        tokio::time::sleep(every).await;
        let (dir, request) = (spool.to_path_buf(), name.to_string());
        last = off_thread(move || result(&dir, &request)).await;
        if last.is_ok() {
            break;
        }
    }
    last
}

/// Run a read of this module where it may block.
pub(crate) async fn off_thread<T: Send + 'static>(read: impl FnOnce() -> Result<T, Unread> + Send + 'static) -> Result<T, Unread> {
    match tokio::task::spawn_blocking(read).await {
        Ok(r) => r,
        Err(e) => Err(Unread::Refused(format!("the read did not end: {e}"))),
    }
}

/// All of the open file `f`, which is `name` in `spool`.
fn content(f: std::fs::File, spool: &Path, name: &str, max: u64) -> Result<Vec<u8>, Unread> {
    let mut b = Vec::new();
    // One byte more than the limit, so that a longer file is seen as one.
    f.take(max + 1).read_to_end(&mut b).map_err(|e| unread(spool, name, e))?;
    if b.len() as u64 > max {
        return Err(refused(spool, name, &format!("is larger than {max} bytes")));
    }
    Ok(b)
}

fn json(raw: &[u8], spool: &Path, name: &str) -> Result<Value, Unread> {
    serde_json::from_slice(raw).map_err(|e| refused(spool, name, &format!("is not JSON: {e}")))
}

fn unread(spool: &Path, name: &str, e: std::io::Error) -> Unread {
    match e.kind() {
        std::io::ErrorKind::NotFound => Unread::Absent,
        _ => Unread::Refused(format!("{}: {e}", spool.join(name).display())),
    }
}

fn refused(spool: &Path, name: &str, why: &str) -> Unread {
    Unread::Refused(format!("{} {why}", spool.join(name).display()))
}

fn open_dir(spool: &Path) -> Result<std::fs::File, Unread> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(spool)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Unread::Absent,
            _ => Unread::Refused(format!("the spool {} is not a directory that can be read: {e}", spool.display())),
        })
}

/// The open file `name` in `spool`, when it is one noo-hostd wrote.
fn open(spool: &Path, name: &str) -> Result<std::fs::File, Unread> {
    let (dir, f) = open_regular(spool, name)?;
    let md = f.metadata().map_err(|e| unread(spool, name, e))?;
    let owner = dir.metadata().map_err(|e| unread(spool, name, e))?.uid();
    let config = std::fs::metadata(crate::routes::settings::config_path()).ok().map(|m| m.uid());
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    judge(md.uid(), md.nlink(), md.mode(), &writers(owner, config, me)).map_err(|why| refused(spool, name, &why))?;
    Ok(f)
}

/// The open spool and the open regular file `name` in it.
fn open_regular(spool: &Path, name: &str) -> Result<(std::fs::File, std::fs::File), Unread> {
    let dir = open_dir(spool)?;
    let c = CString::new(name).map_err(|_| refused(spool, name, "is not a file name"))?;
    // O_NONBLOCK so that a pipe cannot hang the open.
    // SAFETY: a valid dirfd and NUL-terminated name; the result is checked.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::ELOOP) {
            refused(spool, name, "is a link, which is not followed")
        } else {
            unread(spool, name, e)
        });
    }
    // SAFETY: fd is a freshly opened descriptor this function owns.
    let f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !f.metadata().map_err(|e| unread(spool, name, e))?.is_file() {
        return Err(refused(spool, name, "is not a regular file"));
    }
    Ok((dir, f))
}

/// The accounts whose files are read from a spool of `owner`, when noomesh.yaml
/// belongs to `config` and the gateway runs as `me`.
fn writers(owner: u32, config: Option<u32>, me: u32) -> Vec<u32> {
    let mut all = vec![owner, 0];
    all.extend(config.filter(|uid| *uid != me));
    all
}

/// The rule for an open regular file. Pure. `Err` completes "<file> …".
fn judge(uid: u32, links: u64, mode: u32, writers: &[u32]) -> Result<(), String> {
    if !writers.contains(&uid) {
        return Err(format!("belongs to uid {uid}, which is not the owner of the spool or of noomesh.yaml, or root"));
    }
    if links != 1 {
        return Err(format!("has {links} names"));
    }
    if mode & 0o022 != 0 {
        return Err(format!("can be written by other accounts than its owner (mode {:04o})", mode & 0o7777));
    }
    Ok(())
}

/// A spool of a test's own, removed with the value.
#[cfg(test)]
pub(crate) struct TestSpool(pub PathBuf);

#[cfg(test)]
impl TestSpool {
    pub(crate) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("noo-spool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        TestSpool(dir)
    }

    /// Write a file as noo-hostd does, mode 0644 whatever the umask of the run.
    pub(crate) fn put(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
        self.mode(name, 0o644);
    }

    pub(crate) fn mode(&self, name: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(self.0.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `text` in a file beside `name`, and a link to it at `name`.
    pub(crate) fn link(&self, name: &str, text: &str) {
        let other = format!("{name}.elsewhere");
        self.put(&other, text);
        std::os::unix::fs::symlink(self.0.join(other), self.0.join(name)).unwrap();
    }
}

#[cfg(test)]
impl Drop for TestSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal<T: std::fmt::Debug>(r: Result<T, Unread>) -> String {
        match r {
            Err(Unread::Refused(why)) => why,
            other => panic!("want a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_plain_file_is_read_and_a_missing_one_is_absent() {
        let s = TestSpool::new();
        assert_eq!(heartbeat(&s.0), Err(Unread::Absent));
        s.put(HEARTBEAT_FILE, "{}");
        assert_eq!(heartbeat(&s.0), Ok(b"{}".to_vec()));
        assert_eq!(heartbeat(&s.0.join("none")), Err(Unread::Absent));
        assert_eq!(result(&s.0, "1-a"), Err(Unread::Absent));
        assert_eq!(log_tail(&s.0, "1-a.rebuild.log"), Err(Unread::Absent));
    }

    #[test]
    fn no_link_is_followed_at_the_file_or_at_the_spool() {
        let s = TestSpool::new();
        s.link("1-a.result.json", "{}");
        s.link("1-a.cmd.json", "{}");
        assert!(refusal(result(&s.0, "1-a")).ends_with("1-a.result.json is a link, which is not followed"));
        assert!(refusal(request(&s.0, "1-a.cmd.json")).ends_with("1-a.cmd.json is a link, which is not followed"));
        s.put(HEARTBEAT_FILE, "{}");
        let outer = TestSpool::new();
        let linked = outer.0.join("linked");
        std::os::unix::fs::symlink(&s.0, &linked).unwrap();
        assert!(refusal(heartbeat(&linked)).starts_with("the spool "));
        assert_eq!(listable(&s.0), Ok(()));
        refusal(listable(&linked));
    }

    #[test]
    fn only_a_regular_file_is_read() {
        let s = TestSpool::new();
        std::fs::create_dir(s.0.join("dir")).unwrap();
        let pipe = CString::new(s.0.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path; the result is checked.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o644) }, 0);
        for name in ["dir", "pipe"] {
            assert!(refusal(log_tail(&s.0, name)).ends_with("is not a regular file"), "{name}");
            assert!(refusal(request(&s.0, name)).ends_with("is not a regular file"), "{name}");
        }
    }

    #[test]
    fn a_file_with_a_second_name_or_other_writers_is_not_read() {
        let s = TestSpool::new();
        s.put(HEARTBEAT_FILE, "{}");
        std::fs::hard_link(s.0.join(HEARTBEAT_FILE), s.0.join("other")).unwrap();
        assert!(refusal(heartbeat(&s.0)).ends_with("has 2 names"));
        std::fs::remove_file(s.0.join("other")).unwrap();
        for mode in [0o664, 0o646] {
            s.mode(HEARTBEAT_FILE, mode);
            assert!(refusal(heartbeat(&s.0)).contains(&format!("(mode {mode:04o})")));
        }
        // A request may be: who wrote it is the helper's question.
        s.put("1-a.cmd.json", "{}");
        s.mode("1-a.cmd.json", 0o664);
        assert!(request(&s.0, "1-a.cmd.json").is_ok());
    }

    #[test]
    fn the_writers_are_the_accounts_noo_hostd_runs_as() {
        const GATEWAY: u32 = 65532;
        let all = writers(1001, Some(1002), GATEWAY);
        assert_eq!(all, [1001, 0, 1002]);
        for uid in all.iter().copied() {
            assert_eq!(judge(uid, 1, 0o100644, &all), Ok(()));
        }
        for uid in [GATEWAY, 54321] {
            assert!(judge(uid, 1, 0o100644, &all).unwrap_err().starts_with(&format!("belongs to uid {uid}")));
        }
        assert_eq!(writers(0, Some(GATEWAY), GATEWAY), [0, 0], "its own account's file names nobody else");
        assert_eq!(writers(0, None, GATEWAY), [0, 0]);
        assert_eq!(writers(GATEWAY, None, GATEWAY), [GATEWAY, 0], "every file is seen as its own there");
    }

    #[test]
    fn a_result_is_the_answer_to_its_own_request_only() {
        let s = TestSpool::new();
        let file = "2-b.result.json";
        // The second is from a helper of an earlier release.
        for mine in [r#"{"request": "2-b", "ok": true}"#, r#"{"ok": true}"#] {
            s.put(file, mine);
            assert_eq!(result(&s.0, "2-b").unwrap()["ok"], true, "{mine}");
        }
        for other in [r#"{"request": "1-a", "ok": true}"#, r#"{"request": null, "ok": true}"#] {
            s.put(file, other);
            assert!(refusal(result(&s.0, "2-b")).ends_with("2-b.result.json is the result of another request"), "{other}");
        }
        s.put(file, "not json");
        assert!(refusal(result(&s.0, "2-b")).contains("is not JSON"));
    }

    #[test]
    fn a_logs_end_is_read_from_a_whole_line_on() {
        let s = TestSpool::new();
        s.put("a.log", "one\ntwo\nthree\n");
        assert_eq!(log_tail(&s.0, "a.log").unwrap(), "one\ntwo\nthree\n");
        assert_eq!(log_tail_of(&s.0, "a.log", 8).unwrap(), "three\n");
    }

    #[test]
    fn a_file_over_the_limit_is_not_read() {
        let s = TestSpool::new();
        s.put("a.json", "1234");
        let read = |max| content(open(&s.0, "a.json")?, &s.0, "a.json", max);
        assert_eq!(read(4), Ok(b"1234".to_vec()));
        assert!(refusal(read(3)).ends_with("is larger than 3 bytes"));
    }

    #[test]
    fn a_request_is_found_from_the_path_of_its_command() {
        assert_eq!(request_of("/spool/1-a.cmd.json"), Some(("/spool".into(), "1-a".into())));
        assert_eq!(request_of("/spool/1-a.cmd.json.cmd.json"), Some(("/spool".into(), "1-a.cmd.json".into())));
        assert_eq!(request_of("/spool/1-a.json"), None);
    }

    #[tokio::test]
    async fn a_wait_ends_with_the_result_or_with_what_the_last_look_found() {
        let s = TestSpool::new();
        let every = Duration::from_millis(1);
        assert_eq!(wait_result(&s.0, "1-a", 2, every).await, Err(Unread::Absent));
        s.link("1-a.result.json", "{}");
        assert!(refusal(wait_result(&s.0, "1-a", 2, every).await).contains("is a link"));
        s.put("2-b.result.json", r#"{"ok": true}"#);
        assert_eq!(wait_result(&s.0, "2-b", 2, every).await.unwrap()["ok"], true);
        assert_eq!(wait_result(&s.0, "2-b", 0, every).await, Err(Unread::Absent), "no look, no answer");
    }
}
