// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Reading what noo-hostd, or this CLI itself, put in the controller's host
//! spool (`<root>/.noo-host-spool`): a request's result, the helper's
//! heartbeat and its logs, the image report, the record of a roll whose gate
//! blocked. A node's spool (`<agent state dir>/spool`) is read the same way.
//!
//! The gateway's group writes in that directory too, for its requests, so a
//! name there does not say who wrote the file. A file is read only when
//!
//! * it is a regular file, opened without following a link, in a spool that is
//!   not a link itself;
//! * it belongs to the owner of the install directory (noo-hostd runs as that
//!   account), to root (`sudo noo`, a root-owned install) or to the account
//!   this process runs as. The gateway writes requests and none of these;
//! * it has one name and neither its group nor everyone can write it: both
//!   writers create these files with mode 0644.
//!
//! All of it is read from the open file, not from its name.

use std::ffi::CString;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::SystemTime;

use serde_json::Value;

/// The most one of these files may hold. A report has a few hundred bytes for
/// each image on the host.
const MAX_BYTES: u64 = 16 << 20;
/// How much of the end of a log is read. A log has no limit of its own.
const LOG_BYTES: u64 = 1 << 20;
/// Where noo-hostd says that it runs (`HeartbeatFile` in noo-hostd).
pub(crate) const HEARTBEAT_FILE: &str = "hostd.heartbeat.json";

/// Why a file of the spool gave nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    /// There is none.
    Absent,
    /// It is not one this CLI reads; the text names the file and the reason.
    Refused(String),
}

/// The content of `name` in the directory `spool`.
pub(crate) fn read(spool: &Path, name: &str) -> Result<Vec<u8>, Unread> {
    read_at_most(spool, name, MAX_BYTES)
}

fn read_at_most(spool: &Path, name: &str, max: u64) -> Result<Vec<u8>, Unread> {
    content(open(spool, name)?, spool, name, max)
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

/// The heartbeat of the noo-hostd that serves a spool.
#[derive(Debug)]
pub(crate) struct Heartbeat {
    pub text: String,
    /// When it was written.
    pub at: SystemTime,
}

/// The heartbeat in `spool`, `None` when there is none. `Err` is a sentence
/// that says which file is not read, and why.
pub(crate) fn heartbeat(spool: &Path) -> Result<Option<Heartbeat>, String> {
    let beat = || -> Result<Heartbeat, Unread> {
        let f = open(spool, HEARTBEAT_FILE)?;
        let at = f.metadata().and_then(|m| m.modified()).map_err(|e| unread(spool, HEARTBEAT_FILE, e))?;
        let b = content(f, spool, HEARTBEAT_FILE, MAX_BYTES)?;
        Ok(Heartbeat { text: String::from_utf8_lossy(&b).into_owned(), at })
    };
    match beat() {
        Ok(h) => Ok(Some(h)),
        Err(Unread::Absent) => Ok(None),
        Err(Unread::Refused(why)) => Err(format!("noo-hostd's heartbeat is not read: {why}")),
    }
}

/// noo-hostd's result of the request `name`. One that names another request
/// ([`answers`]) is refused, as is one that is not JSON.
pub(crate) fn result(spool: &Path, name: &str) -> Result<Value, Unread> {
    let file = format!("{name}.result.json");
    let v: Value = serde_json::from_slice(&read(spool, &file)?).map_err(|e| refused(spool, &file, &format!("is not JSON: {e}")))?;
    if !answers(&v, name) {
        return Err(refused(spool, &file, "is the result of another request"));
    }
    Ok(v)
}

/// Is `v`, a result or a report, the answer to the request `name`? noo-hostd
/// writes the request's name into both. One without a name is from a helper of
/// an earlier release, which a roll can still have running here, and is taken.
/// A later release can stop taking those.
pub(crate) fn answers(v: &Value, name: &str) -> bool {
    v.get("request").is_none_or(|r| r.as_str() == Some(name))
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

fn unread(spool: &Path, name: &str, e: std::io::Error) -> Unread {
    match e.kind() {
        std::io::ErrorKind::NotFound => Unread::Absent,
        _ => Unread::Refused(format!("{}: {e}", spool.join(name).display())),
    }
}

fn refused(spool: &Path, name: &str, why: &str) -> Unread {
    Unread::Refused(format!("{} {why}", spool.join(name).display()))
}

/// The open file `name` in `spool`, when it is one this CLI reads.
pub(crate) fn open(spool: &Path, name: &str) -> Result<std::fs::File, Unread> {
    let unread = |e: std::io::Error| unread(spool, name, e);
    let refused = |why: String| refused(spool, name, &why);
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(spool)
        .map_err(unread)?;
    let c = CString::new(name).map_err(|_| refused("is not a file name".into()))?;
    // O_NONBLOCK so that a pipe cannot hang the open.
    // SAFETY: a valid dirfd and NUL-terminated name; the result is checked.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::ELOOP) { refused("is a link, which is not followed".into()) } else { unread(e) });
    }
    // SAFETY: fd is a freshly opened descriptor this function owns.
    let f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let md = f.metadata().map_err(unread)?;
    if !md.is_file() {
        return Err(refused("is not a regular file".into()));
    }
    judge(md.uid(), md.nlink(), md.mode(), &writers(spool).map_err(unread)?).map_err(refused)?;
    Ok(f)
}

/// The accounts whose files are read from `spool`.
fn writers(spool: &Path) -> std::io::Result<[u32; 3]> {
    let root = match spool.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    Ok([std::fs::metadata(root)?.uid(), 0, unsafe { libc::geteuid() }])
}

/// The rule for an open regular file. Pure. `Err` completes "<file> …".
fn judge(uid: u32, links: u64, mode: u32, writers: &[u32]) -> Result<(), String> {
    if !writers.contains(&uid) {
        return Err(format!("belongs to uid {uid}, which is not the install's owner, root or this account"));
    }
    if links != 1 {
        return Err(format!("has {links} names"));
    }
    if mode & 0o022 != 0 {
        return Err(format!("can be written by other accounts than its owner (mode {:04o})", mode & 0o7777));
    }
    Ok(())
}

/// Write `p` as noo-hostd does, mode 0644 whatever the umask of the test run.
#[cfg(test)]
pub(crate) fn put(p: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    fn refusal(r: Result<Vec<u8>, Unread>) -> String {
        match r {
            Err(Unread::Refused(why)) => why,
            other => panic!("want a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_plain_file_is_read_and_a_missing_one_is_absent() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        put(&d.path().join("a.json"), "{}");
        assert_eq!(read(d.path(), "a.json"), Ok(b"{}".to_vec()));
        assert_eq!(read(d.path(), "b.json"), Err(Unread::Absent));
        assert_eq!(read(&d.path().join("none"), "a.json"), Err(Unread::Absent));
    }

    #[test]
    fn no_link_is_followed_at_the_file_or_at_the_spool() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        let spool = d.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        put(&d.path().join("elsewhere"), "other");
        symlink(d.path().join("elsewhere"), spool.join("a.json")).unwrap();
        assert!(refusal(read(&spool, "a.json")).ends_with("a.json is a link, which is not followed"));
        put(&spool.join("b.json"), "{}");
        symlink(&spool, d.path().join("linked")).unwrap();
        refusal(read(&d.path().join("linked"), "b.json"));
    }

    #[test]
    fn only_a_regular_file_is_read() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        std::fs::create_dir(d.path().join("dir")).unwrap();
        let pipe = CString::new(d.path().join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path; the result is checked.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o644) }, 0);
        for name in ["dir", "pipe"] {
            assert!(refusal(read(d.path(), name)).ends_with("is not a regular file"), "{name}");
        }
    }

    #[test]
    fn a_file_with_a_second_name_or_other_writers_is_not_read() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        let p = d.path().join("a.json");
        put(&p, "{}");
        std::fs::hard_link(&p, d.path().join("other")).unwrap();
        assert!(refusal(read(d.path(), "a.json")).ends_with("has 2 names"));
        std::fs::remove_file(d.path().join("other")).unwrap();
        for mode in [0o664, 0o646] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(refusal(read(d.path(), "a.json")).contains(&format!("(mode {mode:04o})")));
        }
    }

    #[test]
    fn the_writers_are_the_installs_owner_root_and_this_account() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        assert_eq!(writers(&d.path().join("spool")).unwrap(), [me, 0, me]);
        // An install directory of another account: "/" is root's, and a run as
        // root can give its own directory away.
        if me == 0 {
            std::os::unix::fs::chown(d.path(), Some(1001), None).unwrap();
            assert_eq!(writers(&d.path().join("spool")).unwrap(), [1001, 0, 0]);
        } else {
            let of_root = std::fs::metadata("/").unwrap().uid();
            assert_eq!(writers(Path::new("/spool")).unwrap(), [of_root, 0, me]);
        }
        let all = [1001, 0, 1002];
        for uid in all {
            assert_eq!(judge(uid, 1, 0o100644, &all), Ok(()));
        }
        // The gateway's account writes requests, not these files.
        for uid in [65532, 54321] {
            assert!(judge(uid, 1, 0o100644, &all).unwrap_err().starts_with(&format!("belongs to uid {uid}")));
        }
    }

    #[test]
    fn a_heartbeat_is_read_with_its_time_and_a_refused_one_is_said() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        assert!(heartbeat(d.path()).unwrap().is_none(), "none yet");
        let p = d.path().join(HEARTBEAT_FILE);
        put(&p, r#"{"version": "1"}"#);
        let h = heartbeat(d.path()).unwrap().unwrap();
        assert_eq!((h.text.as_str(), h.at), (r#"{"version": "1"}"#, std::fs::metadata(&p).unwrap().modified().unwrap()));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        let why = heartbeat(d.path()).unwrap_err();
        assert!(why.starts_with("noo-hostd's heartbeat is not read: ") && why.contains(HEARTBEAT_FILE) && why.contains("(mode 0664)"), "{why}");
    }

    #[test]
    fn a_result_is_the_answer_to_its_own_request_only() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        let p = d.path().join("2-b.result.json");
        // The second is from a helper of an earlier release.
        for mine in [r#"{"request": "2-b", "ok": true}"#, r#"{"ok": true}"#] {
            put(&p, mine);
            assert_eq!(result(d.path(), "2-b").unwrap()["ok"], true, "{mine}");
        }
        for other in [r#"{"request": "1-a", "ok": true}"#, r#"{"request": null, "ok": true}"#] {
            put(&p, other);
            let Err(Unread::Refused(why)) = result(d.path(), "2-b") else { panic!("taken: {other}") };
            assert!(why.ends_with("2-b.result.json is the result of another request"), "{why}");
        }
        put(&p, "not json");
        assert!(matches!(result(d.path(), "2-b"), Err(Unread::Refused(why)) if why.contains("is not JSON")));
        assert_eq!(result(d.path(), "3-c"), Err(Unread::Absent));
    }

    #[test]
    fn a_logs_end_is_read_from_a_whole_line_on_and_by_the_same_rule() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        let p = d.path().join("a.log");
        put(&p, "one\ntwo\nthree\n");
        assert_eq!(log_tail(d.path(), "a.log").unwrap(), "one\ntwo\nthree\n");
        assert_eq!(log_tail_of(d.path(), "a.log", 8).unwrap(), "three\n");
        symlink(&p, d.path().join("b.log")).unwrap();
        let Err(Unread::Refused(why)) = log_tail(d.path(), "b.log") else { panic!("read through a link") };
        assert!(why.ends_with("b.log is a link, which is not followed"), "{why}");
    }

    #[test]
    fn a_file_over_the_limit_is_not_read() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        put(&d.path().join("a.json"), "1234");
        assert_eq!(read_at_most(d.path(), "a.json", 4), Ok(b"1234".to_vec()));
        assert!(refusal(read_at_most(d.path(), "a.json", 3)).ends_with("is larger than 3 bytes"));
    }
}
