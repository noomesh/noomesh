// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Reading what noo-hostd, or this CLI itself, put in the controller's host
//! spool (`<root>/.noo-host-spool`): a request's result, the image report, the
//! record of a roll whose gate blocked.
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
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

/// The most one of these files may hold. A report has a few hundred bytes for
/// each image on the host.
const MAX_BYTES: u64 = 16 << 20;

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
    let unread = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => Unread::Absent,
        _ => Unread::Refused(format!("{}: {e}", spool.join(name).display())),
    };
    let refused = |why: String| Unread::Refused(format!("{} {why}", spool.join(name).display()));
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
    let mut b = Vec::new();
    // One byte more than the limit, so that a longer file is seen as one.
    f.take(max + 1).read_to_end(&mut b).map_err(unread)?;
    if b.len() as u64 > max {
        return Err(refused(format!("is larger than {max} bytes")));
    }
    Ok(b)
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
    fn a_file_over_the_limit_is_not_read() {
        let d = crate::private_tmp::Dir::new("noo-spool-read").unwrap();
        put(&d.path().join("a.json"), "1234");
        assert_eq!(read_at_most(d.path(), "a.json", 4), Ok(b"1234".to_vec()));
        assert!(refusal(read_at_most(d.path(), "a.json", 3)).ends_with("is larger than 3 bytes"));
    }
}
