// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The controller's host spool (`<install dir>/.noo-host-spool`): the
//! directory the gateway writes host commands into and noo-hostd reads.
//!
//! One rule: the spool's group is the group the gateway is given
//! (`group_add: ${NOO_HOST_GID:-1000}` in the compose files), and its mode
//! is 2775. [`settle_env`] writes `NOO_HOST_GID` before a launcher renders
//! the compose config; [`settle_dir`] gives the directory the group that
//! config names, as the install owner, who may change their own directory.
//!
//! Not on macOS: Docker's file sharing there does not go by the host's group.

use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(crate) const DIR: &str = ".noo-host-spool";
const ENV_KEY: &str = "NOO_HOST_GID";
/// What the compose files give the gateway when `NOO_HOST_GID` is not set.
const COMPOSE_GID: u32 = 1000;
/// The uid, and the gid, the gateway runs as.
const GATEWAY_ID: u32 = 65532;
/// Group rwx, and setgid so a file in the spool takes its group.
const WANT_BITS: u32 = 0o2070;

/// The account's primary group. Never this process's own group: under
/// `sg docker` (how noo runs right after Docker was installed) that is `docker`.
fn primary_gid(uid: u32) -> Option<u32> {
    // SAFETY: getpwuid returns NULL or a pointer into static storage; the gid
    // is copied out at once.
    unsafe {
        let p = libc::getpwuid(uid);
        if p.is_null() { None } else { Some((*p).pw_gid) }
    }
}

/// The `NOO_HOST_GID` to write into `.env`, or `None` to leave it alone: it is
/// set, compose's default is right, or the spool (`gid`, `mode`) already works
/// with that default. A root-owned install uses the gateway's own group, so
/// that the gateway is not given group 0.
fn gid_to_write(set: &str, spool: Option<(u32, u32)>, owner_gid: u32) -> Option<u32> {
    if !set.trim().is_empty() || spool.is_some_and(|(gid, mode)| gid == COMPOSE_GID && mode & 0o030 == 0o030) {
        return None;
    }
    let gid = if owner_gid == 0 { GATEWAY_ID } else { owner_gid };
    (gid != COMPOSE_GID).then_some(gid)
}

/// Write `NOO_HOST_GID` for the install at `root` when it needs one. Before
/// every launcher that can create the gateway. A failure is one line on
/// stderr, and the `host spool` verify row judges what came of it.
pub(crate) fn settle_env(root: &Path) {
    let env = root.join(".env");
    // `upsert_env` takes a file it cannot read for an empty one.
    if cfg!(target_os = "macos") || std::fs::read_to_string(&env).is_err() {
        return;
    }
    let Ok(owner) = std::fs::metadata(root) else { return };
    let owner_gid = primary_gid(owner.uid()).unwrap_or(owner.gid());
    let spool = std::fs::symlink_metadata(root.join(DIR)).ok().map(|m| (m.gid(), m.mode()));
    let Some(gid) = gid_to_write(&crate::onboard::env::read_env_key(&env, ENV_KEY), spool, owner_gid) else { return };
    if let Err(e) = crate::onboard::standalone::upsert_env(root, ENV_KEY, &gid.to_string()) {
        eprintln!("warning: could not write {ENV_KEY}={gid} to {}: {e}", env.display());
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// Nothing to do, or not a directory (noo-hostd refuses such a spool).
    Right,
    Changed(String),
    /// This user may not change it: what is wrong, and the command.
    Blocked(String),
}

/// Give the spool at `path` the group `gid` (`None`: the one it has) and mode
/// 2775. Bits it has beyond those stay.
pub(crate) fn settle_dir(path: &Path, gid: Option<u32>) -> Settled {
    if cfg!(target_os = "macos") {
        return Settled::Right;
    }
    let Some(before) = std::fs::symlink_metadata(path).ok().filter(|m| m.is_dir()) else { return Settled::Right };
    let want = gid.unwrap_or(before.gid());
    if before.gid() == want && before.mode() & WANT_BITS == WANT_BITS {
        return Settled::Right;
    }
    // By descriptor: what is changed is the directory, never a link's target.
    let change = || -> std::io::Result<std::fs::Metadata> {
        let dir = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
        if dir.metadata()?.gid() != want {
            std::os::unix::fs::fchown(&dir, None, Some(want))?;
        }
        let mode = (dir.metadata()?.mode() & 0o7777) | WANT_BITS;
        dir.set_permissions(std::fs::Permissions::from_mode(mode))?;
        dir.metadata()
    };
    match change() {
        Ok(m) if m.gid() == want && m.mode() & 0o070 == 0o070 => {
            // The kernel drops setgid for an owner who is not in the group.
            if (m.gid(), m.mode()) == (before.gid(), before.mode()) {
                return Settled::Right;
            }
            Settled::Changed(format!("the host spool {} is now group {want}, mode {:04o}: the gateway can write it", path.display(), m.mode() & 0o7777))
        }
        // Another account's directory that serves as it is.
        _ if gateway_can_write(before.uid(), before.gid(), before.mode(), &[want]) => Settled::Right,
        r => {
            let why = r.err().map(|e| format!(" ({e})")).unwrap_or_default();
            Settled::Blocked(format!(
                "the gateway (group {want}) cannot write the host spool {}, which is {}:{} mode {:04o}{why}, so no host command it queues runs. Run: {}",
                path.display(), before.uid(), before.gid(), before.mode() & 0o7777, chown_line(path, want)
            ))
        }
    }
}

/// The command for a spool its install owner may not change: owned by the
/// owner of the install directory again, with the gateway's group.
fn chown_line(path: &Path, gid: u32) -> String {
    let owner = path.parent().and_then(|p| std::fs::metadata(p).ok()).map_or_else(|| "\"$(id -u)\"".to_string(), |m| m.uid().to_string());
    format!("sudo chown {owner}:{gid} '{0}' && sudo chmod 2775 '{0}'", path.display())
}

/// May the gateway, given `groups` beside its own, create files in a
/// directory with this owner, group and mode?
pub(crate) fn gateway_can_write(uid: u32, gid: u32, mode: u32, groups: &[u32]) -> bool {
    let need = if uid == GATEWAY_ID {
        0o300
    } else if gid == GATEWAY_ID || groups.contains(&gid) {
        0o030
    } else {
        0o003
    };
    mode & need == need
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("noo-host-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o7777
    }

    fn set_mode(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_env_gid_is_the_owners_group_unless_something_already_answers() {
        assert_eq!(gid_to_write("", None, 1001), Some(1001));
        assert_eq!(gid_to_write("", Some((1001, 0o40755)), 1001), Some(1001));
        assert_eq!(gid_to_write("", None, 1000), None, "compose's default");
        assert_eq!(gid_to_write("5000", None, 1001), None, "the operator's value stays");
        assert_eq!(gid_to_write("", Some((1000, 0o40775)), 1001), None, "a spool that works with the default");
        assert_eq!(gid_to_write("", Some((1000, 0o40755)), 1001), Some(1001), "one that does not");
        assert_eq!(gid_to_write("", None, 0), Some(65532), "never group 0");
    }

    /// The value written is the one the rule gives for this directory's owner.
    #[test]
    fn settle_env_writes_the_gid_once_and_keeps_the_rest() {
        let d = scratch("env");
        std::fs::write(d.join(".env"), "A=1\n").unwrap();
        let m = std::fs::metadata(&d).unwrap();
        let gid = gid_to_write("", None, primary_gid(m.uid()).unwrap_or(m.gid()));
        let want = gid.map_or("A=1\n".to_string(), |g| format!("A=1\nNOO_HOST_GID={g}\n"));
        for _ in 0..2 {
            settle_env(&d);
            assert_eq!(std::fs::read_to_string(d.join(".env")).unwrap(), want);
        }
        std::fs::write(d.join(".env"), "NOO_HOST_GID=5000\n").unwrap();
        settle_env(&d);
        assert_eq!(std::fs::read_to_string(d.join(".env")).unwrap(), "NOO_HOST_GID=5000\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_env_that_cannot_be_read_as_text_is_not_rewritten() {
        let d = scratch("env-bytes");
        std::fs::write(d.join(".env"), b"A=\xff\n").unwrap();
        settle_env(&d);
        assert_eq!(std::fs::read(d.join(".env")).unwrap(), b"A=\xff\n");
        settle_env(&d.join("absent"));
        assert!(!d.join("absent").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_existing_spool_its_owner_owns_becomes_2775_once() {
        let d = scratch("dir");
        let gid = std::fs::metadata(&d).unwrap().gid();
        for from in [0o755, 0o775, 0o700] {
            set_mode(&d, from);
            let Settled::Changed(said) = settle_dir(&d, Some(gid)) else { panic!("{from:o} was not changed") };
            assert_eq!(mode(&d), from | 0o2070, "{said}");
            assert_eq!(settle_dir(&d, Some(gid)), Settled::Right, "a second start changes nothing");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_link_is_not_followed() {
        let d = scratch("link");
        let target = d.join("target");
        std::fs::create_dir(&target).unwrap();
        set_mode(&target, 0o755);
        std::os::unix::fs::symlink(&target, d.join(DIR)).unwrap();
        assert_eq!(settle_dir(&d.join(DIR), None), Settled::Right);
        assert_eq!(mode(&target), 0o755);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `/` is root's: a user who is not root cannot give it a group.
    #[test]
    fn a_spool_this_user_may_not_change_is_said_with_the_command() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root may change every directory");
            return;
        }
        let Settled::Blocked(said) = settle_dir(Path::new("/"), Some(4242)) else { panic!("not blocked") };
        assert!(said.contains("(group 4242) cannot write the host spool /") && said.contains(":4242 '/' && sudo chmod 2775 '/'"), "{said}");
    }

    #[test]
    fn the_gateway_writes_through_the_first_class_that_matches() {
        assert!(gateway_can_write(1000, 1000, 0o2775, &[1000]));
        assert!(!gateway_can_write(1000, 1000, 0o755, &[1000]), "no group write");
        assert!(!gateway_can_write(1001, 1001, 0o2775, &[1000]), "another group");
        assert!(gateway_can_write(0, 65532, 0o2775, &[]), "its own group");
        assert!(gateway_can_write(65532, 0, 0o700, &[]), "its own directory");
        assert!(!gateway_can_write(0, 1000, 0o707, &[1000]), "the group's bits count, not the others'");
    }
}
