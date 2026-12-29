// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The `host spool` controller row: can the running gateway write
//! `.noo-host-spool`, and nobody the operator did not choose? Judged from the
//! host, by the directory's owner, group and mode and the groups the container
//! was made with: the gateway image has no shell to ask in. An ACL on the
//! directory is not read.

use super::{fail, ok, warn, Check, Verdict};
use crate::host_spool::{gateway_can_write, owner_expected, serves, Withheld};
use std::path::Path;
use std::time::{Duration, SystemTime};

const NAME: &str = "host spool";
/// noo-hostd looks every two seconds.
const UNCLAIMED_AFTER: Duration = Duration::from_secs(120);
/// Longer than any host command takes.
const BUSY_FOR: Duration = Duration::from_secs(3600);

/// Owner, group and mode bits of the directory; `owner` is the install's.
#[derive(Debug, Clone, Copy)]
struct Seen {
    uid: u32,
    gid: u32,
    mode: u32,
    owner: u32,
}

/// `HostConfig.GroupAdd` as docker prints it: `null` for none.
fn groups(json: &str) -> Option<Vec<u32>> {
    let v: Option<Vec<String>> = serde_json::from_str(json.trim()).ok()?;
    Some(v.unwrap_or_default().iter().filter_map(|g| g.parse().ok()).collect())
}

/// `withheld`: what a start says of a group others are in and nobody named
/// (`crate::host_spool::withheld`).
fn judge(path: &Path, s: Seen, groups: &[u32], withheld: Option<&Withheld>) -> Check {
    let is = format!("{} is {}:{} mode {:04o}", path.display(), s.uid, s.gid, s.mode);
    let remedy = |next: &str| if s.uid == s.owner { next.to_string() } else { format!("`sudo chown {} '{}'`, then {next}", s.owner, path.display()) };
    let start = "`noo stack start`";
    if s.mode & 0o002 != 0 {
        return fail(NAME, format!("every account on this machine can write it: {is}"), remedy(start));
    }
    let given = if groups.is_empty() { "no host group".to_string() } else { format!("group {}", groups.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")) };
    if !gateway_can_write(s.uid, s.gid, s.mode, groups) {
        let next = withheld.map_or_else(|| start.to_string(), Withheld::text);
        return fail(NAME, format!("the gateway cannot write it, so no host command it queues runs (backups, restarts, GPU recovery): {is}, and the gateway has {given}"), remedy(&next));
    }
    if let Some(w) = withheld.filter(|w| w.open) {
        return warn(NAME, format!("{}: {is}", w.said), Some(w.next.clone()));
    }
    if !serves(s.uid, s.gid, s.mode, groups) {
        return warn(NAME, format!("the gateway can write it as its owner, and so can group {}, which is not the gateway's: {is}, and the gateway has {given}", s.gid), Some(remedy(start)));
    }
    if !owner_expected(s.uid, s.owner) {
        return warn(NAME, format!("the gateway can write it, and it belongs to neither the install's owner ({}), root nor the gateway: {is}", s.owner), Some(remedy(start)));
    }
    ok(NAME, format!("the gateway can write it: {is}"))
}

/// No row on macOS (Docker's file sharing does not go by the host's group),
/// or when the directory or the container cannot be read.
pub(crate) fn row_here() -> Option<Check> {
    use std::os::unix::fs::MetadataExt;
    if cfg!(target_os = "macos") {
        return None;
    }
    let root = crate::envfile::repo_root();
    let path = root.join(crate::host_spool::DIR);
    let m = std::fs::metadata(&path).ok().filter(|m| m.is_dir())?;
    let owner = std::fs::metadata(&root).ok()?.uid();
    let gateway = crate::envfile::container("gateway");
    let args = ["inspect", "--format", "{{json .HostConfig.GroupAdd}}", gateway.as_str()];
    let crate::bounded::Bounded::Answered(out) = crate::bounded::docker(&args, Duration::from_secs(crate::bounded::INSPECT_SECS)) else { return None };
    if !out.status.success() {
        return None;
    }
    let groups = groups(&String::from_utf8_lossy(&out.stdout))?;
    let withheld = crate::host_spool::withheld(&root, &groups);
    let row = judge(&path, Seen { uid: m.uid(), gid: m.gid(), mode: m.mode() & 0o7777, owner }, &groups, withheld.as_ref());
    Some(with_waiting(row, waiting(&path, SystemTime::now())))
}

/// How many requests nobody claimed in [`UNCLAIMED_AFTER`]. None while
/// noo-hostd works on one: it takes them one at a time, and a backup is longer
/// than that. One it claimed over [`BUSY_FOR`] ago was left by a stopped run.
fn waiting(spool: &Path, now: SystemTime) -> usize {
    use std::os::unix::fs::MetadataExt;
    let Ok(dir) = std::fs::read_dir(spool) else { return 0 };
    let mut n = 0;
    for entry in dir.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // A rename keeps the time of the last write and sets the change time.
        let Ok(changed) = entry.metadata().map(|m| SystemTime::UNIX_EPOCH + Duration::from_secs(m.ctime().unsigned_abs())) else { continue };
        let age = now.duration_since(changed).unwrap_or_default();
        if name.ends_with(".cmd.json.processing") && age < BUSY_FOR {
            return 0;
        }
        n += usize::from(name.ends_with(".cmd.json") && age > UNCLAIMED_AFTER);
    }
    n
}

/// `row`, or a warning for the requests that wait when the row has none.
fn with_waiting(row: Check, waiting: usize) -> Check {
    if waiting == 0 || row.verdict != Verdict::Ok {
        return row;
    }
    warn(NAME, format!("{waiting} request(s) older than two minutes that noo-hostd has not claimed; {}", row.detail), Some("`journalctl --user -u noo-hostd` says why, or that it is not running; then `noo onboard --only services`".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_nobody_claimed_are_counted_and_warn() {
        let d = crate::private_tmp::dir("noo-verify-waiting").unwrap();
        let put = |name: &str| std::fs::write(d.join(name), "{}").unwrap();
        let after = |secs| waiting(&d, SystemTime::now() + Duration::from_secs(secs));
        for name in ["1-a.cmd.json", "2-b.cmd.json", "3-c.result.json", ".4-d.tmp"] {
            put(name);
        }
        assert_eq!((after(0), after(60), after(180)), (0, 0, 2));
        put("0-z.cmd.json.processing");
        assert_eq!((after(180), after(7200)), (0, 2), "it works on one, and one a stopped run left");
        assert_eq!(waiting(&d.join("absent"), SystemTime::now()), 0);
        let _ = std::fs::remove_dir_all(&d);

        let right = || at(1001, 1001, 0o3775, &[1001]);
        assert_eq!(with_waiting(right(), 0).verdict, Verdict::Ok);
        let c = with_waiting(right(), 2);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.starts_with("2 request(s) older than two minutes") && c.detail.contains("mode 3775") && !c.detail.contains(".cmd.json"), "{}", c.detail);
        assert!(c.remedy.is_some_and(|r| r.contains("journalctl --user -u noo-hostd")));
        let c = with_waiting(at(1001, 1001, 0o777, &[1001]), 2);
        assert_eq!(c.verdict, Verdict::Fail, "what is wrong with the directory comes first: {}", c.detail);
    }

    fn at(uid: u32, gid: u32, mode: u32, groups: &[u32]) -> Check {
        judge(Path::new("/srv/noo/.noo-host-spool"), Seen { uid, gid, mode, owner: 1001 }, groups, None)
    }

    #[test]
    fn a_spool_every_account_can_write_fails_with_the_command() {
        for mode in [0o777, 0o2777, 0o3777] {
            let c = at(1001, 1001, mode, &[1001]);
            assert_eq!((c.verdict, c.remedy.as_deref()), (Verdict::Fail, Some("`noo stack start`")), "{}", c.detail);
            assert!(c.detail.contains("every account on this machine can write it"), "{}", c.detail);
        }
        assert_eq!(at(0, 0, 0o777, &[1001]).remedy.as_deref(), Some("`sudo chown 1001 '/srv/noo/.noo-host-spool'`, then `noo stack start`"));
    }

    #[test]
    fn a_spool_withheld_from_a_shared_group_says_what_to_set() {
        let seen = |mode| Seen { uid: 1001, gid: 1001, mode, owner: 1001 };
        let closed = said_of(false);
        let c = judge(Path::new("/srv/noo/.noo-host-spool"), seen(0o755), &[1000], Some(&closed));
        assert_eq!((c.verdict, c.remedy.as_deref()), (Verdict::Fail, Some(closed.text().as_str())), "{}", c.detail);
    }

    fn said_of(open: bool) -> Withheld {
        Withheld { open, said: "what holds".to_string(), next: "what to set".to_string() }
    }

    #[test]
    fn a_spool_open_to_a_shared_group_warns_with_what_to_set() {
        let seen = |gid| Seen { uid: 1001, gid, mode: 0o2775, owner: 1001 };
        let c = judge(Path::new("/srv/noo/.noo-host-spool"), seen(1001), &[1001], Some(&said_of(true)));
        assert_eq!((c.verdict, c.remedy.as_deref()), (Verdict::Warn, Some("what to set")), "{}", c.detail);
        assert!(c.detail.starts_with("what holds: "), "{}", c.detail);
        let c = judge(Path::new("/srv/noo/.noo-host-spool"), seen(65532), &[1001], Some(&said_of(false)));
        assert_eq!(c.verdict, Verdict::Ok, "the shared group is not the spool's: {}", c.detail);
    }

    /// `.env` names 1001 while the spool and the gateway are on a group others
    /// are in: the row warns until a start moves them.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_spool_on_another_shared_group_than_the_one_named_warns() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = std::env::temp_dir().join(format!("noo-verify-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let path = d.join(crate::host_spool::DIR);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        let m = std::fs::metadata(&path).unwrap();
        let seen = Seen { uid: m.uid(), gid: m.gid(), mode: 0o775, owner: m.uid() };
        let judged = |set: &str| judge(&path, seen, &[m.gid()], crate::host_spool::withheld_given(&d, &[m.gid()], set, |_, _| true).as_ref());
        let c = judged(&(m.gid() + 1).to_string());
        assert_eq!(c.verdict, Verdict::Warn, "{}", c.detail);
        assert!(c.remedy.is_some_and(|r| r.contains(&format!("group {}, which NOO_HOST_GID names", m.gid() + 1))));
        if m.gid() != 0 {
            assert_eq!(judged(&m.gid().to_string()).verdict, Verdict::Ok, "the one named");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The gateway's own directory: right without group write or with the
    /// gateway's group, not with write for another.
    #[test]
    fn write_for_a_group_that_is_not_the_gateways_warns() {
        assert_eq!(at(65532, 50, 0o755, &[1001]).verdict, Verdict::Ok);
        assert_eq!(at(65532, 1001, 0o775, &[1001]).verdict, Verdict::Ok);
        let c = at(65532, 50, 0o775, &[1001]);
        assert_eq!((c.verdict, c.remedy.as_deref()), (Verdict::Warn, Some("`sudo chown 1001 '/srv/noo/.noo-host-spool'`, then `noo stack start`")), "{}", c.detail);
        assert!(c.detail.contains("so can group 50"), "{}", c.detail);
    }

    #[test]
    fn a_spool_of_an_account_the_install_does_not_know_warns() {
        assert_eq!(at(0, 1001, 0o2775, &[1001]).verdict, Verdict::Ok, "root's");
        let c = at(1002, 1001, 0o2775, &[1001]);
        assert_eq!((c.verdict, c.remedy.as_deref()), (Verdict::Warn, Some("`sudo chown 1001 '/srv/noo/.noo-host-spool'`, then `noo stack start`")), "{}", c.detail);
    }

    /// The row reads the real install and asks docker, so that it is asked,
    /// and that it asks what a start would say, is read, not run.
    #[test]
    fn verify_asks_the_row_and_the_row_asks_what_a_start_says() {
        let verify = crate::test_src::own_code(include_str!("../cluster_verify.rs"));
        let call = verify.split("if let Some(row) = host_spool::row_here() {").nth(1).expect("verify asks for the host spool row");
        assert!(call.trim_start().starts_with("checks.push(row);"));
        let own = crate::test_src::own_code(include_str!("host_spool.rs"));
        let body = crate::test_src::fn_body(&own, "fn row_here(");
        assert!(body.contains("crate::host_spool::withheld(&root, &groups)") && body.contains("withheld.as_ref()"), "{body}");
        assert!(body.contains("with_waiting(row, waiting(&path, SystemTime::now()))"), "{body}");
    }

    #[test]
    fn a_spool_of_the_gateways_group_is_ok() {
        assert_eq!(at(1001, 1001, 0o2775, &[1001]).verdict, Verdict::Ok);
    }

    #[test]
    fn a_spool_the_gateway_cannot_write_fails_with_the_start() {
        for (gid, mode) in [(1001, 0o2775), (1000, 0o755)] {
            let c = at(1001, gid, mode, &[1000]);
            assert_eq!((c.verdict, c.remedy.as_deref()), (Verdict::Fail, Some("`noo stack start`")), "{}", c.detail);
            assert!(c.detail.contains("no host command it queues runs") && c.detail.contains("the gateway has group 1000"), "{}", c.detail);
        }
    }

    #[test]
    fn a_spool_of_another_account_is_given_back_first() {
        let c = at(0, 0, 0o755, &[]);
        assert_eq!(c.remedy.as_deref(), Some("`sudo chown 1001 '/srv/noo/.noo-host-spool'`, then `noo stack start`"));
    }

    #[test]
    fn the_added_groups_are_read_as_docker_prints_them() {
        assert_eq!(groups("[\"1001\",\"video\"]\n"), Some(vec![1001]));
        assert_eq!(groups("null"), Some(vec![]));
        assert_eq!(groups(""), None);
    }
}
