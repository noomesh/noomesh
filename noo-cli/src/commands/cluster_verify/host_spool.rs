// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The `host spool` controller row: can the running gateway write
//! `.noo-host-spool`? Judged from the host, by the directory's owner, group
//! and mode and the groups the container was made with: the gateway image has
//! no shell to ask in. An ACL on the directory is not read.

use super::{fail, ok, Check};
use crate::host_spool::gateway_can_write;
use std::path::Path;
use std::time::Duration;

const NAME: &str = "host spool";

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

fn judge(path: &Path, s: Seen, groups: &[u32]) -> Check {
    let is = format!("{} is {}:{} mode {:04o}", path.display(), s.uid, s.gid, s.mode);
    if gateway_can_write(s.uid, s.gid, s.mode, groups) {
        return ok(NAME, format!("the gateway can write it: {is}"));
    }
    let given = if groups.is_empty() { "no host group".to_string() } else { format!("group {}", groups.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")) };
    let start = "`noo stack start`".to_string();
    let remedy = if s.uid == s.owner { start } else { format!("`sudo chown {} '{}'`, then {start}", s.owner, path.display()) };
    fail(NAME, format!("the gateway cannot write it, so no host command it queues runs (backups, restarts, GPU recovery): {is}, and the gateway has {given}"), remedy)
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
    Some(judge(&path, Seen { uid: m.uid(), gid: m.gid(), mode: m.mode() & 0o7777, owner }, &groups))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::cluster_verify::Verdict;

    fn at(uid: u32, gid: u32, mode: u32, groups: &[u32]) -> Check {
        judge(Path::new("/srv/noo/.noo-host-spool"), Seen { uid, gid, mode, owner: 1001 }, groups)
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
