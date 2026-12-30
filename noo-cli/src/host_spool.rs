// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The controller's host spool (`<install dir>/.noo-host-spool`): the
//! directory the gateway writes host commands into and noo-hostd reads.
//!
//! One rule: the spool's group is the group the gateway is given
//! (`group_add: ${NOO_HOST_GID:-1000}` in the compose files), and its mode
//! is 3775, or 2775 when it is not the install owner's ([`STICKY`]).
//! [`settle_env`] writes `NOO_HOST_GID` before a launcher renders the compose
//! config; [`settle_dir`] gives the directory the group that config names, as
//! the directory's owner and nobody else.
//!
//! A group that others are in ([`shared_group`]) is given write only when
//! `NOO_HOST_GID` names it: that is the operator's choice, not ours. A spool
//! that already has write for such a group moves to the install owner's own
//! group; when that group is the one others are in, the spool keeps its group
//! and its write, is given the sticky bit by the same rule, and every start
//! that includes the gateway says so ([`Settled::Kept`]).
//!
//! Not on macOS: Docker's file sharing there does not go by the host's group.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(crate) const DIR: &str = ".noo-host-spool";
const ENV_KEY: &str = "NOO_HOST_GID";
/// What the compose files give the gateway when `NOO_HOST_GID` is not set.
const COMPOSE_GID: u32 = 1000;
/// The uid, and the gid, the gateway runs as.
const GATEWAY_ID: u32 = 65532;
/// Owner and group rwx, others r-x, setgid so that a file in the spool takes
/// its group, and [`STICKY`]. `spoolMode` in `spool_create_unix.go` is the same.
const MODE: u32 = 0o3775;
/// Only a file's owner, and the spool's, may rename or remove the file. The
/// helper runs as the install's owner and renames every writer's request to
/// claim it, so the bit is there only when the spool is that account's.
const STICKY: u32 = 0o1000;
/// Write for every account on the machine.
const OTHERS_WRITE: u32 = 0o002;
/// Write for the directory's group.
const GROUP_WRITE: u32 = 0o020;

/// Make a missing spool (and what is missing above it) writable by its owner
/// alone; [`settle_dir`] gives it its group and mode. The umask can only take
/// bits away from this mode, never add one. A directory that is there stays.
pub(crate) fn create_dir(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(path)
}

/// A new file for a request to noo-hostd, before it is renamed into place. The
/// helper takes no request that every account can write, so the mode does not
/// come from the umask, which can only take bits away from this one.
pub(crate) fn new_request_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(path)
}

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

/// The group the spool gets when nobody names one: the primary group of the
/// install's owner. A root-owned install uses the gateway's own group, so that
/// the gateway is not given group 0.
fn automatic_gid(root: &std::fs::Metadata) -> u32 {
    match primary_gid(root.uid()).unwrap_or(root.gid()) {
        0 => GATEWAY_ID,
        gid => gid,
    }
}

/// Is an account other than `owner` in the group `gid`? Read from the text of
/// `/etc/group` and `/etc/passwd`: a listed member that is not the owner, or
/// another account that has it as its primary group. A group with no line in
/// `/etc/group` counts as shared too (a directory service has it, and its
/// members cannot be seen here), except the gateway's own.
fn shared_group(gid: u32, owner: u32, group: &str, passwd: &str) -> bool {
    let mut owners = Vec::new();
    for line in passwd.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(_), Some(uid), Some(primary)) = (f.next(), f.next(), f.next(), f.next()) else { continue };
        let (Ok(uid), Ok(primary)) = (uid.parse::<u32>(), primary.parse::<u32>()) else { continue };
        if uid == owner {
            owners.push(name);
        } else if primary == gid {
            return true;
        }
    }
    let mut listed = gid == GATEWAY_ID;
    for line in group.lines() {
        let mut f = line.split(':').skip(2);
        if f.next().and_then(|g| g.parse::<u32>().ok()) != Some(gid) {
            continue;
        }
        listed = true;
        if f.next().unwrap_or("").split(',').map(str::trim).any(|m| !m.is_empty() && !owners.contains(&m)) {
            return true;
        }
    }
    !listed
}

/// [`shared_group`] on this machine.
fn shared_here(gid: u32, owner: u32) -> bool {
    shared_in(Path::new("/etc/group"), Path::new("/etc/passwd"), gid, owner)
}

/// [`shared_group`] over these files. Files that cannot be read leave the
/// question open, and the group then counts as shared.
fn shared_in(group: &Path, passwd: &Path, gid: u32, owner: u32) -> bool {
    match (std::fs::read(group), std::fs::read(passwd)) {
        (Ok(group), Ok(passwd)) => shared_group(gid, owner, &String::from_utf8_lossy(&group), &String::from_utf8_lossy(&passwd)),
        _ => true,
    }
}

/// `1001 (staff)`, or the number alone when `/etc/group` does not name it.
fn group_label(gid: u32, group: &str) -> String {
    let named = group.lines().find_map(|line| {
        let mut f = line.split(':');
        let name = f.next()?;
        (f.nth(1)?.parse::<u32>().ok()? == gid).then_some(name)
    });
    named.map_or_else(|| gid.to_string(), |name| format!("{gid} ({name})"))
}

/// `NOO_HOST_GID` as compose gets it from a launcher this process starts, `""`
/// when it is empty or not set (`${NOO_HOST_GID:-1000}` takes the two for the
/// same): see [`value_of`].
fn set_value(root: &Path) -> String {
    value_of(std::env::var(ENV_KEY).ok(), &dotenv_text(root))
}

/// `NOO_HOST_GID` as compose gets it from the script that started this
/// process: see [`given_of`].
fn given_value(root: &Path) -> String {
    given_of(std::env::var(ENV_KEY).ok(), &dotenv_text(root))
}

fn dotenv_text(root: &Path) -> String {
    std::fs::read_to_string(root.join(".env")).unwrap_or_default()
}

/// A value in the process environment is used as it is, also an empty one: the
/// child inherits it, and it wins in compose. `envfile::ensure_repo_env` puts
/// noomesh.yaml's `compose_env` and `.env`'s lines there. Without one, compose
/// reads `.env` itself.
fn value_of(env: Option<String>, dotenv: &str) -> String {
    env.unwrap_or_else(|| compose_reads(dotenv))
}

/// [`value_of`] for the script above this process. A value that is what
/// `ensure_repo_env` makes of `.env` was put there for this process only: a
/// script run directly leaves the line to compose.
fn given_of(env: Option<String>, dotenv: &str) -> String {
    value_of(env.filter(|v| exported(dotenv).as_ref() != Some(v)), dotenv)
}

/// The text after `NOO_HOST_GID=` in each line of `.env` that assigns it.
fn assigned(dotenv: &str) -> impl DoubleEndedIterator<Item = &str> {
    dotenv.lines().filter_map(|line| {
        let line = line.trim();
        let (key, value) = line.strip_prefix("export ").unwrap_or(line).split_once('=')?;
        (key.trim() == ENV_KEY).then_some(value.trim())
    })
}

/// Compose's own read of `.env`: the last line, the text between quotes, or
/// without quotes the text before a ` #` comment.
fn compose_reads(dotenv: &str) -> String {
    let v = assigned(dotenv).next_back().unwrap_or_default();
    let read = match v.chars().next() {
        Some(quote @ ('"' | '\'')) => v[1..].split(quote).next(),
        _ => v.split(" #").next().map(str::trim_end),
    };
    read.unwrap_or_default().to_string()
}

/// What `envfile::ensure_repo_env` exports for `.env`: the first line, without
/// the quotes around the text, a ` #` comment included.
fn exported(dotenv: &str) -> Option<String> {
    assigned(dotenv).next().map(|v| v.trim_matches('"').trim_matches('\'').to_string())
}

/// The group a set value names, if it is one the gateway can be given.
fn named(set: &str) -> Option<u32> {
    set.parse::<u32>().ok().filter(|gid| *gid != 0 && set.bytes().all(|b| b.is_ascii_digit()))
}

/// Why the value set for `NOO_HOST_GID` cannot be the gateway's group.
fn refused(set: &str) -> Option<String> {
    (!set.is_empty() && named(set).is_none()).then(|| {
        format!("{ENV_KEY}={set} cannot be used: the value must be the number of a group other than 0. Correct or remove it in .env (or in noomesh.yaml, compose_env)")
    })
}

/// [`refused`] for the install at `root`, for a run that includes the gateway:
/// it stops.
pub(crate) fn refused_here(root: &Path) -> Option<String> {
    if cfg!(target_os = "macos") {
        return None;
    }
    refused(&set_value(root)).map(|why| stopped(&why))
}

/// [`refused`] for a rendered config that gives the gateway `groups`: only a
/// value that is among them, so one compose read as a number passes.
pub(crate) fn refused_as_rendered(root: &Path, groups: &[String]) -> Option<String> {
    if cfg!(target_os = "macos") {
        return None;
    }
    let mut values = [given_value(root), set_value(root)].into_iter().filter(|set| groups.contains(set));
    values.find_map(|set| refused(&set)).map(|why| stopped(&why))
}

/// [`refused`] for the install at `root`, for a run that goes on.
pub(crate) fn warned_here(root: &Path) -> Option<String> {
    if cfg!(target_os = "macos") {
        return None;
    }
    refused(&set_value(root)).map(|why| warned(&why))
}

/// [`warned_here`], asked by the script that started this process.
pub(crate) fn warned_in_script(root: &Path) -> Option<String> {
    if cfg!(target_os = "macos") {
        return None;
    }
    refused(&given_value(root)).map(|why| warned(&why))
}

/// [`warned_here`], where the launcher's own check will not say it.
pub(crate) fn warned_before_script(root: &Path) -> Option<String> {
    if warned_in_script(root).is_some() { None } else { warned_here(root) }
}

fn stopped(why: &str) -> String {
    format!("{why}, then run the command again")
}

fn warned(why: &str) -> String {
    format!("{why}. The gateway keeps its current group until the value is corrected")
}

/// What a run of a launcher script does with the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatewayRun {
    /// The run names other services only, or the script starts none.
    Absent,
    /// It is restarted as it was made, with the group it has.
    Restarted,
    /// Compose makes it again when its config changed, or in any case.
    Recreated,
}

/// The rule for `scripts/<script> <args>`. The gateway is included when no
/// service is named, or `gateway` is. A start runs `up`; a restart does with
/// `--force`, and is a plain `compose restart` without. A rebuild ends with
/// `up` for the whole stack, whatever it names, but not on an install that
/// runs released images (`dist`): its containers stay. A quick rebuild only
/// restarts the gateway, on either.
///
/// A plain restart can still make a container again when its image moved or
/// it is missing. It then takes the group `.env` has already.
pub(crate) fn gateway_in<S: AsRef<str>>(script: &str, args: &[S], dist: bool) -> GatewayRun {
    let restart = match script {
        "noomesh-start.sh" => false,
        "noomesh-restart.sh" => true,
        "noomesh-rebuild.sh" => {
            return if args.iter().any(|a| ["--quick", "-q"].contains(&a.as_ref())) {
                GatewayRun::Restarted
            } else if dist {
                GatewayRun::Absent
            } else {
                GatewayRun::Recreated
            };
        }
        _ => return GatewayRun::Absent,
    };
    let (mut others, mut gateway, mut force) = (false, false, false);
    let mut words = args.iter().map(AsRef::<str>::as_ref);
    while let Some(word) = words.next() {
        match word {
            "--profile" | "--tag" => {
                words.next();
            }
            "--force" => force = true,
            "gateway" => gateway = true,
            flag if flag.starts_with('-') => {}
            _ => others = true,
        }
    }
    if others && !gateway {
        GatewayRun::Absent
    } else if restart && !force {
        GatewayRun::Restarted
    } else {
        GatewayRun::Recreated
    }
}

/// A spool that exists: its group and mode, and whether it is this user's.
#[derive(Debug, Clone, Copy)]
struct Existing {
    gid: u32,
    mode: u32,
    ours: bool,
}

/// The `NOO_HOST_GID` to write into `.env`, or `None` to leave it alone: it is
/// set, compose's default is right, others are in the `automatic` group, or
/// the spool already works with that default. The last holds for a default
/// group that others are in only when the spool is another account's: this
/// user could not move it to the new group.
fn gid_to_write(set: &str, spool: Option<Existing>, automatic: u32, shared: impl Fn(u32) -> bool) -> Option<u32> {
    let works = |s: Existing| s.gid == COMPOSE_GID && s.mode & 0o030 == 0o030 && !(s.ours && shared(COMPOSE_GID));
    if !set.is_empty() || automatic == COMPOSE_GID || shared(automatic) || spool.is_some_and(works) {
        return None;
    }
    Some(automatic)
}

/// Write `NOO_HOST_GID` for the install at `root` when it needs one. Only
/// before a run that makes the gateway again ([`GatewayRun::Recreated`]): the
/// directory follows in the same run. A failure is one line on stderr, and the
/// `host spool` verify row judges what came of it.
pub(crate) fn settle_env(root: &Path) {
    settle_env_given(root, &set_value(root), shared_here);
}

fn settle_env_given(root: &Path, set: &str, shared: fn(u32, u32) -> bool) {
    if cfg!(target_os = "macos") {
        return;
    }
    if let Some(why) = refused(set) {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| eprintln!("warning: {}", warned(&why)));
        return;
    }
    let env = root.join(".env");
    // `upsert_env` takes a file it cannot read for an empty one.
    let Ok(text) = std::fs::read_to_string(&env) else { return };
    // Named there, under an empty value in the environment: it stays.
    if !compose_reads(&text).is_empty() {
        return;
    }
    let Ok(owner) = std::fs::metadata(root) else { return };
    let automatic = automatic_gid(&owner);
    let spool = spool_here(root).map(|m| Existing { gid: m.gid(), mode: m.mode(), ours: m.uid() == euid() });
    let Some(gid) = gid_to_write(set, spool, automatic, |gid| shared(gid, owner.uid())) else { return };
    if let Err(e) = crate::onboard::standalone::upsert_env(root, ENV_KEY, &gid.to_string()) {
        eprintln!("warning: could not write {ENV_KEY}={gid} to {}: {e}", env.display());
        return;
    }
    // An empty value in the environment, which an empty line in `.env` gives
    // this process, would win over the line just written.
    if std::env::var_os(ENV_KEY).is_some() {
        std::env::set_var(ENV_KEY, gid.to_string());
    }
}

/// The spool directory of the install at `root`, never the target of a link.
fn spool_here(root: &Path) -> Option<std::fs::Metadata> {
    std::fs::symlink_metadata(root.join(DIR)).ok().filter(std::fs::Metadata::is_dir)
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// A group nobody named, with others in it, and the ways forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Withheld {
    /// The spool has write for that group already, and keeps it. Otherwise
    /// group write is not added.
    pub(crate) open: bool,
    /// What holds, as a sentence without its full stop.
    pub(crate) said: String,
    /// What to set.
    pub(crate) next: String,
}

impl Withheld {
    pub(crate) fn text(&self) -> String {
        format!("{}. To choose, {}", self.said, self.next)
    }
}

/// The group the choice is about, and whether the spool (`gid`, `mode`) has
/// write for it already. Asked of the groups the gateway was given (`groups`),
/// and, while `NOO_HOST_GID` names none, of the automatic one. `named` is the
/// operator's choice of that one group and of no other. `None` when nobody
/// else is in any of them, or it is the one named.
fn unchosen_shared(named: Option<u32>, automatic: u32, groups: &[u32], spool: Option<(u32, u32)>, shared: impl Fn(u32) -> bool) -> Option<(u32, bool)> {
    let unchosen = |gid: u32| named != Some(gid) && shared(gid);
    let automatic = if named.is_none() { Some(automatic) } else { None };
    let gid = automatic.into_iter().chain(groups.iter().copied()).find(|gid| unchosen(*gid))?;
    match spool {
        Some((has, mode)) if mode & GROUP_WRITE != 0 && unchosen(has) => Some((has, true)),
        _ => Some((gid, false)),
    }
}

/// What a start says about the group of the spool of the install at `root`,
/// when others are in it and nobody named it. `groups`: the gateway's.
pub(crate) fn withheld(root: &Path, groups: &[u32]) -> Option<Withheld> {
    withheld_given(root, groups, &given_value(root), shared_here)
}

pub(crate) fn withheld_given(root: &Path, groups: &[u32], set: &str, shared: fn(u32, u32) -> bool) -> Option<Withheld> {
    if cfg!(target_os = "macos") {
        return None;
    }
    let owner = std::fs::metadata(root).ok()?;
    let spool = spool_here(root).map(|m| (m.gid(), m.mode()));
    let (gid, open) = unchosen_shared(named(set), automatic_gid(&owner), groups, spool, |gid| shared(gid, owner.uid()))?;
    let names = std::fs::read("/etc/group").unwrap_or_default();
    Some(guidance(root, gid, &group_label(gid, &String::from_utf8_lossy(&names)), open, named(set)))
}

/// `named`: the other group `NOO_HOST_GID` has, which a start gives the
/// gateway and the spool.
fn guidance(root: &Path, gid: u32, label: &str, open: bool, named: Option<u32>) -> Withheld {
    let said = if open {
        format!("The spool is writable by group {label}, which other accounts are in or may be in")
    } else {
        format!("Group {label} is not known to be the install owner's alone, so the spool is not opened to it")
    };
    let env = root.join(".env");
    let next = match named {
        Some(set) => format!("run `noo stack start` to give the gateway and the spool group {set}, which {ENV_KEY} names, or first set {ENV_KEY} in {} to {gid} to accept this one", env.display()),
        None => format!(
            "set {ENV_KEY} in {} to the number of a group only the install's owner is in, or to {gid} to accept this one, then run `noo stack start`",
            env.display()
        ),
    };
    Withheld { open, said, next }
}

/// Is `path` the host spool of the install at `root`? The spool itself is not
/// resolved, so a link there is not taken for the directory it names.
pub(crate) fn is_spool_of(path: &Path, root: &Path) -> bool {
    let same = |a: &Path| matches!((a.canonicalize(), root.canonicalize()), (Ok(a), Ok(b)) if a == b);
    path.file_name() == Some(std::ffi::OsStr::new(DIR)) && path.parent().is_some_and(same)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// Nothing to do, or not a directory (noo-hostd refuses such a spool).
    Right,
    Changed(String),
    /// The gateway can write it, through a group others are in and nobody
    /// named: it stays so, and every start that includes the gateway says it.
    Kept(String),
    /// It is not in shape and this start does not bring it there: what is
    /// wrong, and what to do.
    Blocked(String),
}

/// What to do about a spool.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Right,
    /// Another account's: nothing is changed, whoever this user is.
    NotOwner,
    /// The gateway cannot write it, and others are in the group.
    Withheld,
    /// Set the mode, and first the group when `group`.
    Set { group: bool, mode: u32 },
}

/// The decision for a directory with this owner, group and mode, in an install
/// that belongs to `install`, asked by `euid`. `shared`: others are in the
/// group and the operator has not named it.
fn plan(install: u32, euid: u32, (uid, gid, mode): (u32, u32, u32), want: u32, shared: bool) -> Plan {
    let mode = mode & 0o7777;
    let sticky = if uid == install { STICKY } else { 0 };
    let right = (MODE & !STICKY) | sticky;
    if gid == want && mode == right {
        return Plan::Right;
    }
    let serves = serves(uid, gid, mode, &[want]);
    if euid != uid {
        return if serves { Plan::Right } else { Plan::NotOwner };
    }
    if !shared {
        return Plan::Set { group: true, mode: right };
    }
    // Group write is not added, and one that serves stays (`settle_dir` says
    // so), with the sticky bit by its rule; write for everybody is taken away.
    let closed = mode & !OTHERS_WRITE;
    let through_group = closed & GROUP_WRITE != 0 && self::serves(uid, gid, closed, &[want]);
    let settled = if through_group { (closed & !STICKY) | sticky } else { closed };
    if settled != mode {
        Plan::Set { group: false, mode: settled }
    } else if serves {
        Plan::Right
    } else {
        Plan::Withheld
    }
}

/// The directory at `path` itself, never the target of a link.
fn open_dir(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)
}

/// Set the group and the mode of the directory `before` describes, through one
/// descriptor. Write for everybody goes first: it goes even when this user may
/// not give the directory that group.
fn change(path: &Path, before: &std::fs::Metadata, gid: Option<u32>, mode: u32) -> std::io::Result<std::fs::Metadata> {
    let dir = open_dir(path)?;
    let now = dir.metadata()?;
    if (now.dev(), now.ino(), now.uid()) != (before.dev(), before.ino(), before.uid()) {
        return Err(std::io::Error::other("it was replaced meanwhile"));
    }
    if now.mode() & OTHERS_WRITE != 0 {
        dir.set_permissions(std::fs::Permissions::from_mode(now.mode() & 0o7777 & !OTHERS_WRITE))?;
    }
    if let Some(gid) = gid.filter(|gid| *gid != now.gid()) {
        std::os::unix::fs::fchown(&dir, None, Some(gid))?;
    }
    // The mode after the group: a change of group can drop setgid.
    dir.set_permissions(std::fs::Permissions::from_mode(mode))?;
    dir.metadata()
}

/// Give the spool at `path` the group `gid` and mode 3775, as its owner (2775
/// when that is not `install`, the owner of the install directory). Without a group to give (`None`, or 0) only write for everybody is taken
/// away. `withheld` is [`withheld`]'s answer: with one, group write is not
/// added, and is kept, and said, where it is.
pub(crate) fn settle_dir(install: u32, path: &Path, gid: Option<u32>, withheld: Option<&Withheld>) -> Settled {
    if cfg!(target_os = "macos") {
        return Settled::Right;
    }
    let Some(before) = std::fs::symlink_metadata(path).ok().filter(|m| m.is_dir()) else { return Settled::Right };
    let Some(want) = gid.filter(|gid| *gid != 0) else { return close_to_everybody(path, &before) };
    let done = match plan(install, euid(), (before.uid(), before.gid(), before.mode()), want, withheld.is_some()) {
        Plan::NotOwner => return Settled::Blocked(not_owner(path, &before, want, withheld)),
        Plan::Right | Plan::Withheld => Ok(before.clone()),
        Plan::Set { group, mode } => change(path, &before, group.then_some(want), mode),
    };
    match done {
        Ok(m) if gateway_can_write(m.uid(), m.gid(), m.mode(), &[want]) => {
            if let Some(w) = withheld.filter(|w| w.open) {
                return Settled::Kept(format!("the host spool {} is {}. {}", path.display(), shape(&m), w.text()));
            }
            // The kernel drops setgid for an owner who is not in the group.
            if (m.gid(), m.mode()) == (before.gid(), before.mode()) {
                return Settled::Right;
            }
            Settled::Changed(format!("the host spool {} is now group {}, mode {:04o}: the gateway can write it", path.display(), m.gid(), m.mode() & 0o7777))
        }
        r => {
            let now = std::fs::symlink_metadata(path).unwrap_or(before);
            let why = r.err().map(|e| format!(" ({e})")).unwrap_or_default();
            let next = withheld.map_or_else(|| format!("Run: {}", chown_line(path, want)), Withheld::text);
            Settled::Blocked(format!(
                "the gateway (group {want}) cannot write the host spool {}, which is {}{why}, so no host command it queues runs. {next}",
                path.display(), shape(&now)
            ))
        }
    }
}

/// A spool with no group to give: write for everybody goes, as its owner.
fn close_to_everybody(path: &Path, before: &std::fs::Metadata) -> Settled {
    if before.mode() & OTHERS_WRITE == 0 {
        return Settled::Right;
    }
    let why = if before.uid() == euid() {
        match change(path, before, None, before.mode() & 0o7777 & !OTHERS_WRITE) {
            Ok(m) => return Settled::Changed(format!("the host spool {} is now {}: not every account can write it", path.display(), shape(&m))),
            Err(e) => e.to_string(),
        }
    } else {
        "only its owner changes it here".to_string()
    };
    Settled::Blocked(format!("every account can write the host spool {}, which is {} ({why}). Run: sudo chmod o-w '{}'", path.display(), shape(before), path.display()))
}

fn shape(m: &std::fs::Metadata) -> String {
    format!("{}:{} mode {:04o}", m.uid(), m.gid(), m.mode() & 0o7777)
}

fn not_owner(path: &Path, m: &std::fs::Metadata, want: u32, withheld: Option<&Withheld>) -> String {
    let next = match withheld {
        Some(w) => format!("sudo chown {} '{1}' && sudo chmod 755 '{1}'. Then {2}", install_owner(path), path.display(), w.next),
        None => chown_line(path, want),
    };
    format!(
        "the host spool {} is {}, and only its owner changes it here; it must be the install owner's, writable by the gateway (group {want}), by no other group and not by everybody. Run: {next}",
        path.display(), shape(m)
    )
}

/// The owner of the install directory, for a command line.
fn install_owner(path: &Path) -> String {
    path.parent().and_then(|p| std::fs::metadata(p).ok()).map_or_else(|| "\"$(id -u)\"".to_string(), |m| m.uid().to_string())
}

/// The command for a spool this user may not change: owned by the owner of
/// the install directory again, with the gateway's group.
fn chown_line(path: &Path, gid: u32) -> String {
    format!("sudo chown {}:{gid} '{1}' && sudo chmod 3775 '{1}'", install_owner(path), path.display())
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

/// Is the spool as the rule has it: writable by the gateway through the group
/// bits of its own group or of one it was given (`groups`), or, with no group
/// write at all, as the gateway's own directory; and not by everybody?
pub(crate) fn serves(uid: u32, gid: u32, mode: u32, groups: &[u32]) -> bool {
    let through = if mode & GROUP_WRITE != 0 { gid == GATEWAY_ID || groups.contains(&gid) } else { uid == GATEWAY_ID };
    through && mode & OTHERS_WRITE == 0 && gateway_can_write(uid, gid, mode, groups)
}

/// May the spool belong to this account: the install's owner, root, or the
/// gateway itself?
pub(crate) fn owner_expected(uid: u32, install_owner: u32) -> bool {
    [install_owner, 0, GATEWAY_ID].contains(&uid)
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::*;

    /// [`super::plan`] for a spool of the install's owner.
    fn plan(euid: u32, spool: (u32, u32, u32), want: u32, shared: bool) -> Plan {
        super::plan(spool.0, euid, spool, want, shared)
    }

    /// [`super::settle_dir`] in an install of this user's.
    fn settle_dir(path: &Path, gid: Option<u32>, withheld: Option<&Withheld>) -> Settled {
        super::settle_dir(euid(), path, gid, withheld)
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        crate::private_tmp::dir(&format!("noo-host-spool-{name}")).unwrap()
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o7777
    }

    fn set_mode(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A group this user may give the directory: its own, or any for root
    /// (whose own, 0, is never used).
    fn usable_gid(p: &Path) -> u32 {
        match std::fs::metadata(p).unwrap().gid() {
            0 => 4242,
            gid => gid,
        }
    }

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n";

    #[test]
    fn a_group_is_shared_when_another_account_is_in_it() {
        let shared = |group: &str, passwd: &str| shared_group(1001, 1001, group, passwd);
        assert!(!shared("alice:x:1001:\nstaff:x:50:bob\n", PASSWD), "a personal group");
        assert!(!shared("alice:x:1001:alice\n", PASSWD), "the owner listed alone");
        assert!(shared("alice:x:1001:alice,bob\n", PASSWD), "a second listed member");
        assert!(shared("alice:x:1001:\n", &format!("{PASSWD}carol:x:1003:1001::/home/carol:/bin/sh\n")), "another account's primary group");
        assert!(!shared("alice:x:1001:\n", &format!("{PASSWD}alice2:x:1001:1001::/home/alice:/bin/sh\n")), "a second name of the same account");
        assert!(shared("staff:x:50:bob\n", PASSWD), "no line in /etc/group");
        assert!(!shared_group(GATEWAY_ID, 0, "", PASSWD), "the gateway's own needs none");
        assert!(shared_group(GATEWAY_ID, 0, "gw:x:65532:bob\n", PASSWD), "a member counts there too");
    }

    #[test]
    fn account_files_that_cannot_be_read_leave_a_group_shared() {
        let d = scratch("accounts");
        let (group, passwd, absent) = (d.join("group"), d.join("passwd"), d.join("absent"));
        std::fs::write(&group, "alice:x:1001:\n").unwrap();
        std::fs::write(&passwd, PASSWD).unwrap();
        assert!(!shared_in(&group, &passwd, 1001, 1001));
        assert!(shared_in(&absent, &passwd, 1001, 1001) && shared_in(&group, &absent, 1001, 1001));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `settle_env` has no seam for this machine's accounts, so its source is
    /// read: the rule it hands on is the one every other caller uses.
    #[test]
    fn settle_env_asks_the_shared_rule() {
        let code = crate::test_src::own_code(include_str!("host_spool.rs"));
        assert!(crate::test_src::fn_body(&code, "fn settle_env(").contains("settle_env_given(root, &set_value(root), shared_here)"));
    }

    /// Every place that may make the spool makes it with [`create_dir`], whose
    /// mode the umask test in `bind_sources` measures.
    #[test]
    fn every_maker_of_the_spool_gives_it_the_mode() {
        for (src, f) in [
            (include_str!("commands/bind_sources.rs"), "fn ensure_hostd_spool("),
            (include_str!("commands/mesh.rs"), "fn write_spool_command("),
            (include_str!("commands/image_retention.rs"), "fn write_keep_file("),
        ] {
            let code = crate::test_src::own_code(src);
            let body = crate::test_src::fn_body(&code, f);
            assert!(body.contains("host_spool::create_dir(") && !body.contains("create_dir_all("), "{f}");
        }
    }

    #[test]
    fn a_group_is_named_with_its_number() {
        assert_eq!(group_label(50, "alice:x:1001:\nstaff:x:50:bob\n"), "50 (staff)");
        assert_eq!(group_label(7, "alice:x:1001:\n"), "7");
    }

    #[test]
    fn the_env_gid_is_the_owners_group_unless_something_already_answers() {
        let nobody = |_: u32| false;
        let at = |gid, mode, ours| Some(Existing { gid, mode, ours });
        assert_eq!(gid_to_write("", None, 1001, nobody), Some(1001));
        assert_eq!(gid_to_write("", at(1001, 0o40755, true), 1001, nobody), Some(1001));
        assert_eq!(gid_to_write("", None, 1000, nobody), None, "compose's default");
        assert_eq!(gid_to_write("5000", None, 1001, nobody), None, "the operator's value stays");
        assert_eq!(gid_to_write("", at(1000, 0o40775, true), 1001, nobody), None, "a spool that works with the default");
        assert_eq!(gid_to_write("", at(1000, 0o40755, true), 1001, nobody), Some(1001), "one that does not");
        assert_eq!(gid_to_write("", None, 1001, |gid| gid == 1001), None, "others are in the group");
    }

    /// Others are in compose's default group: the spool moves to the owner's
    /// own, where this user can move it.
    #[test]
    fn a_spool_open_to_a_shared_default_group_moves_to_the_owners() {
        let at = |ours| Some(Existing { gid: 1000, mode: 0o42775, ours });
        assert_eq!(gid_to_write("", at(true), 1001, |gid| gid == 1000), Some(1001));
        assert_eq!(gid_to_write("", at(false), 1001, |gid| gid == 1000), None, "another account's spool keeps the group that works");
        assert_eq!(gid_to_write("", at(true), 1001, |_| true), None, "the owner's group is no better");
        // With 1001 in .env nothing is withheld, and the same start regroups.
        assert_eq!(plan(1001, (1001, 1000, 0o2775), 1001, false), Plan::Set { group: true, mode: 0o3775 });
    }

    #[test]
    fn a_shared_group_is_withheld_until_it_is_named() {
        let of = |set: &str, automatic: u32, groups: &[u32], spool| unchosen_shared(named(set), automatic, groups, spool, |gid| gid == 50 || gid == 60);
        assert_eq!(of("", 50, &[1000], None), Some((50, false)), "the owner's group");
        assert_eq!(of("", 1001, &[50], None), Some((50, false)), "the group the gateway was given");
        assert_eq!(of("", 1001, &[1001], None), None);
        assert_eq!(of("", 1001, &[1001], Some((50, 0o2775))), None, "the spool moves to 1001");
        assert_eq!(of("50", 50, &[50], Some((50, 0o2775))), None, "the operator's choice");
        assert_eq!(of("", 50, &[50], Some((50, 0o755))), Some((50, false)), "no group write yet");
        assert_eq!(of("", 50, &[50], Some((50, 0o775))), Some((50, true)), "it has it already");
        assert_eq!(of("", 50, &[1000], Some((60, 0o775))), Some((60, true)), "the group that has write is the one named");
        assert_eq!(of("", 50, &[1000], Some((1000, 0o775))), Some((50, false)), "write for a group that is not shared");
    }

    /// The number set is the choice of that one group.
    #[test]
    fn a_set_number_chooses_that_group_and_no_other() {
        let of = |set: &str, groups: &[u32], spool| unchosen_shared(named(set), 1001, groups, spool, |gid| gid == 1000 || gid == 60);
        assert_eq!(of("1001", &[1000], Some((1000, 0o2775))), Some((1000, true)), "the spool and the gateway are on another");
        assert_eq!(of("1001", &[1000], Some((1000, 0o755))), Some((1000, false)));
        assert_eq!(of("1000", &[1000], Some((1000, 0o2775))), None, "the one named");
        assert_eq!(of("1001", &[1001], Some((1000, 0o2775))), None, "this start moves the spool to 1001");
        assert_eq!(of("60", &[60], Some((1000, 0o2775))), None, "and to a named one that is shared");
        assert_eq!(of("", &[1000], Some((1000, 0o2775))), Some((1000, true)), "none named");
        assert_eq!(of("staff", &[1000], Some((1000, 0o2775))), Some((1000, true)), "a value that names none");
        assert_eq!(unchosen_shared(Some(1001), 60, &[1001], None, |gid| gid == 60), None, "the automatic group is not in question then");
    }

    /// `.env` names one group while the spool and the gateway are on another
    /// that others are in: the start says so and changes no group.
    #[test]
    fn a_start_says_that_the_spool_is_on_another_shared_group_than_the_one_named() {
        let d = scratch("named-other");
        let spool = d.join(DIR);
        std::fs::create_dir(&spool).unwrap();
        let gid = usable_gid(&spool);
        std::os::unix::fs::chown(&spool, None, Some(gid)).unwrap();
        set_mode(&spool, 0o2775);
        let other = (gid + 1).to_string();
        let w = withheld_given(&d, &[gid], &other, |_, _| true).expect("said");
        assert!(w.open && w.next.contains(&format!("group {other}, which NOO_HOST_GID names")) && w.next.contains(&format!("to {gid} to accept")), "{w:?}");
        let Settled::Kept(said) = settle_dir(&spool, Some(gid), Some(&w)) else { panic!("not said") };
        assert!(said.ends_with(&w.text()), "{said}");
        assert_eq!((std::fs::metadata(&spool).unwrap().gid(), mode(&spool)), (gid, 0o3775));
        assert_eq!(withheld_given(&d, &[gid], &gid.to_string(), |_, _| true), None, "the one named");
        assert_eq!(withheld_given(&d, &[gid], "", |_, _| false), None, "nobody else is in it");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_a_run_that_makes_the_gateway_again_recreates_it() {
        use GatewayRun::{Absent, Recreated, Restarted};
        let run = |script: &str, args: &str, dist| {
            let words: Vec<&str> = args.split_whitespace().collect();
            gateway_in(&format!("noomesh-{script}.sh"), &words, dist)
        };
        for (script, args, want) in [
            ("start", "", Recreated),
            ("start", "--profile controller --tag v1", Recreated),
            ("start", "other", Absent),
            ("start", "--profile=controller other gateway", Recreated),
            ("restart", "", Restarted),
            ("restart", "gateway", Restarted),
            ("restart", "--profile gateway other", Absent),
            ("restart", "other --force", Absent),
            ("restart", "--force", Recreated),
            ("restart", "--profile controller --force", Recreated),
            ("restart", "other gateway --force", Recreated),
            ("rebuild", "", Recreated),
            ("rebuild", "--no-cache other", Recreated),
            ("rebuild", "all", Recreated),
            ("rebuild", "--quick", Restarted),
            ("rebuild", "-q other", Restarted),
            ("stop", "", Absent),
        ] {
            assert_eq!(run(script, args, false), want, "{script} {args}");
            // Released images: the same, but a rebuild leaves the containers.
            let released = if script == "rebuild" && want == Recreated { Absent } else { want };
            assert_eq!(run(script, args, true), released, "{script} {args}, released images");
        }
    }

    /// The other services' rebuild is one that makes the gateway again because
    /// the script ends with the whole stack's `up`, and leaves an install that
    /// runs released images alone.
    #[test]
    fn a_rebuild_ends_with_the_whole_stack_unless_it_runs_released_images() {
        let script = include_str!("../../scripts/noomesh-rebuild.sh");
        let mut last = 0;
        for step in [
            "if [ \"$START_STACK\" = true ] && [ \"$DIST_ACTIVE\" = 1 ]; then",
            "    START_STACK=false\nfi\nif [ \"$START_STACK\" = true ]; then",
            "\n    docker compose $COMPOSE_FILES $PROFILE_ARGS up -d --scale node-agent=0 $GPU_SCALE $ADDON_HOLD_SCALE ||",
        ] {
            let at = script.find(step).unwrap_or_else(|| panic!("{step} is not in the script"));
            assert!(at > last, "{step} is out of order");
            last = at;
        }
    }

    #[test]
    fn what_is_said_of_a_shared_group_is_what_holds() {
        let closed = guidance(Path::new("/srv/noo"), 50, "50 (staff)", false, None);
        let open = guidance(Path::new("/srv/noo"), 50, "50 (staff)", true, None);
        for w in [&closed, &open] {
            assert!(w.said.contains("roup 50 (staff)") && w.next.contains("NOO_HOST_GID in /srv/noo/.env") && w.next.contains("or to 50 to accept"), "{w:?}");
        }
        assert!(closed.text().contains("is not opened to it") && !closed.open);
        assert!(open.text().contains("The spool is writable by group 50 (staff), which other accounts are in") && !open.text().contains("not opened"), "{open:?}");
    }

    #[test]
    fn a_gid_of_zero_or_a_name_is_refused() {
        for set in ["0", "00", "staff", "-1", "+5", "1001x", "4294967296"] {
            assert!(refused(set).is_some_and(|why| why.contains(&format!("NOO_HOST_GID={set} cannot be used"))), "{set}");
        }
        assert_eq!((refused(""), refused("1001")), (None, None));
        let d = scratch("refused");
        std::fs::write(d.join(".env"), "NOO_HOST_GID=0\n").unwrap();
        assert!(refused_here(&d).is_some_and(|why| why.contains("NOO_HOST_GID=0 cannot be used")));
        // hostd keeps a launcher's last line with "error" in it as the cause of
        // a failure, so a warning before another cause has no such word.
        let said = warned_here(&d).expect("a warning");
        assert!(said.contains("NOO_HOST_GID=0 cannot be used") && said.contains(".env") && said.contains("keeps its current group"), "{said}");
        assert!(!said.to_lowercase().contains("error"), "{said}");
        for right in ["1001", ""] {
            std::fs::write(d.join(".env"), format!("NOO_HOST_GID={right}\n")).unwrap();
            assert_eq!((refused_here(&d), warned_here(&d)), (None, None), "{right:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The value written is the one the rule gives for this directory's owner.
    #[test]
    fn settle_env_writes_the_gid_once_and_keeps_the_rest() {
        let d = scratch("env");
        let env = d.join(".env");
        let text = || std::fs::read_to_string(&env).unwrap();
        std::fs::write(&env, "A=1\n").unwrap();
        settle_env_given(&d, "", |_, _| true);
        settle_env_given(&d, "0", |_, _| false);
        assert_eq!(text(), "A=1\n", "a shared group, or a refused value");
        let gid = gid_to_write("", None, automatic_gid(&std::fs::metadata(&d).unwrap()), |_| false);
        let want = gid.map_or("A=1\n".to_string(), |g| format!("A=1\nNOO_HOST_GID={g}\n"));
        for _ in 0..2 {
            settle_env_given(&d, &set_value(&d), |_, _| false);
            assert_eq!(text(), want);
        }
        // An empty line is no value, and its place is taken.
        std::fs::write(&env, "A=1\nNOO_HOST_GID=\n").unwrap();
        settle_env_given(&d, &set_value(&d), |_, _| false);
        assert_eq!(text(), gid.map_or("A=1\nNOO_HOST_GID=\n".to_string(), |_| want));
        // An empty value in the environment: the number in `.env` stays.
        std::fs::write(&env, "NOO_HOST_GID=5000\n").unwrap();
        settle_env_given(&d, "", |_, _| false);
        assert_eq!(text(), "NOO_HOST_GID=5000\n");
        std::fs::write(&env, "NOO_HOST_GID=5000\n").unwrap();
        settle_env(&d);
        assert_eq!(text(), "NOO_HOST_GID=5000\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_set_value_is_the_text_compose_gets() {
        let d = scratch("env-value");
        assert_eq!(set_value(&d), "", "no .env");
        std::fs::write(d.join(".env"), "NOO_HOST_GID=1001 # mine\n").unwrap();
        assert_eq!(set_value(&d), "1001", "nothing exported: compose reads .env");
        let _ = std::fs::remove_dir_all(&d);
        // Exported by this CLI for a launcher, and read by compose itself.
        for (dotenv, out, read) in [
            ("A=1", None, ""),
            ("NOO_HOST_GID=1001", Some("1001"), "1001"),
            ("NOO_HOST_GID=1001  ", Some("1001"), "1001"),
            ("export NOO_HOST_GID=1001", Some("1001"), "1001"),
            ("NOO_HOST_GID=\"1001\"", Some("1001"), "1001"),
            ("NOO_HOST_GID='1001'", Some("1001"), "1001"),
            ("NOO_HOST_GID=1001 # mine", Some("1001 # mine"), "1001"),
            ("NOO_HOST_GID=\"1001\" # mine", Some("1001\" # mine"), "1001"),
            ("NOO_HOST_GID=", Some(""), ""),
            ("NOO_HOST_GID=7\nNOO_HOST_GID=8", Some("7"), "8"),
        ] {
            assert_eq!(exported(dotenv).as_deref(), out, "{dotenv}");
            assert_eq!(compose_reads(dotenv), read, "{dotenv}");
            // A script run directly has not exported it; `noo stack` has.
            assert_eq!(given_of(exported(dotenv), dotenv), read, "{dotenv}");
            assert_eq!(value_of(exported(dotenv), dotenv), out.unwrap_or_default(), "{dotenv}");
        }
        // The environment is used as it is, and first; empty is unset.
        let of = |env: &str, dotenv: &str| value_of(Some(env.to_string()), dotenv);
        assert!(refused(&of("1001 # mine", "")).is_some_and(|why| why.contains("NOO_HOST_GID=1001 # mine cannot be used")));
        assert!(refused(&of("1001 ", "")).is_some() && refused(&of("\"1001\"", "")).is_some());
        assert_eq!(of("7", "NOO_HOST_GID=8\n"), "7");
        assert_eq!(of("", "NOO_HOST_GID=8\n"), "", "compose does not go on to .env");
        assert_eq!(given_of(Some("0".to_string()), "NOO_HOST_GID=8\n"), "0", "not from .env: the script has it too");
    }

    /// `ensure_repo_env` loads this process's own environment once, so what it
    /// does with a line is read, not run: [`exported`] does the same.
    #[test]
    fn the_exported_text_follows_the_loader() {
        let code = crate::test_src::own_code(include_str!("envfile.rs"));
        let body = crate::test_src::fn_body(&code, "pub fn ensure_repo_env(");
        let mut last = 0;
        for step in ["line.trim()", "strip_prefix(\"export \")", "split_once('=')", "key.trim()", ".trim_matches('\"')", ".trim_matches('\\'')", "std::env::var_os(key).is_some()", "std::env::set_var(key, value)"] {
            let at = body.find(step).unwrap_or_else(|| panic!("{step} is not in ensure_repo_env"));
            assert!(at > last, "{step} is out of order");
            last = at;
        }
        assert!(!body.contains("\" #\""), "a comment stays in the exported text");
    }

    #[test]
    fn a_rendered_config_is_refused_only_for_the_text_it_has() {
        let d = scratch("rendered");
        let of = |dotenv: &str, group: &str| {
            std::fs::write(d.join(".env"), dotenv).unwrap();
            refused_as_rendered(&d, &[group.to_string()])
        };
        assert!(of("NOO_HOST_GID=0\n", "0").is_some_and(|why| why.contains("NOO_HOST_GID=0 cannot be used")));
        assert_eq!(of("NOO_HOST_GID=0\n", "1001"), None, "compose got another value");
        assert_eq!(of("NOO_HOST_GID=1001 # mine\n", "1001"), None);
        assert_eq!(of("NOO_HOST_GID=1001\n", "video"), None, "a group from somewhere else");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_env_that_cannot_be_read_as_text_is_not_rewritten() {
        let d = scratch("env-bytes");
        std::fs::write(d.join(".env"), b"A=\xff\n").unwrap();
        settle_env_given(&d, "", |_, _| false);
        assert_eq!(std::fs::read(d.join(".env")).unwrap(), b"A=\xff\n");
        settle_env(&d.join("absent"));
        assert!(!d.join("absent").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_owner_changes_a_spool() {
        for euid in [0, 1002] {
            assert_eq!(plan(euid, (1001, 1001, 0o755), 1001, false), Plan::NotOwner, "euid {euid}");
            assert_eq!(plan(euid, (1001, 1001, 0o777), 1001, false), Plan::NotOwner, "euid {euid}");
            assert_eq!(plan(euid, (1001, 1001, 0o755), 1001, true), Plan::NotOwner, "euid {euid}");
            assert_eq!(plan(euid, (1001, 1001, 0o2775), 1001, false), Plan::Right, "euid {euid}");
            assert_eq!(plan(euid, (1001, 1001, 0o775), 1001, false), Plan::Right, "one that serves as it is");
        }
        assert_eq!(plan(1001, (1001, 1001, 0o755), 1001, false), Plan::Set { group: true, mode: 0o3775 });
        assert_eq!(plan(0, (0, 0, 0o755), 65532, false), Plan::Set { group: true, mode: 0o3775 }, "root's own");
    }

    #[test]
    fn only_3775_with_the_group_is_right() {
        for mode in [0o777, 0o2777, 0o2775, 0o1777, 0o1775, 0o775] {
            assert_eq!(plan(1001, (1001, 1001, mode), 1001, false), Plan::Set { group: true, mode: 0o3775 }, "{mode:o}");
        }
        assert_eq!(plan(1001, (1001, 1002, 0o3775), 1001, false), Plan::Set { group: true, mode: 0o3775 }, "another group");
        assert_eq!(plan(1001, (1001, 1001, 0o43775), 1001, false), Plan::Right, "the file type does not count");
    }

    /// The helper claims every writer's request, which the sticky bit allows
    /// only to the spool's owner. Root's spool in the install of 1001 has none.
    #[test]
    fn a_spool_that_is_not_the_install_owners_is_not_sticky() {
        for mode in [0o755, 0o775, 0o3775] {
            assert_eq!(super::plan(1001, 0, (0, 1001, mode), 1001, false), Plan::Set { group: true, mode: 0o2775 }, "{mode:o}");
        }
        assert_eq!(super::plan(1001, 0, (0, 1001, 0o2775), 1001, false), Plan::Right);
        assert_eq!(super::plan(1001, 1001, (1001, 1001, 0o2775), 1001, false), Plan::Set { group: true, mode: 0o3775 }, "the owner's own");
        // One kept open to a shared group.
        assert_eq!(super::plan(1001, 0, (0, 1001, 0o775), 1001, true), Plan::Right);
        assert_eq!(super::plan(1001, 0, (0, 1001, 0o3775), 1001, true), Plan::Set { group: false, mode: 0o2775 });
        assert_eq!(super::plan(1001, 0, (0, 1001, 0o1777), 1001, true), Plan::Set { group: false, mode: 0o775 });
        let d = scratch("not-owner");
        let gid = usable_gid(&d);
        for _ in 0..2 {
            let _ = super::settle_dir(euid() + 1, &d, Some(gid), None);
            assert_eq!(mode(&d), 0o2775);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// noo-hostd makes a missing spool; the two give it the same modes.
    #[test]
    fn the_helper_makes_the_spool_with_the_same_mode() {
        let go = include_str!("../../node-agent-go/internal/hostd/spool_create_unix.go");
        let rule = format!("if spoolUID != installUID {{\n\t\treturn 0o{:o}\n\t}}\n\treturn 0o{MODE:o}\n", MODE & !STICKY);
        assert!(go.contains(&rule), "{rule}");
    }

    /// Every writer of a request file in this CLI opens it with
    /// [`new_request_file`].
    #[test]
    fn every_writer_of_a_request_opens_it_the_same_way() {
        for (src, f) in [
            (include_str!("commands/mesh.rs"), "fn write_spool_command("),
            (include_str!("commands/image_retention.rs"), "fn run_rung(root"),
        ] {
            let code = crate::test_src::own_code(src);
            let body = crate::test_src::fn_body(&code, f);
            assert!(body.contains("host_spool::new_request_file(&tmp)") && !body.contains("File::create") && !body.contains("OpenOptions"), "{f}");
        }
    }

    /// The umask is the whole process's, so it is set in a child: this same
    /// test, run alone.
    #[test]
    fn a_request_file_is_not_writable_by_others_whatever_the_umask() {
        const CHILD: &str = "NOO_TEST_REQUEST_UMASK_DIR";
        if let Some(d) = std::env::var_os(CHILD) {
            // SAFETY: umask has no preconditions, and this process runs one test.
            unsafe { libc::umask(0) };
            let p = Path::new(&d).join("request");
            new_request_file(&p).unwrap();
            assert_eq!(mode(&p), 0o644);
            assert!(new_request_file(&p).is_err(), "only a new file");
            return;
        }
        let d = scratch("request-umask");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "host_spool::tests::a_request_file_is_not_writable_by_others_whatever_the_umask"])
            .env(CHILD, &d)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&out.stderr));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn group_write_is_not_added_for_a_shared_group() {
        assert_eq!(plan(1001, (1001, 1001, 0o755), 1001, true), Plan::Withheld);
        assert_eq!(plan(1001, (1001, 1001, 0o757), 1001, true), Plan::Set { group: false, mode: 0o755 }, "write for everybody goes");
        for (from, to) in [(0o775, 0o1775), (0o2775, 0o3775), (0o777, 0o1775)] {
            assert_eq!(plan(1001, (1001, 1001, from), 1001, true), Plan::Set { group: false, mode: to }, "{from:o}: one that serves stays, sticky");
            assert_eq!(plan(1001, (1001, 1001, to), 1001, true), Plan::Right, "{to:o}");
        }
        assert_eq!(plan(1001, (1001, 50, 0o775), 1001, true), Plan::Withheld, "write for another group");
        let d = scratch("shared");
        let gid = usable_gid(&d);
        let closed = guidance(&d, gid, "the group", false, None);
        for from in [0o755, 0o757] {
            set_mode(&d, from);
            let Settled::Blocked(said) = settle_dir(&d, Some(gid), Some(&closed)) else { panic!("{from:o} was opened") };
            assert!(said.ends_with(&closed.text()) && !said.contains("sudo"), "{said}");
            assert_eq!(mode(&d), 0o755);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Group write that is there for a shared group stays, with the sticky bit,
    /// and is said each time; write for everybody goes all the same.
    #[test]
    fn a_spool_open_to_a_shared_group_stays_and_is_said_each_time() {
        let d = scratch("kept");
        set_mode(&d, 0o755);
        if std::fs::metadata(&d).unwrap().gid() == 0 {
            std::os::unix::fs::chown(&d, None, Some(4242)).unwrap();
        }
        let gid = std::fs::metadata(&d).unwrap().gid();
        let open = guidance(&d, gid, "the group", true, None);
        for (from, to) in [(0o775, 0o1775), (0o2775, 0o3775), (0o777, 0o1775)] {
            set_mode(&d, from);
            for _ in 0..2 {
                let Settled::Kept(said) = settle_dir(&d, Some(gid), Some(&open)) else { panic!("{from:o} was not said") };
                assert!(said.ends_with(&open.text()) && !said.contains("not opened"), "{said}");
                assert_eq!(mode(&d), to);
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_existing_spool_its_owner_owns_becomes_3775_once() {
        let d = scratch("dir");
        let gid = usable_gid(&d);
        for from in [0o755, 0o775, 0o2775, 0o700, 0o777, 0o1777] {
            set_mode(&d, from);
            let Settled::Changed(said) = settle_dir(&d, Some(gid), None) else { panic!("{from:o} was not changed") };
            assert_eq!(mode(&d), 0o3775, "{said}");
            assert_eq!(settle_dir(&d, Some(gid), None), Settled::Right, "a second start changes nothing");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A user who is not root may not give the directory a group they are not in.
    #[test]
    fn write_for_everybody_goes_even_when_the_group_cannot_be_given() {
        let d = scratch("world");
        set_mode(&d, 0o777);
        let _ = settle_dir(&d, Some(4242), None);
        assert_eq!(mode(&d) & 0o002, 0, "{:o}", mode(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn without_a_group_to_give_only_write_for_everybody_goes() {
        let d = scratch("no-group");
        for gid in [None, Some(0)] {
            set_mode(&d, 0o755);
            assert_eq!(settle_dir(&d, gid, None), Settled::Right);
            assert_eq!(mode(&d), 0o755);
            set_mode(&d, 0o777);
            assert!(matches!(settle_dir(&d, gid, None), Settled::Changed(_)));
            assert_eq!(mode(&d), 0o775);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_spool_serves_through_a_group_of_the_gateway_or_as_its_own() {
        assert!(serves(1001, 1001, 0o775, &[1001]) && serves(0, 65532, 0o2775, &[]));
        assert!(serves(65532, 50, 0o755, &[1001]), "its own directory, no group write");
        assert!(!serves(65532, 50, 0o775, &[1001]), "its own, and write for another group");
        assert!(!serves(1001, 1001, 0o755, &[1001]) && !serves(1001, 50, 0o775, &[1001]));
        assert!(!serves(1001, 1001, 0o777, &[1001]), "write for everybody");
        assert_eq!(plan(1001, (65532, 50, 0o775), 1001, false), Plan::NotOwner);
        assert_eq!(plan(1001, (65532, 50, 0o755), 1001, false), Plan::Right);
    }

    #[test]
    fn a_spool_belongs_to_the_installs_owner_root_or_the_gateway() {
        assert!([1001, 0, 65532].into_iter().all(|uid| owner_expected(uid, 1001)));
        assert!(!owner_expected(1002, 1001));
    }

    #[test]
    fn a_link_is_not_followed() {
        let d = scratch("link");
        let (target, link) = (d.join("target"), d.join(DIR));
        std::fs::create_dir(&target).unwrap();
        set_mode(&target, 0o755);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_dir(&target).is_ok());
        assert!(open_dir(&link).is_err(), "the open itself refuses a link to a directory");
        assert_eq!(settle_dir(&link, Some(usable_gid(&target)), None), Settled::Right);
        assert_eq!(mode(&target), 0o755);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_directory_that_took_the_spools_place_is_not_changed() {
        let d = scratch("replaced");
        let (one, two) = (d.join("one"), d.join("two"));
        for p in [&one, &two] {
            std::fs::create_dir(p).unwrap();
            set_mode(p, 0o755);
        }
        assert!(change(&two, &std::fs::metadata(&one).unwrap(), None, MODE).is_err());
        assert_eq!(mode(&two), 0o755);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_spool_is_the_one_directly_in_the_install() {
        let d = scratch("which");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::os::unix::fs::symlink(&d, d.join("alias")).unwrap();
        assert!(is_spool_of(&d.join(DIR), &d));
        assert!(is_spool_of(&d.join(DIR), &d.join("alias")), "the install by another path");
        assert!(!is_spool_of(&d.join("sub").join(DIR), &d));
        assert!(!is_spool_of(&d.join("sub"), &d));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `/` is root's: a user who is not root does not change it.
    #[test]
    fn a_spool_of_another_account_is_said_with_the_command() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: / is root's own");
            return;
        }
        let Settled::Blocked(said) = settle_dir(Path::new("/"), Some(4242), None) else { panic!("not blocked") };
        assert!(said.contains("the host spool / is ") && said.contains(":4242 '/' && sudo chmod 3775 '/'"), "{said}");
        let closed = guidance(Path::new("/"), 4242, "4242", false, None);
        let Settled::Blocked(said) = settle_dir(Path::new("/"), Some(4242), Some(&closed)) else { panic!("not blocked") };
        assert!(said.contains("sudo chmod 755 '/'. Then set NOO_HOST_GID in ") && !said.contains("3775"), "{said}");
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
