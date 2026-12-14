// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Who holds a lock, and since when.
//!
//! A process that takes one of the CLI's advisory locks writes a small
//! holder record to a SIDECAR file (never the lock file itself), and removes
//! it when the lock is released. A caller made to wait on that lock, or
//! refused by it, reads the record and says who it is waiting for:
//!
//! ```text
//! → Waiting for `noo security secrets rotate` (pid 4121, running 38 s)
//! ```
//!
//! The flock stays the only authority. A record is a hint: one whose pid is
//! not alive, or that was left beside a lock nobody holds, is ignored and
//! replaced by the next taker. The record holds the pid, the `noo`
//! subcommand WORDS (the registry entry that matched, never the arguments or
//! their values) and the start time in unix seconds. Mode 0600.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

/// How long a blocking take stays silent before it names the holder, so a
/// take that is only a moment late prints nothing.
pub const NOTICE_GRACE: Duration = Duration::from_secs(2);

static COMMAND: OnceLock<String> = OnceLock::new();

/// The command words of this process, as the registry matched them (`jobs
/// list`, not `jobs list --token x`). Set once by `main` before dispatch.
pub fn set_command(words: &[&str]) {
    let _ = COMMAND.set(command_from_words(words));
}

/// `noo <words>`: the only text about this process a holder record carries.
pub fn command_from_words(words: &[&str]) -> String {
    let mut s = String::from("noo");
    for w in words {
        s.push(' ');
        s.push_str(w);
    }
    s
}

fn command() -> String {
    COMMAND.get().cloned().unwrap_or_else(|| "noo".to_string())
}

/// The sidecar beside a lock file: `<lock>.holder`.
pub fn sidecar_for(lock: &Path) -> PathBuf {
    let mut s = lock.as_os_str().to_owned();
    s.push(".holder");
    PathBuf::from(s)
}

#[cfg(test)]
pub fn unix_secs() -> u64 {
    unix_now()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What a holder record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub pid: u32,
    pub cmd: String,
    pub since: u64,
}

impl Record {
    fn render(&self) -> String {
        let cmd: String = self.cmd.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        format!("pid={}\nstart={}\ncmd={}\n", self.pid, self.since, cmd)
    }

    fn parse(text: &str) -> Option<Record> {
        let (mut pid, mut since, mut cmd) = (None, None, None);
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("pid=") {
                pid = v.trim().parse::<u32>().ok();
            } else if let Some(v) = line.strip_prefix("start=") {
                since = v.trim().parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("cmd=") {
                cmd = Some(v.trim().to_string());
            }
        }
        Some(Record { pid: pid.filter(|p| *p > 0)?, since: since?, cmd: cmd.filter(|c| !c.is_empty())? })
    }

    /// `` `noo security secrets rotate` (pid 4121, running 38 s) ``
    pub fn phrase(&self, now: u64) -> String {
        format!("`{}` (pid {}, running {})", self.cmd, self.pid, crate::ui::fmt_span(now.saturating_sub(self.since)))
    }
}

fn pid_alive(pid: u32) -> bool {
    let Ok(p) = libc::pid_t::try_from(pid) else { return false };
    // SAFETY: signal 0 only checks that the process exists.
    if unsafe { libc::kill(p, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// The record at `sidecar`, when it names a process that is still running.
/// Call it only after a take FAILED: a record beside a free lock is not
/// read at all, and the next take replaces it.
pub fn read_live(sidecar: &Path) -> Option<Record> {
    let rec = Record::parse(&std::fs::read_to_string(sidecar).ok()?)?;
    pid_alive(rec.pid).then_some(rec)
}

/// The record this process wrote, removed on `release` or drop. Removing it
/// is the holder's job, done BEFORE the flock is let go, and only while the
/// file still names this process.
#[derive(Debug)]
pub struct Holding {
    path: PathBuf,
    pid: u32,
    released: bool,
}

/// Write this process's record for a lock it now holds. Best effort: a
/// record that cannot be written costs only the notice, never the lock.
pub fn publish(sidecar: &Path) -> Holding {
    publish_as(sidecar, &command(), unix_now())
}

pub(crate) fn publish_as(sidecar: &Path, cmd: &str, now: u64) -> Holding {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let pid = std::process::id();
    let rec = Record { pid, cmd: cmd.to_string(), since: now };
    let mut tmp = sidecar.as_os_str().to_owned();
    tmp.push(format!(".{pid}.tmp"));
    let tmp = PathBuf::from(tmp);
    let wrote = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            f.write_all(rec.render().as_bytes())
        })
        .and_then(|()| std::fs::rename(&tmp, sidecar));
    if wrote.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Holding { path: sidecar.to_path_buf(), pid, released: false }
}

impl Holding {
    pub fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let ours = std::fs::read_to_string(&self.path).ok().and_then(|t| Record::parse(&t)).is_some_and(|r| r.pid == self.pid);
        if ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        self.release();
    }
}

/// `Waiting for <holder>`, the one line a caller prints when its first take
/// failed. None without a readable, live record.
pub fn wait_line(sidecar: &Path, now: u64) -> Option<String> {
    read_live(sidecar).map(|r| format!("waiting for {}", r.phrase(now)))
}

/// The subject of a timeout sentence: the holder when known, else the text
/// the callers always printed.
pub fn who(sidecar: &Path) -> String {
    match read_live(sidecar) {
        Some(r) => r.phrase(unix_now()),
        None => "another `noo` process".to_string(),
    }
}

/// Prints the wait line once, the first time a record can be read.
pub struct Notice {
    sidecar: PathBuf,
    told: bool,
}

impl Notice {
    pub fn new(sidecar: &Path) -> Notice {
        Notice { sidecar: sidecar.to_path_buf(), told: false }
    }

    /// Call after each failed take. Returns the line the first time it is
    /// printed (to stderr, unless quiet).
    pub fn on_wait(&mut self) -> Option<String> {
        if self.told {
            return None;
        }
        let line = wait_line(&self.sidecar, unix_now())?;
        self.told = true;
        if !crate::ui::quiet() {
            eprintln!("{}", crate::ui::status_line(crate::ui::Glyph::Step, &line));
        }
        Some(line)
    }
}

/// `flock(LOCK_EX)` on `file` that waits as long as it takes, as the plain
/// blocking call did, but names the holder once the wait passes
/// [`NOTICE_GRACE`]. `Err` only for a failure that is not "held".
pub fn flock_waiting(file: &std::fs::File, sidecar: &Path) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd as _;
    let started = std::time::Instant::now();
    let mut notice = Notice::new(sidecar);
    loop {
        // SAFETY: flock on a descriptor the caller owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EWOULDBLOCK) && e.raw_os_error() != Some(libc::EINTR) {
            return Err(e);
        }
        if started.elapsed() >= NOTICE_GRACE {
            notice.on_wait();
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noo-lock-holder-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A second taker reads the first's record and the line names the command, pid and age.
    #[test]
    fn a_second_taker_reads_the_first_takers_record() {
        let d = dir("read");
        let side = d.join("x.lock.holder");
        let _held = publish_as(&side, "noo security secrets rotate", unix_now() - 38);
        let line = wait_line(&side, unix_now()).expect("a live record yields a line");
        assert_eq!(line, format!("waiting for `noo security secrets rotate` (pid {}, running 38 s)", std::process::id()));
        assert!(who(&side).starts_with("`noo security secrets rotate` (pid "), "{}", who(&side));
    }

    /// A record whose pid is gone is ignored: no line, and the plain subject.
    #[test]
    fn a_record_of_a_dead_process_is_ignored() {
        let d = dir("dead");
        let side = d.join("x.lock.holder");
        std::fs::write(&side, "pid=2000000000\nstart=1\ncmd=noo stack start\n").unwrap();
        assert_eq!(read_live(&side), None);
        assert_eq!(wait_line(&side, unix_now()), None);
        assert_eq!(who(&side), "another `noo` process");
    }

    /// Garbage or a half-written record is no record.
    #[test]
    fn an_unreadable_record_is_no_record() {
        let d = dir("junk");
        let side = d.join("x.lock.holder");
        for text in ["", "pid=abc\nstart=1\ncmd=x\n", "pid=0\nstart=1\ncmd=x\n", "pid=1\nstart=1\n"] {
            std::fs::write(&side, text).unwrap();
            assert_eq!(read_live(&side), None, "{text:?}");
        }
        assert_eq!(read_live(&d.join("absent")), None);
    }

    /// The record is removed on drop, and a record another process wrote is left alone.
    #[test]
    fn the_record_is_removed_on_drop_but_only_while_it_is_ours() {
        let d = dir("drop");
        let side = d.join("x.lock.holder");
        drop(publish_as(&side, "noo a", 1));
        assert!(!side.exists(), "the record outlived its holder");
        let held = publish_as(&side, "noo a", 1);
        std::fs::write(&side, "pid=1\nstart=5\ncmd=noo other\n").unwrap();
        drop(held);
        assert!(side.exists(), "removed a record that names another process");
    }

    #[test]
    fn the_record_is_owner_only() {
        let d = dir("mode");
        let side = d.join("x.lock.holder");
        let _held = publish_as(&side, "noo a", 1);
        assert_eq!(std::fs::metadata(&side).unwrap().permissions().mode() & 0o777, 0o600);
        // A leftover at 0644 is tightened by the next take.
        drop(_held);
        std::fs::write(&side, "").unwrap();
        std::fs::set_permissions(&side, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _again = publish_as(&side, "noo a", 1);
        assert_eq!(std::fs::metadata(&side).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// The words come from the registry entry that matched, so a flag and its
    /// value never reach the record.
    #[test]
    fn the_record_never_carries_arguments() {
        let argv: Vec<String> =
            ["jobs", "list", "--token", "s3cret-value", "--node", "node_a"].iter().map(|s| s.to_string()).collect();
        let (_, r) = crate::resolve_with(&argv, |_| false);
        let crate::Resolution::Native { prefix, .. } = r else { panic!("jobs list is a native command") };
        let cmd = command_from_words(prefix);
        assert_eq!(cmd, "noo jobs list");
        let d = dir("args");
        let side = d.join("x.lock.holder");
        let _held = publish_as(&side, &cmd, 1);
        let text = std::fs::read_to_string(&side).unwrap();
        assert!(!text.contains("s3cret-value") && !text.contains("--") && !text.contains("node_a"), "{text}");
        assert!(text.contains("cmd=noo jobs list\n"), "{text}");
    }

    /// A control character in a command never splits the record into more lines.
    #[test]
    fn a_newline_in_the_command_stays_on_one_line() {
        let r = Record { pid: 7, cmd: "noo a\nb".into(), since: 3 };
        assert_eq!(Record::parse(&r.render()).unwrap().cmd, "noo a b");
    }

    /// Lock waits print the notice once, and only after a record exists.
    #[test]
    fn the_notice_prints_once() {
        let d = dir("notice");
        let side = d.join("x.lock.holder");
        let mut n = Notice::new(&side);
        assert_eq!(n.on_wait(), None, "no record, no line");
        let _held = publish_as(&side, "noo a b", unix_now());
        assert!(n.on_wait().unwrap().starts_with("waiting for `noo a b` (pid "));
        assert_eq!(n.on_wait(), None, "one line only");
    }

    /// A blocking take still waits for the holder, then proceeds.
    #[test]
    fn flock_waiting_waits_for_the_holder() {
        use std::os::unix::io::AsRawFd as _;
        let d = dir("flock");
        let lock = d.join("x.lock");
        let side = sidecar_for(&lock);
        let a = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock).unwrap();
        // SAFETY: flock on a descriptor this test owns.
        assert_eq!(unsafe { libc::flock(a.as_raw_fd(), libc::LOCK_EX) }, 0);
        let b = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock).unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            // SAFETY: unlocking the descriptor this thread owns.
            unsafe { libc::flock(a.as_raw_fd(), libc::LOCK_UN) };
            a
        });
        let started = std::time::Instant::now();
        flock_waiting(&b, &side).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(100), "did not wait");
        t.join().unwrap();
    }

    #[test]
    fn the_sidecar_sits_beside_the_lock() {
        assert_eq!(sidecar_for(Path::new("/a/b/.addons.lock.lck")), Path::new("/a/b/.addons.lock.lck.holder"));
    }
}
