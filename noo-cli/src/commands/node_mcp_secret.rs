// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo node mcp-secret set | list | unset`: the node owner's way to write
//! the node-local file an MCP server's `$NAME` references resolve against
//! (node-agent-go/internal/mcpsrv/admission.go, `SecretLookup`):
//! `/etc/noo/mcp-secrets.env` by default, `NOO_MCP_SECRETS_FILE` when set.
//!
//! The controller never holds these values: the registry stores the
//! reference (`$NAME`), the node stores the secret. These verbs run ON the
//! node, as root, and write the file directly; nothing on the controller can
//! call them. The node agent stats the file at each lookup and re-reads it
//! when it changed, so a value written here is used by the next placement
//! start or retry with no restart.
//!
//! The value is read from a file or standard input and is never an argument:
//! there is no `--value` flag, so it is not in argv, the process list or the
//! shell history. It is not printed, logged or put in an error message, and
//! `list` prints names only.
//!
//! The file is held to the agent's reader:
//!   * a line is `NAME=<prefix><value>`; every other line (comments, blank
//!     lines, other names) is kept byte for byte and in order;
//!   * a value the agent's reader would alter (outer whitespace, one pair of
//!     quotes) or that cannot sit on one line (a line break, a NUL) is refused;
//!   * the file is opened O_NOFOLLOW and a symlink at the target is refused;
//!   * the new file is a temp file in the same directory (O_EXCL, O_NOFOLLOW),
//!     0640, owned by root with the agent's group, fsynced, then renamed over
//!     the old one.

use std::collections::BTreeSet;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::args::{ArgError, Args};
use crate::commands::node_workloads::Node;
use crate::output::{self, ExitCode};
use crate::ui;
use crate::{Globals, Unhandled};

/// The file the agent reads when `NOO_MCP_SECRETS_FILE` is unset
/// (node-agent-go/internal/mcpsrv mcpSecretsDefaultPath).
const DEFAULT_FILE: &str = "/etc/noo/mcp-secrets.env";
/// The agent's override (mcpsrv SecretsFileEnv).
const FILE_ENV: &str = "NOO_MCP_SECRETS_FILE";
/// A file bigger than this is not one this CLI wrote.
const MAX_FILE_BYTES: u64 = 1 << 20;
/// A secret bigger than this is not a credential.
const MAX_VALUE_BYTES: u64 = 64 * 1024;

/// The file in effect: the agent's own rule (a non-blank env value, else the default).
pub(crate) fn secrets_path(env_value: Option<&str>) -> PathBuf {
    match env_value.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => PathBuf::from(DEFAULT_FILE),
    }
}

/// The registry's reference grammar (`is_store_ref`): `^[A-Za-z_][A-Za-z0-9_]*$`.
pub(crate) fn valid_name(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    it.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The text stored after `NAME=`: the prefix and the value as read, minus
/// one trailing newline, or why that cannot be stored. The reasons name no
/// part of the value.
pub(crate) fn stored_value(raw: &str, prefix: &str) -> Result<String, String> {
    let body = match raw.strip_suffix('\n') {
        Some(b) => b.strip_suffix('\r').unwrap_or(b),
        None => raw,
    };
    if body.is_empty() {
        return Err("the value is empty".to_string());
    }
    let full = format!("{prefix}{body}");
    if full.contains('\0') {
        return Err("the value (or prefix) contains a NUL byte".to_string());
    }
    if full.contains('\n') || full.contains('\r') {
        return Err("the value (or prefix) contains a line break; a secret is one line".to_string());
    }
    if full.trim() != full {
        return Err("the stored value would start or end with whitespace, which the agent's reader drops".to_string());
    }
    let b = full.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        return Err("the stored value would start and end with the same quote mark, which the agent's reader strips".to_string());
    }
    Ok(full)
}

/// The name a line sets, as the agent's reader sees it: not blank, not a
/// comment, `KEY=...` with a non-empty KEY.
fn line_key(line: &str) -> Option<&str> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let (k, _) = t.split_once('=')?;
    let k = k.trim();
    (!k.is_empty()).then_some(k)
}

/// `content` with `NAME=<full>` set. The last line for NAME is replaced in
/// place (the agent takes the last), earlier lines for it are dropped, and
/// every other line is kept byte for byte. A new line goes at the end.
/// Returns the new text and whether NAME was already there.
pub(crate) fn set_in(content: &str, name: &str, full: &str) -> (String, bool) {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let last = lines.iter().rposition(|l| line_key(l) == Some(name));
    let mut out = String::with_capacity(content.len() + name.len() + full.len() + 2);
    for (i, line) in lines.iter().enumerate() {
        if line_key(line) == Some(name) {
            if Some(i) == last {
                out.push_str(&format!("{name}={full}\n"));
            }
            continue;
        }
        out.push_str(line);
    }
    if last.is_some() {
        return (out, true);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{name}={full}\n"));
    (out, false)
}

/// `content` without any line that sets NAME, and how many were dropped.
pub(crate) fn unset_in(content: &str, name: &str) -> (String, usize) {
    let mut out = String::with_capacity(content.len());
    let mut dropped = 0;
    for line in content.split_inclusive('\n') {
        if line_key(line) == Some(name) {
            dropped += 1;
        } else {
            out.push_str(line);
        }
    }
    (out, dropped)
}

/// The names `content` sets, sorted, each once. Never the values.
pub(crate) fn names_in(content: &str) -> Vec<String> {
    let set: BTreeSet<&str> = content.lines().filter_map(line_key).collect();
    set.into_iter().map(str::to_string).collect()
}

/// The file's text. A missing file is empty; a symlink, a non-file, a
/// file that is not text, or an unreadable one is an error.
pub(crate) fn read_existing(path: &Path) -> Result<String, String> {
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            return match e.raw_os_error() {
                Some(libc::ENOENT) => Ok(String::new()),
                Some(libc::ELOOP) => Err(format!("{} is a symlink; refusing to read or replace it", path.display())),
                Some(libc::EACCES) | Some(libc::EPERM) => Err(format!("{}: permission denied (run it with sudo)", path.display())),
                _ => Err(format!("{}: {e}", path.display())),
            };
        }
    };
    let md = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if !md.file_type().is_file() {
        return Err(format!("{} is not a regular file; refusing to read or replace it", path.display()));
    }
    if md.len() > MAX_FILE_BYTES {
        return Err(format!("{} is {} bytes, not a file this noo wrote; refusing to change it", path.display(), md.len()));
    }
    let mut text = String::new();
    (&f).read_to_string(&mut text).map_err(|_| format!("{} is not UTF-8 text; refusing to change it", path.display()))?;
    Ok(text)
}

/// Replace `path` with `content`: a temp file beside it (O_EXCL,
/// O_NOFOLLOW, 0640, chowned to `owner` by descriptor, fsynced), renamed over
/// the file, then the directory fsynced.
pub(crate) fn replace_file(path: &Path, content: &str, owner: Option<(u32, u32)>) -> Result<(), String> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{}: not a file path", path.display()))?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let dmd = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if dmd.mode() & 0o002 != 0 && dmd.mode() & 0o1000 == 0 {
        return Err(format!("{} is writable by everyone; refusing to keep secrets there", dir.display()));
    }
    let tmp = dir.join(format!(".{base}.{}.tmp", std::process::id()));
    // A temp a killed run left: remove_file removes the name, never what a
    // symlink there points at.
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| format!("create a temp file in {}: {e}", dir.display()))?;
    let wrote = (|| -> std::io::Result<()> {
        f.write_all(content.as_bytes())?;
        f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        }
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = wrote {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", path.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    if let Ok(d) = std::fs::File::open(dir) {
        // A failed directory fsync loses no data already renamed.
        let _ = d.sync_all();
    }
    Ok(())
}

/// Set `name` in the file at `path`. Ok(true) when it replaced a line.
pub(crate) fn set_at(path: &Path, name: &str, full: &str, owner: Option<(u32, u32)>) -> Result<bool, String> {
    let text = read_existing(path)?;
    let (next, replaced) = set_in(&text, name, full);
    replace_file(path, &next, owner)?;
    Ok(replaced)
}

/// Remove `name` from the file at `path`. Ok(false) when it was not there
/// (the file is then left as it is).
pub(crate) fn unset_at(path: &Path, name: &str, owner: Option<(u32, u32)>) -> Result<bool, String> {
    let text = read_existing(path)?;
    let (next, dropped) = unset_in(&text, name);
    if dropped == 0 {
        return Ok(false);
    }
    replace_file(path, &next, owner)?;
    Ok(true)
}

/// Where `set` reads the value from.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source {
    File(String),
    Stdin,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SetArgs {
    pub name: String,
    pub source: Source,
    pub prefix: String,
}

/// `set <NAME> (--from-file <path> | --stdin) [--prefix <text>]`. Flags are
/// asked for first, the positional last.
pub(crate) fn parse_set_with(a: &mut Args) -> Result<SetArgs, ArgError> {
    let from_file = a.value(&["--from-file"])?;
    let stdin = a.flag(&["--stdin"]);
    let prefix = a.value(&["--prefix"])?.unwrap_or_default();
    let name = a.one("<NAME>")?;
    let source = match (from_file, stdin) {
        (Some(_), true) => return Err(ArgError::new("give --from-file or --stdin, not both")),
        (Some(p), false) => Source::File(p),
        (None, true) => Source::Stdin,
        (None, false) => return Err(ArgError::new("give the value's source: --from-file <path> or --stdin (there is no --value)")),
    };
    Ok(SetArgs { name, source, prefix })
}

fn read_source(src: &Source) -> Result<String, String> {
    let mut buf = Vec::new();
    match src {
        Source::File(p) => {
            let f = std::fs::File::open(p).map_err(|e| format!("cannot read {p}: {e}"))?;
            f.take(MAX_VALUE_BYTES + 1).read_to_end(&mut buf).map_err(|e| format!("cannot read {p}: {e}"))?;
        }
        Source::Stdin => {
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                return Err("standard input is a terminal; pipe the value in, or use --from-file".to_string());
            }
            stdin.lock().take(MAX_VALUE_BYTES + 1).read_to_end(&mut buf).map_err(|e| format!("cannot read standard input: {e}"))?;
        }
    }
    if buf.len() as u64 > MAX_VALUE_BYTES {
        return Err(format!("the value is larger than {} KiB", MAX_VALUE_BYTES / 1024));
    }
    String::from_utf8(buf).map_err(|_| "the value is not UTF-8 text".to_string())
}

/// A word the shell reads as itself; anything else is single-quoted.
fn shell_word(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+:@%=,".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn need_root(g: &Globals, node: &Node, command: &str, verb: &str, args: &[String]) {
    if node.euid != 0 {
        let words: Vec<String> = args.iter().map(|a| shell_word(a)).collect();
        output::fail(
            g.json,
            ExitCode::Generic,
            "needs_root",
            &format!("{command} changes this node's MCP secrets file, which only root and the node agent may read"),
            Some(&format!(
                "run it on the node as root, with noo by its full path (root's PATH may not reach it): sudo {} node mcp-secret {verb} {}",
                shell_word(&node.exe),
                words.join(" ")
            )),
        );
    }
}

fn agent_or_fail(g: &Globals, node: &Node) -> (u32, u32) {
    node.agent.unwrap_or_else(|| {
        output::fail(g.json, ExitCode::Generic, "no_agent", "there is no `noo-agent` account on this box: is it a noomesh node?", None)
    })
}

fn file_fail(g: &Globals, why: &str) -> ! {
    output::fail(g.json, ExitCode::Generic, "secrets_file", why, None)
}

fn this_path() -> PathBuf {
    secrets_path(std::env::var(FILE_ENV).ok().as_deref())
}

/// What a change to the file does to bridged servers, said once for `set`
/// and once for `unset` so the text and its test cannot drift. The agent
/// resolves each server's `$NAME` references again before every call
/// (`mcpsrv.Supervisor.Call`): a running server whose value changed is
/// restarted before that call, with no agent or placement restart.
pub(crate) const SET_APPLIES: &str =
    "applied to running servers: a server that uses it restarts with the new value before its next call; no restart is needed";
pub(crate) const UNSET_APPLIES: &str =
    "applied to running servers: a server that uses it refuses its next call, naming the missing reference";

/// `noo node mcp-secret set <NAME> (--from-file <path> | --stdin) [--prefix <text>]`
pub fn node_mcp_secret_set(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    set_on(g, args, &Node::this(), &this_path())
}

pub(crate) fn set_on(g: &Globals, args: &[String], node: &Node, path: &Path) -> Result<i32, Unhandled> {
    let parsed = parse_set_with(&mut Args::new(args))?;
    if !valid_name(&parsed.name) {
        output::fail(
            g.json,
            ExitCode::Usage,
            "bad_name",
            &format!("`{}` is not a secret name: letters, digits and underscores, not starting with a digit", parsed.name),
            None,
        );
    }
    need_root(g, node, "setting an MCP secret", "set", args);
    let agent = agent_or_fail(g, node);
    let raw = read_source(&parsed.source).unwrap_or_else(|why| output::fail(g.json, ExitCode::Usage, "bad_value", &why, None));
    let full = stored_value(&raw, &parsed.prefix).unwrap_or_else(|why| output::fail(g.json, ExitCode::Usage, "bad_value", &why, None));
    let replaced = set_at(path, &parsed.name, &full, Some((0, agent.1))).unwrap_or_else(|why| file_fail(g, &why));
    let name = &parsed.name;
    if g.json {
        println!(
            "{}",
            serde_json::json!({"name": name, "action": if replaced { "replaced" } else { "added" }, "file": path.display().to_string()})
        );
        return Ok(0);
    }
    let verb = if replaced { "replaced" } else { "added" };
    ui::done(&format!("{verb} {name} in {}", path.display()));
    println!("{}", ui::muted(SET_APPLIES));
    Ok(0)
}

/// `noo node mcp-secret unset <NAME>`
pub fn node_mcp_secret_unset(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    unset_on(g, args, &Node::this(), &this_path())
}

pub(crate) fn unset_on(g: &Globals, args: &[String], node: &Node, path: &Path) -> Result<i32, Unhandled> {
    let name = Args::new(args).one("<NAME>")?;
    if !valid_name(&name) {
        output::fail(
            g.json,
            ExitCode::Usage,
            "bad_name",
            &format!("`{name}` is not a secret name: letters, digits and underscores, not starting with a digit"),
            None,
        );
    }
    need_root(g, node, "removing an MCP secret", "unset", args);
    let agent = agent_or_fail(g, node);
    let removed = unset_at(path, &name, Some((0, agent.1))).unwrap_or_else(|why| file_fail(g, &why));
    if !removed {
        output::fail(
            g.json,
            ExitCode::Generic,
            "not_set",
            &format!("{name} is not set in {}; nothing was changed", path.display()),
            Some("`noo node mcp-secret list` shows the names that are set"),
        );
    }
    if g.json {
        println!("{}", serde_json::json!({"name": name, "action": "removed", "file": path.display().to_string()}));
        return Ok(0);
    }
    ui::done(&format!("removed {name} from {}", path.display()));
    println!("{}", ui::muted(UNSET_APPLIES));
    Ok(0)
}

/// `noo node mcp-secret list`
pub fn node_mcp_secret_list(g: &Globals, args: &[String]) -> Result<i32, Unhandled> {
    Args::new(args).finish()?;
    let path = this_path();
    let names = names_in(&read_existing(&path).unwrap_or_else(|why| file_fail(g, &why)));
    if g.json {
        println!("{}", serde_json::json!({"file": path.display().to_string(), "names": names}));
        return Ok(0);
    }
    println!("{}", ui::header("node MCP secrets", Some(&path.display().to_string())));
    if names.is_empty() {
        println!("{}", ui::muted("none — no `$NAME` reference resolves on this node"));
        return Ok(0);
    }
    let rows: Vec<Vec<String>> = names.iter().map(|n| vec![n.clone()]).collect();
    println!("{}", ui::table(&[ui::Col::left("name")], &rows));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noo-node-mcp-secret-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn me() -> (u32, u32) {
        // SAFETY: no preconditions.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    /// The text after `set` and `unset` says what the agent does with the
    /// change: running servers get it at their next call, with no restart.
    /// Mutation: go back to "at the next placement start or retry".
    #[test]
    fn the_confirmation_says_the_change_reaches_running_servers() {
        for line in [SET_APPLIES, UNSET_APPLIES] {
            assert!(line.starts_with("applied to running servers:"), "{line}");
            assert!(line.contains("next call"), "{line}");
            assert!(!line.contains("next start") && !line.contains("retry"), "{line}");
        }
        assert!(SET_APPLIES.contains("new value"));
        assert!(UNSET_APPLIES.contains("refuses"));
    }

    #[test]
    fn a_name_follows_the_registry_reference_grammar() {
        for ok in ["EXAMPLE_AUTH", "_x", "a", "A1_b2"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "1abc", "A-B", "A B", "A=B", "a.b", "é", "$EXAMPLE_AUTH", "A\n"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn set_adds_a_new_line_at_the_end() {
        let (out, replaced) = set_in("# node-local\nEXAMPLE_ONE=one\n", "EXAMPLE_AUTH", "tok");
        assert!(!replaced);
        assert_eq!(out, "# node-local\nEXAMPLE_ONE=one\nEXAMPLE_AUTH=tok\n");
        assert_eq!(set_in("", "EXAMPLE_AUTH", "tok").0, "EXAMPLE_AUTH=tok\n");
    }

    #[test]
    fn set_ends_an_unterminated_last_line_before_adding() {
        assert_eq!(set_in("A=1", "B", "2").0, "A=1\nB=2\n");
    }

    #[test]
    fn set_replaces_in_place_and_keeps_every_other_line_byte_for_byte() {
        let before = "# head\n\n  # indented comment\nEXAMPLE_ONE = 'one'  \nEXAMPLE_AUTH=old\r\nZ=z\n# tail";
        let (out, replaced) = set_in(before, "EXAMPLE_AUTH", "new");
        assert!(replaced);
        assert_eq!(out, "# head\n\n  # indented comment\nEXAMPLE_ONE = 'one'  \nEXAMPLE_AUTH=new\nZ=z\n# tail");
    }

    #[test]
    fn set_collapses_repeated_lines_for_one_name_to_the_last_position() {
        let (out, replaced) = set_in("A=1\nB=2\nA=3\nC=4\n", "A", "9");
        assert!(replaced);
        assert_eq!(out, "B=2\nA=9\nC=4\n");
    }

    #[test]
    fn set_does_not_touch_a_comment_that_mentions_the_name() {
        let (out, replaced) = set_in("# EXAMPLE_AUTH=old\n", "EXAMPLE_AUTH", "new");
        assert!(!replaced);
        assert_eq!(out, "# EXAMPLE_AUTH=old\nEXAMPLE_AUTH=new\n");
    }

    #[test]
    fn unset_drops_every_line_for_the_name_and_keeps_the_rest() {
        let (out, dropped) = unset_in("# c\nA=1\nB=2\n A = 3\n\nC=4", "A");
        assert_eq!(dropped, 2);
        assert_eq!(out, "# c\nB=2\n\nC=4");
        let (same, none) = unset_in("# c\nB=2\n", "A");
        assert_eq!((same.as_str(), none), ("# c\nB=2\n", 0));
    }

    #[test]
    fn names_lists_each_name_once_sorted_and_never_a_value() {
        let text = "# c\nB=secret-b\nA=secret-a\n\nB=again\nnot a pair\n=empty-key\n";
        let names = names_in(text);
        assert_eq!(names, s(&["A", "B"]));
        assert!(!names.join(" ").contains("secret"));
    }

    #[test]
    fn a_value_loses_one_trailing_newline_and_gains_the_prefix() {
        assert_eq!(stored_value("tok\n", "").unwrap(), "tok");
        assert_eq!(stored_value("tok\r\n", "").unwrap(), "tok");
        assert_eq!(stored_value("tok", "").unwrap(), "tok");
        assert_eq!(stored_value("tok\n", "Bearer ").unwrap(), "Bearer tok");
    }

    #[test]
    fn an_empty_value_is_refused() {
        for raw in ["", "\n", "\r\n"] {
            assert!(stored_value(raw, "").is_err(), "{raw:?}");
            assert!(stored_value(raw, "Bearer ").is_err(), "a prefix alone is not a value: {raw:?}");
        }
    }

    #[test]
    fn a_value_with_a_newline_or_nul_is_refused_without_echoing_it() {
        for raw in ["ab\ncd\n", "ab\rcd", "ab\0cd"] {
            let why = stored_value(raw, "").unwrap_err();
            assert!(!why.contains("ab") && !why.contains("cd"), "{why}");
        }
        assert!(stored_value("tok", "a\nb ").is_err(), "a prefix is held to the same rule");
        assert!(stored_value("tok", "a\0").is_err());
    }

    #[test]
    fn a_value_the_agents_reader_would_alter_is_refused() {
        for raw in [" tok", "tok ", "\"tok\"", "'tok'"] {
            assert!(stored_value(raw, "").is_err(), "{raw:?}");
        }
        assert!(stored_value("tok", "\"").is_ok(), "one quote is not a pair");
        assert_eq!(stored_value("it's", "").unwrap(), "it's");
    }

    #[test]
    fn set_arguments_need_one_source_and_one_name() {
        let ok = parse_set_with(&mut Args::new(&s(&["EXAMPLE_AUTH", "--from-file", "/p", "--prefix", "Bearer "]))).unwrap();
        assert_eq!(ok, SetArgs { name: "EXAMPLE_AUTH".into(), source: Source::File("/p".into()), prefix: "Bearer ".into() });
        let st = parse_set_with(&mut Args::new(&s(&["--stdin", "EXAMPLE_AUTH"]))).unwrap();
        assert_eq!((st.source, st.prefix.as_str()), (Source::Stdin, ""));
        for (args, expect) in [
            (vec!["EXAMPLE_AUTH"], "give the value's source"),
            (vec!["EXAMPLE_AUTH", "--stdin", "--from-file", "/p"], "not both"),
            (vec!["--stdin"], "missing <NAME>"),
            (vec!["--stdin", "A", "B"], "unexpected argument `B`"),
            (vec!["--stdin", "--value", "x", "A"], "unknown flag `--value`"),
        ] {
            let e = parse_set_with(&mut Args::new(&s(&args))).unwrap_err();
            assert!(e.0.contains(expect), "{args:?}: {e}");
        }
    }

    #[test]
    fn the_file_follows_the_agents_override_rule() {
        assert_eq!(secrets_path(None), PathBuf::from("/etc/noo/mcp-secrets.env"));
        assert_eq!(secrets_path(Some("  ")), PathBuf::from("/etc/noo/mcp-secrets.env"));
        assert_eq!(secrets_path(Some(" /x/s.env ")), PathBuf::from("/x/s.env"));
    }

    #[test]
    fn a_written_file_is_0640_and_replaces_the_old_one_atomically() {
        let dir = scratch("write");
        let path = dir.join("mcp-secrets.env");
        std::fs::write(&path, "# mine\nEXAMPLE_ONE=one\n").unwrap();
        assert!(!set_at(&path, "EXAMPLE_AUTH", "Bearer tok", Some(me())).unwrap());
        assert!(set_at(&path, "EXAMPLE_AUTH", "Bearer tok2", Some(me())).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# mine\nEXAMPLE_ONE=one\nEXAMPLE_AUTH=Bearer tok2\n");
        let md = std::fs::metadata(&path).unwrap();
        assert_eq!(md.mode() & 0o777, 0o640);
        assert_eq!((md.uid(), md.gid()), me());
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left, vec!["mcp-secrets.env".to_string()], "no temp file is left behind");
        assert!(unset_at(&path, "EXAMPLE_AUTH", Some(me())).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# mine\nEXAMPLE_ONE=one\n");
        assert!(!unset_at(&path, "EXAMPLE_AUTH", Some(me())).unwrap(), "unsetting an absent name changes nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_file_is_created_by_set_and_empty_for_list() {
        let dir = scratch("create");
        let path = dir.join("sub").join("mcp-secrets.env");
        assert_eq!(read_existing(&path).unwrap(), "");
        set_at(&path, "EXAMPLE_AUTH", "tok", Some(me())).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "EXAMPLE_AUTH=tok\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlink_at_the_target_is_refused_and_not_followed() {
        let dir = scratch("symlink");
        let real = dir.join("real.env");
        std::fs::write(&real, "KEEP=1\n").unwrap();
        let path = dir.join("mcp-secrets.env");
        symlink(&real, &path).unwrap();
        for err in [
            set_at(&path, "EXAMPLE_AUTH", "tok", Some(me())).unwrap_err(),
            unset_at(&path, "KEEP", Some(me())).unwrap_err(),
            read_existing(&path).unwrap_err(),
        ] {
            assert!(err.contains("symlink"), "{err}");
        }
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "KEEP=1\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_not_text_is_left_alone() {
        let dir = scratch("binary");
        let path = dir.join("mcp-secrets.env");
        std::fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
        let err = set_at(&path, "EXAMPLE_AUTH", "tok", Some(me())).unwrap_err();
        assert!(err.contains("not UTF-8"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xff, 0xfe, b'\n']);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
