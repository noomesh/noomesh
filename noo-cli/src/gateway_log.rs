// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The gateway's last error line, for a wait that ran out: a gateway that
//! refuses to start says why in its log and nowhere else.
//!
//! What is shown is narrow on purpose. The gateway logs one JSON record per
//! line; only an ERROR record's own `message` is taken, never its other fields
//! (`error`, `url`, `detail`: text from a library or a peer), and the startup
//! tasks' `[startup] FATAL:` line, which names a file. Any other line, such as
//! a panic, is skipped. Credentials in a URL and GitHub tokens are masked.

use std::time::Duration;

use crate::bounded::Bounded;

/// The bound on `docker logs`, and how many lines it reads.
const LOG_SECS: u64 = 10;
const LOG_LINES: &str = "400";
/// The longest text shown, in characters.
const MAX_CHARS: usize = 400;

/// The gateway's last error in the last `secs` seconds; `None` when it logged
/// none or its log cannot be read.
pub(crate) fn last_error(secs: u64) -> Option<String> {
    let name = crate::envfile::container("gateway");
    let since = format!("{secs}s");
    let args = ["logs", "--since", since.as_str(), "--tail", LOG_LINES, name.as_str()];
    match crate::bounded::docker(&args, Duration::from_secs(LOG_SECS)) {
        // The startup tasks write to stderr, every record to stdout. A
        // refusal is taken from either, so their order does not matter.
        Bounded::Answered(out) if out.status.success() => {
            last_error_in(&format!("{}\n{}", String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout)))
        }
        _ => None,
    }
}

/// The newest start refusal in `log`, else its newest error.
fn last_error_in(log: &str) -> Option<String> {
    let errors: Vec<String> = log.lines().filter_map(error_message).collect();
    let refusal = errors.iter().rev().find(|m| is_start_refusal(m));
    refusal.or(errors.last()).map(|m| shown(m))
}

fn is_start_refusal(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("refusing to start") || m.contains("refuses to start") || message.starts_with(FATAL)
}

const FATAL: &str = "[startup] FATAL: ";

fn error_message(line: &str) -> Option<String> {
    let line = line.trim();
    if line.starts_with(FATAL) {
        return Some(line.to_string());
    }
    let rec: serde_json::Value = serde_json::from_str(line).ok()?;
    if rec["level"] != "ERROR" {
        return None;
    }
    rec["fields"]["message"].as_str().filter(|m| !m.trim().is_empty()).map(str::to_string)
}

/// One line, masked, at most [`MAX_CHARS`].
fn shown(message: &str) -> String {
    let words: Vec<String> = message.split_whitespace().map(mask_userinfo).collect();
    let text = crate::release_fetch::redact(&words.join(" "));
    if text.chars().count() <= MAX_CHARS {
        return text;
    }
    let mut cut: String = text.chars().take(MAX_CHARS).collect();
    cut.push('…');
    cut
}

/// `scheme://user:secret@host/x` in a word as `scheme://***@host/x`. The LAST
/// `@` of the word ends the masked part, so a secret that holds a `/` or an
/// `@` is masked whole.
fn mask_userinfo(word: &str) -> String {
    let Some(start) = word.find("://").map(|i| i + 3) else { return word.to_string() };
    match word[start..].rfind('@') {
        Some(at) => format!("{}***{}", &word[..start], &word[start + at..]),
        None => word.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{last_error_in, MAX_CHARS};

    fn rec(level: &str, message: &str, more: &str) -> String {
        format!(
            r#"{{"timestamp":"2026-01-01T00:00:00Z","level":"{level}","fields":{{"message":"{message}"{more}}},"target":"noo_gateway"}}"#
        )
    }

    #[test]
    fn a_start_refusal_is_shown_before_a_later_error() {
        let refusal = "refusing to start: NOO_TLS_CA at /app/pki/ca.crt holds no certificate";
        let log = [rec("INFO", "starting", ""), rec("ERROR", refusal, ""), rec("ERROR", "connection refused", ""), rec("WARN", "refusing to start x", "")].join("\n");
        assert_eq!(last_error_in(&log).as_deref(), Some(refusal));
        let log = [rec("ERROR", "first", ""), rec("ERROR", "second", "")].join("\n");
        assert_eq!(last_error_in(&log).as_deref(), Some("second"), "the newest, when none refuses");
        let fatal = "[startup] FATAL: PKI file required by the gateway is missing or unreadable: ca.crt";
        assert_eq!(last_error_in(&format!("{fatal}\n{}", rec("ERROR", "later", ""))).as_deref(), Some(fatal));
    }

    #[test]
    fn a_log_without_an_error_shows_nothing() {
        for log in ["", "plain text", &rec("WARN", "w", ""), &rec("ERROR", " ", ""), "thread 'main' panicked at x: pw=hunter2", "Error: pw=hunter2"] {
            assert_eq!(last_error_in(log), None, "{log}");
        }
    }

    /// Only the message: what a library or a peer said stays in the log.
    #[test]
    fn the_other_fields_of_an_error_are_not_shown() {
        let log = rec("ERROR", "mesh migration failed — refusing to start", r#","error":"auth failed for hunter2","url":"tls://u:hunter2@h""#);
        assert_eq!(last_error_in(&log).as_deref(), Some("mesh migration failed — refusing to start"));
    }

    #[test]
    fn credentials_in_a_message_are_masked_and_a_long_one_is_cut() {
        let token = format!("ghp_{}", "a".repeat(36));
        let said = last_error_in(&rec("ERROR", &format!("cannot reach postgresql://u:hun/te@r2@db:5432/x with {token}"), "")).unwrap();
        assert_eq!(said, "cannot reach postgresql://***@db:5432/x with [redacted]");
        let said = last_error_in(&rec("ERROR", &"é ".repeat(MAX_CHARS), "")).unwrap();
        assert_eq!(said.chars().count(), MAX_CHARS + 1);
        assert_eq!(last_error_in(&rec("ERROR", r"two\nlines", "")).as_deref(), Some("two lines"));
    }

    /// The wait shows it when it runs out.
    #[test]
    fn the_gateway_wait_shows_the_last_error_when_it_runs_out() {
        let own = crate::test_src::own_code(include_str!("commands/upgrade.rs"));
        let f = crate::test_src::fn_body(&own, "fn wait_for_gateway(");
        let expired = f.find("if elapsed >= secs").expect("the deadline");
        let shown = f.find("crate::gateway_log::last_error(").expect("the wait shows the gateway's last error");
        assert!(expired < shown && shown < f.find("return Err(match last").expect("the verdict"), "{f}");
    }
}
