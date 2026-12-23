// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Service-key consumer names: the reserved prefixes and the one form.
//!
//! A key's name is one string everywhere: stored, checked and acted on exactly
//! as it was issued, never trimmed or folded. So that two names cannot read as
//! the same one, a new name has a plain form ([`malformed`]): no edge
//! whitespace, no control or invisible character, no `/`, no character that
//! looks like a colon, at most [`MAX_CHARS`] characters. And so that every name
//! can be written in a route and on a command line, it is not empty, `self`,
//! `.` or `..`, and does not begin with `-`.
//!
//! A consumer name is a label a person types, except where it begins with one
//! of the prefixes below: the gateway gives those a meaning of its own (which
//! door a token came through, whose key it is, what kind of caller it is). A
//! reserved name is produced only by the code path that owns the prefix, so
//! every route that takes a name from a request calls [`refuse`] before it
//! mints anything.
//!
//! `svc:` is NOT reserved: `svc:<service>` is the name the operator's own
//! `noo security service-key provision` sends to the issue route, and it is
//! documented for issuing by hand.
//!
//! A stored key that carries a reserved name its owner did not mint, or a name
//! outside the form, keeps working under its exact stored name; [`marked`]
//! says so, and the key list and `noo cluster verify` ask for it to be
//! re-issued. Any key, whatever its name, is revoked by the `id` the list
//! shows (`POST /api/security/service-key-ids/{id}/revoke`).

use crate::routes::AppError;

/// The `code` of the refusal.
pub(crate) const CODE: &str = "consumer_name_reserved";

/// The `code` of the refusal of a name outside the form.
pub(crate) const FORM_CODE: &str = "consumer_name_invalid";

/// The [`marked`] value of a stored name outside the form. It holds no colon,
/// so it is never a prefix.
pub(crate) const MALFORMED: &str = "malformed";

/// Longest consumer name, in characters. The column is `text`; the bound is
/// the audit row's `actor` (256), which holds `key:<consumer>:<account>` with
/// an account of up to 128.
pub(crate) const MAX_CHARS: usize = 100;

/// `(prefix, what owns it)`. Names are compared ignoring ASCII case and
/// leading whitespace.
pub(crate) const RESERVED: &[(&str, &str)] = &[
    ("operator:", "the operator MCP door"),
    ("self:", "self-service keys (`noo security service-key self`)"),
    ("harness:", "the short-lived keys of node harnesses"),
    ("addon-caller:", "the gateway's own calls to add-ons"),
    ("mcp-external:", "MCP door tokens"),
    ("service-key:", "service-key callers on the bus"),
    ("key:", "tokens that act for a service key"),
    ("addon:", "add-on tokens"),
    ("node:", "node agents"),
    ("worker:", "agent runs"),
    ("kiosk:", "kiosk devices"),
    ("peer:", "mesh peers"),
    ("heartbeat:", "scheduled tasks"),
    ("internal:", "the gateway's own services"),
];

fn reserved(consumer: &str) -> Option<(&'static str, &'static str)> {
    let c = consumer.trim_start();
    RESERVED.iter().copied().find(|(p, _)| c.get(..p.len()).is_some_and(|head| head.eq_ignore_ascii_case(p)))
}

/// Renders as nothing: format characters (Unicode `Cf`), line separators,
/// fillers, joiners, variation selectors and tags.
fn invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
        | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F | 0x200B..=0x200F | 0x2028..=0x202E
        | 0x2060..=0x206F | 0x2800 | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB
        | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF)
}

/// Reads as a colon and is not one: fullwidth, small, vertical, modifier
/// letters, the ratio sign and the letters' own colons.
fn colon_lookalike(c: char) -> bool {
    matches!(c as u32,
        0x02D0..=0x02D1 | 0x02F8 | 0x0589 | 0x05C3 | 0x0703..=0x0709 | 0x0903 | 0x0A83 | 0x1361 | 0x1365..=0x1366
        | 0x16EC | 0x1803..=0x1804 | 0x1809 | 0x205A | 0x205D | 0x2236 | 0x2237 | 0x2982 | 0xA4FD | 0xA6F4 | 0xA789
        | 0xFE13 | 0xFE30 | 0xFE55 | 0xFF1A | 0x10781..=0x10782)
}

/// Why `consumer` is outside the form a name is issued in, or `None`.
pub(crate) fn malformed(consumer: &str) -> Option<&'static str> {
    unreadable(consumer).or_else(|| (consumer.chars().count() > MAX_CHARS).then_some("it is longer than 100 characters"))
}

/// [`malformed`] by the characters alone, whatever the length.
fn unreadable(consumer: &str) -> Option<&'static str> {
    if consumer.chars().any(char::is_control) {
        Some("it holds a control character")
    } else if consumer.chars().any(invisible) {
        Some("it holds an invisible character")
    } else if consumer.trim() != consumer {
        Some("it begins or ends with whitespace")
    } else if consumer.chars().any(colon_lookalike) {
        Some("it holds a character that looks like a colon")
    } else if consumer.contains('/') {
        Some("it holds a '/'")
    } else if matches!(consumer, "" | "self" | "." | "..") {
        Some("it is empty, 'self', '.' or '..', which no key route can carry")
    } else if consumer.starts_with('-') {
        Some("it begins with '-'")
    } else {
        None
    }
}

/// 400 when a name taken from a request begins with a reserved prefix
/// ([`CODE`]; the message lists every reserved prefix) or is outside the form
/// ([`FORM_CODE`]). The CLI prints the message as is.
pub(crate) fn refuse(consumer: &str) -> Result<(), AppError> {
    let Some((prefix, owner)) = reserved(consumer) else {
        return match malformed(consumer) {
            None => Ok(()),
            Some(why) => Err(AppError::BadRequestCode {
                code: FORM_CODE,
                msg: format!(
                    "not a consumer name: {why}. A name has at most {MAX_CHARS} characters, no whitespace at either \
                     end, no control or invisible character, no '/', only the plain ':' and no '-' at its start, \
                     and is not 'self', '.' or '..'"
                ),
            }),
        };
    };
    let all: Vec<&str> = RESERVED.iter().map(|(p, _)| *p).collect();
    Err(AppError::BadRequestCode {
        code: CODE,
        msg: format!(
            "consumer names starting with '{prefix}' are reserved for {owner}; choose another consumer name. \
             Reserved prefixes: {}",
            all.join(" ")
        ),
    })
}

/// [`refuse`] for a rotation, saying what to do instead. `by_owner`: the
/// stored key was minted by the owner of its prefix.
pub(crate) fn refuse_rotate(consumer: &str, by_owner: bool) -> Result<(), AppError> {
    let next = match (reserved(consumer), by_owner) {
        (Some(("self:", _)), true) => {
            "This is an account's own key: its owner replaces it with `noo security service-key self` \
             (`--name <name>` for a named key)"
        }
        (Some(_), true) => "The gateway mints and replaces this key itself",
        _ => {
            "To replace this key, issue one under a new name with the same scopes and account \
             (`noo security service-key issue <new-consumer>`), move its client to it, then revoke this one \
             (`noo security service-key revoke <consumer>`, or `revoke --id <id>` with the id the key list shows)"
        }
    };
    match refuse(consumer) {
        Err(AppError::BadRequestCode { code, msg }) => Err(AppError::BadRequestCode { code, msg: format!("{msg}. {next}") }),
        other => other,
    }
}

/// The mark of a STORED key: [`MALFORMED`] for a name outside the form,
/// reserved prefix or not, the reserved prefix its owner did not mint it
/// under, or `None`. An owner's name carries an account or a node, so its
/// length is its owner's rule and not [`MAX_CHARS`]. The owners'
/// rows are known by what only they write: a self key is bound to the account
/// its name carries, holds exactly the `mcp` scope and has a client name
/// self-service takes, a harness key is bound
/// and expires, the add-on caller key has one fixed name, no account and no
/// scopes. No other prefix is ever stored.
pub(crate) fn marked(consumer: &str, user_id: Option<&str>, scopes: &[String], expires: bool) -> Option<&'static str> {
    let Some((prefix, _)) = reserved(consumer) else {
        return malformed(consumer).map(|_| MALFORMED);
    };
    let by_owner = match prefix {
        "self:" => {
            scopes == ["mcp"]
                && user_id.is_some_and(|u| {
                    consumer == crate::repo::service_keys::unnamed_consumer(u)
                        || consumer
                            .strip_prefix(&crate::repo::service_keys::named_prefix(u))
                            .is_some_and(crate::routes::users::valid_self_key_name)
                })
        }
        "harness:" => consumer.starts_with(crate::service_keys::DOOR_KEY_CONSUMER_PREFIX) && user_id.is_some() && expires,
        "addon-caller:" => consumer == crate::addon_auth::CALLER_CONSUMER && user_id.is_none() && scopes.is_empty(),
        _ => false,
    };
    match (by_owner, unreadable(consumer), malformed(consumer)) {
        (true, None, _) => None,
        (true, Some(_), _) | (false, _, Some(_)) => Some(MALFORMED),
        (false, _, None) => Some(prefix),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mcp() -> Vec<String> {
        vec!["mcp".to_string()]
    }

    #[test]
    fn every_reserved_prefix_is_refused_by_name_with_the_code() {
        for (prefix, _) in RESERVED {
            for name in [format!("{prefix}laptop"), prefix.to_string(), format!("  {prefix}x"), format!("{}x", prefix.to_ascii_uppercase())] {
                match refuse(&name) {
                    Err(AppError::BadRequestCode { code, msg }) => {
                        assert_eq!(code, "consumer_name_reserved");
                        assert!(msg.contains(&format!("starting with '{prefix}'")), "{name:?}: {msg}");
                        for (p, _) in RESERVED {
                            assert!(msg.contains(p), "the refusal lists {p}: {msg}");
                        }
                    }
                    other => panic!("{name:?} must be refused, got {other:?}"),
                }
            }
        }
        for p in ["operator:", "self:", "harness:", "addon-caller:", "node:", "mcp-external:"] {
            assert!(RESERVED.iter().any(|(r, _)| *r == p), "{p} is reserved");
        }
    }

    #[test]
    fn an_ordinary_name_is_allowed() {
        for ok in ["laptop", "my-operator:x", "operatorx", "operator", "selfish", "Self", "selfish:x", "myself:x", "ci-bot", "svc:worker", "svc:rhaddon", "nodes", "é:x", "a-b", "a.b", "..."] {
            assert!(refuse(ok).is_ok(), "{ok:?} must be allowed");
        }
    }

    /// Each owning code path still produces its own names, and its rows carry
    /// no mark.
    #[test]
    fn the_owning_paths_mint_their_own_names_unmarked() {
        use crate::repo::service_keys::consumer_of;
        assert_eq!(marked(&consumer_of("alice", None), Some("alice"), &mcp(), false), None);
        assert_eq!(marked(&consumer_of("alice", Some("laptop")), Some("alice"), &mcp(), false), None);
        let door = crate::service_keys::door_key_consumer("node_a", "3f2a9c10-aaaa");
        assert!(door.starts_with("harness:"));
        assert_eq!(marked(&door, Some("alice"), &mcp(), true), None);
        assert_eq!(marked(crate::addon_auth::CALLER_CONSUMER, None, &[], false), None);
        assert_eq!(marked("svc:worker", None, &mcp(), false), None);
        assert_eq!(marked("ci-bot", Some("alice"), &mcp(), false), None);
    }

    #[test]
    fn a_stored_reserved_name_its_owner_did_not_mint_is_marked() {
        for (prefix, _) in RESERVED {
            assert_eq!(marked(&format!("{prefix}x"), None, &mcp(), false), Some(*prefix));
        }
        assert_eq!(marked("operator:laptop", Some("alice"), &mcp(), false), Some("operator:"));
        assert_eq!(marked("self:alice", Some("bob"), &mcp(), false), Some("self:"), "another account's name");
        assert_eq!(marked("harness:node_a:3f2a9c10", Some("alice"), &mcp(), false), Some("harness:"), "a standing key");
        let caller = crate::addon_auth::CALLER_CONSUMER;
        assert_eq!(marked(caller, None, &[], false), None, "as the gateway mints it");
        assert_eq!(marked(caller, Some("alice"), &[], false), Some("addon-caller:"), "with an account");
        assert_eq!(marked(caller, None, &mcp(), false), Some("addon-caller:"), "with scopes");
    }

    /// A self key is its owner's when it is bound to the account its name
    /// carries and holds exactly what self-service writes.
    #[test]
    fn a_self_key_is_its_owners_only_with_the_self_service_scopes() {
        for scopes in [vec![], vec!["chat"], vec!["mcp", "chat"], vec!["mcp:operator"]] {
            let scopes: Vec<String> = scopes.into_iter().map(str::to_string).collect();
            assert_eq!(marked("self:alice", Some("alice"), &scopes, false), Some("self:"), "{scopes:?}");
            assert_eq!(marked("self:alice:laptop", Some("alice"), &scopes, false), Some("self:"), "{scopes:?}");
        }
        assert_eq!(marked("self:alice", None, &mcp(), false), Some("self:"));
        assert_eq!(marked("self:alice", Some("alice"), &mcp(), false), None);
        let writes = crate::test_src::own_code(include_str!("repo/service_keys.rs"));
        assert!(crate::test_src::fn_body(&writes, "pub async fn issue_self(").contains("serde_json::json!([\"mcp\"])"), "what self-service writes");
    }

    /// A name carries no edge whitespace, control or invisible character,
    /// colon look-alike or `/`, and is not over-long; a stored one is marked.
    #[test]
    fn a_name_outside_the_form_is_refused_with_its_code_and_marked_when_stored() {
        let long = "a".repeat(MAX_CHARS + 1);
        for name in [
            " ci-bot", "ci-bot ", "ci-bot\u{a0}", "\u{3000}ci-bot", // edge whitespace
            "ci\nbot", "ci-bot\n", "ci\u{0}bot", "ci\u{7f}bot", "ci\u{85}bot", // control
            "ci\u{200b}bot", "\u{200d}ci-bot", "\u{feff}ci-bot", "ci\u{202e}bot", "ci\u{ad}bot", "ci\u{2060}bot", "ci\u{fe0f}bot", // invisible
            "ci\u{ff1a}bot", "ci\u{a789}bot", "ci\u{2236}bot", "ci\u{fe55}bot", // reads as a colon
            "ci\u{1361}bot", "ci\u{2982}bot",
            "ci/bot", "/", long.as_str(),
            "", "self", ".", "..", "-", "-ci-bot", "--all", // no route or command line carries it
        ] {
            match refuse(name) {
                Err(AppError::BadRequestCode { code, msg }) => {
                    assert_eq!(code, "consumer_name_invalid", "{name:?}");
                    assert!(msg.starts_with("not a consumer name: it "), "{name:?}: {msg}");
                }
                other => panic!("{name:?} must be refused, got {other:?}"),
            }
            assert_eq!(marked(name, Some("alice"), &mcp(), false), Some(MALFORMED), "{name:?}");
        }
        for ok in ["ci-bot", "ci bot", "svc:rhaddon", "a:b:c", "caf\u{e9}", &"a".repeat(MAX_CHARS)] {
            assert!(refuse(ok).is_ok(), "{ok:?} must be allowed");
            assert_eq!(marked(ok, None, &mcp(), false), None, "{ok:?}");
        }
        assert!(malformed(&long).unwrap().contains(&MAX_CHARS.to_string()));
        assert!("key::".len() + MAX_CHARS + 128 <= 256, "an audit actor holds the longest name and account");
    }

    /// The form is read under a reserved prefix too; a self key's client name
    /// is one self-service takes.
    #[test]
    fn a_reserved_name_outside_the_form_is_marked_malformed() {
        let long = "a".repeat(MAX_CHARS);
        for name in ["operator:x\u{200b}", " operator:x", "node:a/b", "key:a\u{ff1a}b", &format!("operator:{long}")] {
            assert_eq!(marked(name, Some("alice"), &mcp(), false), Some(MALFORMED), "{name:?}");
        }
        for label in ["lap\u{200b}top", "lap\u{ff1a}top", "lap/top", "laptop ", long.as_str()] {
            assert_eq!(marked(&format!("self:alice:{label}"), Some("alice"), &mcp(), false), Some(MALFORMED), "{label:?}");
        }
        assert_eq!(marked("self:alice:Lap Top", Some("alice"), &mcp(), false), Some("self:"), "not a name self-service takes");
        assert_eq!(marked("self:alice:", Some("alice"), &mcp(), false), Some("self:"));
        // An account's name may be longer than a consumer's.
        let account = "a".repeat(128);
        assert_eq!(marked(&format!("self:{account}"), Some(&account), &mcp(), false), None);
        assert_eq!(marked(&format!("self:{account}:laptop"), Some(&account), &mcp(), false), None);
    }

    #[test]
    fn a_refused_rotation_says_what_to_do() {
        let said = |name: &str, own: bool| match refuse_rotate(name, own) {
            Err(AppError::BadRequestCode { code, msg }) => (code, msg),
            other => panic!("{name:?}: {other:?}"),
        };
        for name in ["operator:laptop", "harness:x", "self:alice"] {
            let (code, msg) = said(name, false);
            assert_eq!(code, CODE);
            assert!(msg.contains("`noo security service-key issue <new-consumer>`") && msg.contains("then revoke this one"), "{msg}");
        }
        let (code, msg) = said("ci-bot ", false);
        assert_eq!(code, FORM_CODE);
        assert!(msg.contains("then revoke this one"), "{msg}");
        let (_, msg) = said("self:alice:laptop", true);
        assert!(msg.contains("`noo security service-key self`") && !msg.contains("revoke"), "{msg}");
        assert!(said(crate::addon_auth::CALLER_CONSUMER, true).1.contains("replaces this key itself"));
        assert!(refuse_rotate("ci-bot", false).is_ok());
        assert!(refuse_rotate("ci-bot", true).is_ok());
    }

    /// Both routes that mint under a name from the request check it before
    /// they insert a row.
    #[test]
    fn issue_and_rotate_check_the_name_before_minting() {
        let own = crate::test_src::own_code(include_str!("routes/users.rs"));
        for (marker, call) in [
            ("async fn service_key_issue(", "crate::reserved_consumers::refuse(&body.consumer)?"),
            ("async fn service_key_rotate(", "crate::reserved_consumers::refuse_rotate(&consumer, own)?"),
        ] {
            let body = crate::test_src::fn_body(&own, marker);
            let check = body.find(call).unwrap_or_else(|| panic!("{marker} no longer checks the consumer name"));
            assert!(check < body.find("insert_key(").expect("the mint"), "{marker}: the check comes first");
        }
        assert_eq!(own.matches("insert_key(").count(), 3, "insert_key (its definition, issue, rotate) has a new caller: does it check the name?");
    }
}
