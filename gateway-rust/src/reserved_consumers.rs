// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Reserved service-key consumer names.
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
//! A stored key that carries a reserved name its owner did not mint keeps
//! working; [`marked`] names the prefix so the key list and `noo cluster
//! verify` can ask for it to be re-issued.

use crate::routes::AppError;

/// The `code` of the refusal.
pub(crate) const CODE: &str = "consumer_name_reserved";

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

/// 400 [`CODE`] when a name taken from a request begins with a reserved
/// prefix. The message lists every reserved prefix: the CLI prints it as is.
pub(crate) fn refuse(consumer: &str) -> Result<(), AppError> {
    let Some((prefix, owner)) = reserved(consumer) else { return Ok(()) };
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

/// The reserved prefix of a STORED key that the prefix's owner did not mint,
/// or `None`. The owners' rows are known by what only they write: a self key
/// is bound to the account its name carries, a harness key is bound and
/// expires, the add-on caller key has one fixed name, no account and no
/// scopes. No other prefix is ever stored.
pub(crate) fn marked(consumer: &str, user_id: Option<&str>, has_scopes: bool, expires: bool) -> Option<&'static str> {
    let (prefix, _) = reserved(consumer)?;
    let by_owner = match prefix {
        "self:" => user_id.is_some_and(|u| {
            consumer == crate::repo::service_keys::unnamed_consumer(u)
                || consumer.starts_with(&crate::repo::service_keys::named_prefix(u))
        }),
        "harness:" => consumer.starts_with(crate::service_keys::DOOR_KEY_CONSUMER_PREFIX) && user_id.is_some() && expires,
        "addon-caller:" => consumer == crate::addon_auth::CALLER_CONSUMER && user_id.is_none() && !has_scopes,
        _ => false,
    };
    (!by_owner).then_some(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        for ok in ["laptop", "my-operator:x", "operatorx", "operator", "self", "selfish:x", "myself:x", "ci-bot", "svc:worker", "svc:rhaddon", "nodes", "é:x", ""] {
            assert!(refuse(ok).is_ok(), "{ok:?} must be allowed");
        }
    }

    /// Each owning code path still produces its own names, and its rows carry
    /// no mark.
    #[test]
    fn the_owning_paths_mint_their_own_names_unmarked() {
        use crate::repo::service_keys::consumer_of;
        assert_eq!(marked(&consumer_of("alice", None), Some("alice"), true, false), None);
        assert_eq!(marked(&consumer_of("alice", Some("laptop")), Some("alice"), true, false), None);
        let door = crate::service_keys::door_key_consumer("node_a", "3f2a9c10-aaaa");
        assert!(door.starts_with("harness:"));
        assert_eq!(marked(&door, Some("alice"), true, true), None);
        assert_eq!(marked(crate::addon_auth::CALLER_CONSUMER, None, false, false), None);
        assert_eq!(marked("svc:worker", None, true, false), None);
        assert_eq!(marked("ci-bot", Some("alice"), true, false), None);
    }

    #[test]
    fn a_stored_reserved_name_its_owner_did_not_mint_is_marked() {
        for (prefix, _) in RESERVED {
            assert_eq!(marked(&format!("{prefix}x"), None, true, false), Some(*prefix));
        }
        assert_eq!(marked("operator:laptop", Some("alice"), true, false), Some("operator:"));
        assert_eq!(marked("self:alice", Some("bob"), true, false), Some("self:"), "another account's name");
        assert_eq!(marked("harness:node_a:3f2a9c10", Some("alice"), true, false), Some("harness:"), "a standing key");
    }

    /// Both routes that mint under a name from the request check it before
    /// they insert a row.
    #[test]
    fn issue_and_rotate_check_the_name_before_minting() {
        let own = crate::test_src::own_code(include_str!("routes/users.rs"));
        for (marker, call) in [
            ("async fn service_key_issue(", "crate::reserved_consumers::refuse(&body.consumer)?"),
            ("async fn service_key_rotate(", "crate::reserved_consumers::refuse(&consumer)?"),
        ] {
            let body = crate::test_src::fn_body(&own, marker);
            let check = body.find(call).unwrap_or_else(|| panic!("{marker} no longer checks the consumer name"));
            assert!(check < body.find("insert_key(").expect("the mint"), "{marker}: the check comes first");
        }
        assert_eq!(own.matches("insert_key(").count(), 3, "insert_key (its definition, issue, rotate) has a new caller: does it check the name?");
    }
}
