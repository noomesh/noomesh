// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The `super admins` row: how many accounts are super admins, and whether
//! that is a number to keep. A super admin is managed only by a super admin,
//! so one among several admins is few (nobody else can help if that login is
//! lost, short of the controller host), and with none named every enabled
//! admin counts as one.
//!
//! An install with a single enabled admin is OK, named or not: that admin is
//! the super admin and there is nobody else to name. So is one with no account
//! yet: the first admin to sign in is its super admin.
//!
//! The input is what `noo security user list --json` prints (`GET
//! /api/security/users`): each account's `role`, `disabled` and stored
//! `super_admin` flag. The flag counts only on an enabled admin, the rule of
//! the gateway's `repo::addon_access::super_admins`. An unread list, or one
//! without the flag (an older gateway), is "cannot be checked", never OK.

use super::key_bindings::{why_unread, Read};
use super::{ok, warn, Check};
use serde_json::Value;

pub(crate) const ROW: &str = "super admins";

/// Finding codes (registered on the row in rows.rs).
pub(crate) const NONE_NAMED: &str = "none_named";
pub(crate) const ONLY_ONE: &str = "only_one";
pub(crate) const NOT_AN_ADMIN: &str = "not_an_admin";
pub(crate) const DISABLED: &str = "disabled";
pub(crate) const NO_ADMIN: &str = "no_admin";

const NAME_ONE: &str = "`noo security user super-admin <admin> on --reason <text>`";

fn flagged(u: &Value) -> bool {
    u["super_admin"].as_bool() == Some(true)
}

fn is_admin(u: &Value) -> bool {
    u["role"].as_str() == Some("admin")
}

fn is_disabled(u: &Value) -> bool {
    u["disabled"].as_bool() == Some(true)
}

fn names(users: &[Value], keep: impl Fn(&Value) -> bool) -> Vec<&str> {
    users.iter().filter(|u| keep(u)).filter_map(|u| u["username"].as_str()).collect()
}

/// The accounts that are super admins by name.
fn named(users: &[Value]) -> Vec<&str> {
    names(users, |u| flagged(u) && is_admin(u) && !is_disabled(u))
}

fn enabled_admins(users: &[Value]) -> Vec<&str> {
    names(users, |u| is_admin(u) && !is_disabled(u))
}

/// The findings, each with the accounts it names. Empty = nothing to warn about.
pub(crate) fn findings(users: &[Value]) -> Vec<(&'static str, Vec<&str>)> {
    let mut out = Vec::new();
    let named = named(users);
    match (named.len(), enabled_admins(users).len()) {
        (_, 0) if !users.is_empty() => out.push((NO_ADMIN, Vec::new())),
        (_, 0 | 1) => {}
        (0, _) => out.push((NONE_NAMED, Vec::new())),
        (1, _) => out.push((ONLY_ONE, named)),
        _ => {}
    }
    let stray = names(users, |u| flagged(u) && !is_admin(u));
    if !stray.is_empty() {
        out.push((NOT_AN_ADMIN, stray));
    }
    let off = names(users, |u| flagged(u) && is_admin(u) && is_disabled(u));
    if !off.is_empty() {
        out.push((DISABLED, off));
    }
    out
}

/// The row, from `user list --json`.
pub(crate) fn row(users: Read<'_>) -> Check {
    let listed = if users.0 == 0 { users.1["users"].as_array() } else { None };
    let Some(listed) = listed else {
        let (why, remedy) = why_unread("the account list", "noo security user list", users);
        return warn(ROW, format!("cannot be checked: {why}"), remedy);
    };
    if listed.iter().any(|u| !u["super_admin"].is_boolean()) {
        return warn(ROW, "cannot be checked: this gateway does not say who is a super admin", Some("noo upgrade --stack".into()));
    }
    let found = findings(listed);
    if found.is_empty() {
        return ok(ROW, match (listed.len(), enabled_admins(listed).as_slice()) {
            (0, _) => "no account yet; the first admin to sign in is the super admin".to_string(),
            (_, [only]) => format!("1: {only}, the only admin; a second person's admin account named with {NAME_ONE} is a way back in if that login is lost"),
            _ => {
                let named = named(listed);
                format!("{}: {}", named.len(), named.join(", "))
            }
        });
    }
    let mut parts = Vec::new();
    let mut fixes = Vec::new();
    for (code, who) in &found {
        if *code == NONE_NAMED {
            parts.push("none is named, so every admin counts as one".to_string());
            fixes.push(format!("name the ones you want, as an admin: {NAME_ONE}; the first naming flags every enabled admin, so turn the others off after it"));
        } else if *code == ONLY_ONE {
            parts.push(format!("only one: {}; if that login is lost, only the controller host can name another", who.join(", ")));
            fixes.push(format!("name a second person's admin account: {NAME_ONE}"));
        } else if *code == NO_ADMIN {
            parts.push("no enabled admin account, so nobody is a super admin".to_string());
            fixes.push("on the controller: `noo security admin-password reset`".to_string());
        } else if *code == DISABLED {
            parts.push(format!("the flag is on a disabled account, where it does not count until the account is enabled: {}", who.join(", ")));
            fixes.push(format!("enable it, or take the flag off: `noo security user super-admin {} off --reason <text>`", who[0]));
        } else {
            parts.push(format!("the flag is on an account that is not an admin, where it does not count: {}", who.join(", ")));
            fixes.push(format!("take it off: `noo security user super-admin {} off --reason <text>`", who[0]));
        }
    }
    warn(ROW, parts.join("; "), Some(fixes.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::cluster_verify::Verdict;
    use serde_json::json;

    fn user(name: &str, role: &str, disabled: bool, flag: bool) -> Value {
        json!({"username": name, "role": role, "disabled": disabled, "super_admin": flag})
    }

    fn run(users: &[Value]) -> Check {
        row((0, &json!({"users": users}), ""))
    }

    fn codes(users: &[Value]) -> Vec<&'static str> {
        findings(users).into_iter().map(|(c, _)| c).collect()
    }

    #[test]
    fn two_named_super_admins_are_ok_and_listed() {
        let c = run(&[user("alice", "admin", false, true), user("bob", "admin", false, true), user("carol", "admin", false, false)]);
        assert_eq!(c.verdict, Verdict::Ok, "{}", c.detail);
        assert_eq!(c.detail, "2: alice, bob");
    }

    #[test]
    fn none_named_warns() {
        let users = [user("alice", "admin", false, false), user("bob", "admin", false, false)];
        assert_eq!(codes(&users), vec![NONE_NAMED]);
        let c = run(&users);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("every admin counts as one"), "{}", c.detail);
        assert!(c.remedy.unwrap().contains(NAME_ONE));
    }

    #[test]
    fn only_one_warns_naming_it() {
        let users = [user("alice", "admin", false, true), user("bob", "admin", false, false)];
        assert_eq!(codes(&users), vec![ONLY_ONE]);
        let c = run(&users);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("only one: alice"), "{}", c.detail);
    }

    /// A new install: one admin, named by its first sign-in, or nobody yet.
    #[test]
    fn a_single_admin_and_an_empty_install_are_ok() {
        for flag in [true, false] {
            let c = run(&[user("alice", "admin", false, flag), user("dave", "user", false, false)]);
            assert_eq!(c.verdict, Verdict::Ok, "{}", c.detail);
            assert!(c.detail.starts_with("1: alice, the only admin;") && c.detail.contains(NAME_ONE), "{}", c.detail);
        }
        let c = run(&[]);
        assert_eq!(c.verdict, Verdict::Ok, "{}", c.detail);
        assert!(c.detail.contains("the first admin to sign in"), "{}", c.detail);
    }

    #[test]
    fn accounts_without_an_enabled_admin_warn() {
        let users = [user("alice", "admin", true, false), user("dave", "user", false, false)];
        assert_eq!(codes(&users), vec![NO_ADMIN]);
        let c = run(&users);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("no enabled admin account"), "{}", c.detail);
        assert!(c.remedy.unwrap().contains("noo security admin-password reset"));
    }

    #[test]
    fn a_disabled_super_admin_is_named_and_not_counted() {
        let users = [user("alice", "admin", false, true), user("bob", "admin", true, true)];
        assert_eq!(named(&users), vec!["alice"]);
        assert_eq!(codes(&users), vec![DISABLED]);
        let c = run(&users);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("on a disabled account") && c.detail.ends_with(": bob"), "{}", c.detail);
        assert!(c.remedy.unwrap().contains("super-admin bob off"));
    }

    /// A flagged operator beside one named admin does not make two.
    #[test]
    fn only_an_admin_is_counted() {
        let users = [user("alice", "admin", false, true), user("bob", "admin", false, false), user("olive", "operator", false, true)];
        assert_eq!(named(&users), vec!["alice"]);
        assert_eq!(codes(&users), vec![ONLY_ONE, NOT_AN_ADMIN]);
    }

    /// `noo cluster verify --controller` shows the row, from the account list.
    #[test]
    fn the_controller_checks_push_the_row() {
        let own = crate::test_src::own_code(include_str!("../cluster_verify.rs"));
        assert!(own.contains("checks.push(super_admins::row((uc, &users, &ue)));"));
    }

    #[test]
    fn a_flag_on_an_account_that_is_not_an_admin_warns() {
        let users = [user("alice", "admin", false, true), user("bob", "admin", false, true), user("olive", "operator", false, true)];
        assert_eq!(codes(&users), vec![NOT_AN_ADMIN]);
        let c = run(&users);
        assert_eq!(c.verdict, Verdict::Warn);
        assert!(c.detail.contains("not an admin, where it does not count: olive"), "{}", c.detail);
        assert!(c.remedy.unwrap().contains("super-admin olive off"));
    }

    #[test]
    fn an_unread_list_or_an_older_gateway_is_never_ok() {
        let c = row((1, &Value::Null, "boom"));
        assert!(c.verdict == Verdict::Warn && c.detail.starts_with("cannot be checked"), "{}", c.detail);
        assert!(c.remedy.unwrap().contains("`noo security user list`"));
        let c = run(&[json!({"username": "alice", "role": "admin", "disabled": false})]);
        assert!(c.verdict == Verdict::Warn && c.detail.starts_with("cannot be checked"), "{}", c.detail);
    }
}
