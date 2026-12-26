// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Host-level access to the gateway's accounts — no login, no shared secret.
//!
//! Two jobs must work on a controller where nobody holds a login:
//!
//! - **the onboard wizard on a re-run** that has no password in hand (a
//!   `--non-interactive` run, or the operator declined to type it) but must
//!   still mint the stack's service keys and write the hardened posture;
//! - **recovering the admin account**: a lost password, a locked or disabled
//!   account, or no admin row at all (`noo security admin-password reset`).
//!
//! Both used to lean on the controller's shared secret (`cli-onboard`,
//! `--break-glass`). That is gone
//! by design (no break-glass; recovery uses the same path end users see).
//! What replaces it is the access
//! the controller HOST already has: `docker exec <postgres> psql` as the
//! database's own superuser, over the container's unix socket — the same
//! path `noo db status` and `noo security secrets rotate` use.
//!
//! **The threat model, stated once.** Anyone who is root on the controller,
//! or is the operator account there (docker group), already owns the
//! install: the CA key, the sops age key, and this database. Nothing here
//! adds to that: it needs exactly that access, and it is not reachable from
//! the network — a request to the gateway can neither write a ticket nor
//! reset a password. The one thing the gateway accepts that it did not
//! before is `grant_type=host_ticket` at `/auth/token`, and only a ticket
//! whose hash THIS host wrote into `noo_host_login_tickets`: 256 random
//! bits, five minutes, one use, for one named account.

use sha2::{Digest, Sha256};

use crate::Globals;

/// The gateway's grant (`routes/core.rs::HOST_TICKET_GRANT`).
pub const HOST_TICKET_GRANT: &str = "host_ticket";
/// Every ticket starts with this, so a log scrubber can recognise one.
pub const TICKET_PREFIX: &str = "noo-ht-";
/// How long a ticket lives. It is exchanged within the second it is minted.
pub const TICKET_TTL_MINUTES: u32 = 5;
/// The scopes a recreated admin row carries (`repo::users::create` derives
/// `role = admin` from the same set).
const ADMIN_SCOPES: &str = r#"["read","write","admin"]"#;

/// Where the gateway's database is, from the controller's side.
#[derive(Debug, Clone)]
pub(crate) struct HostDb {
    pub container: String,
    pub superuser: String,
    pub db: String,
}

impl HostDb {
    /// The same resolution `noo security secrets rotate` uses.
    pub fn resolve() -> Self {
        crate::envfile::ensure_repo_env();
        HostDb {
            container: std::env::var("PGCONTAINER").unwrap_or_else(|_| crate::envfile::container("postgres")),
            superuser: std::env::var("POSTGRES_USER").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "noo".into()),
            db: crate::commands::secrets::postgres_db(),
        }
    }

    /// Does this database have the super-admin flag (migration 104)? `None`
    /// when it could not be asked. No account name is in the statement.
    pub fn has_super_admin_flag(&self) -> Option<bool> {
        let ask = ["exec", self.container.as_str(), "psql", "-X", "-w", "-U", self.superuser.as_str(), "-d", self.db.as_str(), "-tAc", HAS_FLAG_SQL];
        match crate::bounded::docker(&ask, std::time::Duration::from_secs(10)) {
            crate::bounded::Bounded::Answered(out) if out.status.success() => yes_or_no(&String::from_utf8_lossy(&out.stdout)),
            _ => None,
        }
    }

    fn run(&self, sql: &str) -> Result<(), String> {
        #[cfg(test)]
        if let Some(()) = TEST_SQL.with(|t| t.borrow_mut().as_mut().map(|v| v.push(sql.to_string()))) {
            return Ok(());
        }
        crate::commands::secrets::psql_stdin(&self.container, &self.superuser, &self.db, sql).map_err(|e| {
            format!(
                "could not write to the gateway's database through `docker exec {} psql` ({e}) — this \
                 runs on the controller host, as root or an account in the docker group",
                self.container
            )
        })
    }
}

#[cfg(test)]
thread_local! {
    /// In-process tests capture the SQL instead of running `docker exec`.
    /// `Some` = capture on this thread; `None` (the default) = really run.
    pub(crate) static TEST_SQL: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

/// The same table [`SEARCH_PATH`] resolves to, and the same column test as
/// [`reset_admin_sql`].
const HAS_FLAG_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_attribute \
     WHERE attrelid = COALESCE(to_regclass('mesh.noo_users'), to_regclass('public.noo_users')) \
     AND attname = 'super_admin' AND NOT attisdropped)";

/// psql's boolean; anything else is no answer.
fn yes_or_no(out: &str) -> Option<bool> {
    match out.trim() {
        "t" => Some(true),
        "f" => Some(false),
        _ => None,
    }
}

/// An account name safe to put in SQL and in a log line.
pub(crate) fn validate_account(account: &str) -> Result<(), String> {
    let ok = !account.is_empty()
        && account.len() <= 64
        && account.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if ok {
        Ok(())
    } else {
        Err(format!("'{account}' is not an account name (letters, digits, . _ - @; at most 64)"))
    }
}

fn quote(v: &str) -> String {
    crate::commands::secrets::sql_quote(v)
}

/// The mesh tables live in schema `mesh` on a fresh install and `public` on
/// a legacy one — the gateway pins the same path for its own pool.
const SEARCH_PATH: &str = "SET search_path TO mesh, public;\n";

/// The SQL that records one ticket. Only the sha256 of the ticket is in it.
pub(crate) fn ticket_sql(hash: &str, account: &str, purpose: &str) -> String {
    format!(
        "{SEARCH_PATH}INSERT INTO noo_host_login_tickets (token_hash, username, purpose, expires_at) \
         VALUES ({}, {}, {}, now() + interval '{TICKET_TTL_MINUTES} minutes');\n",
        quote(hash),
        quote(account),
        quote(purpose)
    )
}

/// sha256 hex, the gateway's `auth_refresh::hash_token`.
pub(crate) fn ticket_hash(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Mint a one-time ticket for `account` and return it. Never printed.
pub(crate) fn mint_ticket(db: &HostDb, account: &str, purpose: &str) -> Result<String, String> {
    validate_account(account)?;
    let raw = format!("{TICKET_PREFIX}{}", crate::onboard::util::token_urlsafe(32));
    db.run(&ticket_sql(&ticket_hash(&raw), account, purpose))?;
    Ok(raw)
}

/// Log the CLI in as `account` with a fresh host ticket, storing the
/// credential exactly as `noo auth login` does. `Ok(subject)`.
pub(crate) fn login_with_ticket(g: &Globals, account: &str, purpose: &str) -> Result<String, String> {
    let ticket = mint_ticket(&HostDb::resolve(), account, purpose)?;
    crate::commands::auth::login_with_host_ticket(g, account, &ticket)
}

/// The SQL that makes `account` a working admin with `bcrypt_hash` as its
/// password: created when the row is missing, and otherwise re-enabled,
/// unlocked and given back the admin tier. One transaction.
///
/// The same transaction ENDS the account's sessions, because a password reset
/// that leaves yesterday's bearer working is not a reset: it revokes every
/// refresh token and writes the durable "not before" floor the gateway reads
/// (`gateway-rust/src/session_floor.rs`, table `noo_session_floors`, migration
/// 095). The floor is in MILLISECONDS (`floor_ms`), `now + 1 ms` like an operator account change, and lives
/// `floor_ttl_secs` (one access-token lifetime plus margin). A running gateway
/// adopts it within its Postgres re-read interval (5 s); one that is down
/// loads it at boot. This path deliberately does not call the gateway: the
/// reset must work with no login, no secret and the gateway down. The floor
/// row is written only when migration 095's table exists: this connection is
/// not the role that owns the schema, so creating the table here could leave
/// it owned by a role the gateway cannot read. Against an unmigrated database
/// the password still resets and the refresh tokens are still revoked;
/// already-issued access tokens then last until they expire (15 minutes by
/// default), as before this change.
///
/// The account is also named a super admin, in the same transaction: a super
/// admin is managed only by a super admin, so an install where none can sign
/// in gets one back here. Nobody else's flag changes. The column is migration
/// 104's; without it the block does nothing, like the floor.
pub(crate) fn reset_admin_sql(account: &str, bcrypt_hash: &str, floor_ttl_secs: i64) -> String {
    let (u, h) = (quote(account), quote(bcrypt_hash));
    format!(
        "{SEARCH_PATH}BEGIN;\n\
         INSERT INTO noo_users (username, hashed_password, scopes, disabled, failed_login_count, org_id, role) \
         VALUES ({u}, {h}, '{ADMIN_SCOPES}'::jsonb, false, 0, 'default', 'admin') \
         ON CONFLICT (username) DO UPDATE SET \
         hashed_password = EXCLUDED.hashed_password, password_changed_at = now(), \
         failed_login_count = 0, locked_until = NULL, disabled = false, \
         scopes = CASE WHEN COALESCE(noo_users.scopes, '[]'::jsonb) @> '[\"admin\"]'::jsonb \
         THEN noo_users.scopes ELSE '{ADMIN_SCOPES}'::jsonb END, \
         role = 'admin';\n\
         DO $super$ BEGIN IF EXISTS (SELECT 1 FROM pg_attribute \
         WHERE attrelid = to_regclass('noo_users') AND attname = 'super_admin' AND NOT attisdropped) THEN \
         UPDATE noo_users SET super_admin = true WHERE username = {u}; \
         END IF; END $super$;\n\
         UPDATE noo_refresh_tokens SET revoked_at = now() WHERE user_id = {u} AND revoked_at IS NULL;\n\
         DO $floor$ BEGIN IF to_regclass('noo_session_floors') IS NOT NULL THEN \
         INSERT INTO noo_session_floors (account, floor_ms, expires_at) \
         VALUES ({u}, (extract(epoch FROM clock_timestamp()) * 1000)::bigint + 1, now() + interval '{floor_ttl_secs} seconds') \
         ON CONFLICT (account) DO UPDATE SET \
         floor_ms = GREATEST(noo_session_floors.floor_ms, EXCLUDED.floor_ms), \
         expires_at = GREATEST(noo_session_floors.expires_at, EXCLUDED.expires_at); \
         END IF; END $floor$;\n\
         COMMIT;\n"
    )
}

/// How long a floor row stays: the gateway's `session_floor::floor_ttl_secs`
/// (the longest access token, never under 15 minutes, plus 5 minutes). Read
/// from the same env var; an unreadable value falls back to the default.
pub(crate) fn floor_ttl_secs() -> i64 {
    let mins = std::env::var("NOO_TOKEN_EXPIRE_MINUTES").ok().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(15);
    mins.max(15) * 60 + 300
}

/// Write `account`'s new password straight into the gateway's database.
/// Works with the gateway down, with no admin row left, and on a locked or
/// disabled account.
pub(crate) fn reset_admin(db: &HostDb, account: &str, password: &str) -> Result<(), String> {
    validate_account(account)?;
    // bcrypt 0.15 has no non-truncating API (and the later one refuses exactly
    // 72 bytes, counting its NUL terminator), so enforce the 72-byte rule here.
    if let Some(why) = crate::password_policy::too_long_for_bcrypt(password) {
        return Err(why.to_string());
    }
    let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|e| format!("bcrypt: {e}"))?;
    db.run(&reset_admin_sql(account, &hash, floor_ttl_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_admin_refuses_over_72_bytes_before_touching_the_db() {
        let db = HostDb::resolve();
        for pw in ["x".repeat(73), "\u{20ac}".repeat(30)] {
            let e = reset_admin(&db, "admin", &pw).unwrap_err();
            assert_eq!(e, "Password is longer than 72 bytes; bcrypt would silently ignore the rest. Use 72 bytes or fewer.");
        }
    }

    #[test]
    fn an_old_hash_of_a_long_password_still_verifies() {
        // Hashed before the rule, with the truncating API: only the first 72
        // bytes counted. Verification is unchanged.
        let long = "y".repeat(80);
        let old = bcrypt::hash(&long, 4).unwrap();
        assert!(bcrypt::verify(&long, &old).unwrap());
        assert!(bcrypt::verify("y".repeat(72), &old).unwrap());
    }

    #[test]
    fn a_ticket_row_carries_only_the_hash() {
        let raw = format!("{TICKET_PREFIX}abc");
        let sql = ticket_sql(&ticket_hash(&raw), "admin", "onboard");
        assert!(!sql.contains(&raw), "the ticket itself must never reach psql: {sql}");
        assert!(sql.contains(&ticket_hash(&raw)));
        assert!(sql.contains("'admin'") && sql.contains("'onboard'"));
        assert!(sql.starts_with("SET search_path TO mesh, public;"), "{sql}");
        assert!(sql.contains("interval '5 minutes'"), "{sql}");
    }

    /// The gateway hashes a presented ticket with `auth_refresh::hash_token`
    /// (sha256, lowercase hex); the row must hold the same string.
    #[test]
    fn the_hash_is_the_gateways() {
        assert_eq!(ticket_hash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn the_reset_recreates_reenables_and_unlocks_the_admin() {
        let sql = reset_admin_sql("admin", "$2b$12$abcdefghijklmnopqrstuv", 1200);
        for needle in [
            "INSERT INTO noo_users",
            "ON CONFLICT (username) DO UPDATE",
            "disabled = false",
            "locked_until = NULL",
            "failed_login_count = 0",
            "role = 'admin'",
            "'$2b$12$abcdefghijklmnopqrstuv'",
            "BEGIN;",
            "COMMIT;",
        ] {
            assert!(sql.contains(needle), "missing {needle}: {sql}");
        }
    }

    /// A reset must end the account's sessions: the refresh chain is revoked
    /// and the durable floor is raised, in the SAME transaction as the new
    /// password (all or nothing), so the next gateway read honours it.
    #[test]
    fn the_reset_ends_the_accounts_sessions_in_the_same_transaction() {
        let sql = reset_admin_sql("admin", "$2b$12$abcdefghijklmnopqrstuv", 1200);
        let begin = sql.find("BEGIN;").unwrap();
        let commit = sql.find("COMMIT;").unwrap();
        for needle in [
            "UPDATE noo_refresh_tokens SET revoked_at = now() WHERE user_id = 'admin'",
            "IF to_regclass('noo_session_floors') IS NOT NULL THEN",
            "INSERT INTO noo_session_floors (account, floor_ms, expires_at)",
            "VALUES ('admin', (extract(epoch FROM clock_timestamp()) * 1000)::bigint + 1, now() + interval '1200 seconds')",
            "GREATEST(noo_session_floors.floor_ms, EXCLUDED.floor_ms)",
        ] {
            let at = sql.find(needle).unwrap_or_else(|| panic!("missing {needle}: {sql}"));
            assert!(begin < at && at < commit, "{needle} must sit inside the transaction");
        }
        assert!(!sql.contains("CREATE TABLE"), "the CLI must never create schema: {sql}");
    }

    /// The reset gives back a super admin: the flag is set for this account
    /// alone, in the transaction that sets the password, and only where the
    /// gateway's migration made the column.
    #[test]
    fn the_reset_restores_a_super_admin() {
        let sql = reset_admin_sql("alice", "$2b$12$abcdefghijklmnopqrstuv", 1200);
        let at = |s: &str| sql.find(s).unwrap_or_else(|| panic!("missing {s}: {sql}"));
        let set = at("UPDATE noo_users SET super_admin = true WHERE username = 'alice'; END IF; END $super$;");
        let column = at("WHERE attrelid = to_regclass('noo_users') AND attname = 'super_admin' AND NOT attisdropped) THEN");
        assert!(at("INSERT INTO noo_users") < column && column < set && set < at("COMMIT;"), "{sql}");
        assert_eq!(sql.matches("super_admin = true").count(), 1, "nobody else's flag changes: {sql}");
        let mig = include_str!("../../gateway-rust/src/mesh_migrate.rs");
        assert!(mig.contains("ALTER TABLE noo_users ADD COLUMN IF NOT EXISTS super_admin boolean"), "the gateway's column");
    }

    #[test]
    fn only_a_clear_answer_says_whether_the_flag_exists() {
        assert_eq!((yes_or_no("t\n"), yes_or_no("f\n"), yes_or_no("")), (Some(true), Some(false), None));
        assert!(HAS_FLAG_SQL.contains("attname = 'super_admin' AND NOT attisdropped"));
    }

    #[test]
    fn the_floor_row_lives_one_token_lifetime_and_never_under_the_default() {
        assert!(floor_ttl_secs() >= 15 * 60 + 300);
    }

    /// The gateway reads these columns; a rename on one side strands the floor.
    #[test]
    fn the_floor_table_matches_the_gateways_migration() {
        let mig = include_str!("../../gateway-rust/src/mesh_migrate.rs");
        let m = mig.split("revision: SESSION_FLOORS_REVISION").nth(1).expect("migration 095");
        for col in ["noo_session_floors", "account", "floor_ms", "expires_at"] {
            assert!(m.contains(col), "migration 095 lacks {col}");
        }
        let gw = include_str!("../../gateway-rust/src/session_floor.rs");
        assert!(gw.contains("floor_ms FROM noo_session_floors WHERE account = $1 AND expires_at > now()"));
        assert!(gw.contains("fn floor_ttl_secs() -> i64 {\n    crate::auth_refresh::default_access_minutes().max(15) * 60 + 300"));
    }

    /// The SQL is built by quoting, and the name is checked first: an
    /// account name is the one value here an operator types.
    #[test]
    fn account_names_are_checked_before_they_reach_sql() {
        for bad in ["", "a'b", "a b", "a;b", "x\\", &"a".repeat(65)] {
            assert!(validate_account(bad).is_err(), "{bad:?}");
        }
        for good in ["admin", "alice.b", "ops-1", "a_b", "me@example.com"] {
            assert!(validate_account(good).is_ok(), "{good}");
        }
    }

    /// The gateway's migration and this module name the same table and
    /// columns. A rename on one side would be a ticket nobody can spend.
    #[test]
    fn the_ticket_table_matches_the_gateways_migration() {
        let mig = include_str!("../../gateway-rust/src/mesh_migrate.rs");
        let m = mig.split("revision: \"081_host_login_tickets\"").nth(1).expect("migration 081");
        for col in ["noo_host_login_tickets", "token_hash", "username", "purpose", "expires_at", "used_at"] {
            assert!(m.contains(col), "migration 081 lacks {col}");
        }
        let core = include_str!("../../gateway-rust/src/routes/core.rs");
        assert!(core.contains(&format!("pub(crate) const HOST_TICKET_GRANT: &str = \"{HOST_TICKET_GRANT}\";")));
        assert!(core.contains("auth_refresh::hash_token(ticket.trim())"), "the gateway hashes the ticket as sha256 hex");
    }
}

/// bcrypt crate-upgrade guards (0.15 -> 0.19): hashes written by the old
/// crate must keep verifying, the cost factors must not drift, and the
/// >72-byte behaviour is pinned rather than left to the crate's defaults.
#[cfg(test)]
mod bcrypt_compat_tests {
    // Produced by bcrypt 0.15.1 `hash("correct horse battery staple", cost)`.
    const OLD_COST_11: &str = "$2b$11$r/NlN7sum.DHEUCYEdhb9uK5hVow8WKi9vIno9HNXaqfvQGp.ZZTC";
    const OLD_DEFAULT_COST: &str = "$2b$12$Esqeyv21p38BucQWsUKBn.nTByoyFKs2RERJFClQEgk8hwExmHx/K";
    // bcrypt 0.15.1 `hash("x" * 80, 6)`: the old crate truncated at 72 bytes.
    const OLD_LONG_COST_6: &str = "$2b$06$SSuCX5bo/IF9BiOaNUCp3uqm.r..iG03zNsNx/bvCJdnOXIhhgBTy";
    const PW: &str = "correct horse battery staple";

    #[test]
    fn hashes_made_by_bcrypt_0_15_still_verify_and_wrong_passwords_fail() {
        for h in [OLD_COST_11, OLD_DEFAULT_COST] {
            assert!(bcrypt::verify(PW, h).unwrap(), "old hash must verify: {h}");
            assert!(!bcrypt::verify("correct horse battery stapl3", h).unwrap());
            assert!(!bcrypt::verify("", h).unwrap());
        }
    }

    #[test]
    fn cost_factors_are_unchanged() {
        // reset_admin uses DEFAULT_COST (12 in 0.15); NATS users use 11.
        assert_eq!(bcrypt::DEFAULT_COST, 12);
        let h = bcrypt::hash(PW, bcrypt::DEFAULT_COST).unwrap();
        assert!(h.starts_with("$2b$12$"), "{h}");
        assert!(crate::commands::nats_users::nats_bcrypt(PW).unwrap().starts_with("$2b$11$"));
        assert!(bcrypt::verify(PW, &h).unwrap());
    }

    #[test]
    fn over_72_bytes_behaviour_matches_the_old_crate() {
        // Unchanged from 0.15: `hash` truncates at 72 bytes (an old hash of
        // 80 bytes verifies against the first 72 and no more). The CLI does
        // not add a length rule here; see followup i74.
        let long = "x".repeat(80);
        assert!(bcrypt::verify(&long, OLD_LONG_COST_6).unwrap());
        assert!(bcrypt::verify("x".repeat(72), OLD_LONG_COST_6).unwrap());
        assert!(!bcrypt::verify("x".repeat(71), OLD_LONG_COST_6).unwrap());
        // The non-truncating API refuses: that is what a hard rule would use.
        assert!(bcrypt::non_truncating_hash(&long, 4).is_err());
    }
}
