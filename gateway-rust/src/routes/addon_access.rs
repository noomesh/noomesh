// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The admin side of add-on access (noomesh-internal f99): read and change
//! who may use each feature an add-on declares, see what one person may use,
//! and name the super admins. The console's "Add-on access" page and the CLI
//! use these routes; there is no second write path.
//!
//! - `GET  /api/addons/{addon}/access`: the add-on's features, every setting,
//!   and the super admins. Operator or above.
//! - `PUT  /api/addons/{addon}/access`: `{feature, subject, value: on|off|inherit,
//!   reason?}`. Admin; a setting that covers an admin is a super admin's, and
//!   turning one off takes a reason (`addon_access::check_change`). Audited
//!   (`addon_access_set`).
//! - `GET  /api/security/users/{username}/addon-access`: every declared
//!   feature of every add-on, on or off for that account, and the setting
//!   that decided it. Operator or above.
//! - `PUT  /api/security/users/{username}/super-admin`: `{on, reason,
//!   password}`. A super admin only, re-entering their own password; never an
//!   agent or door token; never leaves the install without a super admin.
//!   A wrong password counts toward the account's login lockout. Audited
//!   (`super_admin_set`).
//!
//! Enforcement on the add-on's own routes is not here: it is the one check
//! `addon_access::decide` feeds (f99 PR 3).

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    routing::{get, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{AppError, AppResult};
use crate::addon_access::{self, Change, Facts, SetTo, Subject};
use crate::audit::{AuditEvent, AuditKind};
use crate::auth::{account_of, Role};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/addons/{addon}/access", get(access_get).put(access_set))
        .route("/api/security/users/{username}/addon-access", get(person_view))
        .route("/api/security/users/{username}/super-admin", put(super_admin_set))
}

/// A write takes effect on the next request: reload the settings every check
/// reads. A failed reload leaves the periodic one to catch up, and says so.
async fn reload_now(state: &AppState) {
    if let Err(e) = addon_access::reload(&state.db).await {
        tracing::warn!(error = %e, "addon_access_reload_after_write_failed: the change applies within the periodic re-read");
    }
}

fn db_err(e: sqlx::Error) -> AppError {
    AppError::Internal(format!("database: {e}"))
}

/// The registered add-on's manifest, or 404 naming why.
fn manifest_of(addon: &str) -> Result<crate::addon_proxy::AddonManifest, AppError> {
    crate::addon_registry::get(addon)
        .map(|e| e.manifest().clone())
        .ok_or_else(|| AppError::NotFound(format!("add-on {addon:?} is not registered on this gateway (`noo addons list`)")))
}

/// Does `feature` open a write route the add-on did not declare `owner_scoped`?
fn has_unscoped_write(m: &crate::addon_proxy::AddonManifest, feature: &str) -> bool {
    m.routes.iter().any(|r| {
        !r.internal
            && r.feature.as_deref() == Some(feature)
            && addon_manifest::is_write_method(&r.method)
            && !r.owner_scoped
    })
}

/// The facts `decide` needs about an account, read from the database.
async fn facts_of(state: &AppState, account: &str, super_admins: &[String]) -> Result<Facts, AppError> {
    let role = crate::repo::users::enabled_role(&state.db, account)
        .await
        .map_err(db_err)?
        .and_then(|r| r.parse::<Role>().ok());
    let teams = crate::repo::kb_grants::get_roles(&state.db, account)
        .await
        .map_err(db_err)?
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|r| r.as_str().and_then(|s| s.strip_prefix("team:")).map(str::to_string))
        .collect();
    Ok(Facts {
        account: Some(account.to_string()),
        key: None,
        role,
        teams,
        super_admin: super_admins.iter().any(|s| s == account),
    })
}

async fn access_get(
    State(state): State<Arc<AppState>>,
    _op: crate::authz::Operator,
    Path(addon): Path<String>,
) -> AppResult {
    let m = manifest_of(&addon)?;
    let settings: Vec<_> = crate::repo::addon_access::list(&state.db)
        .await
        .map_err(db_err)?
        .into_iter()
        .filter(|r| r.addon == addon)
        .collect();
    let declared: Vec<&str> = m.features.iter().map(|f| f.name.as_str()).collect();
    let features: Vec<Value> = m
        .features
        .iter()
        .map(|f| {
            let routes: Vec<&str> = m
                .routes
                .iter()
                .filter(|r| !r.internal && r.feature.as_deref() == Some(f.name.as_str()))
                .map(|r| r.name.as_str())
                .collect();
            json!({
                "name": f.name, "title": f.title, "description": f.description, "suggested": f.suggested,
                "delegate": f.delegate, "routes": routes,
                "ui": m.ui.as_ref().and_then(|u| u.feature.as_deref()) == Some(f.name.as_str()),
                "has_unscoped_write": has_unscoped_write(&m, &f.name),
            })
        })
        .collect();
    // A setting for a feature the add-on no longer declares opens nothing; it
    // is kept (a downgrade then upgrade does not lose it) and shown as stale.
    let stale: Vec<&str> = settings
        .iter()
        .filter(|r| !declared.contains(&r.feature.as_str()))
        .map(|r| r.feature.as_str())
        .collect();
    let super_admins = crate::repo::addon_access::super_admins(&state.db).await.map_err(db_err)?;
    Ok(Json(json!({
        "addon": addon,
        "legacy": m.features.is_empty(),
        "features": features,
        "settings": settings,
        "stale_features": stale,
        "super_admins": super_admins,
    })))
}

#[derive(Deserialize)]
struct SetBody {
    feature: String,
    subject: String,
    value: String,
    #[serde(default)]
    reason: Option<String>,
    /// `operator` (the default) or `accepted_suggestion` (`write_source`).
    #[serde(default)]
    source: Option<String>,
}

/// The `source` a write records. `operator`, the default, for any write.
/// `accepted_suggestion` only for turning a feature ON for the role the
/// add-on itself suggests it for (`user` or `operator`), so the audit column
/// can never claim a suggestion the add-on did not make (f99 3.2; the client
/// is not trusted for it). `migrated` is the migration's own and is refused
/// here like any other value.
fn write_source(requested: Option<&str>, feature: &str, suggested: &str, subject: &Subject, value: SetTo) -> Result<&'static str, String> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("operator") => Ok("operator"),
        Some("accepted_suggestion") => {
            let role = match suggested {
                "user" => Some(Role::User),
                "operator" => Some(Role::Operator),
                _ => None,
            };
            let Some(role) = role else {
                return Err(format!(
                    "source accepted_suggestion: the add-on suggests {feature:?} for {suggested:?}, so there is no suggestion to accept"
                ));
            };
            if value == SetTo::On && *subject == Subject::Role(role) {
                Ok("accepted_suggestion")
            } else {
                Err(format!(
                    "source accepted_suggestion: the add-on suggests {feature:?} for {suggested}, so the only write it can record is \
                     value on for role:{suggested}"
                ))
            }
        }
        Some(other) => Err(format!("source {other:?}: use operator (the default) or accepted_suggestion")),
    }
}

async fn access_set(
    State(state): State<Arc<AppState>>,
    admin: crate::authz::Admin,
    Path(addon): Path<String>,
    Json(body): Json<SetBody>,
) -> AppResult {
    crate::person_gate::require_person(&state.db, Some(&admin.0), "setting add-on access").await?;
    let by = account_of(admin.sub()).to_string();
    let m = manifest_of(&addon)?;
    if m.features.is_empty() {
        return Err(AppError::BadRequest(format!(
            "{addon} declares no features yet: its routes keep their own min_role until it ships a manifest with features"
        )));
    }
    let feature = body.feature.trim();
    if m.feature(feature).is_none() {
        return Err(AppError::BadRequest(format!(
            "{addon} declares no feature {feature:?} (GET /api/addons/{addon}/access lists them)"
        )));
    }
    let subject = Subject::parse(body.subject.trim()).map_err(AppError::BadRequest)?;
    let value = SetTo::parse(body.value.trim()).map_err(AppError::BadRequest)?;
    let suggested = m.feature(feature).map(|f| f.suggested.as_str()).unwrap_or("none");
    let source = write_source(body.source.as_deref(), feature, suggested, &subject, value).map_err(AppError::BadRequest)?;
    let covers_admin = match &subject {
        Subject::Role(r) => *r == Role::Admin,
        Subject::User(u) => {
            let role = crate::repo::users::role_of(&state.db, u).await.map_err(db_err)?;
            let Some(role) = role else {
                return Err(AppError::BadRequest(format!("no account {u:?}")));
            };
            role == "admin"
        }
        Subject::Team(t) => {
            if !crate::repo::kb_grants::team_exists(&state.db, t).await.map_err(db_err)? {
                return Err(AppError::BadRequest(format!("no team {t:?} (`noo security team list`)")));
            }
            false
        }
        Subject::Key(_) => false,
    };
    let super_admins = crate::repo::addon_access::super_admins(&state.db).await.map_err(db_err)?;
    let reason = body.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    let change = Change {
        covers_admin,
        has_unscoped_write: has_unscoped_write(&m, feature),
        by_super_admin: addon_access::acts_as_super_admin(Role::Admin, &by, &super_admins),
        reason: reason.map(str::to_string),
    };
    addon_access::check_change(&subject, value, &change).map_err(AppError::Forbidden)?;
    let subject_s = subject.as_string();
    let before = crate::repo::addon_access::list(&state.db)
        .await
        .map_err(db_err)?
        .into_iter()
        .find(|r| r.addon == addon && r.feature == feature && r.subject == subject_s)
        .map(|r| if r.allowed { "on" } else { "off" })
        .unwrap_or("inherit");
    match value {
        SetTo::Inherit => {
            crate::repo::addon_access::clear(&state.db, &addon, feature, &subject_s).await.map_err(db_err)?;
        }
        SetTo::On | SetTo::Off => {
            crate::repo::addon_access::set(&state.db, &addon, feature, &subject_s, value == SetTo::On, &by, source, reason)
                .await
                .map_err(db_err)?;
        }
    }
    reload_now(&state).await;
    let after = body.value.trim();
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::AddonAccessSet, &by, &format!("addon:{addon}")).details(json!({
            "addon": addon, "feature": feature, "subject": subject_s, "from": before, "to": after, "reason": reason,
            "source": source,
        })),
    )
    .await;
    tracing::info!(addon = %addon, feature, subject = %subject_s, from = before, to = after, by = %by, "addon_access_set");
    Ok(Json(json!({"addon": addon, "feature": feature, "subject": subject_s, "from": before, "to": after, "source": source})))
}

async fn person_view(
    State(state): State<Arc<AppState>>,
    _op: crate::authz::Operator,
    Path(username): Path<String>,
) -> AppResult {
    let account = username.trim();
    if !crate::repo::users::exists(&state.db, account).await.map_err(db_err)? {
        return Err(AppError::NotFound(format!("no account {account:?}")));
    }
    let super_admins = crate::repo::addon_access::super_admins(&state.db).await.map_err(db_err)?;
    let facts = facts_of(&state, account, &super_admins).await?;
    let settings: Vec<_> = crate::repo::addon_access::list(&state.db)
        .await
        .map_err(db_err)?
        .iter()
        .map(|r| r.setting())
        .collect();
    let mut addons: Vec<Value> = Vec::new();
    for entry in crate::addon_registry::all() {
        let m = entry.manifest();
        let features: Vec<Value> = m
            .features
            .iter()
            .map(|f| {
                let d = addon_access::decide(&settings, &m.addon, &f.name, &facts);
                json!({"feature": f.name, "title": f.title, "allowed": d.allowed, "decided_by": d.decided_by})
            })
            .collect();
        addons.push(json!({"addon": m.addon, "legacy": m.features.is_empty(), "features": features}));
    }
    addons.sort_by(|a, b| a["addon"].as_str().cmp(&b["addon"].as_str()));
    Ok(Json(json!({
        "account": account,
        "role": facts.role.map(Role::as_str),
        "teams": facts.teams,
        "super_admin": facts.super_admin,
        "addons": addons,
    })))
}

#[derive(Deserialize)]
struct SuperAdminBody {
    on: bool,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    password: String,
}

/// Refuse a caller who is not a super admin, naming those who are.
fn require_super_admin(by: &str, super_admins: &[String]) -> Result<(), AppError> {
    if addon_access::acts_as_super_admin(Role::Admin, by, super_admins) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "only a super admin names super admins (the super admins: {})",
        super_admins.join(", ")
    )))
}

async fn super_admin_set(
    State(state): State<Arc<AppState>>,
    admin: crate::authz::Admin,
    Path(username): Path<String>,
    Json(body): Json<SuperAdminBody>,
) -> AppResult {
    let r = &admin.0;
    // A person's flag, set by a person: never an agent or a door's token.
    if r.act.is_some() || r.harness.is_some() {
        return Err(AppError::Forbidden(
            "a super admin is named by a person signed in directly, not by an agent or door token".into(),
        ));
    }
    let by = account_of(&r.sub).to_string();
    let super_admins = crate::repo::addon_access::super_admins(&state.db).await.map_err(db_err)?;
    require_super_admin(&by, &super_admins)?;
    if body.reason.trim().is_empty() {
        return Err(AppError::BadRequest("a reason is required".into()));
    }
    // Fresh proof: the caller's own password, counted and locked like a login.
    super::core::require_own_password(&state, &by, &body.password, "re-enter your own password to change super admins").await?;
    let target = username.trim();
    // One change of the set at a time: who is a super admin is read again
    // under the lock, in the transaction that writes.
    let mut tx = state.db.begin().await.map_err(db_err)?;
    crate::repo::addon_access::lock_super_admins(&mut *tx).await.map_err(db_err)?;
    let super_admins = crate::repo::addon_access::super_admins(&mut *tx).await.map_err(db_err)?;
    require_super_admin(&by, &super_admins)?;
    let role = crate::repo::users::enabled_role(&mut *tx, target).await.map_err(db_err)?;
    if body.on && role.as_deref() != Some("admin") {
        return Err(AppError::BadRequest(format!(
            "{target} is not an enabled admin: make the account an admin first"
        )));
    }
    if !body.on && addon_access::is_last_super_admin(target, &super_admins) {
        return Err(AppError::Conflict(format!(
            "{target} is the last super admin; name another one first"
        )));
    }
    let was = super_admins.iter().any(|s| s == target);
    // The first explicit change on an install with no flag yet keeps the
    // admins who were super admins implicitly.
    crate::repo::addon_access::flag_implicit_super_admins(&mut *tx).await.map_err(db_err)?;
    let n = crate::repo::addon_access::set_super_admin(&mut *tx, target, body.on).await.map_err(db_err)?;
    if n == 0 {
        return Err(AppError::NotFound(format!("no account {target:?}")));
    }
    tx.commit().await.map_err(db_err)?;
    reload_now(&state).await;
    crate::audit::record(
        &state.db,
        AuditEvent::new(AuditKind::SuperAdminSet, &by, target)
            .details(json!({"from": was, "to": body.on, "reason": body.reason.trim()})),
    )
    .await;
    tracing::warn!(target, from = was, to = body.on, by = %by, "super_admin_set");
    Ok(Json(json!({"account": target, "super_admin": body.on, "was": was})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_suggestion_is_recorded_only_for_the_role_the_addon_suggests() {
        let user = Subject::parse("role:user").unwrap();
        let op = Subject::parse("role:operator").unwrap();
        // The default, and an explicit operator, on any write.
        assert_eq!(write_source(None, "converse", "user", &op, SetTo::Off), Ok("operator"));
        assert_eq!(write_source(Some("operator"), "converse", "user", &user, SetTo::On), Ok("operator"));
        assert_eq!(write_source(Some(" "), "converse", "user", &user, SetTo::On), Ok("operator"));
        // Exactly the suggestion, turned on.
        assert_eq!(write_source(Some("accepted_suggestion"), "converse", "user", &user, SetTo::On), Ok("accepted_suggestion"));
        assert_eq!(write_source(Some("accepted_suggestion"), "manage", "operator", &op, SetTo::On), Ok("accepted_suggestion"));
        // Anything else is refused, and the refusal names the declared suggestion.
        for (subject, value) in [(&op, SetTo::On), (&user, SetTo::Off), (&user, SetTo::Inherit)] {
            let e = write_source(Some("accepted_suggestion"), "converse", "user", subject, value).unwrap_err();
            assert!(e.contains("suggests \"converse\" for user") && e.contains("role:user"), "{e}");
        }
        let team = Subject::parse("team:studio").unwrap();
        assert!(write_source(Some("accepted_suggestion"), "converse", "user", &team, SetTo::On).is_err());
        for none in ["admin", "none", ""] {
            let e = write_source(Some("accepted_suggestion"), "manage", none, &user, SetTo::On).unwrap_err();
            assert!(e.contains("no suggestion to accept") && e.contains(&format!("{none:?}")), "{e}");
        }
        assert!(write_source(Some("migrated"), "converse", "user", &user, SetTo::On).unwrap_err().contains("use operator"));
    }

    #[test]
    fn the_write_records_the_source_it_validated() {
        let src = include_str!("addon_access.rs");
        let body = src.split("async fn access_set(").nth(1).unwrap().split("\nasync fn ").next().unwrap();
        let validated = ["write_source(body.source", ".as_deref()"].concat();
        assert!(body.contains(&validated), "access_set must validate the source");
        assert!(body.contains("value == SetTo::On, &by, source, reason"), "the store writes the validated source");
        let literal = ["&by, \"", "operator\", reason"].concat();
        assert!(!body.contains(&literal), "no hard-coded source left in the write");
    }

    fn manifest(v: Value) -> crate::addon_proxy::AddonManifest {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn a_feature_with_a_write_route_not_owner_scoped_is_flagged() {
        let m = manifest(json!({
            "version": 1, "addon": "evolve", "base_url_env": "NOO_EVOLVE_URL", "base_url_default": "https://noo-evolve:8090",
            "features": [{"name": "manage", "title": "Manage", "suggested": "operator"},
                         {"name": "mine", "title": "Mine", "suggested": "user"}],
            "routes": [
                {"name": "voices", "method": "PUT", "path": "/api/sample/voices", "feature": "manage"},
                {"name": "notes", "method": "POST", "path": "/api/sample/notes", "feature": "mine", "owner_scoped": true},
                {"name": "list", "method": "GET", "path": "/api/sample/list", "feature": "mine"}
            ]
        }));
        assert!(has_unscoped_write(&m, "manage"));
        assert!(!has_unscoped_write(&m, "mine"), "an owner_scoped write and a read do not count");
    }

    /// With no enabled admin flagged, every enabled admin is a super admin,
    /// and the first explicit change writes that set down before it applies.
    /// The flag counts only on an enabled admin.
    #[test]
    fn admins_count_as_super_admins_until_one_is_named() {
        let repo = include_str!("../repo/addon_access.rs");
        let read = repo.split("pub async fn super_admins").nth(1).unwrap().split("pub async fn").next().unwrap();
        assert!(read.contains("WHERE role = 'admin' AND NOT COALESCE(disabled, false)"), "{read}");
        assert!(read.contains("super_admin OR NOT EXISTS"), "{read}");
        assert!(read.contains("f.super_admin AND f.role = 'admin' AND NOT COALESCE(f.disabled, false)"), "{read}");
        let flag = repo.split("pub async fn flag_implicit_super_admins").nth(1).unwrap().split("pub async fn").next().unwrap();
        assert!(flag.contains("SET super_admin = true") && flag.contains("NOT EXISTS"), "a no-op once any is flagged");
        assert!(flag.contains("f.super_admin AND f.role = 'admin' AND NOT COALESCE(f.disabled, false)"), "{flag}");
    }

    #[test]
    fn only_a_super_admin_names_super_admins() {
        assert!(require_super_admin("ana", &["ana".to_string()]).is_ok());
        let e = require_super_admin("bo", &["ana".to_string()]).unwrap_err();
        assert!(matches!(&e, AppError::Forbidden(m) if m.contains("the super admins: ana")), "{e}");
    }

    /// The super-admin route proves the caller fresh and refuses tokens that
    /// do not name a person, before it writes anything.
    #[test]
    fn super_admin_changes_check_the_caller_before_writing() {
        let src = include_str!("addon_access.rs");
        let own = crate::test_src::own_code(src);
        let body = crate::test_src::fn_body(&own, "async fn super_admin_set(");
        let write = body.find("set_super_admin(").expect("the write");
        let own_password = "require_own_password(&state, &by, &body.password, \"re-enter your own password to change super admins\").await?;";
        for guard in ["r.act.is_some() || r.harness.is_some()", "require_super_admin(&by, &super_admins)?;", own_password, "is_last_super_admin(target, &super_admins)", "flag_implicit_super_admins("] {
            let at = body.find(guard).unwrap_or_else(|| panic!("{guard}"));
            assert!(at < write, "{guard} runs before the write");
        }
        // The set is read again under the lock, and written in that transaction.
        let lock = body.find("lock_super_admins(&mut *tx)").expect("takes the lock");
        assert!(body.find(own_password).unwrap() < lock, "no lock is held while a password is checked");
        for held in ["repo::addon_access::super_admins(&mut *tx)", "require_super_admin(&by, &super_admins)?;", "is_last_super_admin(", "set_super_admin(&mut *tx", "tx.commit()"] {
            assert!(body[lock + 1..].contains(held), "{held} runs under the lock");
        }
    }

    /// Through the route: the only super admin keeps the flag, also when they
    /// ask for it themselves with the right password. With two, one may go.
    /// Real schema; skips without a DSN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_last_super_admin_stays_through_the_route() {
        use crate::repo::addon_access::{flagged_accounts, set_super_admin};
        let _serial = crate::ops::tests::DB_LOCK.lock().await;
        let Some(db) = crate::ops::tests::scratch("super_admin_route").await else { return };
        let hash = bcrypt::hash("the right one", 4).unwrap();
        for name in ["erin", "frank"] {
            crate::repo::users::create(&db, name, &hash, &json!(["read", "write", "admin"]), None).await.unwrap();
        }
        set_super_admin(&db, "erin", true).await.unwrap();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let state = Arc::new(AppState::for_router_harness(&crate::config::AppConfig::default(), db.clone()).await.expect("state"));
        let erin_gives_it_up = || {
            let erin = crate::auth::RequesterCtx {
                sub: "erin".into(),
                scopes: vec!["read".into(), "write".into(), "admin".into()],
                role: Role::Admin,
                harness: None,
                act: None,
            };
            let body = SuperAdminBody { on: false, reason: "handing over".into(), password: "the right one".into() };
            super_admin_set(State(state.clone()), crate::authz::Admin(erin), Path("erin".to_string()), Json(body))
        };

        let refused = erin_gives_it_up().await;
        addon_access::unload_for_test();
        let e = refused.expect_err("the only super admin stays");
        assert!(matches!(&e, AppError::Conflict(m) if m.contains("erin is the last super admin")), "{e}");
        assert_eq!(flagged_accounts(&db).await.unwrap(), ["erin"], "the refusal changed nothing");

        set_super_admin(&db, "frank", true).await.unwrap();
        let done = erin_gives_it_up().await;
        addon_access::unload_for_test();
        assert_eq!(done.expect("one of two may go").0, json!({"account": "erin", "super_admin": false, "was": true}));
        assert_eq!(flagged_accounts(&db).await.unwrap(), ["frank"]);
    }
}
