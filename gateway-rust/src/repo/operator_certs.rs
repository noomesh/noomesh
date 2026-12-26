// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Registered operator certificates (`noo_operator_certs`): one row per leaf,
//! keyed by its `x5t#S256` thumbprint. Who may register or revoke one is
//! decided in `routes/operator_certs.rs` and `operator_auth.rs`, which also
//! hold the registry read and the revoke statements.

/// Register a certificate for an account. A thumbprint already there is left
/// as it is, so a revoked one stays revoked.
pub async fn register(db: impl sqlx::PgExecutor<'_>, thumbprint: &str, operator: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO noo_operator_certs (thumbprint, operator) VALUES ($1, $2) ON CONFLICT (thumbprint) DO NOTHING")
        .bind(thumbprint)
        .bind(operator)
        .execute(db)
        .await
        .map(|_| ())
}

/// The account a registered certificate belongs to, live or revoked; `None`
/// for a thumbprint nobody registered.
pub async fn owner(db: impl sqlx::PgExecutor<'_>, thumbprint: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar::<_, String>("SELECT operator FROM noo_operator_certs WHERE thumbprint = $1")
        .bind(thumbprint)
        .fetch_optional(db)
        .await
}
