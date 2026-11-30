//! Queries against the `sessions` table.
//!
//! Does NOT belong here: deciding whether a session is still usable (callers
//! check `revoked_at` and `expires_at`), whether a client IP may be trusted (see
//! [`crate::extractor::request_context::RequestContext::effective_ip`]), or
//! generating tokens — this layer only stores digests it is handed.

use std::net::IpAddr;

use sqlx::{
    PgPool,
    types::{
        Uuid,
        chrono::{DateTime, Utc},
        ipnetwork::IpNetwork,
    },
};

use crate::models::Session;

/// Stores a refresh-token digest as a new session and returns the created row.
///
/// `token_hash` is the hex SHA-256 of the opaque token handed to the client; the
/// token itself never reaches the database. `user_agent` and `device_id` are
/// metadata extracted from the request and may be absent.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the insert, including foreign-key
/// violations when `user_id` does not exist and unique-constraint violations on
/// `refresh_token_hash`.
#[allow(clippy::too_many_arguments)]
pub async fn insert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &str,
    user_agent: Option<&str>,
    device_id: Option<&str>,
    peer_ip: IpAddr,
    client_ip: Option<IpAddr>,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Session> {
    sqlx::query_as::<_, Session>(
        "INSERT INTO sessions
             (user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                   expires_at, revoked_at, created_at, updated_at",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(user_agent)
    .bind(device_id)
    .bind(IpNetwork::from(peer_ip))
    .bind(client_ip.map(IpNetwork::from))
    .bind(expires_at)
    .fetch_one(&mut **tx)
    .await
}

/// Fetches a session by primary key.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. A missing row is reported as
/// `Ok(None)`, not an error.
pub async fn find_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<Session>> {
    sqlx::query_as::<_, Session>(
        "SELECT id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                expires_at, revoked_at, created_at, updated_at
         FROM sessions
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Fetches an active session by primary key.
///
/// "Active" means the same thing here as in
/// [`find_active_by_user_id`]: `revoked_at` is `NULL` and `expires_at` is in the
/// future. Both conditions are checked by the database, so a revoked or expired
/// row is never reported as active.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. A missing, revoked, or expired
/// session is reported as `Ok(None)`, not an error.
pub async fn find_active_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<Session>> {
    sqlx::query_as::<_, Session>(
        "SELECT id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                expires_at, revoked_at, created_at, updated_at
         FROM sessions
         WHERE id = $1
           AND revoked_at IS NULL
           AND expires_at > now()",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Fetches a user's most recently created session.
///
/// A user can have several sessions, so this returns only the newest one.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. A user without sessions is
/// reported as `Ok(None)`, not an error.
pub async fn find_by_user_id(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Option<Session>> {
    sqlx::query_as::<_, Session>(
        "SELECT id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                expires_at, revoked_at, created_at, updated_at
         FROM sessions
         WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
}

/// Fetches a session by its stored refresh-token digest.
///
/// `refresh_token_hash` is unique, so at most one row matches. The caller is
/// responsible for hashing the presented token the same way `insert` expects.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown digest is reported
/// as `Ok(None)`, not an error.
pub async fn find_by_refresh_token_hash(
    pool: &PgPool,
    refresh_token_hash: &str,
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as::<_, Session>(
        "SELECT id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                expires_at, revoked_at, created_at, updated_at
         FROM sessions
         WHERE refresh_token_hash = $1",
    )
    .bind(refresh_token_hash)
    .fetch_optional(pool)
    .await
}

/// Fetches up to `limit` sessions owned by a user, newest first.
///
/// Revoked and expired sessions are included; callers that only want active
/// sessions should filter on [`Session::revoked_at`] and [`Session::expires_at`].
/// A non-positive `limit` returns no rows.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown or session-less
/// user is reported as an empty vector, not an error.
pub async fn find_many_by_user_id(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Session>> {
    sqlx::query_as::<_, Session>(
        "SELECT id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                expires_at, revoked_at, created_at, updated_at
         FROM sessions
         WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT $2",
    )
    .bind(user_id)
    .bind(limit.max(0))
    .fetch_all(pool)
    .await
}

/// Fetches a user's active sessions, newest first.
///
/// A session is active while `revoked_at` is `NULL` and `expires_at` is in the
/// future; both conditions are evaluated by the database so an expired row can
/// never be reported as active because of clock skew on the service host.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. A user without active sessions
/// is reported as an empty vector, not an error.
pub async fn find_active_by_user_id(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Vec<Session>> {
    sqlx::query_as::<_, Session>(
        "SELECT id, user_id, refresh_token_hash, user_agent, device_id, peer_ip, client_ip,
                expires_at, revoked_at, created_at, updated_at
         FROM sessions
         WHERE user_id = $1
           AND revoked_at IS NULL
           AND expires_at > now()
         ORDER BY created_at DESC, id DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
}

/// Marks a session as revoked. Idempotent: revoking twice is a no-op.
///
/// Returns the number of rows affected: `1` if the session existed (whether or
/// not it was already revoked, in which case `updated_at` is still bumped), `0`
/// if the id did not exist.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the update.
pub async fn revoke_by_id(pool: &PgPool, session_id: Uuid) -> sqlx::Result<u64> {
    let result = sqlx::query(
        "UPDATE sessions
         SET revoked_at = COALESCE(revoked_at, now()),
             updated_at = now()
         WHERE id = $1",
    )
    .bind(session_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Marks one of a user's sessions as revoked. Idempotent: revoking twice is a
/// no-op.
///
/// Scoping the update by `user_id` prevents one account from revoking another
/// account's session when it only knows the session id.
///
/// Returns the number of rows affected: `1` if the session exists and belongs to
/// `user_id`, `0` if the id is unknown or owned by someone else.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the update.
pub async fn revoke_by_id_and_user_id(
    pool: &PgPool,
    session_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<u64> {
    let result = sqlx::query(
        "UPDATE sessions
         SET revoked_at = COALESCE(revoked_at, now()),
             updated_at = now()
         WHERE id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
