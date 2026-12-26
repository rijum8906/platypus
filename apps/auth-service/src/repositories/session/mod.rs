//! Queries against the `sessions` table.
//!
//! Does NOT belong here: deciding whether a session is still usable (callers
//! check `revoked_at` and `expires_at`), whether a client IP may be trusted (see
//! [`crate::extractor::request_context::RequestContext::effective_ip`]), or
//! generating tokens — this layer only stores digests it is handed.

use std::net::IpAddr;

use sqlx::{
    Column, PgPool, Postgres, QueryBuilder,
    types::{
        Uuid,
        chrono::{DateTime, Utc},
        ipnetwork::IpNetwork,
    },
};

use crate::models::Session;

/// Column used to sort session listings, newest value first.
pub enum OrderBy {
    /// Sort by when the session was created.
    CreatedAt,
    /// Sort by when the session expires.
    ExpiresAt,
    /// Sort by when the session was last touched.
    UpdatedAt,
}

impl OrderBy {
    /// Returns the SQL column name for this sort key.
    ///
    /// The name is a fixed string from this enum, never caller input, so it is
    /// safe to push into a query.
    pub fn column(&self) -> &str {
        match &self {
            OrderBy::CreatedAt => "created_at",
            OrderBy::ExpiresAt => "expires_at",
            OrderBy::UpdatedAt => "updated_at",
        }
    }
}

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
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Session> {
    sqlx::query_as::<_, Session>(
        "INSERT INTO sessions
             (user_id, refresh_token_hash, user_agent, device_id, peer_ip, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING *",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(user_agent)
    .bind(device_id)
    .bind(IpNetwork::from(peer_ip))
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
    sqlx::query_as::<_, Session>("SELECT * FROM sessions WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Fetches a session by primary key, but only if it belongs to `user_id`.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown id or a session
/// owned by another user is reported as `Ok(None)`, not an error.
pub async fn find_by_id_and_user_id(
    pool: &PgPool,
    id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as::<_, Session>("SELECT * FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(id)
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
    sqlx::query_as::<_, Session>("SELECT * FROM sessions WHERE refresh_token_hash = $1")
        .bind(refresh_token_hash)
        .fetch_optional(pool)
        .await
}

/// Fetches sessions owned by a user, sorted by `order_by` (descending) then id.
///
/// `is_revoked` chooses which rows are returned: `true` returns only revoked
/// sessions, `false` returns only sessions with `revoked_at IS NULL`. Expired
/// sessions are not filtered out, so active callers should also compare
/// [`Session::expires_at`] with the current time. A negative `limit` or `offset`
/// is clamped to zero.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown or session-less
/// user is reported as an empty vector, not an error.
pub async fn find_many_by_user_id(
    pool: &PgPool,
    user_id: Uuid,
    is_revoked: bool,
    order_by: OrderBy,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<Session>> {
    let mut qb = QueryBuilder::<Postgres>::new("SELECT * FROM sessions WHERE user_id = ");
    qb.push_bind(user_id);
    if is_revoked {
        qb.push(" AND revoked_at IS NOT NULL ORDER BY ");
    } else {
        qb.push(" AND revoked_at IS NULL ORDER BY ");
    }
    qb.push(order_by.column());
    qb.push(" DESC, id ASC LIMIT ");
    qb.push_bind(limit.max(0));
    qb.push(" OFFSET ");
    qb.push_bind(offset.max(0));

    qb.build_query_as::<Session>().fetch_all(pool).await
}

/// Permanently removes a session row and returns the number of rows deleted.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the delete. An unknown id returns
/// `Ok(0)`.
pub async fn delete_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;

    Ok(res.rows_affected())
}

/// Deletes all sessions owned by a user and returns the number of rows removed.
///
/// `revoked_only` restricts the delete to sessions that already have
/// `revoked_at` set; `false` removes active sessions as well.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the delete. A user with no matching
/// sessions returns `Ok(0)`.
pub async fn delete_all_by_user_id(
    pool: &PgPool,
    user_id: &Uuid,
    revoked_only: bool,
) -> sqlx::Result<u64> {
    let sql = match revoked_only {
        true => " DELETE FROM sessions WHERE user_id = $1 AND revoked_at IS NOT NULL",
        false => " DELETE FROM sessions WHERE user_id = $1",
    };

    let res = sqlx::query(sql).bind(user_id).execute(pool).await?;

    Ok(res.rows_affected())
}

/// Marks a session revoked if it belongs to `user_id` and is not already revoked.
///
/// Ownership is enforced in the `WHERE` clause, so the check and the update are
/// one statement with no gap between them. Returns the number of rows updated:
/// `0` means the id is unknown, owned by another user, or already revoked.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the update.
pub async fn revoke_by_id_and_user_id(pool: &PgPool, id: Uuid, user_id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at is NULL")
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(res.rows_affected())
}

pub async fn revoke_all_active_by_user_id(pool: &PgPool, user_id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}
