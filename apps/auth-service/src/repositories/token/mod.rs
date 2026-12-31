//! Queries against the `tokens` table.
//!
//! Each row stores the digest of a scoped token (password reset, etc.) together
//! with its owner, scope, and expiry. The raw token never reaches the database.
//!
//! Functions return [`ApiResult`] with database errors already mapped; an insert
//! maps a duplicate digest to [`ApiError::Conflict`] and a missing user to
//! [`ApiError::NotFound`].
//!
//! Does NOT belong here: signing or verifying tokens (see
//! [`crate::utils::jwt`]) and deciding whether a token is still valid — callers
//! check `scope`, `used_at`, and `expires_at`.

use crate::models::{Token, TokenScope};
use chrono::{DateTime, Utc};
use common::error::api::{ApiError, ApiResult};
use sqlx::PgExecutor;
use uuid::Uuid;

/// Inserts a scoped-token row and returns the created record.
///
/// `token_hash` is the hex SHA-256 of the token handed to the client. The raw
/// token is never stored, so it cannot be recovered from this row.
///
/// # Errors
///
/// - [`ApiError::Conflict`] when a row with the same `token_hash` already
///   exists.
/// - [`ApiError::NotFound`] when `user_id` does not exist (foreign-key
///   violation).
/// - [`ApiError::Internal`] for any other database failure.
pub async fn insert<'e, E>(
    executor: E,
    user_id: Uuid,
    token_scope: TokenScope,
    token_hash: &str,
    expires_at: DateTime<Utc>,
) -> ApiResult<Token>
where
    E: PgExecutor<'e>,
{
    sqlx::query_as::<_, Token>(
        "INSERT INTO tokens (user_id, scope, token_hash, expires_at) VALUES  ($1, $2, $3, $4) RETURNING *",
    )
    .bind(user_id)
    .bind(token_scope)
    .bind(token_hash)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(|e| super::map_insert_error(e, ApiError::conflict("token already exists")))
}

/// Fetches an unused token by its stored digest.
///
/// Rows with `used_at` already set are excluded by the query, so a token can
/// only match once even before the caller marks it used. Expiry is not checked
/// here — the caller compares `expires_at`.
///
/// # Errors
///
/// [`ApiError::Internal`] when the query fails. An unknown or already-used
/// digest is reported as `Ok(None)`, not an error.
pub async fn find_by_token_hash<'e, E>(executor: E, token_hash: &str) -> ApiResult<Option<Token>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, Token>(
            "SELECT * FROM tokens WHERE token_hash = $1 AND used_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(executor)
        .await?,
    )
}

/// Marks a token as used by setting `used_at` and returns the number of rows
/// changed.
///
/// `0` means the digest is unknown or was already used; callers must treat that
/// as an invalid token so a consumed token cannot be reused.
///
/// # Errors
///
/// [`ApiError::Internal`] when the update fails.
pub async fn use_token<'e, E>(executor: E, token_hash: &str) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query(
        "UPDATE tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    )
        .bind(token_hash)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}

/// Permanently removes a token row and returns the number of rows deleted.
///
/// # Errors
///
/// [`ApiError::Internal`] when the delete fails. An unknown id returns
/// `Ok(0)`.
pub async fn delete_by_id<'e, E>(executor: E, id: Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("DELETE FROM tokens WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}

/// Deletes every token owned by a user and returns the number of rows removed.
///
/// # Errors
///
/// [`ApiError::Internal`] when the delete fails. A user with no tokens returns
/// `Ok(0)`.
pub async fn delete_all_by_user_id<'e, E>(executor: E, user_id: &Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("DELETE FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}
