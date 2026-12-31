//! Queries against the `users` table.
//!
//! Functions return [`ApiResult`] with database errors already mapped: a
//! duplicate `email` or `username` becomes [`ApiError::AccountAlreadyExists`],
//! and any other database failure becomes [`ApiError::Internal`].
//!
//! Does NOT belong here: hashing or verifying passwords (see
//! [`crate::utils::password`]) and choosing the response for a missing user —
//! lookups return `Ok(None)` and the caller decides.

use common::error::api::{ApiError, ApiResult};
use sqlx::{PgExecutor, types::Uuid};

use crate::models::User;

/// Inserts a new account and returns the created row.
///
/// # Errors
///
/// - [`ApiError::AccountAlreadyExists`] when `email` or `username` is already
///   taken.
/// - [`ApiError::Internal`] for any other database failure.
pub async fn insert<'e, E>(
    executor: E,
    email: &str,
    username: &str,
    password_hash: &str,
) -> ApiResult<User>
where
    E: PgExecutor<'e>,
{
    sqlx::query_as::<_, User>(
        "INSERT INTO users (email, username, password_hash)
         VALUES ($1, $2, $3)
         RETURNING *",
    )
    .bind(email)
    .bind(username)
    .bind(password_hash)
    .fetch_one(executor)
    .await
    .map_err(|e| super::map_insert_error(e, ApiError::AccountAlreadyExists))
}

/// Fetches a user by primary key.
///
/// # Errors
///
/// [`ApiError::Internal`] when the query fails. A missing row is `Ok(None)`,
/// not an error.
pub async fn find_by_id<'e, E>(executor: E, id: Uuid) -> ApiResult<Option<User>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(executor)
            .await?,
    )
}

/// Fetches a user by email address.
///
/// The lookup is case-sensitive, matching the column's default collation; emails
/// are normalized before insert.
///
/// # Errors
///
/// [`ApiError::Internal`] when the query fails. An unknown email is
/// `Ok(None)` — callers turn that into a generic credentials error rather than a
/// distinct "user not found" response.
pub async fn find_by_email<'e, E>(executor: E, email: &str) -> ApiResult<Option<User>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(executor)
            .await?,
    )
}

/// Fetches a user by username.
///
/// The lookup is case-sensitive, matching the column's default collation.
///
/// # Errors
///
/// [`ApiError::Internal`] when the query fails. An unknown username is
/// `Ok(None)`, not an error.
pub async fn find_by_username<'e, E>(executor: E, username: &str) -> ApiResult<Option<User>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(executor)
            .await?,
    )
}

/// Replaces the stored password hash of the user with `id`.
///
/// Returns the number of rows updated; `0` means the user does not exist.
///
/// # Errors
///
/// [`ApiError::Internal`] when the update fails.
pub async fn update_password_hash_by_id<'e, E>(
    executor: E,
    id: Uuid,
    password_hash: &str,
) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(password_hash)
        .bind(id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}

/// Sets `email_verified_at` to the current time for the user with `id`.
///
/// Returns the number of rows updated; `0` means the user does not exist.
///
/// # Errors
///
/// [`ApiError::Internal`] when the update fails.
pub async fn mark_email_verified<'e, E>(executor: E, id: Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("UPDATE users SET email_verified_at = now() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}

/// Replaces the user's email and marks it verified.
///
/// Returns the number of rows updated; `0` means the user does not exist.
///
/// # Errors
///
/// - [`ApiError::AccountAlreadyExists`] when another account already uses the
///   new email.
/// - [`ApiError::Internal`] when the update fails.
pub async fn update_email_and_mark_verified<'e, E>(
    executor: E,
    id: Uuid,
    email: &str,
) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("UPDATE users SET email = $1, email_verified_at = now() WHERE id = $2")
        .bind(email)
        .bind(id)
        .execute(executor)
        .await
        .map_err(|e| super::map_insert_error(e, ApiError::AccountAlreadyExists))?;

    Ok(res.rows_affected())
}

/// Soft-deletes a user by setting `deleted_at = now()` and
/// `status = 'deleted'`, and returns the number of rows changed.
///
/// The row stays in the database so its email and username remain reserved.
///
/// # Errors
///
/// [`ApiError::Internal`] when the update fails. An unknown id returns
/// `Ok(0)`.
pub async fn soft_delete<'e, E>(executor: E, id: Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}

/// Permanently removes a user row and returns the number of rows deleted.
///
/// # Errors
///
/// [`ApiError::Internal`] when the delete fails. An unknown id returns
/// `Ok(0)`; dependent rows fail the delete if a foreign key rejects it.
pub async fn delete_by_id<'e, E>(executor: E, id: Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}
