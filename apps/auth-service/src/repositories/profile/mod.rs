//! Queries against the `profiles` table.
//!
//! Each user has exactly one profile, created in the same transaction as the
//! account. Functions return [`ApiResult`] with database errors already mapped.
//!
//! Does NOT belong here: deciding what a missing profile means for a caller
//! (services map `Ok(None)` to 404 or 500) and profile response shaping.

use common::error::api::{ApiError, ApiResult};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::models::Profile;

/// Inserts a profile row for a freshly-created user.
///
/// Part of the `register` transaction: the caller passes the transaction so
/// the profile row is rolled back with the account if a later step fails.
///
/// # Errors
///
/// - [`ApiError::Conflict`] when a profile already exists for `user_id`.
/// - [`ApiError::NotFound`] when `user_id` does not exist (foreign-key
///   violation).
/// - [`ApiError::Internal`] for any other database failure.
#[allow(clippy::too_many_arguments)]
pub async fn insert<'e, E>(
    executor: E,
    user_id: Uuid,
    name: &str,
    display_name: &str,
    about: Option<&str>,
    avatar_url: Option<&str>,
) -> ApiResult<Profile>
where
    E: PgExecutor<'e>,
{
    sqlx::query_as::<_, Profile>(
        "INSERT INTO profiles (user_id, name, display_name, about, avatar_url)
            VALUES
            ($1, $2, $3, $4, $5) RETURNING *",
    )
    .bind(user_id)
    .bind(name)
    .bind(display_name)
    .bind(about)
    .bind(avatar_url)
    .fetch_one(executor)
    .await
    .map_err(|e| super::map_insert_error(e, ApiError::conflict("profile already exists")))
}

/// Fetches a profile by primary key.
///
/// # Errors
///
/// - [`ApiError::Internal`] when the query fails.
/// - A missing row is `Ok(None)`, not an error — callers map that to 404.
pub async fn find_by_id<'e, E>(executor: E, profile_id: Uuid) -> ApiResult<Option<Profile>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, Profile>("SELECT * FROM profiles WHERE id = $1")
            .bind(profile_id)
            .fetch_optional(executor)
            .await?,
    )
}

/// Fetches a profile by its owning user.
///
/// # Errors
///
/// - [`ApiError::Internal`] when the query fails.
/// - A user without a profile (should not happen for registered users, but
///   possible during migrations) is `Ok(None)`.
pub async fn find_by_user_id<'e, E>(executor: E, user_id: Uuid) -> ApiResult<Option<Profile>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, Profile>("SELECT * FROM profiles WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(executor)
            .await?,
    )
}

/// Permanently removes a profile row and returns the number of rows deleted.
///
/// # Errors
///
/// [`ApiError::Internal`] when the delete fails. An unknown id returns
/// `Ok(0)`.
pub async fn delete_by_id<'e, E>(executor: E, id: Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("DELETE FROM profiles WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}
