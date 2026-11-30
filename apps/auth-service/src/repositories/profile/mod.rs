//! Queries against `profiles` table

use sqlx::PgPool;
use uuid::Uuid;

use crate::models::Profile;

/// Inserts a profile row for a freshly-created user.
///
/// Part of the `register` transaction: the caller passes the transaction so
/// the profile row is rolled back with the account if a later step fails.
///
/// # Errors
///
/// - Propagates any [`sqlx::Error`] from the insert
///   (FK violation when `user_id` does not exist, unique violation on `user_id`).
pub async fn insert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    name: &str,
    display_name: &str,
    bio: Option<&str>,
    avatar_url: Option<&str>,
    timezone: &str,
) -> sqlx::Result<Profile> {
    sqlx::query_as::<_, Profile>(
        "INSERT INTO profiles
        (user_id, name, display_name, bio, avatar_url, timezone)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, user_id, name, display_name, bio, avatar_url, timezone, created_at, updated_at ",
    )
    .bind(user_id)
    .bind(name)
    .bind(display_name)
    .bind(bio)
    .bind(avatar_url)
    .bind(timezone)
    .fetch_one(&mut **tx)
    .await
}

/// Fetches a profile by primary key.
///
/// # Errors
///
/// - Propagates any [`sqlx::Error`] from the query.
/// - A missing row is `Ok(None)`, not an error — callers map that to 404.
pub async fn find_by_id(pool: &PgPool, profile_id: Uuid) -> sqlx::Result<Option<Profile>> {
    sqlx::query_as::<_, Profile>(
        "SELECT id, user_id, name, display_name, bio, avatar_url, timezone, created_at, updated_at
        FROM profiles
        WHERE id = $1",
    )
    .bind(profile_id)
    .fetch_optional(pool)
    .await
}

/// Fetches a profile by its owning user.
///
/// # Errors
///
/// - Propagates any [`sqlx::Error`] from the query.
/// - A user without a profile (should not happen for registered users, but possible during migrations) is `Ok(None)`.
pub async fn find_by_user_id(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Option<Profile>> {
    sqlx::query_as::<_, Profile>(
        "SELECT id, user_id, name, display_name, bio, avatar_url, timezone, created_at, updated_at
        FROM profiles
        WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
}
