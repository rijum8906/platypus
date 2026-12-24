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
    about: Option<&str>,
    avatar_url: Option<&str>,
) -> sqlx::Result<Profile> {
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
        "SELECT * FROM profiles WHERE id = $1",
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
        "SELECT * FROM profiles WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
}

/// Permanently removes a profile row and returns the number of rows deleted.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the delete. An unknown id returns
/// `Ok(0)`.
pub async fn delete_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM profiles WHERE id = $1")
    .bind(id)
    .execute(pool)
    .await?;
    
    Ok(res.rows_affected())
}