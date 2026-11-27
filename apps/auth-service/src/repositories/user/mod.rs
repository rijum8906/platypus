//! Queries against the `users` table.

use sqlx::{PgPool, types::Uuid};

use crate::models::User;

/// Fetches a user by primary key.
///
/// Prefer [`find_by_id`]; this is the underlying query and is kept for callers
/// that already have an id at hand.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query (connection loss, etc.).
/// A missing row is reported as `Ok(None)`, not an error.
pub async fn find(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as::<_, User>(
        "SELECT id, email, password_hash, created_at, updated_at
         FROM users
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Fetches a user by primary key.
///
/// Alias for [`find`] so call sites read like the login/refresh flows they sit
/// in; returns `Ok(None)` when the id does not exist.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the underlying query.
pub async fn find_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<User>> {
    find(pool, id).await
}

/// Fetches a user by email address.
///
/// The lookup is case-sensitive, matching the column's default collation; emails
/// are normalised before insert.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown email is
/// `Ok(None)` — callers turn that into a generic credentials error rather than a
/// distinct "user not found" response.
pub async fn find_by_email(pool: &PgPool, email: &str) -> sqlx::Result<Option<User>> {
    sqlx::query_as::<_, User>(
        "SELECT id, email, password_hash, created_at, updated_at
         FROM users
         WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
}
