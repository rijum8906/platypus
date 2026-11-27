//! Queries against the `users` table.

use sqlx::{PgPool, types::Uuid};

use crate::models::User;

/// Fetches a user by primary key.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query (connection loss, etc.).
/// A missing row is reported as `Ok(None)`, not an error.
pub async fn find_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as::<_, User>(
        "SELECT id, email, username, password_hash, email_verified_at, created_at, updated_at
         FROM users
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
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
        "SELECT id, email, username, password_hash, email_verified_at, created_at, updated_at
         FROM users
         WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
}
