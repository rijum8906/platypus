//! Queries against the `users` table.
//!
//! Does NOT belong here: hashing or verifying passwords (see
//! [`crate::utils::password`]) and conflict-to-error mapping — the row layer
//! surfaces the raw [`sqlx::Error`] and lets the service decide.

use sqlx::{PgPool, types::Uuid};

use crate::models::User;

/// Inserts a new account and returns the created row.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the insert. A duplicate `email` or
/// `username` surfaces as a unique-constraint violation, which callers map to a
/// conflict response.
pub async fn insert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    email: &str,
    username: &str,
    password_hash: &str,
) -> sqlx::Result<User> {
    sqlx::query_as::<_, User>(
        "INSERT INTO users (email, username, password_hash)
         VALUES ($1, $2, $3)
         RETURNING *",
    )
    .bind(email)
    .bind(username)
    .bind(password_hash)
    .fetch_one(&mut **tx)
    .await
}

/// Fetches a user by primary key.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query (connection loss, etc.).
/// A missing row is reported as `Ok(None)`, not an error.
pub async fn find_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Fetches a user by email address.
///
/// The lookup is case-sensitive, matching the column's default collation; emails
/// are normalized before insert.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown email is
/// `Ok(None)` — callers turn that into a generic credentials error rather than a
/// distinct "user not found" response.
pub async fn find_by_email(pool: &PgPool, email: &str) -> sqlx::Result<Option<User>> {
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
}

/// Fetches a user by username.
///
/// The lookup is case-sensitive, matching the column's default collation.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the query. An unknown username is
/// `Ok(None)`, not an error.
pub async fn find_by_username(pool: &PgPool, username: &str) -> sqlx::Result<Option<User>> {
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = $1")
        .bind(username)
        .fetch_optional(pool)
        .await
}

/// Clears `deleted_at` on a user row and returns the number of rows changed.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the update. An unknown id returns
/// `Ok(0)`.
pub async fn soft_delete(pool: &PgPool, id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("UPDATE users SET deleted_at = NULL WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    
    Ok(res.rows_affected())
}

/// Permanently removes a user row and returns the number of rows deleted.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the delete. An unknown id returns
/// `Ok(0)`; dependent rows fail the delete if a foreign key rejects it.
pub async fn delete_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM users WHERE id = $1")
    .bind(id)
    .execute(pool)
    .await?;
    
    Ok(res.rows_affected())
}