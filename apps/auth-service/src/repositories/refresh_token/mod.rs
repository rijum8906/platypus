//! Queries against the `refresh_tokens` table.

use sqlx::{
    PgPool,
    types::{
        Uuid,
        chrono::{DateTime, Utc},
    },
};

use crate::models::RefreshToken;

/// Stores a refresh-token digest and returns the created row.
///
/// `token_hash` is the hex SHA-256 of the opaque token handed to the client; the
/// token itself never reaches the database. `user_agent` is optional for now and
/// will be populated once the extractor wiring lands.
///
/// # Errors
///
/// Propagates any [`sqlx::Error`] from the insert, including foreign-key
/// violations when `user_id` does not exist and unique-constraint violations on
/// `token_hash`.
pub async fn insert(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &str,
    user_agent: Option<&str>,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<RefreshToken> {
    sqlx::query_as::<_, RefreshToken>(
        "INSERT INTO refresh_tokens (user_id, token_hash, user_agent, expires_at)
        VALUES ($1, $2, $3, $4)
        RETURNING id, user_id, token_hash, created_at, expires_at",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(user_agent)
    .bind(expires_at)
    .fetch_one(pool)
    .await
}
