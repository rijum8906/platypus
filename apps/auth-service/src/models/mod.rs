//! Database row types.
//!
//! These structs mirror table columns one-to-one and are only produced by the
//! repositories. They are not API contracts — anything sent over HTTP lives in
//! the `contracts` crate instead.

use sqlx::{
    prelude::FromRow,
    types::{
        Uuid,
        chrono::{DateTime, Utc},
    },
};

/// A row from the `users` table.
#[derive(Debug, FromRow)]
pub struct User {
    /// Primary key.
    pub id: Uuid,
    /// Login identifier; unique across the table.
    pub email: String,
    /// Argon2 PHC string (`$argon2id$v=19$...`), never the plaintext password.
    pub password_hash: String,
    /// Set by the database default on insert.
    pub created_at: DateTime<Utc>,
    /// Maintained by the database on update.
    pub updated_at: DateTime<Utc>,
}

/// A row from the `refresh_tokens` table.
///
/// Only the SHA-256 digest of a refresh token is ever stored, so a database leak
/// does not hand out usable tokens.
#[derive(Debug, FromRow)]
pub struct RefreshToken {
    /// Primary key.
    pub id: Uuid,
    /// Owning user; foreign key into `users`.
    pub user_id: Uuid,
    /// Hex-encoded SHA-256 digest of the opaque token value.
    pub token_hash: String,
    /// Issue time, used for auditing and cleanup.
    pub created_at: DateTime<Utc>,
    /// Hard expiry enforced on refresh.
    pub expires_at: DateTime<Utc>,
}
