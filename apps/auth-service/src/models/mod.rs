//! Database row types.
//!
//! These structs mirror table columns one-to-one and are only produced by the
//! repositories. They are not API contracts — anything sent over HTTP lives in
//! the `contracts` crate instead.

use chrono::{DateTime, Utc};
use sqlx::prelude::FromRow;
use sqlx::types::ipnetwork::IpNetwork;
use uuid::Uuid;

/// A row from the `users` table.
#[derive(Debug, FromRow)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    /// Argon2 PHC string (`$argon2id$v=19$...`), never the plaintext password.
    pub password_hash: String,

    pub email_verified_at: Option<DateTime<Utc>>,

    /// Set by the database default on insert.
    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row; there is no trigger, so
    /// every `UPDATE` must set it explicitly.
    pub updated_at: DateTime<Utc>,
}

/// A row from the `profiles` table.
///
/// Each account has exactly one profile; see `docs/decisions/001-one-profile-per-account.md`.
#[derive(Debug, FromRow)]
pub struct Profile {
    pub id: Uuid,
    pub user_id: Uuid,

    pub name: String,
    pub display_name: String,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub timezone: String,

    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row; there is no trigger, so
    /// every `UPDATE` must set it explicitly.
    pub updated_at: DateTime<Utc>,
}

/// A row from the `sessions` table.
///
/// Only the digest of a refresh token is ever stored, so a database leak does
/// not hand out usable tokens. A session is active while `revoked_at` is
/// `NULL` and `expires_at` is in the future.
#[derive(Debug, FromRow)]
pub struct Session {
    pub id: Uuid,
    /// Owning user; foreign key into `users`.
    pub user_id: Uuid,
    /// Hash of the opaque refresh token issued for this session.
    pub refresh_token_hash: String,

    pub user_agent: Option<String>,
    pub device_id: Option<String>,
    /// Address of the TCP peer; always present and the only IP actually verified.
    pub peer_ip: IpNetwork,
    /// Address the client claimed via `X-Forwarded-For`, NULL when absent or not
    /// trusted. Never use it for audit or rate limiting without `peer_ip`.
    pub client_ip: Option<IpNetwork>,

    /// Hard expiry enforced on refresh.
    pub expires_at: DateTime<Utc>,
    /// Set when the session is logged out or otherwise invalidated.
    pub revoked_at: Option<DateTime<Utc>>,

    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row; there is no trigger, so
    /// every `UPDATE` must set it explicitly.
    pub updated_at: DateTime<Utc>,
}
