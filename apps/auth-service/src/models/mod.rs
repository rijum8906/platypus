//! Database row types.
//!
//! These structs mirror table columns one-to-one and are only produced by the
//! repositories. They are not API contracts — anything sent over HTTP lives in
//! the `contracts` crate instead.

use chrono::{DateTime, Utc};
use sqlx::prelude::FromRow;
use sqlx::Type;
use sqlx::types::ipnetwork::IpNetwork;
use uuid::Uuid;

#[derive(Debug, Type, Default)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum UserStatus {
    #[default]
    Active,
    Suspended,
    Deleted,
}

/// A row from the `users` table.
#[derive(Debug, FromRow)]
pub struct User {
    pub id: Uuid,

    pub email: String,
    pub username: String,
    /// Argon2 PHC string (`$argon2id$v=19$...`), never the plaintext password.
    pub password_hash: String,

    pub status: UserStatus,

    pub email_verified_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,

    /// Set by the database default on insert.
    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row;
    /// updates automatically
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
    pub about: Option<String>,
    pub avatar_url: Option<String>,

    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row;
    /// updates automatically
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

    /// Hard expiry enforced on refresh.
    pub expires_at: DateTime<Utc>,
    /// Set when the session is logged out or otherwise invalidated.
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,

    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row; there is no trigger, so
    /// every `UPDATE` must set it explicitly.
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
pub struct Token {
    pub id: Uuid,
    pub user_id: Uuid,

    pub scope: TokenScope,
    pub token_hash: String,

    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Type)]
pub enum TokenScope {
    EmailVerification,
    PasswordReset
}

#[derive(Debug, FromRow)]
pub struct OauthAccount {
    pub id: Uuid,
    pub user_id: Uuid,

    pub provider: String,
    pub provider_user_id: String,
    pub provider_email: Option<String>,

    pub created_at: DateTime<Utc>,
}