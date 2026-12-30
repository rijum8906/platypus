//! Database row types.
//!
//! These structs mirror table columns one-to-one and are only produced by the
//! repositories. They are not API contracts — anything sent over HTTP lives in
//! the `contracts` crate instead.

use core::fmt;
use std::fmt::Formatter;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::prelude::FromRow;
use sqlx::Type;
use sqlx::types::ipnetwork::IpNetwork;
use uuid::Uuid;
use contracts::auth_service::auth::SessionResponse;

/// Lifecycle state of a user account, stored in `users.status`.
#[derive(Debug, Type, Default)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum UserStatus {
    /// Account is usable and may log in.
    #[default]
    Active,
    /// Account is blocked by an administrator; it cannot log in.
    Suspended,
    /// Account is marked for deletion.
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

    /// Current lifecycle state of the account.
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

impl From<&Session> for SessionResponse {
    fn from(value: &Session) -> Self {
        Self {
            id: value.id.into(),
            created_at: value.created_at.to_rfc2822().into(),
            expires_at: value.expires_at.to_rfc2822().into(),
            peer_ip: value.peer_ip.ip().to_string(),
            device_id: value.device_id.clone(),
            user_agent: value.user_agent.clone(),
            current: false,
        }
    }
}

/// A row from the `tokens` table.
///
/// Stores single-use, scoped tokens (email verification, password reset). Only
/// the digest of the token is kept, never the value sent to the user.
#[derive(Debug, FromRow)]
pub struct Token {
    pub id: Uuid,
    /// Owning user; foreign key into `users`.
    pub user_id: Uuid,

    /// Which flow this token was issued for; only that flow accepts it.
    pub scope: TokenScope,
    /// Hash of the token value handed to the user.
    pub token_hash: String,

    /// Hard expiry; a token past this time is rejected.
    pub expires_at: DateTime<Utc>,
    /// Set the first time the token is redeemed; a set value means it cannot
    /// be used again.
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Purpose a single-use [`Token`] was issued for.
#[derive(Debug, Type, Deserialize, Serialize, Clone, Eq, PartialEq)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum TokenScope {
    /// Confirms the user's email address.
    EmailVerification,
    /// Lets the user set a new password.
    PasswordReset,
    /// Confirms a new email address before it replaces the current one.
    ChangeEmail,
    /// Finishes login after a password and a valid MFA code.
    MfaChallenge,
}

impl fmt::Display for TokenScope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self {
            TokenScope::EmailVerification => {
                write!(f, "email_verification")
            }
            TokenScope::PasswordReset => {
                write!(f, "password_reset")
            }
            TokenScope::ChangeEmail => {
                write!(f, "change_email")
            }
            TokenScope::MfaChallenge => {
                write!(f, "mfa_challenge")
            }
        }
    }
}

/// A row from the `mfa_settings` table.
///
/// Stores one user's TOTP secret, whether MFA is active, and the SHA-256
/// digests of unused recovery codes. Recovery codes are never stored raw.
#[derive(Debug, FromRow)]
pub struct MfaSettings {
    pub user_id: Uuid,
    /// Base32 TOTP secret used to verify six-digit codes.
    pub totp_secret: String,
    /// False while setup is pending; true after a valid code is confirmed.
    pub enabled: bool,
    /// Identifiers of recovery codes, stored only as SHA-256 digests.
    pub recovery_code_hashes: Vec<String>,

    pub created_at: DateTime<Utc>,
    /// Updated by the statement that changes the row;
    /// updates automatically.
    pub updated_at: DateTime<Utc>,
}

/// A row from the `oauth_accounts` table.
///
/// Links a user account to an external identity provider. One user may have
/// several rows, one per provider.
#[derive(Debug, FromRow)]
pub struct OauthAccount {
    pub id: Uuid,
    /// Owning user; foreign key into `users`.
    pub user_id: Uuid,

    /// Provider name, e.g. `google`.
    pub provider: String,
    /// The user's id at the provider, unique within that provider.
    pub provider_user_id: String,
    /// Email reported by the provider, if the provider shares it.
    pub provider_email: Option<String>,

    pub created_at: DateTime<Utc>,
}