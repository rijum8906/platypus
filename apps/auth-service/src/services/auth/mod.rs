//! Authentication flows: registration, login, password management, and email
//! verification.
//!
//! Registration creates the account and logs it straight in; login checks an
//! existing account's credentials. Both finish with the same token issue
//! ([`issue_token_pair`]), so a session row is written identically either way.
//! Password change, password reset, and email verification also live here.
//!
//! Functions are grouped by route group:
//! - [`account`]: `/register`, `/login`, `/refresh`, `/me`, `DELETE /me`.
//! - [`password`]: `/password/forgot`, `/password/reset`, `/password/change`.
//! - [`email`]: `/email/verify`, `/email/verify/request`, `/email/change`,
//!   `/email/change/confirm`.
//! - [`mfa`]: `/mfa/totp/setup`, `/mfa/totp/enable`, `/mfa/verify`,
//!   `/mfa/disable`, `/mfa/recovery-codes`.
//!
//! Shared helpers (user lookup, token issuing, and response building) live in
//! this module.
//!
//! Does NOT belong here: managing sessions after they exist (logout, listing,
//! revoking another device). Those live in [`crate::services::session`].

mod account;
mod email;
mod mfa;
mod password;

pub use account::{delete_me, login, me, refresh, register};
pub use email::{change_email, confirm_change_email, request_email_verification, verify_email};
pub use mfa::{disable_mfa, enable_totp, recovery_codes, setup_totp, verify_mfa};
pub use password::{change_password, forgot_password, reset_password};

use std::sync::Arc;

use crate::models::{Profile, User};
use crate::utils::token::generate_token_pair;
use crate::{config::Config, extractor::request_context::RequestContext, repositories, utils::jwt};
use chrono::Utc;
use common::error::api::{ApiError, ApiResult};
use contracts::auth_service::auth::{
    AuthResponse, MyProfileResponse, MyUserResponse, TokenKind, TokenResponse, UserResponse,
};
use sqlx::PgPool;
use uuid::Uuid;

/// Looks up a user by email when present, otherwise by username.
///
/// An unknown user is reported as [`ApiError::InvalidCredentials`], the same
/// error a wrong password returns, so callers do not reveal whether an account
/// exists.
///
/// # Errors
///
/// - [`ApiError::InvalidCredentials`] when no user matches the given field.
/// - [`ApiError::Internal`] when the lookup query fails.
pub async fn find_user_by_email_or_username(
    pool: &PgPool,
    email: Option<&str>,
    username: Option<&str>,
) -> ApiResult<User> {
    if let Some(email) = email {
        repositories::user::find_by_email(pool, email)
            .await?
            .ok_or(ApiError::InvalidCredentials)
    } else {
        repositories::user::find_by_username(pool, username.unwrap())
            .await?
            .ok_or(ApiError::InvalidCredentials)
    }
}

/// Signs an access token and stores a new session for the refresh token.
///
/// Returns the raw access and refresh tokens; the refresh token's digest is all
/// that is persisted, so the raw value cannot be recovered later. The access
/// token carries the new session's id (`sid`), which is why the row is inserted
/// before signing.
///
/// # Errors
///
/// - [`ApiError::Conflict`] when the refresh-token digest collides with an
///   existing session (practically impossible), or [`ApiError::NotFound`] when
///   `user_id` no longer exists.
/// - [`ApiError::Internal`] when inserting the session row or signing the access
///   token fails. A signature failure leaves the new session unused until it
///   expires; there is no token that could reference it.
pub async fn issue_token_pair(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    config: Arc<Config>,
    user_id: Uuid,
    ctx: &RequestContext,
) -> ApiResult<(String, String)> {
    let (refresh_raw, refresh_hash) = generate_token_pair();
    let refresh_expires = Utc::now() + chrono::Duration::seconds(config.refresh_token_ttl as i64);

    let session = repositories::session::insert(
        &mut **tx,
        user_id,
        &refresh_hash,
        ctx.user_agent.as_deref(),
        ctx.device_id.as_deref(),
        ctx.peer_ip,
        refresh_expires,
    )
    .await?;

    let access_token = jwt::sign_token(
        user_id,
        session.id,
        &config.access_jwt_secret,
        config.access_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;

    Ok((access_token, refresh_raw))
}

/// Builds the response body shared by register and login.
///
/// The email comes from the account and the display name from the profile, so
/// both rows must already exist.
pub(super) fn auth_response(
    user: User,
    profile: Profile,
    config: Arc<Config>,
    access_token: String,
    refresh_token: String,
) -> AuthResponse {
    AuthResponse {
        user: UserResponse {
            display_name: profile.display_name,
            username: user.username,
            email: user.email,
        },
        access_token: TokenResponse {
            value: access_token,
            kind: TokenKind::Bearer,
            expires_in: config.access_token_ttl,
        },
        refresh_token: TokenResponse {
            value: refresh_token,
            kind: TokenKind::Refresh,
            expires_in: config.refresh_token_ttl,
        },
    }
}

/// Maps a stored profile row to the profile part of `GET /me`.
pub(super) fn my_profile_response(profile: Profile) -> MyProfileResponse {
    MyProfileResponse {
        id: profile.id,
        name: profile.name,
        about: profile.about,
        display_name: profile.display_name,
        avatar_url: profile.avatar_url,
        updated_at: profile.updated_at,
    }
}

/// Maps a stored user row to the account part of `GET /me`.
pub(super) fn my_user_response(user: User) -> MyUserResponse {
    MyUserResponse {
        id: user.id,
        email: user.email,
        username: user.username,
        email_verified_at: user.email_verified_at,
        updated_at: user.updated_at,
        created_at: user.created_at,
    }
}
