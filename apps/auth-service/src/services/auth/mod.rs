//! Authentication flows: registration and login.
//!
//! Registration creates the account and logs it straight in; login checks an
//! existing account's credentials. Both finish with the same token issue
//! ([`issue_token_pair`]), so a session row is written identically either way.

use std::sync::Arc;

use chrono::Utc;
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth::{
    login::{LoginRequest, LoginResponse},
    register::{RegisterRequest, RegisterResponse},
};
use rand::Rng;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    config::Config,
    extractor::request_context::RequestContext,
    repositories,
    utils::{
        jwt,
        password::{hash_password, verify_password},
    },
};

/// Creates an account and issues its first token pair.
///
/// The email is trimmed and lowercased before storage; the username is only
/// trimmed. Empty fields are rejected as validation errors, and a duplicate
/// email or username is reported as [`ApiError::AccountExists`] rather than
/// leaking which field collided.
///
/// # Errors
///
/// - [`ApiError::Validation`] when `email`, `username`, or `password` is empty
///   after trimming.
/// - [`ApiError::AccountExists`] when the email or username is already taken.
/// - [`ApiError::Internal`] when hashing, the insert, or token issue fails; the
///   database or hashing error is preserved as the source.
pub async fn register(
    pool: &PgPool,
    config: &Arc<Config>,
    req: RegisterRequest,
    ctx: RequestContext,
) -> ApiResult<RegisterResponse> {
    let email = req.email.trim().to_lowercase();
    let username = req.username.trim();

    let mut fields = Vec::new();
    if email.is_empty() {
        fields.push(FieldError::new("email", "must not be empty"));
    }
    if username.is_empty() {
        fields.push(FieldError::new("username", "must not be empty"));
    }
    if req.password.is_empty() {
        fields.push(FieldError::new("password", "must not be empty"));
    }
    if !fields.is_empty() {
        return Err(ApiError::Validation(fields));
    }

    // 1. Hash the password; only the PHC string reaches the database.
    let password_hash = hash_password(&req.password)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("failed to hash password: {e}")))?;

    // 2. Insert the account, turning uniqueness violations into a 409.
    let user = repositories::user::insert(pool, &email, username, &password_hash)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => ApiError::AccountExists,
            e => ApiError::Internal(e.into()),
        })?;

    // 3. Issue tokens for the fresh account.
    let (access_token, refresh_token) = issue_token_pair(pool, config, user.id, &ctx).await?;

    Ok(RegisterResponse {
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
    })
}

/// Authenticates a user and issues a fresh token pair.
///
/// A single failure path is used for both "unknown email" and "wrong password"
/// ([`ApiError::InvalidCredentials`]) so the response cannot be used to discover
/// which addresses are registered. The refresh token is returned to the caller
/// exactly once; only its digest is persisted.
///
/// # Errors
///
/// - [`ApiError::InvalidCredentials`] when the email is unknown or the password
///   does not match.
/// - [`ApiError::Internal`] when the user lookup, token signing, or refresh-token
///   insert fails; the database error is preserved as the source.
pub async fn login(
    pool: &PgPool,
    config: &Arc<Config>,
    req: LoginRequest,
    ctx: RequestContext,
) -> ApiResult<LoginResponse> {
    // 1. Look up user
    let user = repositories::user::find_by_email(pool, &req.email)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::InvalidCredentials)?;

    // 2. Verify password.
    if !verify_password(&req.password, &user.password_hash) {
        return Err(ApiError::InvalidCredentials);
    }

    // 3. Sign an access token and persist the refresh-token digest.
    let (access_token, refresh_token) = issue_token_pair(pool, config, user.id, &ctx).await?;

    // 4. Return.
    Ok(LoginResponse {
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
    })
}

/// Signs an access token and stores a new session for the refresh token.
///
/// Returns the raw access and refresh tokens; the refresh token's digest is all
/// that is persisted, so the raw value cannot be recovered later.
///
/// # Errors
///
/// - [`ApiError::Internal`] when signing the access token or inserting the
///   session row fails.
async fn issue_token_pair(
    pool: &PgPool,
    config: &Arc<Config>,
    user_id: Uuid,
    ctx: &RequestContext,
) -> ApiResult<(String, String)> {
    let access_token = jwt::sign_access_token(
        user_id,
        &config.access_jwt_secret,
        config.access_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;

    let refresh_raw = generate_refresh_token();
    let refresh_hash = hash_refresh_token(&refresh_raw);
    let refresh_expires = Utc::now() + chrono::Duration::seconds(config.refresh_token_ttl as i64);

    repositories::session::insert(
        pool,
        user_id,
        &refresh_hash,
        ctx.user_agent.as_deref(),
        ctx.device_id.as_deref(),
        ctx.peer_ip,
        ctx.claimed_ip,
        refresh_expires,
    )
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    Ok((access_token, refresh_raw))
}

/// Generates an opaque 256-bit refresh token, hex-encoded.
///
/// The value is a random secret rather than a JWT: it carries no claims and can
/// only be exchanged after a database lookup, which keeps revocation simple.
fn generate_refresh_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Digests a refresh token for storage.
///
/// Plain SHA-256 (no salt, no stretching) is intentional: the input already has
/// 256 bits of entropy, so a slow hash buys nothing, while a fast one keeps
/// per-login cost low.
fn hash_refresh_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}
