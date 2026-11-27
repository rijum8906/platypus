//! Login flow: credential check, access-token signing, and refresh-token issue.

use std::sync::Arc;

use chrono::Utc;
use common::error::api::{ApiError, ApiResult};
use contracts::auth::login::{LoginRequest, LoginResponse};
use rand::Rng;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::{
    config::Config,
    repositories,
    utils::{jwt, password::verify_password},
};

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

    // 3. Sign access token.
    let access_token = jwt::sign_access_token(
        user.id,
        &config.access_jwt_secret,
        config.access_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;

    // 4. Generate + hash refresh token.
    let refresh_raw = generate_refresh_token();
    let refresh_hash = hash_refresh_token(&refresh_raw);
    let refresh_expires = Utc::now() + chrono::Duration::seconds(config.refresh_token_ttl as i64);

    // 5. Persist hash.
    repositories::refresh_token::insert(
        pool,
        user.id,
        &refresh_hash,
        None, // user_agent — wired later via extractor
        refresh_expires,
    )
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    // 6. Return.
    Ok(LoginResponse {
        access_token,
        refresh_token: refresh_raw,
        token_type: "Bearer".to_string(),
    })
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
