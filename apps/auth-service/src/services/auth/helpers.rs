//! Token issuing shared by the registration and login flows.
//!
//! Both flows end here so a session row is written the same way no matter how
//! the account was authenticated.
//!
//! Does NOT belong here: credential checks or request validation. Callers must
//! have authenticated the user before calling [`issue_token_pair`].

use std::sync::Arc;

use chrono::Utc;
use common::error::api::{ApiError, ApiResult};
use rand::Rng;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{config::Config, extractor::request_context::RequestContext, repositories, utils::jwt};

/// Signs an access token and stores a new session for the refresh token.
///
/// Returns the raw access and refresh tokens; the refresh token's digest is all
/// that is persisted, so the raw value cannot be recovered later. The access
/// token carries the new session's id (`sid`), which is why the row is inserted
/// before signing.
///
/// # Errors
///
/// - [`ApiError::Internal`] when inserting the session row or signing the access
///   token fails. A signature failure leaves the new session unused until it
///   expires; there is no token that could reference it.
pub async fn issue_token_pair(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    config: &Arc<Config>,
    user_id: Uuid,
    ctx: &RequestContext,
) -> ApiResult<(String, String)> {
    let refresh_raw = generate_refresh_token();
    let refresh_hash = hash_refresh_token(&refresh_raw);
    let refresh_expires = Utc::now() + chrono::Duration::seconds(config.refresh_token_ttl as i64);

    let session = repositories::session::insert(
        tx,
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

    let access_token = jwt::sign_access_token(
        user_id,
        session.id,
        &config.access_jwt_secret,
        config.access_token_ttl as i64,
    )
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
