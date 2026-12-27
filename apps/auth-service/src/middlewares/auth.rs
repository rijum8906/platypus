//! Bearer-token middleware: verifies the access JWT and stores its claims.
//!
//! Applied to authenticated routes, [`require_auth`] inserts [`AccessClaims`] into
//! the request extensions so handlers can extract them without re-parsing the
//! token.
//!
//! Does NOT belong here: session lookups or revocation checks. The token is
//! trusted until it expires; revocation is enforced in the service layer, where
//! the database is reachable.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use common::error::api::ApiError;
use jsonwebtoken::{DecodingKey, Validation, decode};
use serde::{Deserialize, Serialize};

use crate::state::AppState;

/// Verified claims of an access token.
///
/// Inserted into request extensions by [`require_auth`] and read back through
/// [`crate::extractor::access_claims`].
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AccessClaims {
    /// User id as a UUID string (JWT `sub`).
    pub sub: String,
    /// Session id as a UUID string; logout revokes exactly this session.
    pub sid: String,
    /// Expiry as a Unix timestamp in seconds, enforced by `jsonwebtoken`.
    pub exp: i64,
    /// Issue time as a Unix timestamp in seconds.
    pub iat: i64,
    /// Token family marker, always `"access"`; other families are rejected.
    pub kind: String,
}

/// Rejects requests that do not carry a valid access token.
///
/// Mounted with [`axum::middleware::from_fn_with_state`], so `state` always
/// arrives through the extractor rather than being fished out of the request
/// extensions.
///
/// On success the verified claims are added to the request extensions and the
/// request continues down the stack.
///
/// # Errors
///
/// - [`ApiError::MissingAuth`] when there is no `Authorization` header.
/// - [`ApiError::InvalidAuth`] when the header is not `Bearer <token>`, or the
///   signature or claim shape is invalid.
/// - [`ApiError::TokenExpired`] when the token is past its `exp`.
/// - [`ApiError::InvalidTokenType`] when `kind` is not `"access"`.
///
/// # Panics
///
/// Panics if the configured secret cannot be used as a decoding key. That is a
/// startup configuration error, not a request-dependent condition.
pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::MissingAuthorizationHeader)?;

    let token = header
        .strip_prefix("Bearer ")
        .ok_or(ApiError::InvalidAuth)?;

    let data = decode::<AccessClaims>(
        token,
        &DecodingKey::from_secret(state.config.access_jwt_secret.as_bytes()).unwrap(),
        &Validation::default(),
    )
    .map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => ApiError::TokenExpired,
        _ => ApiError::InvalidAuth,
    })?;

    if data.claims.kind != "access" {
        return Err(ApiError::TokenInvalid);
    }

    req.extensions_mut().insert(data.claims);
    Ok(next.run(req).await)
}
