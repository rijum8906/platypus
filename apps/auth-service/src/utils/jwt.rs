//! JWT signing and claim types.
//!
//! Access tokens are HS256 JWTs signed with `ACCESS_JWT_SECRET`. Refresh tokens
//! are *not* JWTs — they are opaque random values stored as digests (see
//! [`crate::services::auth`]).

use std::cmp::PartialEq;
use std::fmt::Display;

use chrono::Duration;
use jsonwebtoken::{decode, encode, Algorithm, EncodingKey, Header, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sqlx::types::{Uuid, chrono::Utc};
use common::error::api::{ApiError, ApiResult};
use crate::middlewares::auth::AccessClaims;
use crate::models::TokenScope;

/// Families of token the service may issue.
///
/// The family is carried in [`AccessClaims::kind`] and checked by every consumer,
/// so a token minted for one flow cannot be replayed in another.
#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
pub enum TokenKind {
    /// Short-lived token presented on every authenticated request.
    Access,
    /// Long-lived, database-backed token exchanged for a new pair.
    Refresh,
    /// Narrowly scoped token for a single resource.
    Scoped,
}

impl Display for TokenKind {
    /// Renders the token family as the lowercase string stored in
    /// [`AccessClaims::kind`].
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TokenKind::Access => "access",
            TokenKind::Refresh => "refresh",
            TokenKind::Scoped => "scoped",
        })
    }
}

/// Signs an access token for `user_id` and `session_id` that expires after
/// `ttl_secs`.
///
/// The `sid` claim binds the token to one session, so logout can revoke it
/// without looking the token up by digest.
///
/// # Errors
///
/// Returns a [`jsonwebtoken::errors::Error`] when the secret is unusable as an
/// HMAC key or serialization of the claims fails.
pub fn sign_token(
    user_id: Uuid,
    session_id: Uuid,
    secret: &str,
    ttl_secs: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = AccessClaims {
        sub: user_id.to_string(),
        sid: session_id.to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::seconds(ttl_secs)).timestamp(),
        kind: TokenKind::Access.to_string(),
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes())?,
    )
}

/// Claims carried by a scoped token.
///
/// A scoped token authorizes one action (for example a password reset) for one
/// user and nothing else.
#[derive(Deserialize, Serialize)]
pub struct ScopedClaims {
    /// User id the token was issued for, as a UUID string.
    pub sub: String,
    /// Action the token is valid for; checked against the stored token row.
    pub scope: TokenScope,
    /// Issued-at time, in Unix seconds.
    pub iat: i64,
    /// Expiry time, in Unix seconds.
    pub exp: i64,
    /// Token family marker, always `"scoped"`.
    pub kind: TokenKind,
    /// New email address for a `change_email` token. Present only for that
    /// scope, and signed so the confirm step can trust it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_email: Option<String>,
}

/// Signs a scoped token for `user_id` and `token_scope` that expires after
/// `ttl_secs`.
///
/// The token is an HS256 JWT signed with `secret`. Callers should also store
/// the token digest so it can be revoked or used only once.
///
/// # Errors
///
/// Returns a [`jsonwebtoken::errors::Error`] when the secret is unusable as an
/// HMAC key or serialization of the claims fails.
pub fn sign_scoped_token(
    user_id: Uuid,
    token_scope: TokenScope,
    secret: &str,
    ttl_secs: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = ScopedClaims {
        sub: user_id.to_string(),
        scope: token_scope,
        iat: now.timestamp(),
        exp: (now + Duration::seconds(ttl_secs)).timestamp(),
        kind: TokenKind::Scoped,
        new_email: None,
    };

    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes())?,
    )
}

/// Signs a `change_email` scoped token that carries the target address.
///
/// The new email is stored in the signed claims, so the confirm step can
/// trust it without a database column. Callers should also store the token
/// digest so it can be used only once.
///
/// # Errors
///
/// Returns a [`jsonwebtoken::errors::Error`] when the secret is unusable as an
/// HMAC key or serialization of the claims fails.
pub fn sign_email_change_token(
    user_id: Uuid,
    new_email: &str,
    secret: &str,
    ttl_secs: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = ScopedClaims {
        sub: user_id.to_string(),
        scope: TokenScope::ChangeEmail,
        iat: now.timestamp(),
        exp: (now + Duration::seconds(ttl_secs)).timestamp(),
        kind: TokenKind::Scoped,
        new_email: Some(new_email.to_string()),
    };

    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes())?,
    )
}

/// Verifies a scoped token and returns its claims.
///
/// Checks the signature, the expiry, and the algorithm against `secret`.
/// Verifying the token does not check whether it was already used; the caller
/// must look up the stored digest for that.
///
/// # Errors
///
/// - [`ApiError::TokenExpired`] when the `exp` claim is in the past.
/// - [`ApiError::InvalidAuth`] when the signature is wrong, the token is
///   malformed, or the algorithm is not the expected one.
pub fn verify_scoped_token(
    token: impl AsRef<[u8]>,
    secret: &str,
) -> ApiResult<ScopedClaims> {
    let data = decode::<ScopedClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()).unwrap(),
        &Validation::default(),
    )
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => ApiError::TokenExpired,
            _ => ApiError::InvalidAuth,
        })?;

    if data.claims.kind != TokenKind::Scoped {
        return Err(ApiError::InvalidAuth);
    }
    
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{DecodingKey, Validation, decode};

    #[test]
    fn sign_and_decode_roundtrip() {
        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let token = sign_token(uid, sid, "test-secret", 600).unwrap();

        let data = decode::<AccessClaims>(
            &token,
            &DecodingKey::from_secret(b"test-secret").unwrap(),
            &Validation::default(),
        )
        .unwrap();

        assert_eq!(data.claims.sub, uid.to_string());
        assert_eq!(data.claims.sid, sid.to_string());
        assert_eq!(data.claims.kind, "access");
        assert!(data.claims.exp > data.claims.iat);
    }

    #[test]
    fn wrong_secret_rejects() {
        let token = sign_token(Uuid::new_v4(), Uuid::new_v4(), "secret-a", 600).unwrap();
        let result = decode::<AccessClaims>(
            &token,
            &DecodingKey::from_secret(b"secret-b").unwrap(),
            &Validation::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn email_change_token_roundtrip() {
        let uid = Uuid::new_v4();
        let token = sign_email_change_token(uid, "new@example.com", "test-secret", 600).unwrap();

        let claims = verify_scoped_token(token.as_bytes(), "test-secret").unwrap();

        assert_eq!(claims.sub, uid.to_string());
        assert_eq!(claims.scope, TokenScope::ChangeEmail);
        assert_eq!(claims.new_email.as_deref(), Some("new@example.com"));
    }

    #[test]
    fn ttl_reflected_in_exp() {
        let uid = Uuid::new_v4();
        let token = sign_token(uid, Uuid::new_v4(), "s", 60).unwrap();
        let data = decode::<AccessClaims>(
            &token,
            &DecodingKey::from_secret(b"s").unwrap(),
            &Validation::default(),
        )
        .unwrap();
        // exp - iat should be ≈ 60 (allow ±2s for clock)
        let ttl = data.claims.exp - data.claims.iat;
        assert!((58..=62).contains(&ttl), "ttl = {ttl}");
    }
}
