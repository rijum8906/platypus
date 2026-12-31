//! JWT signing and claim types.
//!
//! Access tokens are HS256 JWTs signed with `ACCESS_JWT_SECRET`. Refresh tokens
//! are *not* JWTs — they are opaque random values stored as digests (see
//! [`crate::services::auth`]).

use std::cmp::PartialEq;
use std::fmt::Display;

use crate::models::TokenScope;
use chrono::Duration;
use common::auth::AccessClaims;
use common::auth::jwt::{JWT_AUDIENCE, JWT_ISSUER, decode_token};
use common::error::api::{ApiError, ApiResult};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use sqlx::types::{Uuid, chrono::Utc};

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
    let claims = SignedAccessClaims {
        claims,
        iss: JWT_ISSUER,
        aud: JWT_AUDIENCE,
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes())?,
    )
}

/// Access-token claims plus the issuer and audience this service signs.
#[derive(Serialize)]
struct SignedAccessClaims<'a> {
    #[serde(flatten)]
    claims: AccessClaims,
    iss: &'a str,
    aud: &'a str,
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
    /// scope, and signed so the confirmation step can trust it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_email: Option<String>,
    /// Issuer of the token, always [`JWT_ISSUER`].
    pub iss: String,
    /// Intended audience, always [`JWT_AUDIENCE`].
    pub aud: String,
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
    email: Option<&str>,
    token_scope: TokenScope,
    secret: &str,
    ttl_secs: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = ScopedClaims {
        sub: user_id.to_string(),
        sub_email: email.map(|x| x.to_string()),
        scope: token_scope,
        iat: now.timestamp(),
        exp: (now + Duration::seconds(ttl_secs)).timestamp(),
        kind: TokenKind::Scoped,
        iss: JWT_ISSUER.to_string(),
        aud: JWT_AUDIENCE.to_string(),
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
pub fn verify_scoped_token(token: impl AsRef<[u8]>, secret: &str) -> ApiResult<ScopedClaims> {
    let claims = decode_token::<ScopedClaims>(token, secret).map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => ApiError::TokenExpired,
        _ => ApiError::InvalidAuth,
    })?;

    if claims.kind != TokenKind::Scoped {
        return Err(ApiError::InvalidAuth);
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::auth::jwt::decode_token;

    #[test]
    fn sign_and_decode_roundtrip() {
        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let token = sign_token(uid, sid, "test-secret", 600).unwrap();

        let claims = decode_token::<AccessClaims>(&token, "test-secret").unwrap();

        assert_eq!(claims.sub, uid.to_string());
        assert_eq!(claims.sid, sid.to_string());
        assert_eq!(claims.kind, "access");
        assert!(claims.exp > claims.iat);
    }

    #[test]
    fn wrong_secret_rejects() {
        let token = sign_token(Uuid::new_v4(), Uuid::new_v4(), "secret-a", 600).unwrap();
        let result = decode_token::<AccessClaims>(&token, "secret-b");
        assert!(result.is_err());
    }

    #[test]
    fn ttl_reflected_in_exp() {
        let uid = Uuid::new_v4();
        let token = sign_token(uid, Uuid::new_v4(), "s", 60).unwrap();
        let claims = decode_token::<AccessClaims>(&token, "s").unwrap();
        // exp - iat should be ≈ 60 (allow ±2s for clock)
        let ttl = claims.exp - claims.iat;
        assert!((58..=62).contains(&ttl), "ttl = {ttl}");
    }

    #[test]
    fn scoped_token_carries_email_when_given() {
        let uid = Uuid::new_v4();
        let token = sign_scoped_token(
            uid,
            Some("new@example.com"),
            TokenScope::ChangeEmail,
            "test-secret",
            600,
        )
        .unwrap();
        let claims = verify_scoped_token(token.as_bytes(), "test-secret").unwrap();
        assert_eq!(claims.sub_email.as_deref(), Some("new@example.com"));
    }

    #[test]
    fn scoped_token_omits_email_when_none() {
        let uid = Uuid::new_v4();
        let token =
            sign_scoped_token(uid, None, TokenScope::PasswordReset, "test-secret", 600).unwrap();
        let claims = verify_scoped_token(token.as_bytes(), "test-secret").unwrap();
        assert_eq!(claims.sub_email, None);
    }
}
