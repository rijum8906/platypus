//! JWT signing and claim types.
//!
//! Access tokens are HS256 JWTs signed with `ACCESS_JWT_SECRET`. Refresh tokens
//! are *not* JWTs — they are opaque random values stored as digests (see
//! [`crate::services::auth`]).

use std::fmt::Display;

use chrono::Duration;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use sqlx::types::{Uuid, chrono::Utc};

/// Claims embedded in every access token.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccessClaims {
    /// Subject: the user id as a string.
    pub sub: String,
    /// Session id as a string; logout revokes exactly this session.
    pub sid: String,
    /// Expiry as a Unix timestamp in seconds.
    pub exp: i64,
    /// Issue time as a Unix timestamp in seconds.
    pub iat: i64,
    /// Token family marker, currently `"access"`. Refresh endpoints reject any
    /// other value so a token cannot be replayed against the wrong flow.
    pub kind: String,
}

/// Families of token the service may issue.
///
/// The family is carried in [`AccessClaims::kind`] and checked by every consumer,
/// so a token minted for one flow cannot be replayed in another.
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
pub fn sign_access_token(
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

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{DecodingKey, Validation, decode};

    #[test]
    fn sign_and_decode_roundtrip() {
        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let token = sign_access_token(uid, sid, "test-secret", 600).unwrap();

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
        let token = sign_access_token(Uuid::new_v4(), Uuid::new_v4(), "secret-a", 600).unwrap();
        let result = decode::<AccessClaims>(
            &token,
            &DecodingKey::from_secret(b"secret-b").unwrap(),
            &Validation::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn ttl_reflected_in_exp() {
        let uid = Uuid::new_v4();
        let token = sign_access_token(uid, Uuid::new_v4(), "s", 60).unwrap();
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
