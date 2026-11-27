use std::fmt::Display;

use chrono::Duration;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use sqlx::types::{Uuid, chrono::Utc};

#[derive(Debug, Serialize, Deserialize)]
pub struct AccessClaims {
    pub sub: String, // user_id
    pub exp: i64,    // unix seconds
    pub iat: i64,
    pub kind: String, // "access"
}

pub enum TokenKind {
    Access,
    Refresh,
    Scoped,
}

impl Display for TokenKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TokenKind::Access => "access",
            TokenKind::Refresh => "refresh",
            TokenKind::Scoped => "scoped",
        })
    }
}

pub fn sign_access_token(
    user_id: Uuid,
    secret: &str,
    ttl_secs: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = AccessClaims {
        sub: user_id.to_string(),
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
        let token = sign_access_token(uid, "test-secret", 600).unwrap();

        let data = decode::<AccessClaims>(
            &token,
            &DecodingKey::from_secret(b"test-secret").unwrap(),
            &Validation::default(),
        )
        .unwrap();

        assert_eq!(data.claims.sub, uid.to_string());
        assert_eq!(data.claims.kind, "access");
        assert!(data.claims.exp > data.claims.iat);
    }

    #[test]
    fn wrong_secret_rejects() {
        let token = sign_access_token(Uuid::new_v4(), "secret-a", 600).unwrap();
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
        let token = sign_access_token(uid, "s", 60).unwrap();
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
