use serde::{Deserialize, Serialize};

/// Verified claims of an access token.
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
