//! `POST /api/v1/auth/login` request and response bodies.

use serde::{Deserialize, Serialize};

/// Credentials submitted to the login endpoint.
#[derive(Debug, Serialize, Deserialize)]
pub struct LoginRequest {
    /// Registered email address; used as the login identifier.
    pub email: String,
    /// Plaintext password, verified against the stored Argon2 hash.
    pub password: String,
}

/// Token pair returned by a successful login.
///
/// The refresh token is shown to the client once and stored only as a digest, so
/// it cannot be retrieved again after this response.
#[derive(Debug, Serialize, Deserialize)]
pub struct LoginResponse {
    /// Short-lived JWT for authenticated requests.
    pub access_token: String,
    /// Opaque, database-backed token used to obtain a new pair.
    pub refresh_token: String,
    /// Scheme the client should use in `Authorization`, currently `Bearer`.
    pub token_type: String,
}
