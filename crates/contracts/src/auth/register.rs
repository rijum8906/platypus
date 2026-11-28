//! `POST /api/v1/auth/register` request and response bodies.

use serde::{Deserialize, Serialize};

/// Account details submitted to the registration endpoint.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub name: String,
    pub email: String,
    pub username: String,
    pub password: String,
}

/// Token pair returned once the account has been created.
///
/// Registration also logs the new account in, so the client receives the same
/// pair a login would produce and does not need a second round trip. As with
/// login, the refresh token is shown only once; the server keeps just a digest.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterResponse {
    /// Short-lived JWT for authenticated requests.
    pub access_token: String,
    /// Opaque, database-backed token used to obtain a new pair.
    pub refresh_token: String,
    /// Scheme the client should use in `Authorization`, currently `Bearer`.
    pub token_type: String,
}
