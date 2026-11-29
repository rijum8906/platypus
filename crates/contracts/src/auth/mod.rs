//! Request and response bodies for the `/api/v1/auth` endpoints.
//!
//! These types are the wire format: a renamed field is a breaking API change.
//! Normalisation, hashing, and token issuing belong to the service, not here.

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

/// Account details submitted to the registration endpoint.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    /// Profile name for the new account; registration does not persist it yet.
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

/// One active session, as returned by `GET /api/v1/auth/sessions`.
///
/// Only sessions that are neither revoked nor expired are listed. The refresh
/// token digest is never exposed, so a client can identify a session but not
/// impersonate it.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionResponse {
    /// Session id as a UUID string; pass it to the revoke endpoint.
    pub id: String,
    /// User-Agent sent when the session was created, if any.
    pub user_agent: Option<String>,
    /// Client-supplied device id, if any.
    pub device_id: Option<String>,
    /// Peer address the session was created from, e.g. `127.0.0.1`.
    pub peer_ip: String,
    /// Creation time as an RFC 3339 timestamp.
    pub created_at: String,
    /// Expiry as an RFC 3339 timestamp.
    pub expires_at: String,
    /// Whether this is the session that authenticated the request.
    pub current: bool,
}
