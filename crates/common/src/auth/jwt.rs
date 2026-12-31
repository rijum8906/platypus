//! Shared JWT validation rules used by both services.

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::de::DeserializeOwned;

/// Issuer claim required on every token.
pub const JWT_ISSUER: &str = "platypus";

/// Audience claim required on every token.
pub const JWT_AUDIENCE: &str = "platypus-api";

/// Builds the validation rules for HS256 tokens issued by this workspace.
///
/// The token must use HS256, have an expiry, and carry the expected issuer and
/// audience.
pub fn validation() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[JWT_ISSUER]);
    validation.set_audience(&[JWT_AUDIENCE]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    validation
}

/// Verifies a token and returns its claims.
///
/// Checks the signature, algorithm, expiry, issuer, and audience. It returns
/// the `jsonwebtoken` error so each caller can map it to its own error type.
///
/// # Errors
///
/// Returns an error when the secret is invalid, the token is malformed, or any
/// validation rule fails.
pub fn decode_token<T: DeserializeOwned>(
    token: impl AsRef<[u8]>,
    secret: &str,
) -> Result<T, jsonwebtoken::errors::Error> {
    let key = DecodingKey::from_secret(secret.as_bytes())?;
    Ok(decode::<T>(token, &key, &validation())?.claims)
}
