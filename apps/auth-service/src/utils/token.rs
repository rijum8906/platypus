//! Opaque token generation and hashing.
//!
//! Refresh tokens are random values, not JWTs. Only their SHA-256 digest is
//! stored, so a database leak does not expose a usable token.
//!
//! Does NOT belong here: signing JWTs (see [`crate::utils::jwt`]) or persisting
//! tokens (see [`crate::repositories::token`] and
//! [`crate::repositories::session`]).

use argon2::password_hash::rand_core::Rng;
use sha2::{Digest, Sha256};

/// Generates a 256-bit random token as a lowercase hex string.
///
/// The value is 64 hex characters and contains 32 bytes of entropy from the
/// operating system's secure random source.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Returns the lowercase hex SHA-256 digest of `token`.
///
/// This digest is what reaches the database; callers must hash the presented
/// token the same way before comparing rows.
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generates a new opaque token together with its digest.
///
/// Returns `(raw_token, token_hash)`: hand `raw_token` to the client and store
/// only `token_hash`.
pub fn generate_token_pair() -> (String, String) {
    let token = generate_token();
    let hash = hash_token(&token);
    (token, hash)
}
