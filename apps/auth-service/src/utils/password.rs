//! Password hashing and verification with Argon2id.

use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::phc::SaltString,
};
use common::error::api::ApiResult;

/// Hashes `password` with the Argon2id defaults, returning a PHC string.
///
/// The salt is generated randomly per call, so hashing the same password twice
/// yields different hashes and equal passwords cannot be spotted by comparing
/// rows.
///
/// # Errors
///
/// Propagates a [`argon2::password_hash::Error`] when the algorithm rejects the
/// request (for example an unsupported output length). Callers should treat it
/// as an internal failure, never as invalid input.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate();

    Ok(Argon2::default()
        .hash_password_with_salt(password.as_bytes(), salt.as_bytes())?
        .to_string())
}

/// Checks `password` against a stored PHC hash.
///
/// Returns `false` for anything that is not a successful verification, including
/// malformed or empty hash strings, so callers never have to distinguish a bad
/// credential from a corrupt row: both must end in the same generic 401. The
/// parameters come from the PHC string itself, so hashes created with different
/// cost settings keep verifying.
///
/// # Errors
///
/// Never returns `Err` today: a wrong password, an empty hash, and a malformed
/// hash all return `Ok(false)`. The `ApiResult` return type stays so callers do
/// not change if verification later needs to report an internal failure.
pub fn verify_password(password: &str, password_hash: &str) -> ApiResult<bool> {
    match Argon2::default().verify_password(password.as_bytes(), password_hash) {
        Ok(()) => Ok(true),
        // A mismatch and an unreadable hash both mean "not verified"; callers
        // must not tell them apart.
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::phc::SaltString;

    /// Hashes `password` the way signup will, for use as a stored credential.
    fn hash(password: &str) -> String {
        let salt = SaltString::generate();

        Argon2::default()
            .hash_password_with_salt(password.as_bytes(), salt.as_bytes())
            .unwrap()
            .to_string()
    }

    #[test]
    fn correct_password_verifies() {
        let h = hash("hunter2");
        assert!(verify_password("hunter2", &h).unwrap());
    }

    #[test]
    fn wrong_password_rejects() {
        let h = hash("hunter2");
        assert!(!verify_password("hunter3", &h).unwrap());
    }

    #[test]
    fn malformed_hash_returns_false() {
        assert!(!verify_password("hunter2", "not-a-valid-hash").unwrap());
    }

    #[test]
    fn empty_hash_returns_false() {
        assert!(!verify_password("hunter2", "").unwrap());
    }

    #[test]
    fn different_salts_produce_different_hashes() {
        let first = hash("hunter2");
        let second = hash("hunter2");

        assert_ne!(first, second);
        assert!(verify_password("hunter2", &first).unwrap());
        assert!(verify_password("hunter2", &second).unwrap());
    }
}
