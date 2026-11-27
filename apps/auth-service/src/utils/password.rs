//! Password verification against Argon2id PHC strings.

use argon2::{Argon2, PasswordHash, PasswordVerifier};

/// Checks `password` against a stored PHC hash.
///
/// Returns `false` for anything that is not a successful verification, including
/// malformed or empty hash strings, so callers never have to distinguish a bad
/// credential from a corrupt row: both must end in the same generic 401. The
/// parameters come from the PHC string itself, so hashes created with different
/// cost settings keep verifying.
pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed_hash) = PasswordHash::new(hash) else {
        return false;
    };

    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{
        Argon2,
        password_hash::{PasswordHasher, phc::SaltString},
    };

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
        assert!(verify_password("hunter2", &h));
    }

    #[test]
    fn wrong_password_rejects() {
        let h = hash("hunter2");
        assert!(!verify_password("hunter3", &h));
    }

    #[test]
    fn malformed_hash_returns_false() {
        assert!(!verify_password("hunter2", "not-a-valid-hash"));
    }

    #[test]
    fn empty_hash_returns_false() {
        assert!(!verify_password("hunter2", ""));
    }

    #[test]
    fn different_salts_produce_different_hashes() {
        let first = hash("hunter2");
        let second = hash("hunter2");

        assert_ne!(first, second);
        assert!(verify_password("hunter2", &first));
        assert!(verify_password("hunter2", &second));
    }
}
