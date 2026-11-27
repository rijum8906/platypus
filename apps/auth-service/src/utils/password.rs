use argon2::{Argon2, PasswordHash, PasswordVerifier};
use tracing::{debug, warn};

pub fn verify_password(password: &str, hash: &str) -> bool {
    let parsed = match PasswordHash::new(hash) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "stored password hash is malformed");
            return false;
        }
    };
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => true,
        Err(e) => {
            debug!(error = %e, "password verification failed");
            false
        }
    }
}
