//! Encryption for TOTP secrets stored at rest.
//!
//! Secrets are encrypted with AES-256-GCM. The configured key string is hashed
//! with SHA-256 to get the 32-byte key. Each value stores the format
//! `v1:<nonce_hex>:<ciphertext_hex>`, where the ciphertext includes the tag.
//!
//! Plaintext values without the `v1:` prefix are still accepted when reading,
//! so rows written before this change keep working. New writes always encrypt.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, Generate, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use common::error::api::{ApiError, ApiResult};
use sha2::{Digest, Sha256};

const PREFIX: &str = "v1:";

/// Builds the cipher from the configured key string.
fn cipher(key: &str) -> ApiResult<Aes256Gcm> {
    let key_bytes: [u8; 32] = Sha256::digest(key.as_bytes()).into();
    Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("invalid TOTP encryption key: {e}")))
}

/// Encrypts a TOTP secret for storage.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when encryption fails.
pub fn encrypt_secret(secret: &str, key: &str) -> ApiResult<String> {
    let cipher = cipher(key)?;
    let nonce: Nonce<U12> = Nonce::generate();
    let ciphertext = cipher
        .encrypt(&nonce, secret.as_bytes())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("encrypting TOTP secret failed: {e}")))?;
    Ok(format!(
        "{PREFIX}{}:{}",
        hex::encode(nonce.as_slice()),
        hex::encode(ciphertext)
    ))
}

/// Decrypts a stored TOTP secret.
///
/// A value without the `v1:` prefix is treated as legacy plaintext and returned
/// unchanged.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the stored value is malformed or cannot
/// be decrypted with the configured key.
pub fn decrypt_secret(stored: &str, key: &str) -> ApiResult<String> {
    let Some(rest) = stored.strip_prefix(PREFIX) else {
        return Ok(stored.to_string());
    };

    let (nonce_hex, data_hex) = rest.split_once(':').ok_or_else(|| {
        ApiError::Internal(anyhow::anyhow!("stored TOTP secret has an invalid format"))
    })?;

    let nonce_bytes = hex::decode(nonce_hex)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("invalid TOTP nonce: {e}")))?;
    let data = hex::decode(data_hex)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("invalid TOTP ciphertext: {e}")))?;

    if nonce_bytes.len() != 12 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "stored TOTP nonce has the wrong length"
        )));
    }

    let cipher = cipher(key)?;
    let nonce: Nonce<U12> = nonce_bytes.as_slice().try_into().map_err(|_| {
        ApiError::Internal(anyhow::anyhow!("stored TOTP nonce has the wrong length"))
    })?;
    let plaintext = cipher
        .decrypt(&nonce, data.as_slice())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("decrypting TOTP secret failed: {e}")))?;

    String::from_utf8(plaintext)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("TOTP secret is not UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt_roundtrip() {
        let key = "test-encryption-key";
        let stored = encrypt_secret("JBSWY3DPEHPK3PXP", key).unwrap();
        assert!(stored.starts_with(PREFIX));
        assert_ne!(stored, "JBSWY3DPEHPK3PXP");
        assert_eq!(decrypt_secret(&stored, key).unwrap(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let stored = encrypt_secret("JBSWY3DPEHPK3PXP", "key-a").unwrap();
        assert!(decrypt_secret(&stored, "key-b").is_err());
    }

    #[test]
    fn legacy_plaintext_is_returned_unchanged() {
        assert_eq!(
            decrypt_secret("JBSWY3DPEHPK3PXP", "any-key").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
    }
}
