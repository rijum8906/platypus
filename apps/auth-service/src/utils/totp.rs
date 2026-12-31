//! TOTP (RFC 6238) helpers: secret generation, code generation, and code
//! verification.
//!
//! Codes use SHA-1, six digits, and a 30-second time step. Verification accepts
//! the current step and the two adjacent steps, which tolerates small clock
//! drift between the server and the authenticator app.
//!
//! Does NOT belong here: persistence (see [`crate::repositories::mfa`]) or
//! deciding what a bad code means for a caller (see the MFA service).

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// Length of a generated TOTP secret in bytes (160 bits).
const SECRET_BYTES: usize = 20;
/// Number of digits in each TOTP code.
const DIGITS: u32 = 6;
/// Length of one TOTP time step in seconds.
const STEP_SECONDS: u64 = 30;
/// How many steps before and after the current step are accepted.
const WINDOW: u64 = 1;
/// Issuer shown in the `otpauth://` URI.
pub const ISSUER: &str = "Platypus";

type HmacSha1 = Hmac<Sha1>;

/// Returns the current Unix timestamp in seconds.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Generates a new 160-bit TOTP secret as uppercase base32 without padding.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_BYTES];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

/// Builds the `otpauth://` URI that authenticator apps read from a QR code.
pub fn otpauth_uri(account_name: &str, secret: &str) -> String {
    let label = format!("{}:{}", ISSUER, account_name);
    let label: String = url::form_urlencoded::byte_serialize(label.as_bytes()).collect();
    format!(
        "otpauth://totp/{label}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )
}

/// Returns the six-digit TOTP code for `secret` at `timestamp_secs`.
///
/// Returns `Ok(None)` when `secret` is not valid base32.
pub fn code_at(secret: &str, timestamp_secs: u64) -> Option<String> {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let counter = timestamp_secs / STEP_SECONDS;
    Some(hotp(&key, counter))
}

/// Returns true when `code` matches `secret` at `timestamp_secs`, allowing
/// one time step before and after.
pub fn verify_code(secret: &str, code: &str, timestamp_secs: u64) -> bool {
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(key) = BASE32_NOPAD.decode(secret.as_bytes()).ok() else {
        return false;
    };
    let step = timestamp_secs / STEP_SECONDS;
    (step.saturating_sub(WINDOW)..=step.saturating_add(WINDOW))
        .any(|counter| constant_time_eq(hotp(&key, counter).as_bytes(), code.as_bytes()))
}

/// Computes one HOTP value for `key` and `counter`, truncated to six digits.
fn hotp(key: &[u8], counter: u64) -> String {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!(
        "{:0width$}",
        binary % 10u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

/// Compares two byte strings in time independent of their content.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 test secret: ASCII "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn generate_secret_is_32_base32_chars() {
        let secret = generate_secret();
        assert_eq!(secret.len(), 32);
        assert!(
            secret
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
        );
        assert!(BASE32_NOPAD.decode(secret.as_bytes()).is_ok());
        assert_ne!(secret, generate_secret());
    }

    #[test]
    fn code_at_matches_rfc_6238_vectors_truncated_to_six_digits() {
        let vectors = [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];
        for (time, expected) in vectors {
            assert_eq!(
                code_at(RFC_SECRET, time).as_deref(),
                Some(expected),
                "time {time}"
            );
        }
    }

    #[test]
    fn verify_code_accepts_current_step_and_one_step_around() {
        let now = 1_111_111_111;
        for time in [now - 30, now, now + 30] {
            let code = code_at(RFC_SECRET, time).unwrap();
            assert!(verify_code(RFC_SECRET, &code, now), "time {time}");
        }
    }

    #[test]
    fn verify_code_rejects_far_code_and_bad_input() {
        let now = 1_111_111_111;
        let old = code_at(RFC_SECRET, now - 90).unwrap();
        assert!(!verify_code(RFC_SECRET, &old, now));
        assert!(!verify_code(RFC_SECRET, "abcdef", now));
        assert!(!verify_code(RFC_SECRET, "12345", now));
        assert!(!verify_code(
            "not-base32!",
            &code_at(RFC_SECRET, now).unwrap(),
            now
        ));
    }

    #[test]
    fn otpauth_uri_contains_issuer_secret_and_parameters() {
        let uri = otpauth_uri("alice@example.com", RFC_SECRET);
        assert!(uri.starts_with("otpauth://totp/Platypus%3Aalice%40example.com?"));
        assert!(uri.contains(&format!("secret={RFC_SECRET}")));
        assert!(uri.contains("issuer=Platypus"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }
}
