use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use validator::{Validate, ValidationError};

pub static USERNAME_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9._]{3,30}$").unwrap());

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

impl FieldError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
    pub fn required(field: impl Into<String>) -> Self {
        Self::new(field, "this field is required")
    }
    pub fn invalid(field: impl Into<String>, msg: impl Into<String>) -> Self {
        Self::new(field, msg)
    }
    pub fn too_long(field: impl Into<String>, max: usize) -> Self {
        Self::new(field, format!("must be at most {max} characters"))
    }
    pub fn too_short(field: impl Into<String>, min: usize) -> Self {
        Self::new(field, format!("must be at least {min} characters"))
    }
}

impl std::fmt::Display for FieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

// ----- shared cross-field helpers -----

pub fn validate_identifiers(
    email: Option<&str>,
    username: Option<&str>,
) -> Result<(), ValidationError> {
    let has_email = email.is_some_and(|s| !s.trim().is_empty());
    let has_username = username.is_some_and(|s| !s.trim().is_empty());
    match (has_email, has_username) {
        (false, false) => {
            let mut e = ValidationError::new("missing_identifier");
            e.message = Some("either email or username must be provided".into());
            Err(e)
        }
        (true, true) => {
            let mut e = ValidationError::new("ambiguous_identifier");
            e.message = Some("provide either email or username, not both".into());
            Err(e)
        }
        _ => Ok(()),
    }
}

/// Checks the registration password policy.
pub fn validate_password(password: &str) -> Result<(), ValidationError> {
    let len = password.chars().count();
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| !c.is_ascii_alphanumeric());

    if !(8..=128).contains(&len) || !has_upper || !has_lower || !has_digit || !has_special {
        let mut e = ValidationError::new("password_policy");
        e.message = Some(
            "password must be 8-128 chars and contain upper, lower, digit, and special character"
                .into(),
        );
        return Err(e);
    }
    Ok(())
}

/// Checks that a TOTP code is exactly six ASCII digits.
pub fn validate_totp_code(code: &str) -> Result<(), ValidationError> {
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        let mut e = ValidationError::new("invalid_totp_code");
        e.message = Some("code must be 6 digits".into());
        Err(e)
    }
}

/// Checks that exactly one of password and code is present.
pub fn validate_mfa_credential(
    password: Option<&str>,
    code: Option<&str>,
) -> Result<(), ValidationError> {
    match (password, code) {
        (Some(_), Some(_)) => {
            let mut e = ValidationError::new("ambiguous_credential");
            e.message = Some("provide either password or code, not both".into());
            Err(e)
        }
        (None, None) => {
            let mut e = ValidationError::new("missing_credential");
            e.message = Some("either password or code must be provided".into());
            Err(e)
        }
        _ => Ok(()),
    }
}
