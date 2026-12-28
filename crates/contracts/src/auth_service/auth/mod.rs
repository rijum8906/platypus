//! Request and response bodies for the `/api/v1/auth` endpoints.
//!
//! These types are the wire format: a renamed field is a breaking API change.
//! Normalisation, hashing, and token issuing belong to the service, not here.

use std::sync::LazyLock;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::{Validate, ValidationError};

pub static USERNAME_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9._]{3,30}$").unwrap()
});

fn validate_identifiers(email: Option<&str>, username: Option<&str>) -> Result<(), ValidationError> {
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

/// Credentials submitted to the login endpoint.
#[derive(Deserialize, Validate)]
#[validate(schema(function = "validate_login_identifier"))]
pub struct LoginRequest {
    /// Registered username; alternative to email as the login identifier.
    #[validate(length(min = 1, max = 30))]
    pub username: Option<String>,

    /// Registered email address; alternative to username as the login identifier.
    #[validate(email(message = "email must be a valid email"))]
    pub email: Option<String>,

    /// Plaintext password, verified against the stored Argon2 hash.
    /// Policy is NOT enforced on login — only presence and a DoS bound.
    #[validate(length(min = 1, max = 128))]
    pub password: String,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Checks the registration password policy.
fn validate_password(password: &str) -> Result<(), ValidationError> {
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

fn validate_login_identifier(req: &LoginRequest) -> Result<(), ValidationError> {
    validate_identifiers(req.email.as_deref(), req.username.as_deref())
}

/// Account details submitted to the registration endpoint.
#[derive(Deserialize, Validate)]
pub struct RegisterRequest {
    /// Profile name; split/persist when profiles are wired up.
    #[validate(length(min = 1, max = 255))]
    pub name: String,

    /// Email of the new account.
    #[validate(email(message = "email must be a valid email"))]
    pub email: String,

    /// Username of the new account.
    #[validate(
        regex(
            path = *USERNAME_REGEX,
            message = "username must be 3-30 chars of a-z, 0-9, '.', '_'"
        )
    )]
    pub username: String,

    /// Password; must be 8-128 chars and meet composition policy.
    #[validate(custom(function = "validate_password"))]
    pub password: String,
}

/// Token pair returned by a successful login.
///
/// The refresh token is shown to the client once and stored only as a digest, so
/// it cannot be retrieved again after this response.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthResponse {
    /// Summary of the authenticated user (`username`, `email`, `display_name`).
    pub user: UserResponse,
    /// Short-lived JWT for authenticated requests.
    pub access_token: TokenResponse,
    /// Opaque, database-backed token used to obtain a new pair.
    pub refresh_token: TokenResponse,
}

/// Response for `POST /api/v1/auth/login`.
///
/// A normal login returns [`LoginResponse::Auth`] with the token pair. When MFA
/// is enabled, it returns [`LoginResponse::MfaRequired`] with a short-lived
/// challenge token instead. Both variants serialize as flat JSON objects.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LoginResponse {
    Auth(AuthResponse),
    MfaRequired(MfaChallengeResponse),
}

/// Response when login needs a second factor before issuing tokens.
#[derive(Debug, Serialize, Deserialize)]
pub struct MfaChallengeResponse {
    /// Always true; tells the client to ask for an MFA code.
    pub mfa_required: bool,
    /// Short-lived token to send with `POST /api/v1/auth/mfa/verify`.
    pub mfa_token: String,
}

/// Body for `POST /api/v1/auth/mfa/verify`.
#[derive(Debug, Deserialize, Validate)]
pub struct VerifyMfaRequest {
    /// Challenge token returned by login.
    #[validate(length(min = 1, max = 4096))]
    pub mfa_token: String,
    /// Six-digit code from the authenticator app.
    #[validate(custom(function = "validate_totp_code"))]
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub value: String,
    pub expires_in: u64,
    pub kind: TokenKind
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
pub enum TokenKind {
    Bearer,
    Refresh,
}

/// User Info along with tokens in login response
///
/// Contains some `username` and `email`  from `users` table
/// and `display_name` from `profiles` table
#[derive(Debug, Serialize, Deserialize)]
pub struct UserResponse {
    /// Name to display everywhere in the ui
    pub display_name: String,
    /// username stored in `users` table
    pub username: String,
    /// email of the user from `users` table
    pub email: String,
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

#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct RefreshRequest {
    #[validate(length(min = 1))]
    pub refresh_token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshResponse {
    pub new_access_token: String,
}

#[derive(Debug, Serialize)]
pub struct MyUserResponse {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]

pub struct MyProfileResponse {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub about: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub user: MyUserResponse,
    pub profile: MyProfileResponse,
}

#[derive(Debug,  Deserialize, Validate)]
#[validate(schema(function = "validate_forgot_password_identifiers"))]
pub struct ForgotPasswordRequest {
    #[validate(email(message = "email must be a valid email"))]
    pub email: Option<String>,
    #[validate(length(min = 1, max = 30))]
    pub username: Option<String>,
}

fn validate_forgot_password_identifiers(forgot_password_request: &ForgotPasswordRequest) -> Result<(), ValidationError> {
    validate_identifiers(forgot_password_request.username.as_deref(), forgot_password_request.email.as_deref())
}

#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct PasswordChangeRequest {
    #[validate(length(min = 1, max = 128))]
    pub old_password: String,
    #[validate(custom(function = "validate_password"))]
    pub new_password: String,
}

#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct PasswordResetRequest {
    #[validate(length(min = 1))]
    pub token: String,
    #[validate(custom(function = "validate_password"))]
    pub new_password: String,
}

/// Body for `POST /api/v1/auth/email/verify`.
#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct EmailVerifyRequest {
    /// Signed verification token sent to the user's email.
    #[validate(length(min = 1, max = 4096))]
    pub token: String,
}

/// Body for `POST /api/v1/auth/email/change`.
#[derive(Deserialize, Validate)]
pub struct ChangeEmailRequest {
    /// Current password, checked before a change-email token is issued.
    #[validate(length(min = 1, max = 128))]
    pub password: String,
    /// New email address to confirm.
    #[validate(email(message = "email must be a valid email"))]
    pub new_email: String,
}

impl std::fmt::Debug for ChangeEmailRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeEmailRequest")
            .field("password", &"[REDACTED]")
            .field("new_email", &self.new_email)
            .finish()
    }
}

/// Body for `POST /api/v1/auth/email/change/confirm`.
#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct ChangeEmailConfirmRequest {
    /// Signed change-email token sent to the new address.
    #[validate(length(min = 1, max = 4096))]
    pub token: String,
}

/// Body for `DELETE /api/v1/auth/me`.
#[derive(Deserialize, Validate)]
pub struct DeleteAccountRequest {
    /// Current password, required to delete the account.
    #[validate(length(min = 1, max = 128))]
    pub password: String,
}

impl std::fmt::Debug for DeleteAccountRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeleteAccountRequest")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Response for `POST /api/v1/auth/mfa/totp/setup`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SetupTotpResponse {
    /// Base32 TOTP secret for the authenticator app.
    pub secret: String,
    /// `otpauth://` URI that authenticator apps can scan as a QR code.
    pub otpauth_uri: String,
}

/// Body for `POST /api/v1/auth/mfa/totp/enable`.
#[derive(Debug, Deserialize, Validate)]
pub struct EnableTotpRequest {
    /// Six-digit code from the authenticator app.
    #[validate(custom(function = "validate_totp_code"))]
    pub code: String,
}

/// Checks that a TOTP code is exactly six ASCII digits.
fn validate_totp_code(code: &str) -> Result<(), ValidationError> {
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        let mut e = ValidationError::new("invalid_totp_code");
        e.message = Some("code must be 6 digits".into());
        Err(e)
    }
}

/// Response for `POST /api/v1/auth/mfa/totp/enable` and
/// `POST /api/v1/auth/mfa/recovery-codes`.
///
/// The recovery codes are shown once. Only their digests are stored.
#[derive(Debug, Serialize, Deserialize)]
pub struct EnableTotpResponse {
    pub recovery_codes: Vec<String>,
}

/// Response for `POST /api/v1/auth/mfa/recovery-codes`.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoveryCodesResponse {
    pub recovery_codes: Vec<String>,
}

/// Checks that exactly one of password and code is present.
fn validate_mfa_credential(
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

/// Body for `POST /api/v1/auth/mfa/disable`.
#[derive(Deserialize, Validate)]
#[validate(schema(function = "validate_disable_mfa_request"))]
pub struct DisableMfaRequest {
    /// Current password, as an alternative to a TOTP code.
    #[validate(length(min = 1, max = 128))]
    pub password: Option<String>,
    /// Six-digit code from the authenticator app, as an alternative to password.
    #[validate(custom(function = "validate_totp_code"))]
    pub code: Option<String>,
}

fn validate_disable_mfa_request(req: &DisableMfaRequest) -> Result<(), ValidationError> {
    validate_mfa_credential(req.password.as_deref(), req.code.as_deref())
}

impl std::fmt::Debug for DisableMfaRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisableMfaRequest")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("code", &self.code)
            .finish()
    }
}

/// Body for `POST /api/v1/auth/mfa/recovery-codes`.
#[derive(Deserialize, Validate)]
#[validate(schema(function = "validate_recovery_codes_request"))]
pub struct RecoveryCodesRequest {
    /// Current password, as an alternative to a TOTP code.
    #[validate(length(min = 1, max = 128))]
    pub password: Option<String>,
    /// Six-digit code from the authenticator app, as an alternative to password.
    #[validate(custom(function = "validate_totp_code"))]
    pub code: Option<String>,
}

fn validate_recovery_codes_request(req: &RecoveryCodesRequest) -> Result<(), ValidationError> {
    validate_mfa_credential(req.password.as_deref(), req.code.as_deref())
}

impl std::fmt::Debug for RecoveryCodesRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryCodesRequest")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("code", &self.code)
            .finish()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_validate_login_identifier() {
        let req = LoginRequest {
            username: None,
            email: Some("some_email@gmail.com".to_string()),
            password: "password".to_string(),
        };


        req.validate().unwrap();
    }
}