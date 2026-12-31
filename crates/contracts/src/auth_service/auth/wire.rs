use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use super::validation::{
    USERNAME_REGEX, validate_identifiers, validate_mfa_credential, validate_password,
    validate_totp_code,
};

// ----- requests -----

/// Credentials submitted to the login endpoint.
#[derive(Deserialize, Validate)]
#[validate(schema(function = "validate_login_identifier"))]
pub struct LoginRequest {
    #[validate(length(min = 1, max = 30))]
    pub username: Option<String>,
    #[validate(email(message = "email must be a valid email"))]
    pub email: Option<String>,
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

fn validate_login_identifier(req: &LoginRequest) -> Result<(), validator::ValidationError> {
    validate_identifiers(req.email.as_deref(), req.username.as_deref())
}

/// Account details submitted to the registration endpoint.
#[derive(Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(email(message = "email must be a valid email"))]
    pub email: String,
    #[validate(regex(
        path = *USERNAME_REGEX,
        message = "username must be 3-30 chars of a-z, 0-9, '.', '_'"
    ))]
    pub username: String,
    #[validate(custom(function = "validate_password"))]
    pub password: String,
}

// ----- responses -----

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TokenResponse {
    pub value: String,
    pub expires_in: u64,
    pub kind: TokenKind,
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq, Copy, Clone)]
pub enum TokenKind {
    Bearer,
    Refresh,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UserResponse {
    pub display_name: String,
    pub username: String,
    pub email: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthResponse {
    pub user: UserResponse,
    pub access_token: TokenResponse,
    pub refresh_token: TokenResponse,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MfaChallengeResponse {
    pub mfa_required: bool,
    pub mfa_token: String,
}

/// A normal login returns [`LoginResponse::Auth`]; MFA login returns
/// [`LoginResponse::MfaRequired`]. Both serialize as flat JSON objects.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LoginResponse {
    Auth(AuthResponse),
    MfaRequired(MfaChallengeResponse),
}

#[derive(Debug, Deserialize, Validate)]
pub struct VerifyMfaRequest {
    #[validate(length(min = 1, max = 4096))]
    pub mfa_token: String,
    #[validate(custom(function = "validate_totp_code"))]
    pub code: String,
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

#[derive(Debug, Deserialize, Validate)]
#[validate(schema(function = "validate_forgot_password_identifiers"))]
pub struct ForgotPasswordRequest {
    #[validate(email(message = "email must be a valid email"))]
    pub email: Option<String>,
    #[validate(length(min = 1, max = 30))]
    pub username: Option<String>,
}

fn validate_forgot_password_identifiers(
    req: &ForgotPasswordRequest,
) -> Result<(), validator::ValidationError> {
    validate_identifiers(req.username.as_deref(), req.email.as_deref())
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

#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct EmailVerifyRequest {
    #[validate(length(min = 1, max = 4096))]
    pub token: String,
}

#[derive(Deserialize, Validate)]
pub struct ChangeEmailRequest {
    #[validate(length(min = 1, max = 128))]
    pub password: String,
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

#[derive(Debug, Serialize, Deserialize, Validate)]
pub struct ChangeEmailConfirmRequest {
    #[validate(length(min = 1, max = 4096))]
    pub token: String,
}

#[derive(Deserialize, Validate)]
pub struct DeleteAccountRequest {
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

#[derive(Debug, Serialize, Deserialize)]
pub struct SetupTotpResponse {
    pub secret: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Deserialize, Validate)]
pub struct EnableTotpRequest {
    #[validate(custom(function = "validate_totp_code"))]
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnableTotpResponse {
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RecoveryCodesResponse {
    pub recovery_codes: Vec<String>,
}

#[derive(Deserialize, Validate)]
#[validate(schema(function = "validate_disable_mfa_request"))]
pub struct DisableMfaRequest {
    #[validate(length(min = 1, max = 128))]
    pub password: Option<String>,
    #[validate(custom(function = "validate_totp_code"))]
    pub code: Option<String>,
}

fn validate_disable_mfa_request(req: &DisableMfaRequest) -> Result<(), validator::ValidationError> {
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

#[derive(Deserialize, Validate)]
#[validate(schema(function = "validate_recovery_codes_request"))]
pub struct RecoveryCodesRequest {
    #[validate(length(min = 1, max = 128))]
    pub password: Option<String>,
    #[validate(custom(function = "validate_totp_code"))]
    pub code: Option<String>,
}

fn validate_recovery_codes_request(
    req: &RecoveryCodesRequest,
) -> Result<(), validator::ValidationError> {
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
