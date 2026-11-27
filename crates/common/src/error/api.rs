use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    // ---- Input ----
    #[error("validation failed")]
    Validation(Vec<FieldError>),

    #[error("bad request: {0}")]
    BadRequest(String),

    // ---- Credentials (401) ----
    #[error("missing or invalid credentials")]
    InvalidCredentials, // wrong email/password — never say which

    #[error("missing authentication")]
    MissingAuth, // no Authorization header / no session cookie

    #[error("invalid authentication")]
    InvalidAuth, // malformed header, bad signature, unknown token

    #[error("token expired")]
    TokenExpired, // → client should refresh, not log out

    #[error("token revoked")]
    TokenRevoked, // logged out / rotated / blacklisted

    #[error("invalid token type")]
    InvalidTokenType, // access token used where refresh expected, etc.

    // ---- Account state (403 / 409 / 423) ----
    #[error("account is locked")]
    AccountLocked, // too many failed logins → 423 Locked

    #[error("account is disabled")]
    AccountDisabled, // admin-disabled / deleted → 403

    #[error("email is not verified")]
    EmailNotVerified, // → 403, client should resend verification

    #[error("account already exists")]
    AccountExists, // → 409

    // ---- Session / token management ----
    #[error("session expired")]
    SessionExpired, // → 401, start a new login

    #[error("session not found")]
    SessionNotFound, // → 404 (logout of a nonexistent session is fine, but if the caller cares)

    #[error("too many active sessions")]
    TooManySessions, // → 409 or 429, depending on your policy

    // ---- Authorization (403) ----
    #[error("you do not have permission to perform this action")]
    Forbidden,

    #[error("insufficient scope")]
    InsufficientScope { required: &'static str }, // OAuth-style

    // ---- Throttling ----
    #[error("too many requests")]
    TooManyRequests { retry_after: u64 },

    // ---- Generic fallthroughs ----
    #[error("not found")]
    NotFound,

    #[error("internal server error")]
    Internal(#[from] anyhow::Error),
}

#[derive(Debug, Clone, Serialize)]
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
}

impl ApiError {
    fn status(&self) -> StatusCode {
        use StatusCode as S;
        match self {
            ApiError::Validation(_) => S::UNPROCESSABLE_ENTITY,
            ApiError::BadRequest(_) => S::BAD_REQUEST,

            ApiError::InvalidCredentials
            | ApiError::MissingAuth
            | ApiError::InvalidAuth
            | ApiError::TokenExpired
            | ApiError::TokenRevoked
            | ApiError::InvalidTokenType
            | ApiError::SessionExpired => S::UNAUTHORIZED,

            ApiError::AccountLocked => S::LOCKED, // 423
            ApiError::AccountDisabled
            | ApiError::EmailNotVerified
            | ApiError::Forbidden
            | ApiError::InsufficientScope { .. } => S::FORBIDDEN,

            ApiError::AccountExists => S::CONFLICT,
            ApiError::SessionNotFound => S::NOT_FOUND,
            ApiError::TooManySessions => S::CONFLICT,
            ApiError::TooManyRequests { .. } => S::TOO_MANY_REQUESTS,
            ApiError::NotFound => S::NOT_FOUND,
            ApiError::Internal(_) => S::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            ApiError::Validation(_) => "validation_failed",
            ApiError::BadRequest(_) => "bad_request",
            ApiError::InvalidCredentials => "invalid_credentials",
            ApiError::MissingAuth => "missing_auth",
            ApiError::InvalidAuth => "invalid_auth",
            ApiError::TokenExpired => "token_expired",
            ApiError::TokenRevoked => "token_revoked",
            ApiError::InvalidTokenType => "invalid_token_type",
            ApiError::AccountLocked => "account_locked",
            ApiError::AccountDisabled => "account_disabled",
            ApiError::EmailNotVerified => "email_not_verified",
            ApiError::AccountExists => "account_exists",
            ApiError::SessionExpired => "session_expired",
            ApiError::SessionNotFound => "session_not_found",
            ApiError::TooManySessions => "too_many_sessions",
            ApiError::Forbidden => "forbidden",
            ApiError::InsufficientScope { .. } => "insufficient_scope",
            ApiError::TooManyRequests { .. } => "too_many_requests",
            ApiError::NotFound => "not_found",
            ApiError::Internal(_) => "internal_error",
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Log 5xx with full context; log 4xx at debug (they're expected).
        match &self {
            ApiError::Internal(e) => tracing::error!(error = ?e, "internal error"),
            other => tracing::debug!(error = %other, "client error"),
        }

        let status = self.status();

        // 5xx: never expose internal detail to the client.
        let message = if status.is_server_error() {
            "An unexpected error occurred. Please try again later.".to_string()
        } else {
            self.to_string()
        };

        let body = match &self {
            ApiError::Validation(fields) => json!({
                "error": {
                    "code": self.code(),
                    "message": message,
                    "fields": fields,
                }
            }),
            _ => json!({
                "error": {
                    "code": self.code(),
                    "message": message,
                }
            }),
        };

        (status, Json(body)).into_response()
    }
}

pub type ApiResult<T> = std::result::Result<T, ApiError>;
