//! HTTP-facing errors.
//!
//! [`ApiError`] is the single error type returned by handlers and services. It
//! knows its own status code and machine-readable code, so the response body is
//! built in exactly one place ([`ApiError::into_response`]) and every endpoint
//! produces the same shape:
//!
//! ```json
//! { "error": { "code": "invalid_credentials", "message": "..." } }
//! ```
//!
//! Validation failures add a `fields` array. 5xx responses never expose
//! internal detail; the message is replaced with a generic one and the real
//! error is logged.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;

/// Any error the API can return to a client.
///
/// Variants are grouped by the status they map to. Prefer the most specific
/// variant: clients branch on `code`, so collapsing distinct cases loses
/// information that is hard to recover later.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    // ---- Input ----
    /// Request body or query parameters failed validation (422).
    #[error("validation failed")]
    Validation(Vec<FieldError>),

    /// Syntactically valid but semantically rejected request (400).
    #[error("bad request: {0}")]
    BadRequest(String),

    // ---- Credentials (401) ----
    /// Wrong email or password — never says which (401).
    #[error("missing or invalid credentials")]
    InvalidCredentials,

    /// No credentials were presented: missing `Authorization` header or
    /// session cookie (401).
    #[error("missing authentication")]
    MissingAuth,

    /// Credentials were presented but are unusable: malformed header, bad
    /// signature, unknown token (401).
    #[error("invalid authentication")]
    InvalidAuth,

    /// The token is well formed but past its `exp`; the client should refresh
    /// rather than log out (401).
    #[error("token expired")]
    TokenExpired,

    /// The token was logged out, rotated away, or blacklisted (401).
    #[error("token revoked")]
    TokenRevoked,

    /// A refresh token was used where an access token is required, or the
    /// reverse (401).
    #[error("invalid token type")]
    InvalidTokenType,

    // ---- Account state (403 / 409 / 423) ----
    /// Too many failed logins; the account is temporarily locked (423).
    #[error("account is locked")]
    AccountLocked,

    /// The account was disabled by an administrator or deleted (403).
    #[error("account is disabled")]
    AccountDisabled,

    /// The address has not completed verification; the client should offer to
    /// resend the mail (403).
    #[error("email is not verified")]
    EmailNotVerified,

    /// The address is already registered (409).
    #[error("account already exists")]
    AccountExists,

    // ---- Session / token management ----
    /// The session is gone; the client must start a new login (401).
    #[error("session expired")]
    SessionExpired,

    /// Logout of a session that does not exist (404).
    #[error("session not found")]
    SessionNotFound,

    /// The per-user session limit was reached (409 or 429, depending on policy).
    #[error("too many active sessions")]
    TooManySessions,

    // ---- Authorization (403) ----
    /// Authenticated, but not allowed to perform this action (403).
    #[error("you do not have permission to perform this action")]
    Forbidden,

    /// OAuth-style scope check failed (403).
    #[error("insufficient scope")]
    InsufficientScope {
        /// Scope the endpoint requires, echoed for debugging.
        required: &'static str,
    },

    // ---- Throttling ----
    /// Rate limit exceeded (429).
    #[error("too many requests")]
    TooManyRequests {
        /// Seconds the client should wait before retrying.
        retry_after: u64,
    },

    // ---- Generic fallthroughs ----
    /// The addressed resource does not exist (404).
    #[error("not found")]
    NotFound,

    /// Unexpected server-side failure (500). The source is logged, never sent.
    #[error("internal server error")]
    Internal(#[from] anyhow::Error),
}

/// One failed field in a [`ApiError::Validation`] response.
#[derive(Debug, Clone, Serialize)]
pub struct FieldError {
    /// Field name as the client sent it, e.g. `email`.
    pub field: String,
    /// Human-readable reason the value was rejected.
    pub message: String,
}

impl FieldError {
    /// Builds a field error from anything string-like.
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl ApiError {
    /// Status code returned to the client for this variant.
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

    /// Stable, machine-readable identifier for this variant.
    ///
    /// These strings are part of the API contract: clients branch on them, so
    /// renaming one is a breaking change.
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
    /// Renders the error and logs it at a severity matching its status.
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

/// Convenience alias for handler and service results.
pub type ApiResult<T> = std::result::Result<T, ApiError>;
