use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    // ----- COMMON -----
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("validation failed")]
    Validation(Vec<FieldError>),

    #[error("{0} not found")]
    NotFound(String),

    #[error("internal error: {0}")]
    Internal(anyhow::Error),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("too many requests")]
    TooManyRequests,

    #[error("request timeout")]
    RequestTimeout,

    #[error("payload too large")]
    PayloadTooLarge,

    #[error("method not allowed")]
    MethodNotAllowed,

    #[error("unsupported media type")]
    UnsupportedMediaType,

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    // ----- AUTH -----
    #[error("invalid credentials")]
    InvalidCredentials,

    #[error("unauthorized")]
    Unauthorized,

    #[error("missing authorization header")]
    MissingAuthorizationHeader,

    #[error("invalid auth")]
    InvalidAuth,

    #[error("forbidden")]
    Forbidden,
    
    #[error("account already exists")]
    AccountAlreadyExists,

    // ----- TOKEN -----
    #[error("token expired")]
    TokenExpired,

    #[error("token not found")]
    TokenNotFound,

    #[error("token revoked")]
    TokenRevoked,

    #[error("token invalid")]
    TokenInvalid,
    
    // ----- SESSION -----
    #[error("session expired")]
    SessionExpired,
    
    #[error("session invalid")]
    SessionInvalid,
    
    #[error("session not found")]
    SessionNotFound,

    // ----- INPUT -----
    #[error("invalid json: {0}")]
    InvalidJson(String),

    #[error("invalid query: {0}")]
    InvalidQuery(String),

    #[error("missing header: {0}")]
    MissingHeader(String),

    #[error("invalid header: {0}")]
    InvalidHeader(String),
}

impl ApiError {
    /// HTTP status code for this error.
    pub fn status_code(&self) -> StatusCode {
        match self {
            ApiError::BadRequest(_) | ApiError::Validation(_) => StatusCode::BAD_REQUEST,
            ApiError::NotFound(_) => StatusCode::NOT_FOUND,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::AccountAlreadyExists => StatusCode::CONFLICT,
            ApiError::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ApiError::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            ApiError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            ApiError::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ApiError::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,

            ApiError::InvalidCredentials
            | ApiError::Unauthorized
            | ApiError::MissingAuthorizationHeader
            | ApiError::InvalidAuth
            | ApiError::SessionInvalid
            | ApiError::SessionNotFound
            | ApiError::SessionExpired
            | ApiError::TokenExpired
            | ApiError::TokenNotFound
            | ApiError::TokenRevoked
            | ApiError::TokenInvalid => StatusCode::UNAUTHORIZED,

            ApiError::Forbidden => StatusCode::FORBIDDEN,

            ApiError::InvalidJson(_)
            | ApiError::InvalidQuery(_)
            | ApiError::MissingHeader(_)
            | ApiError::InvalidHeader(_) => StatusCode::BAD_REQUEST,
        }
    }

    /// Stable, machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::BadRequest(_) => "BAD_REQUEST",
            ApiError::Validation(_) => "VALIDATION_FAILED",
            ApiError::NotFound(_) => "NOT_FOUND",
            ApiError::Internal(_) => "INTERNAL_SERVER_ERROR",
            ApiError::Conflict(_) => "CONFLICT",
            ApiError::AccountAlreadyExists => "ACCOUNT_ALREADY_EXISTS",
            ApiError::TooManyRequests => "TOO_MANY_REQUESTS",
            ApiError::RequestTimeout => "REQUEST_TIMEOUT",
            ApiError::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            ApiError::MethodNotAllowed => "METHOD_NOT_ALLOWED",
            ApiError::UnsupportedMediaType => "UNSUPPORTED_MEDIA_TYPE",
            ApiError::ServiceUnavailable(_) => "SERVICE_UNAVAILABLE",
            ApiError::InvalidCredentials => "INVALID_CREDENTIALS",
            ApiError::Unauthorized => "UNAUTHORIZED",
            ApiError::MissingAuthorizationHeader => "MISSING_AUTHORIZATION_HEADER",
            ApiError::InvalidAuth => "INVALID_AUTH",
            ApiError::Forbidden => "FORBIDDEN",
            ApiError::SessionExpired => "SESSION_EXPIRED",
            ApiError::SessionNotFound => "SESSION_NOT_FOUND",
            ApiError::SessionInvalid => "SESSION_INVALID",
            ApiError::TokenExpired => "TOKEN_EXPIRED",
            ApiError::TokenNotFound => "TOKEN_NOT_FOUND",
            ApiError::TokenRevoked => "TOKEN_REVOKED",
            ApiError::TokenInvalid => "TOKEN_INVALID",
            ApiError::InvalidJson(_) => "INVALID_JSON",
            ApiError::InvalidQuery(_) => "INVALID_QUERY",
            ApiError::MissingHeader(_) => "MISSING_HEADER",
            ApiError::InvalidHeader(_) => "INVALID_HEADER",
        }
    }

    /// Message shown to the client. Server errors are masked.
    fn client_message(&self) -> String {
        if self.status_code().is_server_error() {
            "Unexpected error occurred. Please try again later.".to_string()
        } else {
            self.to_string()
        }
    }

    /// Build the JSON error body manually (useful for non-axum contexts/tests).
    pub fn body(&self) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": self.code(),
                "message": self.client_message(),
                "details": match self {
                    ApiError::Validation(fields) => Some(fields),
                    _ => None,
                }
            }
        })
    }

    // ----- convenience constructors -----

    #[track_caller]
    pub fn internal(e: impl std::fmt::Display) -> Self {
        let msg = e.to_string();
        let loc = std::panic::Location::caller();
        tracing::error!(
            error = %msg,
            file = loc.file(),
            line = loc.line(),
            "internal error"
        );
        ApiError::Internal(anyhow::anyhow!(msg))
    }

    #[track_caller]
    pub fn bad_request(e: impl std::fmt::Display) -> Self {
        ApiError::BadRequest(e.to_string())
    }

    #[track_caller]
    pub fn not_found(resource: impl std::fmt::Display) -> Self {
        ApiError::NotFound(resource.to_string())
    }

    #[track_caller]
    pub fn conflict(e: impl std::fmt::Display) -> Self {
        ApiError::Conflict(e.to_string())
    }

    #[track_caller]
    pub fn unavailable(e: impl std::fmt::Display) -> Self {
        ApiError::ServiceUnavailable(e.to_string())
    }
}

impl std::fmt::Display for FieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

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

#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Vec<FieldError>>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Internal(ref err) = self {
            tracing::error!(error = %err, "internal server error");
        }

        let status = self.status_code();
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code(),
                message: self.client_message(),
                details: match &self {
                    ApiError::Validation(fields) => Some(fields.clone()),
                    _ => None,
                },
            },
        };

        let mut res = (status, Json(body)).into_response();

        if status == StatusCode::UNAUTHORIZED {
            res.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }

        res
    }
}

impl From<ApiError> for StatusCode {
    fn from(e: ApiError) -> Self {
        e.status_code()
    }
}

pub type ApiResult<T = ()> = Result<T, ApiError>;

// ----- From conversions -----

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        ApiError::internal(e)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        if e.is_data() {
            ApiError::BadRequest(e.to_string())
        } else {
            ApiError::InvalidJson(e.to_string())
        }
    }
}

impl From<axum::extract::rejection::JsonRejection> for ApiError {
    fn from(e: axum::extract::rejection::JsonRejection) -> Self {
        use axum::extract::rejection::JsonRejection;
        match e {
            JsonRejection::JsonDataError(e) => {
                ApiError::Validation(vec![FieldError::new("body", e.body_text())])
            }
            JsonRejection::JsonSyntaxError(e) => ApiError::InvalidJson(e.body_text()),
            other => ApiError::BadRequest(other.body_text()),
        }
    }
}

impl From<axum::extract::rejection::QueryRejection> for ApiError {
    fn from(e: axum::extract::rejection::QueryRejection) -> Self {
        ApiError::InvalidQuery(e.body_text())
    }
}

impl From<axum::extract::rejection::PathRejection> for ApiError {
    fn from(e: axum::extract::rejection::PathRejection) -> Self {
        ApiError::BadRequest(e.body_text())
    }
}

impl From<validator::ValidationErrors> for ApiError {
    fn from(errs: validator::ValidationErrors) -> Self {
        let fields = errs
            .field_errors()
            .into_iter()
            .flat_map(|(field, errors)| {
                errors.iter().map(move |e| {
                    let message = e
                        .message
                        .as_ref()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| e.code.to_string());
                    FieldError::new(field.to_string(), message)
                })
            })
            .collect();
        ApiError::Validation(fields)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        match e {
            sqlx::Error::RowNotFound => ApiError::NotFound("resource".into()),
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => {
                ApiError::Conflict("unique constraint violated".into())
            }
            other => ApiError::internal(other),
        }
    }
}

// src/error.rs (or wherever ApiError lives)

use tonic::{Code, Status};

impl From<ApiError> for Status {
    fn from(err: ApiError) -> Self {
        // Log server-side errors with full detail; client gets a generic message.
        if err.status_code().is_server_error() {
            match &err {
                ApiError::Internal(e) => {
                    tracing::error!(error = %e, "internal error");
                }
                ApiError::ServiceUnavailable(msg) => {
                    tracing::error!(error = %msg, "service unavailable");
                }
                _ => {
                    tracing::error!(error = %err, "server error");
                }
            }
        }

        let code = grpc_code(&err);
        let error_code = err.code();
        let message = err.client_message();

        let mut status = match err {
            ApiError::Validation(fields) => {
                // Encode field errors in the status metadata so clients can
                // parse them. Keep the top-level message generic.
                let mut status = Status::invalid_argument(
                    format_validation_message(&fields),
                );
                if let Ok(val) = serde_json::to_string(&fields) {
                    if let Ok(hv) = tonic::metadata::MetadataValue::try_from(val.as_str()) {
                        status.metadata_mut().insert("field-errors", hv);
                    }
                }
                status
            }
            _ => Status::new(code, message),
        };

        if let Ok(value) = tonic::metadata::MetadataValue::try_from(error_code) {
            status.metadata_mut().insert("error-code", value);
        }

        status
    }
}

fn grpc_code(err: &ApiError) -> Code {
    match err {
        // ----- COMMON -----
        ApiError::BadRequest(_)
        | ApiError::InvalidJson(_)
        | ApiError::InvalidQuery(_)
        | ApiError::MissingHeader(_)
        | ApiError::InvalidHeader(_) => Code::InvalidArgument,

        ApiError::Validation(_) => Code::InvalidArgument,

        ApiError::NotFound(_) => Code::NotFound,
        ApiError::Internal(_) => Code::Internal,
        ApiError::Conflict(_) => Code::AlreadyExists,
        ApiError::AccountAlreadyExists => Code::AlreadyExists,

        ApiError::TooManyRequests => Code::ResourceExhausted,
        ApiError::RequestTimeout => Code::DeadlineExceeded,
        ApiError::PayloadTooLarge => Code::ResourceExhausted,
        ApiError::MethodNotAllowed => Code::Unimplemented,
        ApiError::UnsupportedMediaType => Code::InvalidArgument,
        ApiError::ServiceUnavailable(_) => Code::Unavailable,

        // ----- AUTH -----
        ApiError::InvalidCredentials => Code::Unauthenticated,
        ApiError::Unauthorized => Code::Unauthenticated,
        ApiError::MissingAuthorizationHeader => Code::Unauthenticated,
        ApiError::InvalidAuth => Code::Unauthenticated,
        ApiError::Forbidden => Code::PermissionDenied,

        // ----- TOKEN -----
        ApiError::TokenExpired => Code::Unauthenticated,
        ApiError::TokenNotFound => Code::Unauthenticated,
        ApiError::TokenRevoked => Code::Unauthenticated,
        ApiError::TokenInvalid => Code::Unauthenticated,

        // ----- SESSION -----
        ApiError::SessionExpired => Code::Unauthenticated,
        ApiError::SessionInvalid => Code::Unauthenticated,
        ApiError::SessionNotFound => Code::Unauthenticated,
    }
}

fn format_validation_message(fields: &[FieldError]) -> String {
    if fields.is_empty() {
        return "validation failed".to_string();
    }
    fields
        .iter()
        .map(|f| format!("{}: {}", f.field, f.message))
        .collect::<Vec<_>>()
        .join("; ")
}

impl From<Status> for ApiError {
    fn from(value: Status) -> Self {
        let message = value.message().to_string();

        let error_code = value
            .metadata()
            .get("error-code")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        if let Some(code) = error_code {
            let fields = value
                .metadata()
                .get("field-errors")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| serde_json::from_str::<Vec<FieldError>>(v).ok());
            return api_error_from_code(&code, message, fields);
        }

        match value.code() {
            Code::InvalidArgument => ApiError::BadRequest(message),
            Code::NotFound => ApiError::NotFound(message),
            Code::AlreadyExists => ApiError::Conflict(message),
            Code::Unauthenticated => ApiError::InvalidAuth,
            Code::PermissionDenied => ApiError::Forbidden,
            Code::ResourceExhausted => ApiError::TooManyRequests,
            Code::DeadlineExceeded => ApiError::RequestTimeout,
            Code::Unavailable => ApiError::ServiceUnavailable(message),
            Code::Unimplemented => ApiError::MethodNotAllowed,
            _ => ApiError::internal(anyhow::anyhow!("{}", message)),
        }
    }
}

fn api_error_from_code(
    code: &str,
    message: String,
    fields: Option<Vec<FieldError>>,
) -> ApiError {
    match code {
        "BAD_REQUEST" => ApiError::BadRequest(message),
        "VALIDATION_FAILED" => ApiError::Validation(
            fields.unwrap_or_else(|| vec![FieldError::new("body", message)]),
        ),
        "NOT_FOUND" => ApiError::NotFound(message),
        "INTERNAL_SERVER_ERROR" => ApiError::internal(message),
        "CONFLICT" => ApiError::Conflict(message),
        "ACCOUNT_ALREADY_EXISTS" => ApiError::AccountAlreadyExists,
        "TOO_MANY_REQUESTS" => ApiError::TooManyRequests,
        "REQUEST_TIMEOUT" => ApiError::RequestTimeout,
        "PAYLOAD_TOO_LARGE" => ApiError::PayloadTooLarge,
        "METHOD_NOT_ALLOWED" => ApiError::MethodNotAllowed,
        "UNSUPPORTED_MEDIA_TYPE" => ApiError::UnsupportedMediaType,
        "SERVICE_UNAVAILABLE" => ApiError::ServiceUnavailable(message),
        "INVALID_CREDENTIALS" => ApiError::InvalidCredentials,
        "UNAUTHORIZED" => ApiError::Unauthorized,
        "MISSING_AUTHORIZATION_HEADER" => ApiError::MissingAuthorizationHeader,
        "INVALID_AUTH" => ApiError::InvalidAuth,
        "FORBIDDEN" => ApiError::Forbidden,
        "SESSION_EXPIRED" => ApiError::SessionExpired,
        "SESSION_NOT_FOUND" => ApiError::SessionNotFound,
        "SESSION_INVALID" => ApiError::SessionInvalid,
        "TOKEN_EXPIRED" => ApiError::TokenExpired,
        "TOKEN_NOT_FOUND" => ApiError::TokenNotFound,
        "TOKEN_REVOKED" => ApiError::TokenRevoked,
        "TOKEN_INVALID" => ApiError::TokenInvalid,
        "INVALID_JSON" => ApiError::InvalidJson(message),
        "INVALID_QUERY" => ApiError::InvalidQuery(message),
        "MISSING_HEADER" => ApiError::MissingHeader(message),
        "INVALID_HEADER" => ApiError::InvalidHeader(message),
        _ => ApiError::internal(message),
    }
}