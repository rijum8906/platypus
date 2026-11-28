//! Authentication endpoints.
//!
//! Handlers here only adapt HTTP to the service layer: they extract state and a
//! validated JSON body, call the corresponding service function, and let
//! [`common::error::api::ApiError`] render the error response. No business rules belong in this file.

use axum::{Json, extract::State, http::StatusCode};
use common::error::api::ApiResult;
use contracts::auth::{
    login::{LoginRequest, LoginResponse},
    register::{RegisterRequest, RegisterResponse},
};

use crate::{extractor::request_context::RequestContext, services, state::AppState};

/// `POST /api/v1/auth/register`
///
/// Creates an account and immediately issues a token pair, so the client does
/// not have to follow up with a login. The email is stored lowercased and both
/// email and username must be unique.
///
/// # Errors
///
/// - `422` when the JSON body is missing or has the wrong shape, or when a
///   required field is empty.
/// - `409` ([`common::error::api::ApiError::AccountExists`]) when the email or
///   username is already taken.
/// - `500` when hashing the password, the insert, or token issue fails.
pub async fn register(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<RegisterResponse>)> {
    let resp = services::auth::register(&state.db, &state.config, req, ctx).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

/// `POST /api/v1/auth/login`
///
/// Exchanges an email and password for an access token plus a rotating refresh
/// token. A wrong password and an unknown email deliberately return the same
/// `invalid_credentials` error so the endpoint cannot be used to enumerate
/// registered addresses.
///
/// # Errors
///
/// - `422` when the JSON body is missing or has the wrong shape.
/// - `401` ([`common::error::api::ApiError::InvalidCredentials`]) on bad
///   credentials.
/// - `500` when the database or token signing fails.
pub async fn login(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let resp = services::auth::login(&state.db, &state.config, req, ctx).await?;
    Ok(Json(resp))
}
