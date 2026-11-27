//! Authentication endpoints.
//!
//! Handlers here only adapt HTTP to the service layer: they extract state and a
//! validated JSON body, call the corresponding service function, and let
//! [`common::error::api::ApiError`] render the error response. No business rules belong in this file.

use axum::{Json, extract::State};
use common::error::api::ApiResult;
use contracts::auth::login::{LoginRequest, LoginResponse};

use crate::{services, state::AppState};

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
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let resp = services::auth::login(&state.db, &state.config, req).await?;
    Ok(Json(resp))
}
