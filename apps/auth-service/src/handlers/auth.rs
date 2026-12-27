//! Authentication endpoints.
//!
//! Handlers here only adapt HTTP to the service layer: they extract state and a
//! validated JSON body, call the corresponding service function, and let
//! [`common::error::api::ApiError`] render the error response. No business rules belong in this file.

use crate::{
    extractor::request_context::RequestContext, middlewares::auth::AccessClaims, services,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth_service::auth::{
    AuthResponse, LoginRequest, MeResponse, RefreshRequest, RefreshResponse, RegisterRequest,
    SessionResponse,
};
use contracts::auth_service::profile::ProfileResponse;
use uuid::Uuid;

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
) -> ApiResult<(StatusCode, Json<AuthResponse>)> {
    let resp = services::auth::register(&state.db, state.config, req, ctx).await?;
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
) -> ApiResult<Json<AuthResponse>> {
    let resp = services::auth::login(&state.db, state.config, req, ctx).await?;
    Ok(Json(resp))
}

/// `POST /api/v1/auth/logout`
///
/// Revokes the session named by the access token's `sid` claim and replies with
/// `204 No Content`. There is no request body: the token identifies the session,
/// and accepting an id from the client would only create a way to probe for
/// other users' sessions.
///
/// # Errors
///
/// - `401` ([`common::error::api::ApiError::MissingAuth`]) when no
///   `Authorization` header is sent.
/// - `401` ([`common::error::api::ApiError::InvalidAuth`] or
///   [`common::error::api::ApiError::TokenExpired`]) when the bearer token is
///   malformed, expired, or not an access token.
/// - `401` ([`common::error::api::ApiError::InvalidAuth`]) when the token claims
///   a session that belongs to another user.
/// - `500` when the revoke or the follow-up lookup fails.
pub async fn logout(State(state): State<AppState>, claims: AccessClaims) -> ApiResult<StatusCode> {
    services::session::logout(&state.db, claims).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/refresh`
///
/// Issues a new access token for a valid, unexpired refresh token. The refresh
/// token must match a stored session digest and must not be revoked.
///
/// # Errors
///
/// - `422` when the JSON body is missing or has the wrong shape.
/// - `401` ([`ApiError::TokenInvalid`]) when the refresh token is unknown.
/// - `401` ([`ApiError::TokenRevoked`]) when the session was revoked.
/// - `401` ([`ApiError::TokenExpired`]) when the session has expired.
/// - `500` when the session lookup or token signing fails.
pub async fn refresh(
    State(state): State<AppState>,
    refresh_request: RefreshRequest,
    request_context: RequestContext,
    access_claims: AccessClaims,
) -> ApiResult<Json<RefreshResponse>> {
    let resp = services::auth::refresh(
        &state.db,
        state.config,
        refresh_request,
        request_context,
        access_claims,
    )
    .await?;
    Ok(Json(resp))
}

/// `GET /api/v1/auth/me`
///
/// Returns the authenticated user's account and profile details.
///
/// # Errors
///
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `500` when the user or profile lookup fails.
pub async fn me(
    State(state): State<AppState>,
    access_claims: AccessClaims,
) -> ApiResult<Json<MeResponse>> {
    let resp = services::auth::me(&state.db, state.config, access_claims).await?;
    Ok(Json(resp))
}

/// `GET /api/v1/auth/sessions`
///
/// Lists the caller's active sessions, newest first, with the session that
/// authenticated the request flagged `current`.
///
/// # Errors
///
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `500` when the session query fails.
pub async fn sessions(
    State(state): State<AppState>,
    claims: AccessClaims,
) -> ApiResult<Json<Vec<SessionResponse>>> {
    Ok(Json(
        services::session::list_sessions(&state.db, claims).await?,
    ))
}

/// `DELETE /api/v1/auth/sessions/{session_id}`
///
/// Revokes one of the caller's sessions, which is how a client logs out another
/// device. Replying `204` for an already-revoked session keeps retries harmless.
///
/// # Errors
///
/// - `422` ([`ApiError::Validation`]) when the path segment is not a UUID.
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `404` ([`ApiError::SessionNotFound`]) when the id is unknown or belongs to
///   another user.
/// - `500` when the revoke query fails.
pub async fn revoke_session(
    State(state): State<AppState>,
    claims: AccessClaims,
    Path(session_id): Path<String>,
) -> ApiResult<StatusCode> {
    let session_id = Uuid::parse_str(&session_id).map_err(|_| {
        ApiError::Validation(vec![FieldError::new("session_id", "not a valid UUID")])
    })?;

    services::session::revoke_session(&state.db, claims, session_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/auth/profile/{profile_id}`
///
/// Returns the public fields of a profile. Authentication is not required, so
/// the response only contains fields that are safe to show to any caller.
///
/// # Errors
///
/// - `422` ([`ApiError::Validation`]) when the path segment is not a UUID.
/// - `404` ([`ApiError::NotFound`]) when no profile has this id.
/// - `500` when the profile lookup fails.
pub async fn profile(
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
) -> ApiResult<Json<ProfileResponse>> {
    let profile_id = Uuid::parse_str(&profile_id).map_err(|_| {
        ApiError::Validation(vec![FieldError::new("profile_id", "not a valid UUID")])
    })?;

    Ok(Json(
        services::profile::profile(&state.db, profile_id).await?,
    ))
}
