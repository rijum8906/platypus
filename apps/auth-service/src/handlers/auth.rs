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
    AuthResponse, ChangeEmailConfirmRequest, ChangeEmailRequest, DeleteAccountRequest,
    DisableMfaRequest, EmailVerifyRequest, EnableTotpRequest, EnableTotpResponse,
    ForgotPasswordRequest, LoginRequest, LoginResponse, MeResponse, PasswordChangeRequest,
    PasswordResetRequest, RecoveryCodesRequest, RecoveryCodesResponse, RefreshRequest,
    RefreshResponse, RegisterRequest, SessionResponse, SetupTotpResponse, VerifyMfaRequest,
};
use contracts::auth_service::profile::ProfileResponse;
use contracts::auth_service::session::LogoutAllResponse;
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
/// token. When MFA is enabled, returns an MFA challenge token instead.
/// A wrong password and an unknown email deliberately return the same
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
    Json(req): Json<RefreshRequest>,
) -> ApiResult<Json<RefreshResponse>> {
    let resp = services::auth::refresh(&state.db, state.config, req).await?;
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

/// `DELETE /api/v1/auth/me`
///
/// Soft-deletes the authenticated caller's account after checking the current
/// password. All sessions are revoked and pending tokens are deleted. Replies
/// `204 No Content`.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the body is malformed or the
///   password is empty.
/// - `401` when the bearer token is missing, invalid, or expired, or the
///   password is wrong.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `500` when the transaction or a write fails.
pub async fn delete_me(
    State(state): State<AppState>,
    claims: AccessClaims,
    Json(req): Json<DeleteAccountRequest>,
) -> ApiResult<StatusCode> {
    services::auth::delete_me(&state.db, claims, req).await?;
    Ok(StatusCode::NO_CONTENT)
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

/// `POST /api/v1/auth/logout-all`
///
/// Revokes every active session that belongs to the caller, including the
/// current one, and returns how many sessions were ended.
///
/// # Errors
///
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `500` when the transaction or revoke query fails.
pub async fn logout_all(
    State(state): State<AppState>,
    claims: AccessClaims,
) -> ApiResult<Json<LogoutAllResponse>> {
    let resp = services::session::logout_all(&state.db, claims).await?;
    Ok(Json(resp))
}

/// `POST /api/v1/auth/password/change`
///
/// Verifies the caller's current password, sets the new one, and revokes every
/// other session. The current session stays active.
///
/// # Errors
///
/// - `422` when the JSON body is malformed or the new password fails the
///   password policy.
/// - `401` when the bearer token is missing, invalid, or expired, or when
///   `old_password` does not match.
/// - `500` when hashing, the transaction, the update, or the revoke fails.
pub async fn change_password(
    State(state): State<AppState>,
    claims: AccessClaims,
    Json(req): Json<PasswordChangeRequest>,
) -> ApiResult<StatusCode> {
    services::auth::change_password(&state.db, state.config, claims, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/password/forgot`
///
/// Starts the password reset flow for an account, found by email or username.
/// Replies `204 No Content` so the response does not reveal whether the account
/// exists.
///
/// # Errors
///
/// - `422` when the JSON body is malformed or has neither or both identifiers.
/// - `401` ([`ApiError::InvalidCredentials`]) when no account matches.
/// - `500` when the lookup, signing, or insert fails.
pub async fn forgot_password(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<ForgotPasswordRequest>,
) -> ApiResult<StatusCode> {
    services::auth::forgot_password(&state.db, state.config, ctx, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/password/reset`
///
/// Consumes a reset token, sets the new password, and revokes the token so it
/// cannot be reused.
///
/// # Errors
///
/// - `422` when the JSON body is malformed or the new password fails the
///   password policy.
/// - `401` when the token is expired, unknown, has the wrong scope, belongs to
///   another user, or was already used.
/// - `500` when hashing, the transaction, or the update fails.
pub async fn reset_password(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<PasswordResetRequest>,
) -> ApiResult<StatusCode> {
    services::auth::reset_password(&state.db, state.config, ctx, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/email/change`
///
/// Starts an email change for the authenticated caller. The caller must send
/// their current password. Replies `204 No Content`; delivery is not
/// implemented yet, so the token is stored in the database only.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the body is malformed or the new
///   email equals the current one.
/// - `401` when the bearer token is missing, invalid, or expired, or the
///   password does not match.
/// - `409` ([`ApiError::AccountAlreadyExists`]) when another account uses the
///   new email.
/// - `500` when the lookup, signing, or insert fails.
pub async fn change_email(
    State(state): State<AppState>,
    claims: AccessClaims,
    Json(req): Json<ChangeEmailRequest>,
) -> ApiResult<StatusCode> {
    services::auth::change_email(&state.db, state.config, claims, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/email/change/confirm`
///
/// Consumes a change-email token, sets the new email, marks it verified, and
/// revokes all sessions. Replies `204 No Content`.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the token is missing or empty.
/// - `401` when the token is expired, unknown, has the wrong scope, belongs to
///   another user, or was already used.
/// - `409` ([`ApiError::AccountAlreadyExists`]) when another account uses the
///   new email.
/// - `500` when the transaction or update fails.
pub async fn confirm_change_email(
    State(state): State<AppState>,
    Json(req): Json<ChangeEmailConfirmRequest>,
) -> ApiResult<StatusCode> {
    services::auth::confirm_change_email(&state.db, state.config, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/email/verify/request`
///
/// Starts the email verification flow for the authenticated caller and replies
/// with `204 No Content`. Delivery is not implemented yet; the token is stored
/// in the database. A verified account gets `204` without a new token.
///
/// # Errors
///
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `401` ([`ApiError::InvalidAuth`]) when the account is deleted or not
///   active.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `500` when the lookup, signing, or insert fails.
pub async fn request_email_verification(
    State(state): State<AppState>,
    claims: AccessClaims,
) -> ApiResult<StatusCode> {
    services::auth::request_email_verification(&state.db, state.config, claims).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/email/verify`
///
/// Consumes a verification token and marks the user's email as verified.
/// Replies `204 No Content`.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the token is missing or empty.
/// - `401` when the token is expired, unknown, has the wrong scope, belongs to
///   another user, or was already used.
/// - `500` when the transaction or update fails.
pub async fn verify_email(
    State(state): State<AppState>,
    Json(req): Json<EmailVerifyRequest>,
) -> ApiResult<StatusCode> {
    services::auth::verify_email(&state.db, state.config, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/mfa/totp/setup`
///
/// Starts TOTP setup for the authenticated caller and returns a secret and its
/// `otpauth://` URI. MFA stays disabled until the setup is confirmed.
///
/// # Errors
///
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `401` ([`ApiError::InvalidAuth`]) when the account is deleted or not
///   active.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `409` ([`ApiError::Conflict`]) when MFA is already enabled.
/// - `500` when the lookup or upsert fails.
pub async fn setup_totp(
    State(state): State<AppState>,
    claims: AccessClaims,
) -> ApiResult<Json<SetupTotpResponse>> {
    Ok(Json(
        services::auth::setup_totp(&state.db, claims).await?,
    ))
}

/// `POST /api/v1/auth/mfa/totp/enable`
///
/// Verifies a six-digit TOTP code, enables MFA for the authenticated caller,
/// and returns eight recovery codes once.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the code is not six digits.
/// - `400` ([`ApiError::BadRequest`]) when setup has not been started.
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `401` ([`ApiError::InvalidAuth`]) when the account is deleted, not active,
///   or the code does not match.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `409` ([`ApiError::Conflict`]) when MFA is already enabled.
/// - `500` when the lookup or update fails.
pub async fn enable_totp(
    State(state): State<AppState>,
    claims: AccessClaims,
    Json(req): Json<EnableTotpRequest>,
) -> ApiResult<Json<EnableTotpResponse>> {
    Ok(Json(
        services::auth::enable_totp(&state.db, claims, req).await?,
    ))
}

/// `POST /api/v1/auth/mfa/verify`
///
/// Verifies a TOTP code with the MFA challenge token from login. On success,
/// consumes the challenge and returns access and refresh tokens.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the token is empty or the code is
///   not six digits.
/// - `401` when the token is expired, unknown, has the wrong scope, belongs to
///   another user, or was already used; or when the code is wrong.
/// - `500` when the transaction or token issue fails.
pub async fn verify_mfa(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<VerifyMfaRequest>,
) -> ApiResult<Json<AuthResponse>> {
    Ok(Json(
        services::auth::verify_mfa(&state.db, state.config, req, ctx).await?,
    ))
}

/// `POST /api/v1/auth/mfa/disable`
///
/// Verifies the caller's password or a TOTP code, then disables MFA. Replies
/// `204 No Content`.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when neither or both of password and
///   code are given, or a field has the wrong shape.
/// - `400` ([`ApiError::BadRequest`]) when MFA is not set up or not enabled.
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `401` ([`ApiError::InvalidAuth`]) when the account is deleted or not
///   active, or the password or code is wrong.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `500` when the delete fails or affects no rows.
pub async fn disable_mfa(
    State(state): State<AppState>,
    claims: AccessClaims,
    Json(req): Json<DisableMfaRequest>,
) -> ApiResult<StatusCode> {
    services::auth::disable_mfa(&state.db, claims, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/auth/mfa/recovery-codes`
///
/// Verifies the caller's password or a TOTP code, then replaces the recovery
/// codes. Returns eight new codes once.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when neither or both of password and
///   code are given, or a field has the wrong shape.
/// - `400` ([`ApiError::BadRequest`]) when MFA is not set up or not enabled.
/// - `401` when the bearer token is missing, invalid, or expired.
/// - `401` ([`ApiError::InvalidAuth`]) when the account is deleted or not
///   active, or the password or code is wrong.
/// - `401` ([`ApiError::TokenInvalid`]) when the user no longer exists.
/// - `500` when the update fails or affects no rows.
pub async fn recovery_codes(
    State(state): State<AppState>,
    claims: AccessClaims,
    Json(req): Json<RecoveryCodesRequest>,
) -> ApiResult<Json<RecoveryCodesResponse>> {
    Ok(Json(
        services::auth::recovery_codes(&state.db, claims, req).await?,
    ))
}

/// `GET /api/v1/auth/profile/{profile_id}`
///
/// Returns the public fields of a profile. Authentication is not required, so
/// the response only contains fields that are safe to show to any caller.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the path segment is not a UUID.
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
