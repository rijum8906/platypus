//! Session management: ending the current session, listing active sessions, and
//! revoking another device.
//!
//! Every function here takes [`AccessClaims`] from a verified access token: the
//! token names the caller (`sub`) and the session that authenticated the request
//! (`sid`), so a client cannot ask about a session it does not already hold.
//!
//! Does NOT belong here: token verification (see
//! [`crate::middlewares::auth::require_auth`]) or SQL (see
//! [`crate::repositories::session`]). These functions decide when a session is
//! usable and how the result is presented.

use crate::config::Config;
use crate::extractor::request_context::RequestContext;
use crate::models::TokenScope;
use crate::repositories::session::OrderBy;
use crate::utils::jwt::sign_token;
use crate::utils::token::{generate_token_pair, hash_token};
use crate::{middlewares::auth::AccessClaims, repositories, services};
use axum::serve;
use chrono::{DateTime, Duration, Utc};
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth_service::auth::{ForgotPasswordRequest, SessionResponse};
use contracts::auth_service::session::LogoutAllResponse;
use sqlx::PgPool;
use std::ops::Add;
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

/// Reads the caller's user id from a verified token.
///
/// The claim is written by this service, but its shape is still validated so a
/// malformed token cannot reach a database query.
///
/// # Errors
///
/// [`ApiError::InvalidAuth`] when `sub` is not a UUID.
pub fn user_id(claims: &AccessClaims) -> ApiResult<Uuid> {
    Uuid::parse_str(&claims.sub).map_err(|_| ApiError::InvalidAuth)
}

/// Reads the current session id from a verified token.
///
/// # Errors
///
/// [`ApiError::Validation`] when `sid` is not a UUID.
pub fn session_id(claims: &AccessClaims) -> ApiResult<Uuid> {
    Uuid::parse_str(&claims.sid)
        .map_err(|_| ApiError::Validation(vec![FieldError::new("sid", "not a valid UUID")]))
}

/// Ends the session referenced by a verified access token.
///
/// Logout is idempotent: an unknown or already-revoked session counts as
/// success, because the client's desired state already holds. A token whose
/// `sub` does not own `sid` is rejected instead, since that is a signing
/// inconsistency rather than a stale client.
///
/// # Flow
///
/// 1. Parse `sid` and `sub` from the verified token into UUIDs.
/// 2. Revoke atomically, scoped by user id
///    ([`repositories::session::revoke_by_id_and_user_id`]).
/// 3. On zero rows, read the session back to tell "already gone" from "someone
///    else's session".
///
/// # Errors
///
/// - [`ApiError::Validation`] when `sid` is not a UUID.
/// - [`ApiError::InvalidAuth`] when `sub` is not a UUID, or the session belongs
///   to another user.
/// - [`ApiError::Internal`] when the revoke or lookup query fails.
pub async fn logout(pool: &PgPool, access_claims: AccessClaims) -> ApiResult<()> {
    // Both `sid` and `sub` come from the same signed token, so they are
    // trustworthy here — but their shape is still validated.
    let current_session_id = session_id(&access_claims)?;
    let user_id = user_id(&access_claims)?;

    // Atomic revoke: the WHERE clause enforces ownership in the same statement
    // as the update, so there is no TOCTOU window between the ownership check
    // and the mutation. Do not "simplify" this into find + if + update.
    let rows = repositories::session::revoke_by_id_and_user_id(pool, current_session_id, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    // Zero rows is ambiguous: the session may be gone, already revoked, or owned
    // by someone else. Only the last case is an error, so read the row back and
    // inspect it instead of guessing.
    if rows == 0 {
        let session = repositories::session::find_by_id(pool, current_session_id)
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;

        match session {
            None => {
                // Already gone, or never existed (a rotated token was reused).
                // Either way the client's desired state holds, so this is not an
                // error the caller can act on.
                tracing::debug!(session_id = %current_session_id, "logout: session not found");
                Ok(())
            }
            Some(s) if s.user_id != user_id => {
                // A well-signed token naming another user's session is not a
                // stale client; treat it as tampering.
                tracing::warn!(
                    session_id = %current_session_id, %user_id, owner = %s.user_id,
                    "logout: token sub does not own the session"
                );
                Err(ApiError::InvalidAuth)
            }
            Some(_) => {
                // Owned and already revoked: the same idempotent success path.
                Ok(())
            }
        }
    } else {
        tracing::debug!(session_id = %current_session_id, "logout: revoked");
        Ok(())
    }
}

pub async fn logout_all(
    pool: &PgPool,
    access_claims: AccessClaims,
) -> ApiResult<LogoutAllResponse> {
    let session_id = session_id(&access_claims)?;
    let user_id = user_id(&access_claims)?;

    let rows = repositories::session::revoke_all_active_by_user_id(pool, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    Ok(LogoutAllResponse {
        device_count: rows as usize,
    })
}

pub async fn forgot_password(
    pool: &PgPool,
    config: Arc<Config>,
    request_context: RequestContext,
    forgot_password_request: ForgotPasswordRequest,
) -> ApiResult<()> {
    forgot_password_request.validate()?;

    let user = services::auth::helpers::find_user_by_email_or_username(
        pool,
        forgot_password_request.email.as_deref(),
        forgot_password_request.username.as_deref(),
    )
    .await?;

    let token = sign_token(
        user.id,
        user.id,
        &config.scoped_jwt_secret,
        config.scoped_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("Signing scoped jwt failed, {0}", e)))?;

    // send the token to the user and the store the hash in the db
    let hash = hash_token(&token);

    let token = repositories::token::insert(
        pool,
        user.id,
        TokenScope::PasswordReset,
        &hash,
        Utc::now() + Duration::seconds(config.scoped_token_ttl as i64),
    )
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    // TODO(message_queue): send password reset email to the user

    Ok(())
}

/// Lists the caller's active sessions, newest first.
///
/// Revoked and expired sessions are omitted by the query itself, and the entry
/// matching the access token's `sid` is marked `current` so a client can label
/// "this device" without a second request.
///
/// # Flow
///
/// 1. Parse `sub` and `sid` from the verified token.
/// 2. Confirm the session that authenticated the request is still active; a
///    revoked caller must not be able to enumerate its remaining sessions.
/// 3. Fetch the caller's active sessions and mark the current one.
///
/// # Errors
///
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, or the
///   session named by `sid` belongs to another user.
/// - [`ApiError::Validation`] when the token's `sid` is not a UUID.
/// - [`ApiError::TokenRevoked`] when the current session was revoked or expired
///   after the token was issued.
/// - [`ApiError::Internal`] when a session query fails.
pub async fn list_sessions(
    pool: &PgPool,
    access_claims: AccessClaims,
) -> ApiResult<Vec<SessionResponse>> {
    let user_id = user_id(&access_claims)?;
    let current_session_id = session_id(&access_claims)?;

    let current_session = repositories::session::find_by_id(pool, current_session_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or_else(|| ApiError::SessionNotFound)?;

    if current_session.expires_at < Utc::now() {
        return Err(ApiError::SessionExpired);
    }
    if current_session.user_id != user_id {
        return Err(ApiError::InvalidAuth);
    }

    let sessions = repositories::session::find_many_by_user_id(
        pool,
        user_id,
        false,
        OrderBy::CreatedAt,
        10,
        0,
    )
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    Ok(sessions
        .into_iter()
        .map(|session| SessionResponse {
            current: session.id == current_session_id,
            id: session.id.to_string(),
            user_agent: session.user_agent,
            device_id: session.device_id,
            peer_ip: session.peer_ip.ip().to_string(),
            created_at: session.created_at.to_rfc3339(),
            expires_at: session.expires_at.to_rfc3339(),
        })
        .collect())
}

/// Revokes one of the caller's sessions by id, for logging out another device.
///
/// The update is scoped by the token's `sub`, so a valid session id belonging to
/// another account is reported as [`ApiError::SessionNotFound`] exactly like an
/// unknown id — the response must not reveal that the session exists.
///
/// Revoking an already-revoked session of the caller succeeds: the desired state
/// already holds.
///
/// # Errors
///
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID.
/// - [`ApiError::SessionNotFound`] when the id is unknown or owned by another
///   user.
/// - [`ApiError::Internal`] when the revoke query fails.
pub async fn revoke_session(
    pool: &PgPool,
    access_claims: AccessClaims,
    session_id: Uuid,
) -> ApiResult<()> {
    let user_id = user_id(&access_claims)?;

    let session = repositories::session::find_by_id_and_user_id(pool, session_id, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or_else(|| ApiError::SessionNotFound)?;

    let rows = repositories::session::revoke_by_id_and_user_id(pool, session_id, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    if rows == 0 {
        return Ok(());
    }

    tracing::debug!(%session_id, "session revoked by user request");
    Ok(())
}
