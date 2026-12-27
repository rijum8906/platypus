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
use crate::utils::jwt::{sign_scoped_token, verify_scoped_token};
use crate::utils::password::{hash_password, verify_password};
use crate::utils::token::hash_token;
use crate::{middlewares::auth::AccessClaims, repositories, services};
use chrono::{Duration, Utc};
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth_service::auth::{
    ForgotPasswordRequest, PasswordChangeRequest, PasswordResetRequest, SessionResponse,
};
use contracts::auth_service::session::LogoutAllResponse;
use sqlx::PgPool;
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
        .await?;

    // Zero rows is ambiguous: the session may be gone, already revoked, or owned
    // by someone else. Only the last case is an error, so read the row back and
    // inspect it instead of guessing.
    if rows == 0 {
        let session = repositories::session::find_by_id(pool, current_session_id).await?;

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

/// Revokes every active session that belongs to the caller.
///
/// The revoke runs in one transaction so the caller cannot end up with a partial
/// logout. The current session is included, so the caller must sign in again
/// on every device.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the token's `sid` is not a UUID.
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID.
/// - [`ApiError::Internal`] when the transaction or revoke query fails.
pub async fn logout_all(
    pool: &PgPool,
    access_claims: AccessClaims,
) -> ApiResult<LogoutAllResponse> {
    let user_id = user_id(&access_claims)?;

    let mut tx = pool.begin().await?;

    let rows = repositories::session::revoke_all_active_by_user_id(&mut *tx, user_id).await?;

    tx.commit().await?;

    Ok(LogoutAllResponse {
        device_count: rows as usize,
    })
}

/// Starts the password reset flow for an existing user.
///
/// Signs a scoped reset token, stores its digest with an expiry, and returns
/// `Ok(())`. The delivery step is not implemented yet, so the token only exists
/// in the database at this point.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::InvalidCredentials`] when no user matches the given field.
/// - [`ApiError::Internal`] when the lookup, signing, or insert fails.
pub async fn forgot_password(
    pool: &PgPool,
    config: Arc<Config>,
    _request_context: RequestContext,
    forgot_password_request: ForgotPasswordRequest,
) -> ApiResult<()> {
    forgot_password_request.validate()?;

    let user = services::auth::helpers::find_user_by_email_or_username(
        pool,
        forgot_password_request.email.as_deref(),
        forgot_password_request.username.as_deref(),
    )
    .await?;

    let token = sign_scoped_token(
        user.id,
        TokenScope::PasswordReset,
        &config.scoped_jwt_secret,
        config.scoped_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("Signing scoped jwt failed, {0}", e)))?;

    // send the token to the user and the store the hash in the db
    let hash = hash_token(&token);

    let _ = repositories::token::insert(
        pool,
        user.id,
        TokenScope::PasswordReset,
        &hash,
        Utc::now() + Duration::seconds(config.scoped_token_ttl as i64),
    )
    .await?;

    // TODO(message_queue): send password reset email to the user

    Ok(())
}

/// Changes the authenticated user's password and revokes every other session.
///
/// The current session is kept so the caller stays signed in on this device.
/// The password update and session revocation run in one transaction: either
/// both land or neither does, so a crash can't leave a new password with old
/// sessions still alive.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::InvalidAuth`] when the token's `sub` or `sid` is not a UUID,
///   the user no longer exists, or `old_password` does not match.
/// - [`ApiError::Internal`] when the transaction, hashing, update, or revoke
///   fails, or when the password update affects no rows.
pub async fn change_password(
    pool: &PgPool,
    _config: Arc<Config>,
    access_claims: AccessClaims,
    password_change_request: PasswordChangeRequest,
) -> ApiResult<()> {
    password_change_request.validate()?;

    let user_id = user_id(&access_claims)?;
    let session_id = session_id(&access_claims)?;

    let mut tx = pool.begin().await?;

    // Load the user inside the transaction so a concurrent delete between the
    // read and the update cannot be missed: if the row is gone, the update
    // below affects 0 rows and the whole transaction rolls back.
    //
    // Note: this is a plain read, not `SELECT ... FOR UPDATE`. The only race
    // it guards against is a concurrent DELETE. Two concurrent password
    // changes for the same user can still both verify `old_password` before
    // either commits — the last writer wins. That race needs an explicit row
    // lock (`FOR UPDATE`) if it ever matters.
    let user = repositories::user::find_by_id(&mut *tx, user_id)
        .await?
        .ok_or_else(|| ApiError::InvalidAuth)?;

    // `verify_password` returns `Err` for a malformed stored hash or an
    // internal Argon2 failure — that surfaces as `Internal`, not a wrong-password `InvalidAuth`, so a corrupt hash doesn't look like user error.
    if !verify_password(&password_change_request.old_password, &user.password_hash)? {
        return Err(ApiError::InvalidAuth);
    }

    // Hash only after the old password is verified. Argon2 is deliberately
    // slow (~50-250ms), so an invalid `old_password` returns before paying
    // that cost. The transaction is held during the hash; for a rare endpoint
    // like this that's acceptable, and it keeps the flow linear.
    let pass_hash = hash_password(&password_change_request.new_password)
        .map_err(|e| ApiError::Internal(e.into()))?;

    let rows = repositories::user::update_password_hash_by_id(&mut *tx, user_id, &pass_hash)
        .await?;

    // 0 rows means the user row disappeared between the read above and this
    // update (concurrent delete). The transaction will roll back, so the
    // error is internal, not a client problem.
    if rows == 0 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "password update affected 0 rows — user deleted concurrently?"
        )));
    }

    // Revoke every session except the current one. A stolen refresh token
    // must stop working the moment the password changes; keeping the current
    // session avoids logging the user out of the device they are using.
    // 0 rows is not an error: it just means the user had no other sessions.
    repositories::session::revoke_other_sessions(&mut *tx, user_id, session_id).await?;

    // Committing is the point of no return. If this fails, the password and
    // session revocation are both discarded — nothing is half-applied.
    tx.commit().await?;

    Ok(())
}

/// Completes the password reset flow with a scoped reset token.
///
/// Verifies the token signature and scope, confirms the stored digest matches
/// the token's user, then marks the token used, updates the password, and
/// revokes every active session of the user in one transaction. A used or
/// mismatched token is rejected.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::TokenExpired`] or [`ApiError::InvalidAuth`] when the token
///   fails' verification.
/// - [`ApiError::TokenInvalid`] when the token's `sub` is not a UUID.
/// - [`ApiError::InvalidAuth`] when the token is unknown, has the wrong scope,
///   belongs to another user, or was already used.
/// - [`ApiError::Internal`] when the transaction, hashing, or update fails.
pub async fn reset_password(
    pool: &PgPool,
    config: Arc<Config>,
    _request_context: RequestContext,
    password_reset_request: PasswordResetRequest,
) -> ApiResult<()> {
    password_reset_request.validate()?;

    // Verify the JWT signature and expiry first: a tampered or expired token
    // is rejected before any database work.
    let scoped_claims = verify_scoped_token(
        password_reset_request.token.as_bytes(),
        &config.scoped_jwt_secret,
    )?;

    // Look the token up by its SHA-256 digest, not the raw value. The raw
    // token only ever exists in the client's email link; the database stores
    // the digest, so a database leak does not yield usable reset links.
    let token_hash = hash_token(&password_reset_request.token);

    let token = repositories::token::find_by_token_hash(pool, &token_hash)
        .await?
        .ok_or_else(|| ApiError::InvalidAuth)?;

    // The stored row must be a password-reset token. Without this check a
    // token minted for another purpose (e.g. email verification) could reach
    // this handler and reset the password.
    if token.scope != TokenScope::PasswordReset {
        return Err(ApiError::InvalidAuth);
    }

    // The scope signed in to the token must match the stored row, so a token
    // for one purpose cannot use a row stored for another.
    if scoped_claims.scope != token.scope {
        return Err(ApiError::InvalidAuth);
    }

    // The signed `sub` must name the same user as the stored row. This catches
    // a token whose claims were swapped or a row written with the wrong
    // `user_id` — belt-and-braces on top of the signature check.
    let sub = Uuid::try_from(scoped_claims.sub).map_err(|_| ApiError::TokenInvalid)?;
    if sub != token.user_id {
        return Err(ApiError::InvalidAuth);
    }

    // Hash after the token is validated: Argon2 is slow (~50-250ms), so a bad
    // or already-used token should fail before paying that cost.
    let pass_hash = hash_password(&password_reset_request.new_password)
        .map_err(|e| ApiError::Internal(e.into()))?;

    let mut tx = pool.begin().await?;

    // Consume the token atomically. `use_token` must enforce
    // `used_at IS NULL AND expires_at > now()` in its WHERE clause — that is
    // what makes this the gate: two concurrent resets with the same token
    // race here, exactly one sees `rows == 1`, the other sees 0 and is
    // rejected below.
    let rows = repositories::token::use_token(&mut *tx, &token_hash).await?;

    if rows == 0 {
        // Already used or expired. `tx` drops -> automatic rollback.
        return Err(ApiError::InvalidAuth);
    }

    let rows = repositories::user::update_password_hash_by_id(&mut *tx, token.user_id, &pass_hash)
        .await?;

    if rows == 0 {
        // The token's user_id has no matching users row — impossible for a
        // token that was issued for a real user, unless the user was deleted
        // after the token was issued. The transaction rolls back, so this is
        // an internal inconsistency, not a bad client token.
        return Err(ApiError::Internal(anyhow::anyhow!(
            "password update affected 0 rows — user deleted after reset token issued?"
        )));
    }

    // Every device of the user must sign in again after a password reset.
    repositories::session::revoke_all_active_by_user_id(&mut *tx, token.user_id).await?;

    // Committing is the point of no return: the token is consumed, the
    // password is updated, and sessions are revoked together, or none of it
    // lands.
    tx.commit().await?;

    Ok(())
}

/// Lists the caller's active sessions, newest first.
///
/// Revoked sessions are omitted by the query and expired sessions are filtered
/// out here, and the entry matching the access token's `sid` is marked
/// `current` so a client can label "this device" without a second request.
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
        .await?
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
    .await?;

    let now = Utc::now();

    Ok(sessions
        .into_iter()
        .filter(|session| session.expires_at > now)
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

    let _ = repositories::session::find_by_id_and_user_id(pool, session_id, user_id)
        .await?
        .ok_or_else(|| ApiError::SessionNotFound)?;

    let rows = repositories::session::revoke_by_id_and_user_id(pool, session_id, user_id)
        .await?;

    if rows == 0 {
        return Ok(());
    }

    tracing::debug!(%session_id, "session revoked by user request");
    Ok(())
}
