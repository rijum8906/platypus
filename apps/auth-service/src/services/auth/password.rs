//! Password routes: forgot, reset, and change.
//!
//! `/password/forgot`, `/password/reset`, and `/password/change` live here.

use crate::models::TokenScope;
use crate::services::auth::find_user_by_email_or_username;
use crate::services::session::{session_id, user_id};
use crate::utils::jwt::{sign_scoped_token, verify_scoped_token};
use crate::utils::password::{hash_password, verify_password};
use crate::utils::token::hash_token;
use crate::{config::Config, repositories};
use chrono::{Duration, Utc};
use common::auth::AccessClaims;
use common::error::api::{ApiError, ApiResult};
use common::request::RequestContext;
use contracts::auth_service::auth::{
    ForgotPasswordRequest, PasswordChangeRequest, PasswordResetRequest,
};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

/// Starts the password reset flow for an existing user.
///
/// Signs a scoped reset token, stores its digest with an expiry, and returns
/// `Ok(())`. An unknown account returns `Ok(())` too, so the response does not
/// reveal whether the account exists. The delivery step is not implemented
/// yet, so the token only exists in the database at this point.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::Internal`] when the lookup, signing, or insert fails.
pub async fn forgot_password(
    pool: &PgPool,
    config: Arc<Config>,
    _request_context: RequestContext,
    forgot_password_request: ForgotPasswordRequest,
) -> ApiResult<()> {
    forgot_password_request.validate()?;

    let user = match find_user_by_email_or_username(
        pool,
        forgot_password_request.email.as_deref(),
        forgot_password_request.username.as_deref(),
    )
    .await
    {
        Ok(user) => user,
        Err(ApiError::InvalidCredentials) => return Ok(()),
        Err(err) => return Err(err),
    };

    let token = sign_scoped_token(
        user.id,
        None,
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

    let rows =
        repositories::user::update_password_hash_by_id(&mut *tx, user_id, &pass_hash).await?;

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

    let rows =
        repositories::user::update_password_hash_by_id(&mut *tx, token.user_id, &pass_hash).await?;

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
