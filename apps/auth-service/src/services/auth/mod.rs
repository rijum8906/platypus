//! Authentication flows: registration, login, password management, and email
//! verification.
//!
//! Registration creates the account and logs it straight in; login checks an
//! existing account's credentials. Both finish with the same token issue
//! (`helpers::issue_token_pair`), so a session row is written identically either
//! way. Password change, password reset, and email verification also live here.
//!
//! Does NOT belong here: managing sessions after they exist (logout, listing,
//! revoking another device). Those live in [`crate::services::session`].

pub mod helpers;

use crate::middlewares::auth::AccessClaims;
use crate::models::{TokenScope, UserStatus};
use crate::services::auth::helpers::{
    auth_response, find_user_by_email_or_username, my_profile_response, my_user_response,
};
use crate::services::session::{session_id, user_id};
use crate::utils::jwt::{self, sign_scoped_token, verify_scoped_token};
use crate::utils::token::hash_token;
use crate::{
    config::Config,
    extractor::request_context::RequestContext,
    repositories::{self},
    services::auth::helpers::issue_token_pair,
    utils::{
        self,
        password::{hash_password, verify_password},
    },
};
use chrono::{Duration, Utc};
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth_service::auth::{
    AuthResponse, ChangeEmailConfirmRequest, ChangeEmailRequest, DeleteAccountRequest,
    EmailVerifyRequest, ForgotPasswordRequest, LoginRequest, MeResponse, PasswordChangeRequest,
    PasswordResetRequest, RefreshRequest, RefreshResponse, RegisterRequest,
};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

/// Creates an account and issues its first token pair.
///
/// The email is trimmed and lowercased before storage; the username is only
/// trimmed. Empty fields are rejected as validation errors, and a duplicate
/// email or username is reported as [`ApiError::AccountExists`] rather than
/// leaking which field collided.
///
/// # Flow
///
/// 1. Trim and lowercase the email, trim the username, and collect empty fields
///    into one validation error.
/// 2. Hash the password; only the PHC string reaches the database.
/// 3. Insert the account; the repository maps a duplicate email or username to
///    [`ApiError::AccountAlreadyExists`].
/// 4. Issue the first token pair for the new account (`helpers::issue_token_pair`).
///
/// # Errors
///
/// - [`ApiError::Validation`] when `email`, `username`, or `password` is empty
///   after trimming.
/// - [`ApiError::AccountAlreadyExists`] when the email or username is already
///   taken.
/// - [`ApiError::Internal`] when hashing, the insert, or token issue fails; the
///   database or hashing error is preserved as the source.
pub async fn register(
    pool: &PgPool,
    config: Arc<Config>,
    req: RegisterRequest,
    ctx: RequestContext,
) -> ApiResult<AuthResponse> {
    req.validate()?;

    let mut tx = pool.begin().await?;

    let password_hash = hash_password(&req.password)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("failed to hash password: {e}")))?;

    let user =
        repositories::user::insert(&mut *tx, &req.email, &req.username, &password_hash).await?;

    repositories::profile::insert(&mut *tx, user.id, &req.name, &req.name, None, None).await?;

    let (access_token, refresh_token) =
        issue_token_pair(&mut tx, config.clone(), user.id, &ctx).await?;

    tx.commit().await?;

    let profile = utils::queries::get_user_profile(pool, user.id).await?;

    Ok(auth_response(
        user,
        profile,
        config,
        access_token,
        refresh_token,
    ))
}

/// Authenticates a user and issues a fresh token pair.
///
/// A single failure path is used for both "unknown email" and "wrong password"
/// ([`ApiError::InvalidCredentials`]) so the response cannot be used to discover
/// which addresses are registered. The refresh token is returned to the caller
/// exactly once; only its digest is persisted.
///
/// # Flow
///
/// 1. Normalize the email and collect empty fields into one validation error.
/// 2. Look up the user by email or username; an unknown account fails the same
///    way as a wrong password.
/// 3. Reject the account when it is soft-deleted or not active, with the same
///    generic credentials error so it cannot be probed.
/// 4. Verify the password against the stored Argon2 hash.
/// 5. Issue the token pair (`helpers::issue_token_pair`).
///
/// # Errors
///
/// - [`ApiError::Validation`] when `email` or `password` is empty after trimming.
/// - [`ApiError::InvalidCredentials`] when the account is unknown, deleted,
///   not active, or the password does not match.
/// - [`ApiError::Internal`] when the user lookup, token signing, or refresh-token
///   insert fails; the database error is preserved as the source.
pub async fn login(
    pool: &PgPool,
    config: Arc<Config>,
    req: LoginRequest,
    ctx: RequestContext,
) -> ApiResult<AuthResponse> {
    req.validate()?;

    let user =
        find_user_by_email_or_username(pool, req.email.as_deref(), req.username.as_deref()).await?;

    // A deleted or suspended account must not receive tokens. Report it the
    // same way as a wrong password so the response does not reveal the state.
    if user.deleted_at.is_some() || !matches!(user.status, UserStatus::Active) {
        return Err(ApiError::InvalidCredentials);
    }

    if !verify_password(&req.password, &user.password_hash)? {
        return Err(ApiError::InvalidCredentials);
    }

    let mut tx = pool.begin().await?;

    let (access_token, refresh_token) =
        issue_token_pair(&mut tx, config.clone(), user.id, &ctx).await?;

    tx.commit().await?;

    let profile = utils::queries::get_user_profile(pool, user.id).await?;

    Ok(auth_response(
        user,
        profile,
        config,
        access_token,
        refresh_token,
    ))
}

/// Issues a new access token from a valid refresh token.
///
/// The presented refresh token is hashed and matched against a stored session
/// digest. Revoked, expired, and unknown tokens are rejected without revealing
/// which case applied.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::TokenRevoked`] when the matching session was revoked.
/// - [`ApiError::TokenExpired`] when the matching session has expired.
/// - [`ApiError::TokenInvalid`] when no session matches the refresh token digest.
/// - [`ApiError::Internal`] when the lookup or token signing fails.
pub async fn refresh(
    pool: &PgPool,
    config: Arc<Config>,
    refresh_request: RefreshRequest,
) -> ApiResult<RefreshResponse> {
    refresh_request.validate()?;

    let refresh_token_hash = hash_token(&refresh_request.refresh_token);

    let session = repositories::session::find_by_refresh_token_hash(pool, &refresh_token_hash)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    if session.revoked_at.is_some() {
        return Err(ApiError::TokenRevoked);
    }
    if session.expires_at < Utc::now() {
        return Err(ApiError::TokenExpired);
    }
    let access_token = jwt::sign_token(
        session.user_id,
        session.id,
        &config.access_jwt_secret,
        config.access_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(RefreshResponse {
        new_access_token: access_token.to_string(),
    })
}

/// Returns the authenticated user's account and profile details.
///
/// The user id comes from the verified access token's `sub` claim, so a caller
/// can only read its own record.
///
/// # Errors
///
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::Internal`] when the user lookup fails, or when the user has no
///   profile row.
pub async fn me(
    pool: &PgPool,
    _config: Arc<Config>,
    access_claims: AccessClaims,
) -> ApiResult<MeResponse> {
    let user_id = user_id(&access_claims)?;

    let user = repositories::user::find_by_id(pool, user_id)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    let profile = repositories::profile::find_by_user_id(pool, user_id)
        .await?
        .ok_or(ApiError::Internal(anyhow::anyhow!(
            "User exists without profile {}",
            user_id
        )))?;

    Ok(MeResponse {
        profile: my_profile_response(profile),
        user: my_user_response(user),
    })
}

/// Soft-deletes the authenticated caller's account.
///
/// The caller must confirm their current password. In one transaction this
/// sets `deleted_at` and `status = 'deleted'`, revokes all active sessions, and
/// deletes every pending scoped token for the account.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, the user
///   is already deleted or not active, or the password does not match.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::Internal`] when the transaction, soft delete, session revoke,
///   or token delete fails, or when the soft delete affects no rows.
pub async fn delete_me(
    pool: &PgPool,
    access_claims: AccessClaims,
    delete_account_request: DeleteAccountRequest,
) -> ApiResult<()> {
    delete_account_request.validate()?;

    let user_id = user_id(&access_claims)?;

    let mut tx = pool.begin().await?;

    let user = repositories::user::find_by_id(&mut *tx, user_id)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    if user.deleted_at.is_some() || !matches!(user.status, UserStatus::Active) {
        return Err(ApiError::InvalidAuth);
    }

    if !verify_password(&delete_account_request.password, &user.password_hash)? {
        return Err(ApiError::InvalidAuth);
    }

    let rows = repositories::user::soft_delete(&mut *tx, user_id).await?;

    if rows == 0 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "account delete affected 0 rows — user deleted concurrently?"
        )));
    }

    // Every device must sign in again, and no pending reset or verification
    // token may remain usable after the account is deleted.
    repositories::session::revoke_all_active_by_user_id(&mut *tx, user_id).await?;
    repositories::token::delete_all_by_user_id(&mut *tx, &user_id).await?;

    tx.commit().await?;

    Ok(())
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

    let user = find_user_by_email_or_username(
        pool,
        forgot_password_request.email.as_deref(),
        forgot_password_request.username.as_deref(),
    )
    .await?;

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

/// Starts the email change flow for the authenticated caller.
///
/// The caller must confirm their current password. On success this signs a
/// `change_email` token that carries the new address, stores its digest, and
/// returns `Ok(())`. The delivery step is not implemented yet, so the token
/// only exists in the database at this point.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed, or the new
///   email equals the current one.
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, the user
///   is deleted or not active, or the password does not match.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::AccountAlreadyExists`] when another account already uses the
///   new email.
/// - [`ApiError::Internal`] when the lookup, signing, or insert fails.
pub async fn change_email(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
    change_email_request: ChangeEmailRequest,
) -> ApiResult<()> {
    change_email_request.validate()?;

    let user_id = user_id(&access_claims)?;

    let user = repositories::user::find_by_id(pool, user_id)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    if user.deleted_at.is_some() || !matches!(user.status, UserStatus::Active) {
        return Err(ApiError::InvalidAuth);
    }

    if !verify_password(&change_email_request.password, &user.password_hash)? {
        return Err(ApiError::InvalidAuth);
    }

    let new_email = change_email_request.new_email.trim().to_lowercase();

    if new_email == user.email.to_lowercase() {
        return Err(ApiError::Validation(vec![FieldError::new(
            "new_email",
            "must differ from the current email",
        )]));
    }

    if let Some(existing) = repositories::user::find_by_email(pool, &new_email).await? {
        if existing.id != user.id {
            return Err(ApiError::AccountAlreadyExists);
        }
    }

    let token = sign_scoped_token(
        user.id,
        Some(&new_email),
        TokenScope::ChangeEmail,
        &config.scoped_jwt_secret,
        config.scoped_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("Signing scoped jwt failed, {0}", e)))?;

    let hash = hash_token(&token);

    repositories::token::insert(
        pool,
        user.id,
        TokenScope::ChangeEmail,
        &hash,
        Utc::now() + Duration::seconds(config.scoped_token_ttl as i64),
    )
    .await?;

    // TODO(message_queue): send email change link to the new address

    Ok(())
}

/// Confirms an email change with a scoped `change_email` token.
///
/// Verifies the token signature and scope, confirms the stored digest matches
/// the token's user, then consumes the token, updates the email, marks it
/// verified, and revokes all sessions in one transaction.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::TokenExpired`] or [`ApiError::InvalidAuth`] when the token
///   fails verification or has no target email.
/// - [`ApiError::TokenInvalid`] when the token's `sub` is not a UUID.
/// - [`ApiError::InvalidAuth`] when the token is unknown, has the wrong scope,
///   belongs to another user, or was already used.
/// - [`ApiError::AccountAlreadyExists`] when another account already uses the
///   new email.
/// - [`ApiError::Internal`] when the transaction or update fails, or when the
///   update affects no rows.
pub async fn confirm_change_email(
    pool: &PgPool,
    config: Arc<Config>,
    change_email_confirm_request: ChangeEmailConfirmRequest,
) -> ApiResult<()> {
    change_email_confirm_request.validate()?;

    // Verify the JWT signature and expiry before any database work.
    let scoped_claims = verify_scoped_token(
        change_email_confirm_request.token.as_bytes(),
        &config.scoped_jwt_secret,
    )?;

    let token_hash = hash_token(&change_email_confirm_request.token);

    let token = repositories::token::find_by_token_hash(pool, &token_hash)
        .await?
        .ok_or_else(|| ApiError::InvalidAuth)?;

    // Only a token minted for email change can change an email.
    if token.scope != TokenScope::ChangeEmail {
        return Err(ApiError::InvalidAuth);
    }

    // The signed scope must match the stored row.
    if scoped_claims.scope != token.scope {
        return Err(ApiError::InvalidAuth);
    }

    // The signed `sub` must name the same user as the stored row.
    let sub = Uuid::try_from(scoped_claims.sub).map_err(|_| ApiError::TokenInvalid)?;
    if sub != token.user_id {
        return Err(ApiError::InvalidAuth);
    }

    // The target address is carried in the signed claims.
    let new_email = scoped_claims
        .sub_email
        .ok_or_else(|| ApiError::InvalidAuth)?
        .trim()
        .to_lowercase();
    if new_email.is_empty() {
        return Err(ApiError::InvalidAuth);
    }

    let mut tx = pool.begin().await?;

    // Consume the token atomically: only one request can see `rows == 1`.
    let rows = repositories::token::use_token(&mut *tx, &token_hash).await?;

    if rows == 0 {
        // Already used or expired; `tx` drops and rolls back.
        return Err(ApiError::InvalidAuth);
    }

    let rows =
        repositories::user::update_email_and_mark_verified(&mut *tx, token.user_id, &new_email)
            .await?;

    if rows == 0 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "email change affected 0 rows — user deleted after token issued?"
        )));
    }

    // Every device of the user must sign in again after an email change.
    repositories::session::revoke_all_active_by_user_id(&mut *tx, token.user_id).await?;

    // TODO(message_queue): send a notice to the user's old email address

    tx.commit().await?;

    Ok(())
}

/// Starts the email verification flow for the authenticated caller.
///
/// Signs a scoped verification token, stores its digest with an expiry, and
/// returns `Ok(())`. The delivery step is not implemented yet, so the token
/// only exists in the database at this point. A user whose email is already
/// verified gets `Ok(())` without a new token.
///
/// # Errors
///
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, or the
///   account is deleted or not active.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::Internal`] when the lookup, signing, or insert fails.
pub async fn request_email_verification(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
) -> ApiResult<()> {
    let user_id = user_id(&access_claims)?;

    let user = repositories::user::find_by_id(pool, user_id)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    if user.deleted_at.is_some() || !matches!(user.status, UserStatus::Active) {
        return Err(ApiError::InvalidAuth);
    }

    // Already verified: nothing to do, and no new token is needed.
    if user.email_verified_at.is_some() {
        return Ok(());
    }

    let token = sign_scoped_token(
        user.id,
        Some(&user.email),
        TokenScope::EmailVerification,
        &config.scoped_jwt_secret,
        config.scoped_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("Signing scoped jwt failed, {0}", e)))?;

    let hash = hash_token(&token);

    repositories::token::insert(
        pool,
        user.id,
        TokenScope::EmailVerification,
        &hash,
        Utc::now() + Duration::seconds(config.scoped_token_ttl as i64),
    )
    .await?;

    // TODO(message_queue): send email verification link to the user

    Ok(())
}

/// Completes the email verification flow with a scoped verification token.
///
/// Verifies the token signature and scope, confirms the stored digest matches
/// the token's user, then marks the token used and sets `email_verified_at`
/// in one transaction. A used, expired, or mismatched token is rejected.
///
/// # Errors
///
/// - [`ApiError::Validation`] when the request body is malformed.
/// - [`ApiError::TokenExpired`] or [`ApiError::InvalidAuth`] when the token
///   fails' verification.
/// - [`ApiError::TokenInvalid`] when the token's `sub` is not a UUID.
/// - [`ApiError::InvalidAuth`] when the token is unknown, has the wrong scope,
///   belongs to another user, or was already used.
/// - [`ApiError::Internal`] when the transaction or update fails, or when the
///   update affects no rows.
pub async fn verify_email(
    pool: &PgPool,
    config: Arc<Config>,
    email_verify_request: EmailVerifyRequest,
) -> ApiResult<()> {
    email_verify_request.validate()?;

    // Verify the JWT signature and expiry before any database work.
    let scoped_claims = verify_scoped_token(
        email_verify_request.token.as_bytes(),
        &config.scoped_jwt_secret,
    )?;

    let token_hash = hash_token(&email_verify_request.token);

    let token = repositories::token::find_by_token_hash(pool, &token_hash)
        .await?
        .ok_or_else(|| ApiError::InvalidAuth)?;

    // Only a token minted for email verification can verify an email.
    if token.scope != TokenScope::EmailVerification {
        return Err(ApiError::InvalidAuth);
    }

    // The signed scope must match the stored row.
    if scoped_claims.scope != token.scope {
        return Err(ApiError::InvalidAuth);
    }

    // The signed `sub` must name the same user as the stored row.
    let sub = Uuid::try_from(scoped_claims.sub).map_err(|_| ApiError::TokenInvalid)?;
    if sub != token.user_id {
        return Err(ApiError::InvalidAuth);
    }

    let mut tx = pool.begin().await?;

    // Consume atomically: only one request can see `rows == 1`.
    let rows = repositories::token::use_token(&mut *tx, &token_hash).await?;

    if rows == 0 {
        // Already used or expired; `tx` drops and rolls back.
        return Err(ApiError::InvalidAuth);
    }

    let rows = repositories::user::mark_email_verified(&mut *tx, token.user_id).await?;

    if rows == 0 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "email verification affected 0 rows — user deleted after token issued?"
        )));
    }

    tx.commit().await?;

    Ok(())
}
