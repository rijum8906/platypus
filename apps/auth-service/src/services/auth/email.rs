//! Email routes: verification request/confirm and email change/confirm.
//!
//! `/email/verify`, `/email/verify/request`, `/email/change`, and
//! `/email/change/confirm` live here.

use crate::middlewares::auth::AccessClaims;
use crate::models::{TokenScope, UserStatus};
use crate::services::session::user_id;
use crate::utils::jwt::{sign_scoped_token, verify_scoped_token};
use crate::utils::password::verify_password;
use crate::utils::token::hash_token;
use crate::{config::Config, repositories};
use chrono::{Duration, Utc};
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth_service::auth::{
    ChangeEmailConfirmRequest, ChangeEmailRequest, EmailVerifyRequest,
};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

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
