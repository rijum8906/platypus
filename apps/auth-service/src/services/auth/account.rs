//! Account routes: registration, login, and refresh.
//!
//! `/register`, `/login`, and `/refresh` live here. Verifying passwords and
//! issuing sessions are shared with [`crate::services::auth`].

use crate::models::{TokenScope, UserStatus};
use crate::services::auth::{auth_response, find_user_by_email_or_username, issue_token_pair};
use crate::utils::jwt;
use crate::utils::token::hash_token;
use crate::{
    config::Config,
    repositories,
    utils::{
        self,
        password::{hash_password, verify_password},
    },
};
use chrono::{Duration, Utc};
use common::error::api::{ApiError, ApiResult};
use common::request::RequestContext;
use contracts::auth_service::auth::{
    AuthResponse, LoginRequest, LoginResponse, MfaChallengeResponse, RefreshRequest,
    RefreshResponse, RegisterRequest,
};
use sqlx::PgPool;
use std::sync::Arc;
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
/// 4. Issue the first token pair for the new account (`issue_token_pair`).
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
/// 5. If MFA is enabled, store a single-use challenge token and return it
///    instead of full tokens. Otherwise issue the token pair (`issue_token_pair`).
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
) -> ApiResult<LoginResponse> {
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

    // When MFA is enabled, issue a single-use challenge token instead of full
    // tokens. A session is created only after the code is verified.
    if let Some(mfa) = repositories::mfa::find_by_user_id(pool, user.id).await? {
        if mfa.enabled {
            let mfa_token = jwt::sign_scoped_token(
                user.id,
                None,
                TokenScope::MfaChallenge,
                &config.scoped_jwt_secret,
                config.scoped_token_ttl as i64,
            )
            .map_err(|e| {
                ApiError::Internal(anyhow::anyhow!("Signing scoped jwt failed, {0}", e))
            })?;

            let hash = hash_token(&mfa_token);
            repositories::token::insert(
                pool,
                user.id,
                TokenScope::MfaChallenge,
                &hash,
                Utc::now() + Duration::seconds(config.scoped_token_ttl as i64),
            )
            .await?;

            return Ok(LoginResponse::MfaRequired(MfaChallengeResponse {
                mfa_required: true,
                mfa_token,
            }));
        }
    }

    let mut tx = pool.begin().await?;

    let (access_token, refresh_token) =
        issue_token_pair(&mut tx, config.clone(), user.id, &ctx).await?;

    tx.commit().await?;

    let profile = utils::queries::get_user_profile(pool, user.id).await?;

    Ok(LoginResponse::Auth(auth_response(
        user,
        profile,
        config,
        access_token,
        refresh_token,
    )))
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
