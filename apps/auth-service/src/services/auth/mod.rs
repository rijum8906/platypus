//! Authentication flows: registration and login.
//!
//! Registration creates the account and logs it straight in; login checks an
//! existing account's credentials. Both finish with the same token issue
//! (`helpers::issue_token_pair`), so a session row is written identically either
//! way.
//!
//! Does NOT belong here: managing sessions after they exist (logout, listing,
//! revoking another device). Those live in [`crate::services::session`].

pub mod helpers;

use crate::middlewares::auth::AccessClaims;
use crate::models::User;
use crate::services::auth::helpers::{auth_response, find_user_by_email_or_username, my_profile_response, my_user_response};
use crate::services::session::user_id;
use crate::utils::jwt;
use crate::{
    config::Config,
    extractor::request_context::RequestContext,
    repositories::{self},
    services,
    services::auth::helpers::issue_token_pair,
    utils::{
        self,
        password::{hash_password, verify_password},
    },
};
use chrono::Utc;
use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth_service::auth::{
    AuthResponse, LoginRequest, MeResponse, RefreshRequest, RefreshResponse, RegisterRequest,
    TokenKind, TokenResponse, UserResponse,
};
use sqlx::PgPool;
use std::sync::Arc;
use validator::Validate;
use crate::utils::token::hash_token;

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
/// 3. Insert the account, mapping a unique violation to
///    [`ApiError::AccountExists`].
/// 4. Issue the first token pair for the new account (`helpers::issue_token_pair`).
///
/// # Errors
///
/// - [`ApiError::Validation`] when `email`, `username`, or `password` is empty
///   after trimming.
/// - [`ApiError::AccountExists`] when the email or username is already taken.
/// - [`ApiError::Internal`] when hashing, the insert, or token issue fails; the
///   database or hashing error is preserved as the source.
pub async fn register(
    pool: &PgPool,
    config: Arc<Config>,
    req: RegisterRequest,
    ctx: RequestContext,
) -> ApiResult<AuthResponse> {
    req.validate()?;

    // Transaction
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    let password_hash = hash_password(&req.password)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("failed to hash password: {e}")))?;

    let user = repositories::user::insert(&mut tx, &req.email, &req.username, &password_hash)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => ApiError::AccountAlreadyExists,
            e => ApiError::Internal(e.into()),
        })?;

    repositories::profile::insert(&mut tx, user.id, &req.name, &req.name, None, None)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    // Issue tokens
    let (access_token, refresh_token) =
        issue_token_pair(&mut tx, config.clone(), user.id, &ctx).await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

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
/// 2. Look up the user by email; an unknown email fails the same way as a wrong
///    password.
/// 3. Verify the password against the stored Argon2 hash.
/// 4. Issue the token pair (`helpers::issue_token_pair`).
///
/// # Errors
///
/// - [`ApiError::Validation`] when `email` or `password` is empty after trimming.
/// - [`ApiError::InvalidCredentials`] when the email is unknown or the password
///   does not match.
/// - [`ApiError::Internal`] when the user lookup, token signing, or refresh-token
///   insert fails; the database error is preserved as the source.
pub async fn login(
    pool: &PgPool,
    config: Arc<Config>,
    req: LoginRequest,
    ctx: RequestContext,
) -> ApiResult<AuthResponse> {
    req.validate()?;

    // Find User and Verify Password
    let user = find_user_by_email_or_username(pool, req.email.as_deref(), req.username.as_deref())
        .await?;

    if !verify_password(&req.password, &user.password_hash) {
        return Err(ApiError::InvalidCredentials);
    }

    // Start Transaction
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    // Issue tokens
    let (access_token, refresh_token) =
        issue_token_pair(&mut tx, config.clone(), user.id, &ctx).await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    let profile = utils::queries::get_user_profile(pool, user.id).await?;

    Ok(auth_response(
        user,
        profile,
        config,
        access_token,
        refresh_token,
    ))
}

pub async fn refresh(
    pool: &PgPool,
    config: Arc<Config>,
    refresh_request: RefreshRequest,
    ctx: RequestContext,
    access_claims: AccessClaims,
) -> ApiResult<RefreshResponse> {
    refresh_request.validate()?;

    let refresh_token_hash = hash_token(&refresh_request.refresh_token);

    let session = repositories::session::find_by_refresh_token_hash(pool, &refresh_token_hash)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::TokenInvalid)?;

    if session.revoked_at.is_some() {
        return Err(ApiError::TokenRevoked);
    }
    if session.expires_at < Utc::now() {
        return Err(ApiError::TokenExpired);
    }
    let access_token = jwt::sign_token(
        user_id(&access_claims)?,
        session.id,
        &config.access_jwt_secret,
        config.access_token_ttl as i64,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(RefreshResponse {
        new_access_token: access_token.to_string(),
    })
}

pub async fn me(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
) -> ApiResult<MeResponse> {
    let user_id = user_id(&access_claims)?;
    
    let user = repositories::user::find_by_id(pool, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::TokenInvalid)?;
    
    let profile = repositories::profile::find_by_user_id(pool, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::Internal(anyhow::anyhow!(
            "User exists without profile {}",
            user_id
        )))?;

    Ok(MeResponse {
        profile: my_profile_response(profile),
        user: my_user_response(user),
    })
}
