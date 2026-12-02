//! Authentication flows: registration and login.
//!
//! Registration creates the account and logs it straight in; login checks an
//! existing account's credentials. Both finish with the same token issue
//! (`helpers::issue_token_pair`), so a session row is written identically either
//! way.
//!
//! Does NOT belong here: managing sessions after they exist (logout, listing,
//! revoking another device). Those live in [`crate::services::session`].

mod helpers;

use std::sync::Arc;

use common::error::api::{ApiError, ApiResult, FieldError};
use contracts::auth::{LoginRequest, LoginResponse, LoginUserResponse, RegisterRequest};
use sqlx::PgPool;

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
    config: &Arc<Config>,
    req: RegisterRequest,
    ctx: RequestContext,
) -> ApiResult<LoginResponse> {
    let email = req.email.trim().to_lowercase();
    let username = req.username.trim();
    let name = req.name.trim();

    // Validation
    let mut fields = Vec::new();
    if email.is_empty() {
        fields.push(FieldError::new("email", "must not be empty"));
    }
    if username.is_empty() {
        fields.push(FieldError::new("username", "must not be empty"));
    }
    if req.password.is_empty() {
        fields.push(FieldError::new("password", "must not be empty"));
    }
    if req.name.is_empty() {
        fields.push(FieldError::new("name", "must not be empty"));
    }
    if !fields.is_empty() {
        return Err(ApiError::Validation(fields));
    }

    // Transaction
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    let password_hash = hash_password(&req.password)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("failed to hash password: {e}")))?;

    let user = repositories::user::insert(&mut tx, &email, username, &password_hash)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => ApiError::AccountExists,
            e => ApiError::Internal(e.into()),
        })?;

    repositories::profile::insert(&mut tx, user.id, name, name, None, None, "UTC")
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    // Issue tokens
    let (access_token, refresh_token) = issue_token_pair(&mut tx, config, user.id, &ctx).await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    let profile = utils::queries::get_user_profile(pool, user.id).await?;

    Ok(LoginResponse {
        user: LoginUserResponse {
            display_name: profile.display_name,
            username: user.username,
            email: user.email,
        },
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
    })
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
/// 1. Normalise the email and collect empty fields into one validation error.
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
    config: &Arc<Config>,
    req: LoginRequest,
    ctx: RequestContext,
) -> ApiResult<LoginResponse> {
    let email = req.email.trim().to_lowercase();

    // Validation
    let mut fields = Vec::new();
    if email.is_empty() {
        fields.push(FieldError::new("email", "must not be empty"));
    }
    if req.password.is_empty() {
        fields.push(FieldError::new("password", "must not be empty"));
    }
    if !fields.is_empty() {
        return Err(ApiError::Validation(fields));
    }

    // Find User and Verify Password
    let user = repositories::user::find_by_email(pool, &email)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::InvalidCredentials)?;

    if !verify_password(&req.password, &user.password_hash) {
        return Err(ApiError::InvalidCredentials);
    }

    // Start Transaction
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    // Issue tokens
    let (access_token, refresh_token) = issue_token_pair(&mut tx, config, user.id, &ctx).await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;

    let profile = utils::queries::get_user_profile(pool, user.id).await?;

    Ok(LoginResponse {
        user: LoginUserResponse {
            display_name: profile.display_name,
            username: user.username,
            email: user.email,
        },
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
    })
}
