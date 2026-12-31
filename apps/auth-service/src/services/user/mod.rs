//! User and profile flows: the current user, account deletion, and public
//! profiles.
//!
//! These functions match the `UserService` RPCs (`Me`, `DeleteMe`, `Profile`).
//!
//! Does NOT belong here: SQL (see [`crate::repositories::user`] and
//! [`crate::repositories::profile`]) or HTTP status codes — errors are
//! [`ApiError`] variants and the handler picks the response status.

use std::sync::Arc;

use common::auth::AccessClaims;
use common::error::api::{ApiError, ApiResult};
use contracts::auth_service::auth::{DeleteAccountRequest, MeResponse};
use contracts::auth_service::user::ProfileResponse;
use sqlx::PgPool;
use uuid::Uuid;
use validator::Validate;

use crate::config::Config;
use crate::models::UserStatus;
use crate::repositories;
use crate::services::session::user_id;
use crate::utils::password::verify_password;

/// Returns a user's short public info.
///
/// Looks the user up by its own id, not by user id, so the result only
/// contains fields that may be shown to other users.
///
/// # Errors
///
/// - [`ApiError::NotFound`] when no user has this id.
/// - [`ApiError::Internal`] when the lookup query fails.
pub async fn profile(pool: &PgPool, profile_id: Uuid) -> ApiResult<ProfileResponse> {
    let profile = repositories::profile::find_by_id(pool, profile_id)
        .await?
        .ok_or(ApiError::NotFound(format!("user {profile_id}")))?;

    Ok(ProfileResponse {
        name: profile.name,
        about: profile.about,
        avatar_url: profile.avatar_url,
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
            "User exists without profile {user_id}"
        )))?;

    Ok(MeResponse {
        profile: profile.into(),
        user: user.into(),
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
