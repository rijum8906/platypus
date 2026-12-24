//! Profile management: creating and deleting profiles.
//!
//! Does NOT belong here: SQL (see [`crate::repositories::profile`]) or HTTP
//! status codes — errors are [`ApiError`] variants and the handler picks the
//! response status.

use common::error::api::{ApiError, ApiResult};
use contracts::auth_service::profile::ProfileResponse;
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories;

/// Returns a user's short public info.
///
/// Looks the profile up by its own id, not by user id, so the result only
/// contains fields that may be shown to other users.
///
/// # Errors
///
/// - [`ApiError::NotFound`] when no profile has this id.
/// - [`ApiError::Internal`] when the lookup query fails.
pub async fn profile(pool: &PgPool, profile_id: Uuid) -> ApiResult<ProfileResponse> {
    let profile = repositories::profile::find_by_id(pool, profile_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::NotFound(format!("profile {}", profile_id)))?;

    Ok(ProfileResponse {
        name: profile.name,
        about: profile.about,
        avatar_url: profile.avatar_url,
    })
}
