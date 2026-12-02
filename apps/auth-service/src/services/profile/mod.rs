//! Profile management: Creating deleting profile

use common::error::api::{ApiError, ApiResult};
use contracts::profile::ProfileResponse;
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories;

/// Returns a user's short public info
///
pub async fn profile(pool: &PgPool, profile_id: Uuid) -> ApiResult<ProfileResponse> {
    let profile = repositories::profile::find_by_id(pool, profile_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::NotFound)?;

    Ok(ProfileResponse {
        name: profile.name,
        bio: profile.bio,
        avatar_url: profile.avatar_url,
        timezone: profile.timezone,
    })
}
