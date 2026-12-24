//! Query helpers shared by the service layer.
//!
//! Each helper runs a repository query and maps a missing row into the
//! [`ApiError`] the caller expects, so several services can reuse the same
//! lookup without repeating the mapping.
//!
//! Does NOT belong here: SQL (see `repositories/`) or authentication checks.

use common::error::api::{ApiError, ApiResult};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{models::Profile, repositories};

/// Returns a profile that belongs to some user
///
/// # Errors
///
/// - [`ApiError::Internal`] if error happens while retrieving data from database
///   or if profile doesn't exist for this user_id with a good error message
pub async fn get_user_profile(pool: &PgPool, user_id: Uuid) -> ApiResult<Profile> {
    let profile = repositories::profile::find_by_user_id(pool, user_id)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or(ApiError::Internal(anyhow::anyhow!(
            "Profile doesn't exist for this user. Please contact us"
        )))?;

    Ok(profile)
}
