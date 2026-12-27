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

/// Fetches the profile owned by `user_id`.
///
/// Every registered user gets a profile in the same transaction as the account,
/// so a missing profile means the data is inconsistent rather than the caller
/// asking for the wrong user.
///
/// # Errors
///
/// - [`ApiError::Internal`] when the lookup query fails, or when no profile
///   exists for `user_id`.
pub async fn get_user_profile(pool: &PgPool, user_id: Uuid) -> ApiResult<Profile> {
    let profile = repositories::profile::find_by_user_id(pool, user_id)
        .await?
        .ok_or(ApiError::Internal(anyhow::anyhow!(
            "Profile doesn't exist for this user. Please contact us"
        )))?;

    Ok(profile)
}
