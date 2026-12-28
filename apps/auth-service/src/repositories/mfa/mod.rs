//! Queries against the `mfa_settings` table.
//!
//! Each user has at most one row. A row is created by TOTP setup with
//! `enabled = false`, then switched to `enabled = true` after a valid code.
//! Recovery codes are stored only as SHA-256 digests.
//!
//! Does NOT belong here: generating or checking TOTP codes (see
//! [`crate::utils::totp`]) and deciding whether MFA is active for login.

use common::error::api::{ApiError, ApiResult};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::models::MfaSettings;

/// Fetches a user's MFA settings.
///
/// # Errors
///
/// [`ApiError::Internal`] when the query fails. A missing row is `Ok(None)`.
pub async fn find_by_user_id<'e, E>(
    executor: E,
    user_id: Uuid,
) -> ApiResult<Option<MfaSettings>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, MfaSettings>("SELECT * FROM mfa_settings WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(executor)
            .await?,
    )
}

/// Creates or replaces a pending TOTP setup for `user_id`.
///
/// A new secret replaces any old pending secret and clears recovery code
/// hashes. The service checks that MFA is not already enabled before calling
/// this.
///
/// # Errors
///
/// - [`ApiError::NotFound`] when `user_id` does not exist (foreign-key
///   violation).
/// - [`ApiError::Internal`] when the query fails.
pub async fn upsert_setup<'e, E>(
    executor: E,
    user_id: Uuid,
    totp_secret: &str,
) -> ApiResult<MfaSettings>
where
    E: PgExecutor<'e>,
{
    sqlx::query_as::<_, MfaSettings>(
        "INSERT INTO mfa_settings (user_id, totp_secret, enabled, recovery_code_hashes)
         VALUES ($1, $2, false, '{}')
         ON CONFLICT (user_id) DO UPDATE
         SET totp_secret = EXCLUDED.totp_secret,
             enabled = false,
             recovery_code_hashes = '{}'
         RETURNING *",
    )
    .bind(user_id)
    .bind(totp_secret)
    .fetch_one(executor)
    .await
    .map_err(|e| super::map_insert_error(e, ApiError::conflict("mfa settings already exist")))
}

/// Marks a pending setup as enabled and stores the recovery code digests.
///
/// # Errors
///
/// - [`ApiError::NotFound`] when no MFA settings row exists for `user_id`.
/// - [`ApiError::Internal`] when the update fails.
pub async fn enable<'e, E>(
    executor: E,
    user_id: Uuid,
    recovery_code_hashes: Vec<String>,
) -> ApiResult<MfaSettings>
where
    E: PgExecutor<'e>,
{
    sqlx::query_as::<_, MfaSettings>(
        "UPDATE mfa_settings
         SET enabled = true, recovery_code_hashes = $2
         WHERE user_id = $1
         RETURNING *",
    )
    .bind(user_id)
    .bind(recovery_code_hashes)
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| ApiError::NotFound("mfa settings".into()))
}

/// Replaces the stored recovery code digests for `user_id` and returns the
/// number of rows changed.
///
/// # Errors
///
/// [`ApiError::Internal`] when the update fails. `0` means no MFA settings row
/// exists for `user_id`.
pub async fn replace_recovery_codes<'e, E>(
    executor: E,
    user_id: Uuid,
    recovery_code_hashes: Vec<String>,
) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query(
        "UPDATE mfa_settings
         SET recovery_code_hashes = $2
         WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(recovery_code_hashes)
    .execute(executor)
    .await?;

    Ok(res.rows_affected())
}

/// Deletes a user's MFA settings and returns the number of rows removed.
///
/// # Errors
///
/// [`ApiError::Internal`] when the delete fails. `0` means the user had no MFA
/// settings row.
pub async fn delete_by_user_id<'e, E>(executor: E, user_id: Uuid) -> ApiResult<u64>
where
    E: PgExecutor<'e>,
{
    let res = sqlx::query("DELETE FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await?;

    Ok(res.rows_affected())
}
