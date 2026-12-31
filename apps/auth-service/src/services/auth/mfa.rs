//! MFA routes: TOTP setup, enable, verify, disable, and recovery codes.
//!
//! `/mfa/totp/setup` creates a pending secret, `/mfa/totp/enable` confirms a
//! code, `/mfa/verify` finishes login, `/mfa/disable` turns MFA off, and
//! `/mfa/recovery-codes` replaces the stored recovery codes.

use std::sync::Arc;

use crate::config::Config;
use crate::models::{TokenScope, User, UserStatus};
use crate::repositories;
use crate::services::auth::{auth_response, issue_token_pair};
use crate::services::session::user_id;
use crate::utils::jwt::verify_scoped_token;
use crate::utils::token::{generate_token, hash_token};
use crate::utils::totp_crypto::{decrypt_secret, encrypt_secret};
use crate::utils::{self, password::verify_password, totp};
use common::auth::AccessClaims;
use common::error::api::{ApiError, ApiResult};
use common::request::RequestContext;
use contracts::auth_service::auth::{
    AuthResponse, DisableMfaRequest, EnableTotpRequest, EnableTotpResponse, RecoveryCodesRequest,
    RecoveryCodesResponse, SetupTotpResponse, VerifyMfaRequest,
};
use sqlx::PgPool;
use uuid::Uuid;
use validator::Validate;

/// Number of recovery codes returned when MFA is enabled.
const RECOVERY_CODE_COUNT: usize = 8;

/// Generates recovery codes and their stored digests.
fn generate_recovery_codes() -> (Vec<String>, Vec<String>) {
    let codes: Vec<String> = (0..RECOVERY_CODE_COUNT)
        .map(|_| generate_token()[..16].to_string())
        .collect();
    let hashes = codes.iter().map(|c| hash_token(c)).collect();
    (codes, hashes)
}

/// Loads the authenticated user and rejects deleted or inactive accounts.
async fn load_active_user(pool: &PgPool, access_claims: &AccessClaims) -> ApiResult<User> {
    let user_id = user_id(access_claims)?;

    let user = repositories::user::find_by_id(pool, user_id)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    if user.deleted_at.is_some() || !matches!(user.status, UserStatus::Active) {
        return Err(ApiError::InvalidAuth);
    }

    Ok(user)
}

/// Loads enabled MFA settings or reports that MFA is not ready.
async fn load_enabled_mfa(pool: &PgPool, user_id: Uuid) -> ApiResult<crate::models::MfaSettings> {
    let settings = repositories::mfa::find_by_user_id(pool, user_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("MFA setup has not been started".into()))?;

    if !settings.enabled {
        return Err(ApiError::BadRequest("MFA is not enabled".into()));
    }

    Ok(settings)
}

/// Checks a password or TOTP code against the user's active MFA settings.
async fn check_mfa_credential(
    user: &User,
    settings: &crate::models::MfaSettings,
    config: &Config,
    password: Option<&str>,
    code: Option<&str>,
) -> ApiResult<()> {
    if let Some(password) = password {
        if !verify_password(password, &user.password_hash)? {
            return Err(ApiError::InvalidAuth);
        }
        return Ok(());
    }

    if let Some(code) = code {
        let secret = decrypt_secret(&settings.totp_secret, &config.totp_encryption_key)?;
        if !totp::verify_code(&secret, code, totp::now_secs()) {
            return Err(ApiError::InvalidAuth);
        }
        return Ok(());
    }

    Err(ApiError::InvalidAuth)
}

/// Starts TOTP setup for the authenticated user.
///
/// Generates a new base32 secret, stores it as a pending setup, and returns the
/// secret and its `otpauth://` URI. MFA stays disabled until
/// [`enable_totp`] succeeds with a valid code.
///
/// # Errors
///
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, or the
///   account is deleted or not active.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::Conflict`] when MFA is already enabled.
/// - [`ApiError::Internal`] when the lookup or upsert fails.
pub async fn setup_totp(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
) -> ApiResult<SetupTotpResponse> {
    let user = load_active_user(pool, &access_claims).await?;

    if let Some(existing) = repositories::mfa::find_by_user_id(pool, user.id).await? {
        if existing.enabled {
            return Err(ApiError::Conflict("MFA is already enabled".into()));
        }
    }

    let secret = totp::generate_secret();
    let encrypted_secret = encrypt_secret(&secret, &config.totp_encryption_key)?;
    repositories::mfa::upsert_setup(pool, user.id, &encrypted_secret).await?;

    Ok(SetupTotpResponse {
        otpauth_uri: totp::otpauth_uri(&user.email, &secret),
        secret,
    })
}

/// Confirms a TOTP code and enables MFA for the authenticated user.
///
/// Verifies the code against the pending secret, enables MFA, and returns
/// eight new recovery codes. Only the digests of those codes are stored.
///
/// # Errors
///
/// - [`ApiError::Validation`] when `code` is not six digits.
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, the
///   account is deleted or not active, MFA is already enabled, or the code
///   does not match.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::BadRequest`] when TOTP setup has not been started.
/// - [`ApiError::Internal`] when the lookup or update fails.
pub async fn enable_totp(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
    req: EnableTotpRequest,
) -> ApiResult<EnableTotpResponse> {
    req.validate()?;

    let user = load_active_user(pool, &access_claims).await?;

    let settings = repositories::mfa::find_by_user_id(pool, user.id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("MFA setup has not been started".into()))?;

    if settings.enabled {
        return Err(ApiError::Conflict("MFA is already enabled".into()));
    }

    let secret = decrypt_secret(&settings.totp_secret, &config.totp_encryption_key)?;
    if !totp::verify_code(&secret, &req.code, totp::now_secs()) {
        return Err(ApiError::InvalidAuth);
    }

    let (recovery_codes, recovery_code_hashes) = generate_recovery_codes();

    repositories::mfa::enable(pool, user.id, recovery_code_hashes).await?;

    Ok(EnableTotpResponse { recovery_codes })
}

/// Finishes login with an MFA challenge token and a TOTP code.
///
/// Checks the scoped token and its stored row, then verifies the code. Only
/// after the code matches is the challenge consumed and a session created in
/// the same transaction. A wrong code leaves the challenge unused so the user
/// can retry.
///
/// # Errors
///
/// - [`ApiError::Validation`] when `mfa_token` is empty or `code` is not six
///   digits.
/// - [`ApiError::TokenExpired`] when the challenge JWT is expired.
/// - [`ApiError::TokenInvalid`] when the token's `sub` is not a UUID or the
///   user no longer exists.
/// - [`ApiError::InvalidAuth`] when the token is unknown, has the wrong scope,
///   belongs to another user, is already used or expired, the account is
///   deleted or not active, MFA is not enabled, or the code is wrong.
/// - [`ApiError::Internal`] when the transaction or token issue fails.
pub async fn verify_mfa(
    pool: &PgPool,
    config: Arc<Config>,
    req: VerifyMfaRequest,
    ctx: RequestContext,
) -> ApiResult<AuthResponse> {
    req.validate()?;

    let scoped_claims = verify_scoped_token(req.mfa_token.as_bytes(), &config.scoped_jwt_secret)?;

    let token_hash = hash_token(&req.mfa_token);
    let token = repositories::token::find_by_token_hash(pool, &token_hash)
        .await?
        .ok_or(ApiError::InvalidAuth)?;

    if token.scope != TokenScope::MfaChallenge || scoped_claims.scope != token.scope {
        return Err(ApiError::InvalidAuth);
    }

    let sub = Uuid::try_from(scoped_claims.sub).map_err(|_| ApiError::TokenInvalid)?;
    if sub != token.user_id {
        return Err(ApiError::InvalidAuth);
    }

    let user = repositories::user::find_by_id(pool, token.user_id)
        .await?
        .ok_or(ApiError::TokenInvalid)?;

    if user.deleted_at.is_some() || !matches!(user.status, UserStatus::Active) {
        return Err(ApiError::InvalidAuth);
    }

    let settings = repositories::mfa::find_by_user_id(pool, user.id)
        .await?
        .ok_or(ApiError::InvalidAuth)?;

    if !settings.enabled {
        return Err(ApiError::InvalidAuth);
    }

    let secret = decrypt_secret(&settings.totp_secret, &config.totp_encryption_key)?;
    if !totp::verify_code(&secret, &req.code, totp::now_secs()) {
        return Err(ApiError::InvalidAuth);
    }

    let mut tx = pool.begin().await?;

    let rows = repositories::token::use_token(&mut *tx, &token_hash).await?;
    if rows == 0 {
        return Err(ApiError::InvalidAuth);
    }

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

/// Disables MFA after the user proves a password or TOTP code.
///
/// Deletes the user's MFA settings row so the next login returns tokens
/// directly. The password or code is checked against the active settings.
///
/// # Errors
///
/// - [`ApiError::Validation`] when neither or both of `password` and `code`
///   are given, or a field has the wrong shape.
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, the
///   account is deleted or not active, or the password or code is wrong.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::BadRequest`] when MFA is not set up or not enabled.
/// - [`ApiError::Internal`] when the delete fails or affects no rows.
pub async fn disable_mfa(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
    req: DisableMfaRequest,
) -> ApiResult<()> {
    req.validate()?;

    let user = load_active_user(pool, &access_claims).await?;
    let settings = load_enabled_mfa(pool, user.id).await?;

    check_mfa_credential(
        &user,
        &settings,
        &config,
        req.password.as_deref(),
        req.code.as_deref(),
    )
    .await?;

    let rows = repositories::mfa::delete_by_user_id(pool, user.id).await?;
    if rows == 0 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "MFA disable affected 0 rows — settings removed concurrently?"
        )));
    }

    Ok(())
}

/// Replaces the user's recovery codes after a password or TOTP code check.
///
/// Returns eight new codes once and stores only their SHA-256 digests. Old
/// codes stop working as soon as the update lands. MFA stays enabled.
///
/// # Errors
///
/// - [`ApiError::Validation`] when neither or both of `password` and `code`
///   are given, or a field has the wrong shape.
/// - [`ApiError::InvalidAuth`] when the token's `sub` is not a UUID, the
///   account is deleted or not active, or the password or code is wrong.
/// - [`ApiError::TokenInvalid`] when no user has this id.
/// - [`ApiError::BadRequest`] when MFA is not set up or not enabled.
/// - [`ApiError::Internal`] when the update fails or affects no rows.
pub async fn recovery_codes(
    pool: &PgPool,
    config: Arc<Config>,
    access_claims: AccessClaims,
    req: RecoveryCodesRequest,
) -> ApiResult<RecoveryCodesResponse> {
    req.validate()?;

    let user = load_active_user(pool, &access_claims).await?;
    let settings = load_enabled_mfa(pool, user.id).await?;

    check_mfa_credential(
        &user,
        &settings,
        &config,
        req.password.as_deref(),
        req.code.as_deref(),
    )
    .await?;

    let (codes, hashes) = generate_recovery_codes();
    let rows = repositories::mfa::replace_recovery_codes(pool, user.id, hashes).await?;
    if rows == 0 {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "recovery code update affected 0 rows — settings removed concurrently?"
        )));
    }

    Ok(RecoveryCodesResponse {
        recovery_codes: codes,
    })
}
