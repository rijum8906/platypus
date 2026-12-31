//! Direct calls to [`auth_service::services::auth::enable_totp`].

use auth_service::services::auth;
use auth_service::utils::token::hash_token;
use auth_service::utils::totp;
use common::auth::AccessClaims;
use common::error::api::ApiError;
use contracts::auth_service::auth::EnableTotpRequest;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Builds access claims for `user_id` with an arbitrary session id.
fn claims(user_id: Uuid) -> AccessClaims {
    AccessClaims {
        sub: user_id.to_string(),
        sid: Uuid::new_v4().to_string(),
        exp: 0,
        iat: 0,
        kind: "access".into(),
    }
}

/// Calls `enable_totp` and returns its result.
async fn enable(
    pool: &PgPool,
    claims: AccessClaims,
    code: &str,
) -> Result<contracts::auth_service::auth::EnableTotpResponse, ApiError> {
    auth::enable_totp(
        pool,
        test_config(),
        claims,
        EnableTotpRequest { code: code.into() },
    )
    .await
}

/// Inserts a pending MFA row with a known secret and returns the secret.
async fn seed_pending(pool: &PgPool, user_id: Uuid) -> String {
    let secret = totp::generate_secret();
    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret) VALUES ($1, $2)")
        .bind(user_id)
        .bind(&secret)
        .execute(pool)
        .await
        .unwrap();
    secret
}

/// A code that is not valid at the current time.
fn wrong_code(secret: &str) -> String {
    let current = totp::code_at(secret, totp::now_secs()).unwrap();
    if current == "000000" {
        "000001".into()
    } else {
        "000000".into()
    }
}

// ============================================================
// services::auth::enable_totp — POST /api/v1/auth/mfa/totp/enable
// ============================================================

#[sqlx::test]
async fn enable_totp_enables_mfa_and_returns_hashed_recovery_codes(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let secret = seed_pending(&pool, user_id).await;
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();

    let resp = enable(&pool, claims(user_id), &code).await.unwrap();

    assert_eq!(resp.recovery_codes.len(), 8);
    let mut unique = resp.recovery_codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 8);

    let (enabled, hashes): (bool, Vec<String>) =
        sqlx::query_as("SELECT enabled, recovery_code_hashes FROM mfa_settings WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(enabled);
    assert_eq!(hashes.len(), 8);
    for code in &resp.recovery_codes {
        assert!(hashes.contains(&hash_token(code)));
        assert!(!hashes.contains(code), "raw recovery code was stored");
    }
}

#[sqlx::test]
async fn enable_totp_rejects_a_wrong_code_and_keeps_mfa_disabled(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let secret = seed_pending(&pool, user_id).await;

    let err = enable(&pool, claims(user_id), &wrong_code(&secret))
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");

    let enabled: bool = sqlx::query_scalar("SELECT enabled FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!enabled);
}

#[sqlx::test]
async fn enable_totp_rejects_when_setup_was_not_started(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let err = enable(&pool, claims(user_id), "123456").await.unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)), "got {err:?}");
}

#[sqlx::test]
async fn enable_totp_rejects_when_already_enabled(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let secret = seed_pending(&pool, user_id).await;
    sqlx::query("UPDATE mfa_settings SET enabled = true WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();

    let err = enable(&pool, claims(user_id), &code).await.unwrap_err();
    assert!(matches!(err, ApiError::Conflict(_)), "got {err:?}");
}

#[sqlx::test]
async fn enable_totp_rejects_a_malformed_code(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    seed_pending(&pool, user_id).await;

    for code in ["", "12345", "1234567", "abcdef"] {
        let err = enable(&pool, claims(user_id), code).await.unwrap_err();
        assert!(
            matches!(err, ApiError::Validation(_)),
            "code {code:?} got {err:?}"
        );
    }
}

#[sqlx::test]
async fn enable_totp_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    let secret = seed_pending(&pool, user_id).await;
    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();

    let err = enable(&pool, claims(user_id), &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn enable_totp_rejects_an_unknown_user(pool: PgPool) {
    let err = enable(&pool, claims(Uuid::new_v4()), "123456")
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::TokenInvalid), "got {err:?}");
}
