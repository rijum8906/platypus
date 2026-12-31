//! Direct calls to [`auth_service::services::auth::setup_totp`].

use auth_service::services::auth;
use common::auth::AccessClaims;
use common::error::api::ApiError;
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

/// Calls `setup_totp` and returns its result.
async fn setup(
    pool: &PgPool,
    claims: AccessClaims,
) -> Result<contracts::auth_service::auth::SetupTotpResponse, ApiError> {
    auth::setup_totp(pool, test_config(), claims).await
}

// ============================================================
// services::auth::setup_totp — POST /api/v1/auth/mfa/totp/setup
// ============================================================

#[sqlx::test]
async fn setup_totp_stores_a_pending_secret_and_returns_uri(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let resp = setup(&pool, claims(user_id)).await.unwrap();

    assert_eq!(resp.secret.len(), 32);
    assert!(resp.otpauth_uri.starts_with("otpauth://totp/"));
    assert!(
        resp.otpauth_uri
            .contains(&format!("secret={}", resp.secret))
    );
    assert!(resp.otpauth_uri.contains("issuer=Platypus"));

    let (stored_secret, enabled): (String, bool) =
        sqlx::query_as("SELECT totp_secret, enabled FROM mfa_settings WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(stored_secret, resp.secret);
    assert!(stored_secret.starts_with("v1:"));
    assert!(!enabled);
}

#[sqlx::test]
async fn setup_totp_replaces_an_old_pending_secret(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let first = setup(&pool, claims(user_id)).await.unwrap();
    let second = setup(&pool, claims(user_id)).await.unwrap();

    assert_ne!(first.secret, second.secret);

    let stored: String =
        sqlx::query_scalar("SELECT totp_secret FROM mfa_settings WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(stored, second.secret);
    assert!(stored.starts_with("v1:"));
}

#[sqlx::test]
async fn setup_totp_rejects_when_mfa_is_already_enabled(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    sqlx::query(
        "INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, 'SECRET', true)",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();

    let err = setup(&pool, claims(user_id)).await.unwrap_err();
    assert!(matches!(err, ApiError::Conflict(_)), "got {err:?}");
}

#[sqlx::test]
async fn setup_totp_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = setup(&pool, claims(user_id)).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn setup_totp_rejects_an_unknown_user(pool: PgPool) {
    let err = setup(&pool, claims(Uuid::new_v4())).await.unwrap_err();
    assert!(matches!(err, ApiError::TokenInvalid), "got {err:?}");
}

#[sqlx::test]
async fn setup_totp_rejects_a_malformed_subject(pool: PgPool) {
    let claims = AccessClaims {
        sub: "not-a-uuid".into(),
        sid: Uuid::new_v4().to_string(),
        exp: 0,
        iat: 0,
        kind: "access".into(),
    };

    let err = setup(&pool, claims).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}
