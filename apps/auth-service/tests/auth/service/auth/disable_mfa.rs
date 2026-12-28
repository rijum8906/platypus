//! Direct calls to [`auth_service::services::auth::disable_mfa`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
use auth_service::utils::totp;
use common::error::api::ApiError;
use contracts::auth_service::auth::{DisableMfaRequest, LoginRequest, LoginResponse};
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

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

/// Stores an MFA settings row and returns its secret.
async fn seed_mfa(pool: &PgPool, user_id: Uuid, enabled: bool) -> String {
    let secret = totp::generate_secret();
    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(&secret)
        .bind(enabled)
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

/// Calls `disable_mfa` with exactly one credential.
async fn disable(
    pool: &PgPool,
    claims: AccessClaims,
    password: Option<&str>,
    code: Option<&str>,
) -> Result<(), ApiError> {
    auth::disable_mfa(
        pool,
        claims,
        DisableMfaRequest {
            password: password.map(Into::into),
            code: code.map(Into::into),
        },
    )
    .await
}

/// Counts MFA settings rows for `user_id`.
async fn mfa_rows(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::auth::disable_mfa — POST /api/v1/auth/mfa/disable
// ============================================================

#[sqlx::test]
async fn disable_mfa_with_password_deletes_settings_and_allows_normal_login(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;

    disable(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap();

    assert_eq!(mfa_rows(&pool, user_id).await, 0);

    let resp = auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("alice@example.com".into()),
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .unwrap();
    assert!(
        matches!(resp, LoginResponse::Auth(_)),
        "expected tokens after disable, got {resp:?}"
    );
}

#[sqlx::test]
async fn disable_mfa_with_code_deletes_settings(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let secret = seed_mfa(&pool, user_id, true).await;
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();

    disable(&pool, claims(user_id), None, Some(&code))
        .await
        .unwrap();

    assert_eq!(mfa_rows(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn disable_mfa_rejects_a_wrong_password(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;

    let err = disable(&pool, claims(user_id), Some("WrongPass1!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
    assert_eq!(mfa_rows(&pool, user_id).await, 1);
}

#[sqlx::test]
async fn disable_mfa_rejects_a_wrong_code(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let secret = seed_mfa(&pool, user_id, true).await;

    let err = disable(&pool, claims(user_id), None, Some(&wrong_code(&secret)))
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");

    let enabled: bool = sqlx::query_scalar("SELECT enabled FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(enabled);
}

#[sqlx::test]
async fn disable_mfa_rejects_missing_or_ambiguous_credentials(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;

    for (password, code) in [
        (None, None),
        (Some("Hunter2!"), Some("123456")),
    ] {
        let err = disable(&pool, claims(user_id), password, code)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)), "got {err:?}");
    }
}

#[sqlx::test]
async fn disable_mfa_rejects_when_mfa_is_not_setup(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;

    let err = disable(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)), "got {err:?}");
}

#[sqlx::test]
async fn disable_mfa_rejects_when_mfa_setup_is_not_enabled(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, false).await;

    let err = disable(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)), "got {err:?}");
    assert_eq!(mfa_rows(&pool, user_id).await, 1);
}

#[sqlx::test]
async fn disable_mfa_rejects_a_malformed_subject(pool: PgPool) {
    let claims = AccessClaims {
        sub: "not-a-uuid".into(),
        sid: Uuid::new_v4().to_string(),
        exp: 0,
        iat: 0,
        kind: "access".into(),
    };
    let err = disable(&pool, claims, Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn disable_mfa_rejects_an_unknown_user(pool: PgPool) {
    let err = disable(&pool, claims(Uuid::new_v4()), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::TokenInvalid), "got {err:?}");
}

#[sqlx::test]
async fn disable_mfa_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "heidi@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;
    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = disable(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}
