//! Direct calls to [`auth_service::services::auth::verify_mfa`].

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::services::auth;
use auth_service::utils::jwt::sign_scoped_token;
use auth_service::utils::token::hash_token;
use auth_service::utils::totp;
use chrono::{Duration, Utc};
use common::error::api::ApiError;
use contracts::auth_service::auth::{LoginRequest, LoginResponse, VerifyMfaRequest};
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

/// Stores an enabled MFA row with a fresh secret and returns the secret.
async fn seed_enabled_mfa(pool: &PgPool, user_id: Uuid) -> String {
    let secret = totp::generate_secret();
    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, $2, true)")
        .bind(user_id)
        .bind(&secret)
        .execute(pool)
        .await
        .unwrap();
    secret
}

/// Logs in through the service and returns the MFA challenge token.
async fn challenge(pool: &PgPool, email: &str) -> String {
    let resp = auth::login(
        pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some(email.into()),
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .expect("login should succeed");

    match resp {
        LoginResponse::MfaRequired(challenge) => {
            assert!(challenge.mfa_required);
            challenge.mfa_token
        }
        other => panic!("expected MFA challenge, got {other:?}"),
    }
}

/// Calls `verify_mfa` with `token` and `code`.
async fn verify(
    pool: &PgPool,
    token: &str,
    code: &str,
) -> Result<contracts::auth_service::auth::AuthResponse, ApiError> {
    auth::verify_mfa(
        pool,
        test_config(),
        VerifyMfaRequest {
            mfa_token: token.into(),
            code: code.into(),
        },
        test_context(),
    )
    .await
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
// services::auth::login (MFA path) and services::auth::verify_mfa
// ============================================================

#[sqlx::test]
async fn verify_mfa_returns_tokens_and_consumes_the_challenge(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let secret = seed_enabled_mfa(&pool, user_id).await;
    let token = challenge(&pool, "alice@example.com").await;

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0, "login must not create a session before MFA");

    let code = totp::code_at(&secret, totp::now_secs()).unwrap();
    let auth = verify(&pool, &token, &code).await.unwrap();
    assert!(!auth.access_token.value.is_empty());
    assert!(!auth.refresh_token.value.is_empty());

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);

    let used: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM tokens WHERE token_hash = $1")
            .bind(hash_token(&token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(used.is_some(), "challenge token must be marked used");

    let err = verify(&pool, &token, &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn verify_mfa_rejects_a_wrong_code_without_consuming_the_challenge(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let secret = seed_enabled_mfa(&pool, user_id).await;
    let token = challenge(&pool, "bob@example.com").await;

    let err = verify(&pool, &token, &wrong_code(&secret))
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);

    let used_at: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM tokens WHERE token_hash = $1")
            .bind(hash_token(&token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(used_at.is_none(), "wrong code must leave the token unused");

    // Retrying with the right code still works.
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();
    verify(&pool, &token, &code).await.unwrap();
}

#[sqlx::test]
async fn verify_mfa_rejects_an_expired_token_row(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let secret = seed_enabled_mfa(&pool, user_id).await;
    let token = challenge(&pool, "carol@example.com").await;

    sqlx::query("UPDATE tokens SET expires_at = now() - interval '1 minute' WHERE token_hash = $1")
        .bind(hash_token(&token))
        .execute(&pool)
        .await
        .unwrap();

    let code = totp::code_at(&secret, totp::now_secs()).unwrap();
    let err = verify(&pool, &token, &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
}

#[sqlx::test]
async fn verify_mfa_rejects_a_token_with_the_wrong_row_scope(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let secret = seed_enabled_mfa(&pool, user_id).await;
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::MfaChallenge,
        &test_config().scoped_jwt_secret,
        600,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        user_id,
        TokenScope::PasswordReset,
        &hash_token(&token),
        Utc::now() + Duration::seconds(600),
    )
    .await
    .unwrap();

    let code = totp::code_at(&secret, totp::now_secs()).unwrap();
    let err = verify(&pool, &token, &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn verify_mfa_rejects_a_jwt_scope_that_differs_from_the_row(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    let secret = seed_enabled_mfa(&pool, user_id).await;
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::PasswordReset,
        &test_config().scoped_jwt_secret,
        600,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        user_id,
        TokenScope::MfaChallenge,
        &hash_token(&token),
        Utc::now() + Duration::seconds(600),
    )
    .await
    .unwrap();

    let code = totp::code_at(&secret, totp::now_secs()).unwrap();
    let err = verify(&pool, &token, &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn verify_mfa_rejects_a_token_for_another_user(pool: PgPool) {
    let alice = seed_user(&pool, "alice2@example.com", "Hunter2!").await;
    let bob = seed_user(&pool, "bob2@example.com", "Hunter2!").await;
    let _ = seed_enabled_mfa(&pool, alice).await;
    let bob_secret = seed_enabled_mfa(&pool, bob).await;

    let token = sign_scoped_token(
        alice,
        None,
        TokenScope::MfaChallenge,
        &test_config().scoped_jwt_secret,
        600,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        bob,
        TokenScope::MfaChallenge,
        &hash_token(&token),
        Utc::now() + Duration::seconds(600),
    )
    .await
    .unwrap();

    let code = totp::code_at(&bob_secret, totp::now_secs()).unwrap();
    let err = verify(&pool, &token, &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn verify_mfa_rejects_a_malformed_token(pool: PgPool) {
    let err = verify(&pool, "not-a-jwt", "123456").await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn verify_mfa_rejects_missing_or_malformed_fields(pool: PgPool) {
    let err = verify(&pool, "", "123").await.unwrap_err();
    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "mfa_token"));
            assert!(fields.iter().any(|f| f.field == "code"));
        }
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[sqlx::test]
async fn verify_mfa_rejects_when_mfa_is_not_enabled(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    sqlx::query(
        "INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, 'SECRET', false)",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::MfaChallenge,
        &test_config().scoped_jwt_secret,
        600,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        user_id,
        TokenScope::MfaChallenge,
        &hash_token(&token),
        Utc::now() + Duration::seconds(600),
    )
    .await
    .unwrap();

    let err = verify(&pool, &token, "123456").await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn verify_mfa_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;
    let secret = seed_enabled_mfa(&pool, user_id).await;
    let token = challenge(&pool, "grace@example.com").await;

    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let code = totp::code_at(&secret, totp::now_secs()).unwrap();
    let err = verify(&pool, &token, &code).await.unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}
