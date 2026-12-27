//! Direct calls to [`auth_service::services::session::reset_password`].

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::services::{auth, session};
use auth_service::utils::jwt::sign_scoped_token;
use auth_service::utils::token::hash_token;
use chrono::{Duration, Utc};
use common::error::api::ApiError;
use contracts::auth_service::auth::{LoginRequest, PasswordResetRequest};
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

/// Signs a password-reset token for `user_id` and stores its digest.
async fn reset_token(pool: &PgPool, user_id: Uuid, scope: TokenScope) -> String {
    let cfg = test_config();
    let token = sign_scoped_token(
        user_id,
        scope.clone(),
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    repositories::token::insert(
        pool,
        user_id,
        scope,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    token
}

/// Tries to log in with `email` and `password`.
async fn login(pool: &PgPool, email: &str, password: &str) -> Result<(), ApiError> {
    auth::login(
        pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some(email.into()),
            password: password.into(),
        },
        test_context(),
    )
    .await
    .map(|_| ())
}

// ============================================================
// services::session::reset_password — POST /api/v1/auth/password/reset
// ============================================================

#[sqlx::test]
async fn reset_password_updates_the_password_and_consumes_the_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect("reset_password should succeed");

    assert!(login(&pool, "alice@example.com", "Hunter2!").await.is_err());
    login(&pool, "alice@example.com", "NewPass3!")
        .await
        .expect("new password must work");

    let used: bool = sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(used, "the reset token must be marked used");
}

#[sqlx::test]
async fn reset_password_rejects_a_reused_token(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token: token.clone(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect("first reset should succeed");

    let err = session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "OtherPass4!".into(),
        },
    )
    .await
    .expect_err("a reused token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));

    // The second reset did not change the password.
    login(&pool, "bob@example.com", "NewPass3!")
        .await
        .expect("first reset password must stay in effect");
}

#[sqlx::test]
async fn reset_password_rejects_an_expired_token(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    sqlx::query("UPDATE tokens SET expires_at = now() - interval '1 minute' WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("expired token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    login(&pool, "carol@example.com", "Hunter2!")
        .await
        .expect("password must stay unchanged");
}

#[sqlx::test]
async fn reset_password_rejects_a_token_with_the_wrong_scope(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::EmailVerification).await;

    let err = session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("wrong-scope token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn reset_password_rejects_a_token_for_another_user(pool: PgPool) {
    let alice = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let bob = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    // The signed token names Alice, but the stored digest belongs to Bob.
    let cfg = test_config();
    let token = sign_scoped_token(
        alice,
        TokenScope::PasswordReset,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        bob,
        TokenScope::PasswordReset,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    let err = session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("token for another user must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn reset_password_rejects_a_malformed_token(pool: PgPool) {
    let err = session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token: "not-a-jwt".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("malformed token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn reset_password_rejects_a_weak_new_password(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    let err = session::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "password".into(),
        },
    )
    .await
    .expect_err("weak new password should fail validation");

    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "new_password"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }

    let used: bool = sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!used, "a rejected request must not consume the token");
}
