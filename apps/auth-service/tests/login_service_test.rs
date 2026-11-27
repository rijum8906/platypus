//! Integration tests for [`auth_service::services::auth::login`].
//!
//! The service function is called directly (no router), which isolates the
//! business rules — credential checking and refresh-token issue — from the HTTP
//! layer covered by `login_http_test`.

#[path = "./common/mod.rs"]
mod common;

use ::common::error::api::ApiError;
use auth_service::services::auth;
use common::{reset, seed_user, serial, test_config, test_pool};
use contracts::auth::login::LoginRequest;

#[tokio::test]
async fn login_succeeds_with_valid_credentials() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let uid = seed_user(&pool, "alice@example.com", "hunter2").await;
    let cfg = test_config();

    let resp = auth::login(
        &pool,
        &cfg,
        LoginRequest {
            email: "alice@example.com".into(),
            password: "hunter2".into(),
        },
    )
    .await
    .expect("login should succeed");

    assert!(!resp.access_token.is_empty());
    assert!(!resp.refresh_token.is_empty());
    assert_eq!(resp.token_type, "Bearer");

    // Refresh token was persisted
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE user_id = $1")
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn login_rejects_wrong_password_with_401_semantics() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "bob@example.com", "correct").await;

    let err = auth::login(
        &pool,
        &test_config(),
        LoginRequest {
            email: "bob@example.com".into(),
            password: "wrong".into(),
        },
    )
    .await
    .expect_err("should fail");

    assert!(matches!(err, ApiError::InvalidCredentials));

    // And: no refresh token leaked
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn login_rejects_unknown_email_with_same_error() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    let err = auth::login(
        &pool,
        &test_config(),
        LoginRequest {
            email: "nobody@example.com".into(),
            password: "x".into(),
        },
    )
    .await
    .expect_err("should fail");

    // Same variant as wrong-password — no enumeration
    assert!(matches!(err, ApiError::InvalidCredentials));
}
