//! `POST /api/v1/auth/register` through the service layer.

use auth_service::services::auth;
use auth_service::utils::password::verify_password;
use common::error::api::ApiError;
use contracts::auth::register::RegisterRequest;

use crate::common::{reset, seed_user, serial, test_config, test_context, test_pool};

fn request(email: &str, username: &str, password: &str) -> RegisterRequest {
    RegisterRequest {
        name: username.into(),
        email: email.into(),
        username: username.into(),
        password: password.into(),
    }
}

#[tokio::test]
async fn register_creates_account_and_session() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    let resp = auth::register(
        &pool,
        &test_config(),
        request("erin@example.com", "erin", "hunter2"),
        test_context(),
    )
    .await
    .expect("register should succeed");

    assert!(!resp.access_token.is_empty());
    assert!(!resp.refresh_token.is_empty());
    assert_eq!(resp.token_type, "Bearer");

    // Account was stored with a real Argon2 hash, not the plaintext.
    let (email, username, password_hash): (String, String, String) =
        sqlx::query_as("SELECT email, username, password_hash FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(email, "erin@example.com");
    assert_eq!(username, "erin");
    assert_ne!(password_hash, "hunter2");
    assert!(password_hash.starts_with("$argon2id$"));
    assert!(verify_password("hunter2", &password_hash));

    // Registration logged the account in: one session was issued.
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn register_normalises_email_and_username() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    auth::register(
        &pool,
        &test_config(),
        request("  Erin@Example.COM  ", "  erin  ", "hunter2"),
        test_context(),
    )
    .await
    .expect("register should succeed");

    let (email, username): (String, String) = sqlx::query_as("SELECT email, username FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(email, "erin@example.com");
    assert_eq!(username, "erin");
}

#[tokio::test]
async fn register_rejects_duplicate_email() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "dup@example.com", "hunter2").await;

    let err = auth::register(
        &pool,
        &test_config(),
        request("dup@example.com", "different", "hunter2"),
        test_context(),
    )
    .await
    .expect_err("duplicate email should fail");

    assert!(matches!(err, ApiError::AccountExists));

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn register_rejects_duplicate_username() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    // `seed_user` derives the username "taken" from the email.
    seed_user(&pool, "taken@example.com", "hunter2").await;

    let err = auth::register(
        &pool,
        &test_config(),
        request("new@example.com", "taken", "hunter2"),
        test_context(),
    )
    .await
    .expect_err("duplicate username should fail");

    assert!(matches!(err, ApiError::AccountExists));

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn register_rejects_empty_fields() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    let err = auth::register(
        &pool,
        &test_config(),
        request("   ", "  ", ""),
        test_context(),
    )
    .await
    .expect_err("empty fields should fail");

    match err {
        ApiError::Validation(fields) => {
            let names: Vec<&str> = fields.iter().map(|f| f.field.as_str()).collect();
            assert_eq!(names, ["email", "username", "password"]);
        }
        other => panic!("expected Validation, got {other:?}"),
    }

    // Nothing was inserted.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
