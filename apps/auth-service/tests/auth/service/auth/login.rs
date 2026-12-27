//! Direct calls to [`auth_service::services::auth::login`].

use auth_service::services::auth;
use common::error::api::ApiError;
use contracts::auth_service::auth::{LoginRequest, TokenKind};

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

// ============================================================
// services::auth::login — POST /api/v1/auth/login
// ============================================================

#[sqlx::test]
async fn login_succeeds_with_valid_credentials(pool: PgPool) {
    let uid = seed_user(&pool, "alice@example.com", "hunter2").await;
    let cfg = test_config();

    let resp = auth::login(
        &pool,
        cfg,
        LoginRequest {
            username: None,
            email: Some("alice@example.com".to_string()),
            password: "hunter2".into(),
        },
        test_context(),
    )
    .await
    .expect("login should succeed");

    assert!(!resp.access_token.value.is_empty());
    assert!(!resp.refresh_token.value.is_empty());
    assert_eq!(resp.access_token.kind, TokenKind::Bearer);

    // Refresh token was persisted as a session
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test]
async fn login_succeeds_with_username(pool: PgPool) {
    let uid = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let resp = auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: Some("alice".to_string()),
            email: None,
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .expect("login with username should succeed");

    assert!(!resp.access_token.value.is_empty());
    assert_eq!(resp.access_token.kind, TokenKind::Bearer);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test]
async fn login_rejects_missing_or_ambiguous_identifier(pool: PgPool) {
    let cases = [
        (None, None),
        (
            Some("alice".to_string()),
            Some("alice@example.com".to_string()),
        ),
    ];

    for (username, email) in cases {
        let err = auth::login(
            &pool,
            test_config(),
            LoginRequest {
                username,
                email,
                password: "Hunter2!".into(),
            },
            test_context(),
        )
        .await
        .expect_err("missing or ambiguous identifier should fail");

        assert!(matches!(err, ApiError::Validation(_)));
    }
}

#[sqlx::test]
async fn login_rejects_wrong_password_with_401_semantics(pool: PgPool) {
    seed_user(&pool, "bob@example.com", "correct").await;

    let err = auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("bob@example.com".into()),
            password: "wrong".into(),
        },
        test_context(),
    )
    .await
    .expect_err("should fail");

    assert!(matches!(err, ApiError::InvalidCredentials));

    // And: no session was created
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test]
async fn login_rejects_unknown_email_with_same_error(pool: PgPool) {
    let err = auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("nobody@example.com".into()),
            password: "x".into(),
        },
        test_context(),
    )
    .await
    .expect_err("should fail");

    // Same variant as wrong-password — no enumeration
    assert!(matches!(err, ApiError::InvalidCredentials));
}
