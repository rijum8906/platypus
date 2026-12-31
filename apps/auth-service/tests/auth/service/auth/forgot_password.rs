//! Direct calls to [`auth_service::services::auth::forgot_password`].

use auth_service::services::auth;
use common::error::api::ApiError;
use contracts::auth_service::auth::ForgotPasswordRequest;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

// ============================================================
// services::auth::forgot_password — POST /api/v1/auth/password/forgot
// ============================================================

#[sqlx::test]
async fn forgot_password_stores_a_reset_token_for_the_email(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    auth::forgot_password(
        &pool,
        test_config(),
        test_context(),
        ForgotPasswordRequest {
            email: Some("alice@example.com".into()),
            username: None,
        },
    )
    .await
    .expect("forgot_password should succeed");

    let (scope, used, unexpired): (String, bool, bool) = sqlx::query_as(
        "SELECT scope, used_at IS NOT NULL, expires_at > now() FROM tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(scope, "password_reset");
    assert!(!used);
    assert!(unexpired);
}

#[sqlx::test]
async fn forgot_password_accepts_a_username(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    auth::forgot_password(
        &pool,
        test_config(),
        test_context(),
        ForgotPasswordRequest {
            email: None,
            username: Some("bob".into()),
        },
    )
    .await
    .expect("forgot_password by username should succeed");

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test]
async fn forgot_password_hides_an_unknown_account(pool: PgPool) {
    auth::forgot_password(
        &pool,
        test_config(),
        test_context(),
        ForgotPasswordRequest {
            email: Some("nobody@example.com".into()),
            username: None,
        },
    )
    .await
    .expect("unknown account should return the same success");

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test]
async fn forgot_password_rejects_missing_or_ambiguous_identifiers(pool: PgPool) {
    let cases = [
        (None, None),
        (
            Some("alice@example.com".to_string()),
            Some("alice".to_string()),
        ),
    ];

    for (email, username) in cases {
        let err = auth::forgot_password(
            &pool,
            test_config(),
            test_context(),
            ForgotPasswordRequest { email, username },
        )
        .await
        .expect_err("missing or ambiguous identifier should fail");

        assert!(matches!(err, ApiError::Validation(_)));
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
