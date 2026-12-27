//! Direct calls to [`auth_service::services::auth::request_email_verification`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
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

/// Counts stored tokens for `user_id`.
async fn token_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::auth::request_email_verification — POST /api/v1/auth/email/verify/request
// ============================================================

#[sqlx::test]
async fn request_email_verification_stores_a_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    auth::request_email_verification(&pool, test_config(), claims(user_id))
        .await
        .expect("request should succeed");

    let (scope, used, unexpired): (String, bool, bool) = sqlx::query_as(
        "SELECT scope, used_at IS NOT NULL, expires_at > now() FROM tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(scope, "email_verification");
    assert!(!used);
    assert!(unexpired);
}

#[sqlx::test]
async fn request_email_verification_skips_an_already_verified_email(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    sqlx::query("UPDATE users SET email_verified_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    auth::request_email_verification(&pool, test_config(), claims(user_id))
        .await
        .expect("already verified request should succeed");

    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn request_email_verification_rejects_a_malformed_subject(pool: PgPool) {
    let err = auth::request_email_verification(
        &pool,
        test_config(),
        AccessClaims {
            sub: "not-a-user-id".into(),
            sid: Uuid::new_v4().to_string(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
    )
    .await
    .expect_err("a malformed sub should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn request_email_verification_rejects_an_unknown_user(pool: PgPool) {
    let err = auth::request_email_verification(&pool, test_config(), claims(Uuid::new_v4()))
        .await
        .expect_err("an unknown user should fail");

    assert!(matches!(err, ApiError::TokenInvalid));
}

#[sqlx::test]
async fn request_email_verification_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;

    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::request_email_verification(&pool, test_config(), claims(user_id))
        .await
        .expect_err("a deleted user should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn request_email_verification_rejects_a_suspended_user(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;

    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::request_email_verification(&pool, test_config(), claims(user_id))
        .await
        .expect_err("a suspended user should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(token_count(&pool, user_id).await, 0);
}
