//! Direct calls to [`auth_service::services::auth::verify_email`].

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::services::auth;
use auth_service::utils::jwt::sign_scoped_token;
use auth_service::utils::token::hash_token;
use chrono::{Duration, Utc};
use common::error::api::ApiError;
use contracts::auth_service::auth::EmailVerifyRequest;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Signs a token for `user_id` with `sign_scope` and stores a row with
/// `row_scope`.
async fn store_token(
    pool: &PgPool,
    sign_sub: Uuid,
    row_user_id: Uuid,
    sign_scope: TokenScope,
    row_scope: TokenScope,
) -> String {
    let cfg = test_config();
    let token = sign_scoped_token(
        sign_sub,
        None,
        sign_scope,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    repositories::token::insert(
        pool,
        row_user_id,
        row_scope,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    token
}

/// Signs a valid email-verification token for `user_id` and stores its digest.
async fn verify_token(pool: &PgPool, user_id: Uuid) -> String {
    store_token(
        pool,
        user_id,
        user_id,
        TokenScope::EmailVerification,
        TokenScope::EmailVerification,
    )
    .await
}

/// Runs `verify_email` with the test configuration.
async fn verify(pool: &PgPool, token: &str) -> Result<(), ApiError> {
    auth::verify_email(
        pool,
        test_config(),
        EmailVerifyRequest {
            token: token.into(),
        },
    )
    .await
}

/// Reads `email_verified_at` for `user_id`.
async fn verified_at(pool: &PgPool, user_id: Uuid) -> Option<chrono::DateTime<Utc>> {
    sqlx::query_scalar("SELECT email_verified_at FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Returns whether the user's token is marked used.
async fn token_used(pool: &PgPool, user_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::auth::verify_email — POST /api/v1/auth/email/verify
// ============================================================

#[sqlx::test]
async fn verify_email_marks_email_verified_and_consumes_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;

    verify(&pool, &token).await.expect("verify should succeed");

    assert!(verified_at(&pool, user_id).await.is_some());
    assert!(token_used(&pool, user_id).await);
}

#[sqlx::test]
async fn verify_email_rejects_a_reused_token(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;

    verify(&pool, &token).await.expect("first verify should succeed");

    let err = verify(&pool, &token)
        .await
        .expect_err("a reused token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn verify_email_rejects_an_expired_row(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;

    // The JWT is still valid; only the stored row's expires_at is in the past.
    sqlx::query("UPDATE tokens SET expires_at = now() - interval '1 minute' WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = verify(&pool, &token)
        .await
        .expect_err("an expired row must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(verified_at(&pool, user_id).await.is_none());
    assert!(!token_used(&pool, user_id).await);
}

#[sqlx::test]
async fn verify_email_rejects_a_password_reset_token(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let token = store_token(
        &pool,
        user_id,
        user_id,
        TokenScope::PasswordReset,
        TokenScope::PasswordReset,
    )
    .await;

    let err = verify(&pool, &token)
        .await
        .expect_err("a password reset token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(verified_at(&pool, user_id).await.is_none());
}

#[sqlx::test]
async fn verify_email_rejects_a_jwt_scope_that_differs_from_the_row(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;

    // The signed token says password reset, but the stored row says email
    // verification.
    let token = store_token(
        &pool,
        user_id,
        user_id,
        TokenScope::PasswordReset,
        TokenScope::EmailVerification,
    )
    .await;

    let err = verify(&pool, &token)
        .await
        .expect_err("claim scope mismatch must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(verified_at(&pool, user_id).await.is_none());
}

#[sqlx::test]
async fn verify_email_rejects_a_token_for_another_user(pool: PgPool) {
    let alice = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let bob = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    // The signed token names Alice, but the stored digest belongs to Bob.
    let token = store_token(
        &pool,
        alice,
        bob,
        TokenScope::EmailVerification,
        TokenScope::EmailVerification,
    )
    .await;

    let err = verify(&pool, &token)
        .await
        .expect_err("token for another user must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(verified_at(&pool, bob).await.is_none());
}

#[sqlx::test]
async fn verify_email_rejects_a_malformed_token(pool: PgPool) {
    let err = verify(&pool, "not-a-jwt")
        .await
        .expect_err("malformed token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn verify_email_rejects_an_empty_token(pool: PgPool) {
    let err = verify(&pool, "")
        .await
        .expect_err("empty token should fail validation");

    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "token"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[sqlx::test]
async fn verify_email_rejects_an_unknown_token(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    let cfg = test_config();

    // Correctly signed token with no stored row.
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::EmailVerification,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    let err = verify(&pool, &token)
        .await
        .expect_err("unknown token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn verify_email_concurrent_same_token_lets_only_one_succeed(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;
    let cfg = test_config();

    let (first, second) = tokio::join!(
        auth::verify_email(
            &pool,
            cfg.clone(),
            EmailVerifyRequest {
                token: token.clone(),
            },
        ),
        auth::verify_email(
            &pool,
            cfg,
            EmailVerifyRequest { token },
        ),
    );

    let successes = [first.is_ok(), second.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 1, "exactly one verify must consume the token");

    for result in [first, second] {
        if let Err(err) = result {
            assert!(matches!(err, ApiError::InvalidAuth));
        }
    }

    assert!(token_used(&pool, user_id).await);
}

#[sqlx::test]
async fn verify_email_rolls_back_token_when_update_fails(pool: PgPool) {
    let user_id = seed_user(&pool, "heidi@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;

    // Failure injection: the user UPDATE fails after the token was marked used
    // in the same transaction.
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION reject_user_update() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'user update rejected for test';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER reject_user_update
            BEFORE UPDATE ON users
            FOR EACH ROW EXECUTE FUNCTION reject_user_update();
        "#,
    )
    .execute(&pool)
    .await
    .expect("failure-injection trigger should be created");

    let err = verify(&pool, &token)
        .await
        .expect_err("update failure should fail verification");

    assert!(matches!(err, ApiError::Internal(_)));
    assert!(!token_used(&pool, user_id).await);
    assert!(verified_at(&pool, user_id).await.is_none());
}

#[sqlx::test]
async fn verify_email_returns_internal_when_update_affects_no_rows(pool: PgPool) {
    let user_id = seed_user(&pool, "ivan@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;

    // A BEFORE UPDATE trigger that returns NULL skips the row, so the update
    // reports 0 rows affected.
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION skip_user_update() RETURNS trigger AS $$
        BEGIN
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER skip_user_update
            BEFORE UPDATE ON users
            FOR EACH ROW EXECUTE FUNCTION skip_user_update();
        "#,
    )
    .execute(&pool)
    .await
    .expect("skipping trigger should be created");

    let err = verify(&pool, &token)
        .await
        .expect_err("0-row update must be internal");

    assert!(matches!(err, ApiError::Internal(_)));
    assert!(!token_used(&pool, user_id).await);
}
