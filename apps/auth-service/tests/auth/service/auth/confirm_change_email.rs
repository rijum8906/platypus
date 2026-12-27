//! Direct calls to [`auth_service::services::auth::confirm_change_email`].

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::services::auth;
use auth_service::utils::jwt::sign_scoped_token;
use auth_service::utils::token::hash_token;
use chrono::{Duration, Utc};
use common::error::api::ApiError;
use contracts::auth_service::auth::{ChangeEmailConfirmRequest, LoginRequest};
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

/// Signs a change-email token for `user_id` with `new_email` and stores a row
/// with `row_scope`.
async fn store_email_change_token(
    pool: &PgPool,
    sign_sub: Uuid,
    row_user_id: Uuid,
    new_email: &str,
    row_scope: TokenScope,
) -> String {
    let cfg = test_config();
    let token = sign_scoped_token(
        sign_sub,
        new_email.into(),
        TokenScope::ChangeEmail,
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

/// Signs a valid change-email token for `user_id` and stores its digest.
async fn change_email_token(pool: &PgPool, user_id: Uuid, new_email: &str) -> String {
    store_email_change_token(pool, user_id, user_id, new_email, TokenScope::ChangeEmail).await
}

/// Runs `confirm_change_email` with the test configuration.
async fn confirm(pool: &PgPool, token: &str) -> Result<(), ApiError> {
    auth::confirm_change_email(
        pool,
        test_config(),
        ChangeEmailConfirmRequest {
            token: token.into(),
        },
    )
    .await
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

/// Reads the user's stored email and verification time.
async fn email_state(pool: &PgPool, user_id: Uuid) -> (String, bool) {
    sqlx::query_as("SELECT email::text, email_verified_at IS NOT NULL FROM users WHERE id = $1")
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
// services::auth::confirm_change_email — POST /api/v1/auth/email/change/confirm
// ============================================================

#[sqlx::test]
async fn confirm_change_email_updates_email_verifies_and_revokes_sessions(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    login(&pool, "alice@example.com", "Hunter2!").await.unwrap();
    login(&pool, "alice@example.com", "Hunter2!").await.unwrap();

    let token = change_email_token(&pool, user_id, "newalice@example.com").await;

    confirm(&pool, &token)
        .await
        .expect("confirm should succeed");

    let (email, verified) = email_state(&pool, user_id).await;
    assert_eq!(email, "newalice@example.com");
    assert!(verified);
    assert!(token_used(&pool, user_id).await);

    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active, 0, "every session must be revoked");
}

#[sqlx::test]
async fn confirm_change_email_rejects_a_reused_token(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, user_id, "newbob@example.com").await;

    confirm(&pool, &token)
        .await
        .expect("first confirm should succeed");

    let err = confirm(&pool, &token)
        .await
        .expect_err("a reused token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn confirm_change_email_rejects_an_expired_row(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, user_id, "newcarol@example.com").await;

    // The JWT is still valid; only the stored row's expires_at is in the past.
    sqlx::query("UPDATE tokens SET expires_at = now() - interval '1 minute' WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = confirm(&pool, &token)
        .await
        .expect_err("an expired row must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(email_state(&pool, user_id).await.0, "carol@example.com");
    assert!(!token_used(&pool, user_id).await);
}

#[sqlx::test]
async fn confirm_change_email_rejects_a_token_with_the_wrong_row_scope(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;

    // The signed token says change_email, but the stored row says password
    // reset.
    let token = store_email_change_token(
        &pool,
        user_id,
        user_id,
        "newdave@example.com",
        TokenScope::PasswordReset,
    )
    .await;

    let err = confirm(&pool, &token)
        .await
        .expect_err("wrong row scope must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(email_state(&pool, user_id).await.0, "dave@example.com");
}

#[sqlx::test]
async fn confirm_change_email_rejects_a_jwt_scope_that_differs_from_the_row(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    let cfg = test_config();

    // The JWT claim says password reset, but the stored row says change_email.
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::PasswordReset,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        user_id,
        TokenScope::ChangeEmail,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    let err = confirm(&pool, &token)
        .await
        .expect_err("claim scope mismatch must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(email_state(&pool, user_id).await.0, "erin@example.com");
}

#[sqlx::test]
async fn confirm_change_email_rejects_a_token_without_a_new_email_claim(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    let cfg = test_config();

    // Correct scope on both JWT and row, but no target email in the claims.
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::ChangeEmail,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        user_id,
        TokenScope::ChangeEmail,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    let err = confirm(&pool, &token)
        .await
        .expect_err("missing new_email claim must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(email_state(&pool, user_id).await.0, "frank@example.com");
}

#[sqlx::test]
async fn confirm_change_email_rejects_a_token_for_another_user(pool: PgPool) {
    let alice = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let bob = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    // The signed token names Alice, but the stored digest belongs to Bob.
    let token = store_email_change_token(
        &pool,
        alice,
        bob,
        "newalice@example.com",
        TokenScope::ChangeEmail,
    )
    .await;

    let err = confirm(&pool, &token)
        .await
        .expect_err("token for another user must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(email_state(&pool, bob).await.0, "bob@example.com");
}

#[sqlx::test]
async fn confirm_change_email_rejects_a_malformed_token(pool: PgPool) {
    let err = confirm(&pool, "not-a-jwt")
        .await
        .expect_err("malformed token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn confirm_change_email_rejects_an_empty_token(pool: PgPool) {
    let err = confirm(&pool, "")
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
async fn confirm_change_email_rejects_an_unknown_token(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;
    let cfg = test_config();

    // Correctly signed token with no stored row.
    let token = sign_scoped_token(
        user_id,
        "newgrace@example.com".into(),
        TokenScope::ChangeEmail,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    let err = confirm(&pool, &token)
        .await
        .expect_err("unknown token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn confirm_change_email_rejects_an_email_already_in_use_and_rolls_back(pool: PgPool) {
    let alice = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let _bob = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, alice, "bob@example.com").await;

    let err = confirm(&pool, &token)
        .await
        .expect_err("email in use must fail");

    assert!(matches!(err, ApiError::AccountAlreadyExists));
    assert_eq!(email_state(&pool, alice).await.0, "alice@example.com");
    assert!(!token_used(&pool, alice).await);
}

#[sqlx::test]
async fn confirm_change_email_rolls_back_token_when_update_fails(pool: PgPool) {
    let user_id = seed_user(&pool, "heidi@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, user_id, "newheidi@example.com").await;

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

    let err = confirm(&pool, &token)
        .await
        .expect_err("update failure should fail confirmation");

    assert!(matches!(err, ApiError::Internal(_)));
    assert!(!token_used(&pool, user_id).await);
    assert_eq!(email_state(&pool, user_id).await.0, "heidi@example.com");
}

#[sqlx::test]
async fn confirm_change_email_returns_internal_when_update_affects_no_rows(pool: PgPool) {
    let user_id = seed_user(&pool, "ivan@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, user_id, "newivan@example.com").await;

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

    let err = confirm(&pool, &token)
        .await
        .expect_err("0-row update must be internal");

    assert!(matches!(err, ApiError::Internal(_)));
    assert!(!token_used(&pool, user_id).await);
}

#[sqlx::test]
async fn confirm_change_email_concurrent_same_token_lets_only_one_succeed(pool: PgPool) {
    let user_id = seed_user(&pool, "judy@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, user_id, "newjudy@example.com").await;
    let cfg = test_config();

    let (first, second) = tokio::join!(
        auth::confirm_change_email(
            &pool,
            cfg.clone(),
            ChangeEmailConfirmRequest {
                token: token.clone(),
            },
        ),
        auth::confirm_change_email(&pool, cfg, ChangeEmailConfirmRequest { token },),
    );

    let successes = [first.is_ok(), second.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 1, "exactly one confirm must consume the token");

    for result in [first, second] {
        if let Err(err) = result {
            assert!(matches!(err, ApiError::InvalidAuth));
        }
    }

    assert!(token_used(&pool, user_id).await);
    assert_eq!(email_state(&pool, user_id).await.0, "newjudy@example.com");
}
