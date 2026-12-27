//! Direct calls to [`auth_service::services::auth::delete_me`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::services::auth;
use auth_service::utils::token::hash_token;
use chrono::{Duration, Utc};
use common::error::api::ApiError;
use contracts::auth_service::auth::{DeleteAccountRequest, LoginRequest};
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

/// Stores one pending scoped token for `user_id`.
async fn seed_pending_token(pool: &PgPool, user_id: Uuid) {
    repositories::token::insert(
        pool,
        user_id,
        TokenScope::EmailVerification,
        &hash_token("pending-token"),
        Utc::now() + Duration::seconds(600),
    )
    .await
    .unwrap();
}

/// Returns the user's `deleted_at` presence and stored status.
async fn account_state(pool: &PgPool, user_id: Uuid) -> (bool, String) {
    sqlx::query_as("SELECT deleted_at IS NOT NULL, status FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Counts active sessions for `user_id`.
async fn active_sessions(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap()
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
// services::auth::delete_me — DELETE /api/v1/auth/me
// ============================================================

#[sqlx::test]
async fn delete_me_soft_deletes_revokes_sessions_and_deletes_tokens(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    login(&pool, "alice@example.com", "Hunter2!").await.unwrap();
    login(&pool, "alice@example.com", "Hunter2!").await.unwrap();
    seed_pending_token(&pool, user_id).await;

    auth::delete_me(
        &pool,
        claims(user_id),
        DeleteAccountRequest {
            password: "Hunter2!".into(),
        },
    )
    .await
    .expect("delete_me should succeed");

    let (deleted, status) = account_state(&pool, user_id).await;
    assert!(deleted);
    assert_eq!(status, "deleted");
    assert_eq!(active_sessions(&pool, user_id).await, 0);
    assert_eq!(token_count(&pool, user_id).await, 0);

    // The row is kept, so the account cannot log in again.
    let user_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(user_rows, 1);
    assert!(matches!(
        login(&pool, "alice@example.com", "Hunter2!").await,
        Err(ApiError::InvalidCredentials)
    ));
}

#[sqlx::test]
async fn delete_me_rejects_a_wrong_password(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    login(&pool, "bob@example.com", "Hunter2!").await.unwrap();
    seed_pending_token(&pool, user_id).await;

    let err = auth::delete_me(
        &pool,
        claims(user_id),
        DeleteAccountRequest {
            password: "WrongPass1!".into(),
        },
    )
    .await
    .expect_err("wrong password must fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    let (deleted, status) = account_state(&pool, user_id).await;
    assert!(!deleted);
    assert_eq!(status, "active");
    assert_eq!(active_sessions(&pool, user_id).await, 1);
    assert_eq!(token_count(&pool, user_id).await, 1);
}

#[sqlx::test]
async fn delete_me_rejects_a_malformed_subject(pool: PgPool) {
    let err = auth::delete_me(
        &pool,
        AccessClaims {
            sub: "not-a-user-id".into(),
            sid: Uuid::new_v4().to_string(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
        DeleteAccountRequest {
            password: "Hunter2!".into(),
        },
    )
    .await
    .expect_err("a malformed sub should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn delete_me_rejects_an_unknown_user(pool: PgPool) {
    let err = auth::delete_me(
        &pool,
        claims(Uuid::new_v4()),
        DeleteAccountRequest {
            password: "Hunter2!".into(),
        },
    )
    .await
    .expect_err("an unknown user should fail");

    assert!(matches!(err, ApiError::TokenInvalid));
}

#[sqlx::test]
async fn delete_me_rejects_an_empty_password(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let err = auth::delete_me(
        &pool,
        claims(user_id),
        DeleteAccountRequest {
            password: String::new(),
        },
    )
    .await
    .expect_err("empty password should fail validation");

    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "password"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[sqlx::test]
async fn delete_me_rejects_an_already_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;

    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::delete_me(
        &pool,
        claims(user_id),
        DeleteAccountRequest {
            password: "Hunter2!".into(),
        },
    )
    .await
    .expect_err("an already deleted user should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn delete_me_rolls_back_when_token_delete_fails(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    login(&pool, "erin@example.com", "Hunter2!").await.unwrap();
    seed_pending_token(&pool, user_id).await;

    // Failure injection: token deletion fails after the soft delete and session
    // revoke ran in the same transaction.
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION reject_token_delete() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'token delete rejected for test';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER reject_token_delete
            BEFORE DELETE ON tokens
            FOR EACH ROW EXECUTE FUNCTION reject_token_delete();
        "#,
    )
    .execute(&pool)
    .await
    .expect("failure-injection trigger should be created");

    let err = auth::delete_me(
        &pool,
        claims(user_id),
        DeleteAccountRequest {
            password: "Hunter2!".into(),
        },
    )
    .await
    .expect_err("token delete failure should fail the request");

    assert!(matches!(err, ApiError::Internal(_)));
    let (deleted, status) = account_state(&pool, user_id).await;
    assert!(!deleted, "soft delete must roll back");
    assert_eq!(status, "active");
    assert_eq!(active_sessions(&pool, user_id).await, 1);
    assert_eq!(token_count(&pool, user_id).await, 1);
}

#[sqlx::test]
async fn delete_me_returns_internal_when_soft_delete_affects_no_rows(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    login(&pool, "frank@example.com", "Hunter2!").await.unwrap();
    seed_pending_token(&pool, user_id).await;

    // A BEFORE UPDATE trigger that returns NULL skips the row, so the soft
    // delete reports 0 rows affected.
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

    let err = auth::delete_me(
        &pool,
        claims(user_id),
        DeleteAccountRequest {
            password: "Hunter2!".into(),
        },
    )
    .await
    .expect_err("0-row soft delete must be internal");

    assert!(matches!(err, ApiError::Internal(_)));
    assert_eq!(active_sessions(&pool, user_id).await, 1);
    assert_eq!(token_count(&pool, user_id).await, 1);
}
