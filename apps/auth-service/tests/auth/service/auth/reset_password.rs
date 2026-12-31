//! Direct calls to [`auth_service::services::auth::reset_password`].

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::services::auth;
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
        None,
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
// services::auth::reset_password — POST /api/v1/auth/password/reset
// ============================================================

#[sqlx::test]
async fn reset_password_updates_the_password_and_consumes_the_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    auth::reset_password(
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

    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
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

    auth::reset_password(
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

    let err = auth::reset_password(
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

    // The JWT is still valid (600s TTL); only the stored row's expires_at is in
    // the past, so this exercises the row expiry check in `use_token`.
    sqlx::query("UPDATE tokens SET expires_at = now() - interval '1 minute' WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::reset_password(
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

    let err = auth::reset_password(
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
        None,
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

    let err = auth::reset_password(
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
    let err = auth::reset_password(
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

    let err = auth::reset_password(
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

    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!used, "a rejected request must not consume the token");
}

#[sqlx::test]
async fn reset_password_rejects_an_unknown_token(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    let cfg = test_config();

    // A correctly signed token that has no stored row for this user.
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::PasswordReset,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    let err = auth::reset_password(
        &pool,
        cfg,
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("unknown token must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn reset_password_revokes_all_sessions(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;
    login(&pool, "grace@example.com", "Hunter2!").await.unwrap();
    login(&pool, "grace@example.com", "Hunter2!").await.unwrap();

    let active_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_before, 2);

    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    auth::reset_password(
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

    let active_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_after, 0, "every session must be revoked");
}

#[sqlx::test]
async fn reset_password_rolls_back_the_token_when_the_password_update_fails(pool: PgPool) {
    let user_id = seed_user(&pool, "heidi@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    // Failure injection: the password UPDATE fails after the token was marked
    // used in the same transaction.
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

    let err = auth::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("password update failure should fail the reset");

    assert!(matches!(err, ApiError::Internal(_)));

    // The token use rolled back with the failed password update.
    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!used, "token must stay unused after rollback");

    login(&pool, "heidi@example.com", "Hunter2!")
        .await
        .expect("old password must still work after rollback");
}

#[sqlx::test]
async fn reset_password_concurrent_same_token_lets_only_one_succeed(pool: PgPool) {
    let user_id = seed_user(&pool, "ivan@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;
    let cfg = test_config();

    let (first, second) = tokio::join!(
        auth::reset_password(
            &pool,
            cfg.clone(),
            test_context(),
            PasswordResetRequest {
                token: token.clone(),
                new_password: "NewPass3!".into(),
            },
        ),
        auth::reset_password(
            &pool,
            cfg,
            test_context(),
            PasswordResetRequest {
                token,
                new_password: "OtherPass4!".into(),
            },
        ),
    );

    let successes = [first.is_ok(), second.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 1, "exactly one reset must consume the token");

    for result in [first, second] {
        if let Err(err) = result {
            assert!(matches!(err, ApiError::InvalidAuth));
        }
    }

    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(used);
}

#[sqlx::test]
async fn reset_password_rejects_a_jwt_scope_that_differs_from_the_row(pool: PgPool) {
    let user_id = seed_user(&pool, "judy@example.com", "Hunter2!").await;
    let cfg = test_config();

    // The signed token says email verification, but the stored row says
    // password reset.
    let token = sign_scoped_token(
        user_id,
        None,
        TokenScope::EmailVerification,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();
    repositories::token::insert(
        &pool,
        user_id,
        TokenScope::PasswordReset,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    let err = auth::reset_password(
        &pool,
        cfg,
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("claim scope mismatch must be rejected");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn reset_password_returns_internal_when_the_password_update_affects_no_rows(pool: PgPool) {
    let user_id = seed_user(&pool, "karl@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id, TokenScope::PasswordReset).await;

    // Failure injection: a BEFORE UPDATE trigger that returns NULL skips the
    // row, so the password update reports 0 rows affected.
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

    let err = auth::reset_password(
        &pool,
        test_config(),
        test_context(),
        PasswordResetRequest {
            token,
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("0-row password update must be internal");

    assert!(matches!(err, ApiError::Internal(_)));

    // The token use rolled back when the update affected no rows.
    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!used);
}
