//! Direct calls to [`auth_service::services::auth::change_email`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
use common::error::api::ApiError;
use contracts::auth_service::auth::ChangeEmailRequest;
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
// services::auth::change_email — POST /api/v1/auth/email/change
// ============================================================

#[sqlx::test]
async fn change_email_stores_a_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let cfg = test_config();

    auth::change_email(
        &pool,
        cfg.clone(),
        claims(user_id),
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "NewAlice@Example.com".into(),
        },
    )
    .await
    .expect("change email request should succeed");

    let (scope, used, unexpired): (String, bool, bool) = sqlx::query_as(
        "SELECT scope, used_at IS NOT NULL, expires_at > now() FROM tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(scope, "change_email");
    assert!(!used);
    assert!(unexpired);
}

#[sqlx::test]
async fn change_email_rejects_a_wrong_password(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let err = auth::change_email(
        &pool,
        test_config(),
        claims(user_id),
        ChangeEmailRequest {
            password: "WrongPass1!".into(),
            new_email: "newbob@example.com".into(),
        },
    )
    .await
    .expect_err("wrong password must fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn change_email_rejects_a_malformed_subject(pool: PgPool) {
    let err = auth::change_email(
        &pool,
        test_config(),
        AccessClaims {
            sub: "not-a-user-id".into(),
            sid: Uuid::new_v4().to_string(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "new@example.com".into(),
        },
    )
    .await
    .expect_err("a malformed sub should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn change_email_rejects_an_unknown_user(pool: PgPool) {
    let err = auth::change_email(
        &pool,
        test_config(),
        claims(Uuid::new_v4()),
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "new@example.com".into(),
        },
    )
    .await
    .expect_err("an unknown user should fail");

    assert!(matches!(err, ApiError::TokenInvalid));
}

#[sqlx::test]
async fn change_email_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;

    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::change_email(
        &pool,
        test_config(),
        claims(user_id),
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "newcarol@example.com".into(),
        },
    )
    .await
    .expect_err("a deleted user should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn change_email_rejects_a_suspended_user(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;

    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::change_email(
        &pool,
        test_config(),
        claims(user_id),
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "newdave@example.com".into(),
        },
    )
    .await
    .expect_err("a suspended user should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn change_email_rejects_missing_or_invalid_fields(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;

    let err = auth::change_email(
        &pool,
        test_config(),
        claims(user_id),
        ChangeEmailRequest {
            password: String::new(),
            new_email: "not-an-email".into(),
        },
    )
    .await
    .expect_err("invalid fields must fail validation");

    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "password"));
            assert!(fields.iter().any(|f| f.field == "new_email"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }

    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn change_email_rejects_the_same_email(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;

    let err = auth::change_email(
        &pool,
        test_config(),
        claims(user_id),
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "FRANK@example.com".into(),
        },
    )
    .await
    .expect_err("same email must fail validation");

    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "new_email"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }

    assert_eq!(token_count(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn change_email_rejects_an_email_already_in_use(pool: PgPool) {
    let alice = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let _bob = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let err = auth::change_email(
        &pool,
        test_config(),
        claims(alice),
        ChangeEmailRequest {
            password: "Hunter2!".into(),
            new_email: "bob@example.com".into(),
        },
    )
    .await
    .expect_err("an email in use must fail");

    assert!(matches!(err, ApiError::AccountAlreadyExists));
    assert_eq!(token_count(&pool, alice).await, 0);
}
