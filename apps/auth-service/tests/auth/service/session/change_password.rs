//! Direct calls to [`auth_service::services::session::change_password`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::{auth, session};
use common::error::api::ApiError;
use contracts::auth_service::auth::{LoginRequest, PasswordChangeRequest};
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

/// Claims shaped like the ones the middleware attaches after verifying a token.
fn claims(user_id: Uuid, session_id: Uuid) -> AccessClaims {
    AccessClaims {
        sub: user_id.to_string(),
        sid: session_id.to_string(),
        exp: 0,
        iat: 0,
        kind: "access".to_string(),
    }
}

/// Logs `email` in with `password` and returns the id of the newest session.
async fn login(pool: &PgPool, user_id: Uuid, email: &str, password: &str) -> Uuid {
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
    .expect("login should succeed");

    sqlx::query_scalar(
        "SELECT id FROM sessions WHERE user_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Whether a session has not been revoked.
async fn is_active(pool: &PgPool, session_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NULL FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::session::change_password — POST /api/v1/auth/password/change
// ============================================================

#[sqlx::test]
async fn change_password_updates_the_password_and_keeps_the_current_session(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let other_session = login(&pool, user_id, "alice@example.com", "Hunter2!").await;
    let current_session = login(&pool, user_id, "alice@example.com", "Hunter2!").await;
    assert_ne!(other_session, current_session);

    session::change_password(
        &pool,
        test_config(),
        claims(user_id, current_session),
        PasswordChangeRequest {
            old_password: "Hunter2!".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect("change_password should succeed");

    // The old password no longer works and the new one does.
    let old_login = auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("alice@example.com".into()),
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .expect_err("old password must stop working");
    assert!(matches!(old_login, ApiError::InvalidCredentials));

    auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("alice@example.com".into()),
            password: "NewPass3!".into(),
        },
        test_context(),
    )
    .await
    .expect("new password must work");

    // The other device is logged out; the caller stays signed in.
    assert!(!is_active(&pool, other_session).await);
    assert!(is_active(&pool, current_session).await);
}

#[sqlx::test]
async fn change_password_rejects_a_wrong_old_password(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let session_id = login(&pool, user_id, "bob@example.com", "Hunter2!").await;

    let err = session::change_password(
        &pool,
        test_config(),
        claims(user_id, session_id),
        PasswordChangeRequest {
            old_password: "wrong".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("wrong old password should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(is_active(&pool, session_id).await);

    // The password is unchanged.
    auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("bob@example.com".into()),
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .expect("old password must still work");
}

#[sqlx::test]
async fn change_password_rejects_a_weak_new_password(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let session_id = login(&pool, user_id, "carol@example.com", "Hunter2!").await;

    let err = session::change_password(
        &pool,
        test_config(),
        claims(user_id, session_id),
        PasswordChangeRequest {
            old_password: "Hunter2!".into(),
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
}

#[sqlx::test]
async fn change_password_rejects_a_malformed_subject(pool: PgPool) {
    let err = session::change_password(
        &pool,
        test_config(),
        AccessClaims {
            sub: "not-a-user-id".into(),
            sid: Uuid::new_v4().to_string(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
        PasswordChangeRequest {
            old_password: "Hunter2!".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("a malformed sub should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
}
