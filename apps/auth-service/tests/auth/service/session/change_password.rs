//! Direct calls to [`auth_service::services::session::change_password`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::{auth, session};
use chrono::{DateTime, Utc};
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

#[sqlx::test]
async fn change_password_rejects_an_unknown_user(pool: PgPool) {
    let err = session::change_password(
        &pool,
        test_config(),
        claims(Uuid::new_v4(), Uuid::new_v4()),
        PasswordChangeRequest {
            old_password: "Hunter2!".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("unknown user should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
}

#[sqlx::test]
async fn change_password_revokes_other_sessions_and_keeps_the_current_one(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    let pre_revoked = login(&pool, user_id, "frank@example.com", "Hunter2!").await;
    let other = login(&pool, user_id, "frank@example.com", "Hunter2!").await;
    let current = login(&pool, user_id, "frank@example.com", "Hunter2!").await;

    sqlx::query("UPDATE sessions SET revoked_at = now() - interval '1 hour' WHERE id = $1")
        .bind(pre_revoked)
        .execute(&pool)
        .await
        .unwrap();
    let original_revoked_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT revoked_at FROM sessions WHERE id = $1")
            .bind(pre_revoked)
            .fetch_one(&pool)
            .await
            .unwrap();

    session::change_password(
        &pool,
        test_config(),
        claims(user_id, current),
        PasswordChangeRequest {
            old_password: "Hunter2!".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect("change_password should succeed");

    assert!(!is_active(&pool, other).await);
    assert!(is_active(&pool, current).await);

    // A session that was already revoked keeps its original revoked_at time.
    let after_revoked_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM sessions WHERE id = $1")
            .bind(pre_revoked)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after_revoked_at, Some(original_revoked_at));
}

#[sqlx::test]
async fn change_password_rolls_back_when_the_session_revoke_fails(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;
    let other = login(&pool, user_id, "grace@example.com", "Hunter2!").await;
    let current = login(&pool, user_id, "grace@example.com", "Hunter2!").await;

    // Failure injection: make the session revoke UPDATE fail after the
    // password update already ran inside the same transaction.
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION reject_session_update() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'session update rejected for test';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER reject_session_update
            BEFORE UPDATE ON sessions
            FOR EACH ROW EXECUTE FUNCTION reject_session_update();
        "#,
    )
    .execute(&pool)
    .await
    .expect("failure-injection trigger should be created");

    let err = session::change_password(
        &pool,
        test_config(),
        claims(user_id, current),
        PasswordChangeRequest {
            old_password: "Hunter2!".into(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("session revoke failure should fail the change");

    assert!(matches!(err, ApiError::Internal(_)));

    // The password update rolled back with the failed revoke.
    auth::login(
        &pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some("grace@example.com".into()),
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .expect("old password must still work after rollback");

    assert!(is_active(&pool, other).await);
    assert!(is_active(&pool, current).await);
}

#[sqlx::test]
async fn change_password_rejects_a_malformed_session_id(pool: PgPool) {
    let user_id = seed_user(&pool, "heidi@example.com", "Hunter2!").await;

    let err = session::change_password(
        &pool,
        test_config(),
        AccessClaims {
            sub: user_id.to_string(),
            sid: "not-a-session-id".into(),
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
    .expect_err("a malformed sid should fail");

    match err {
        ApiError::Validation(fields) => {
            assert_eq!(fields[0].field, "sid");
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[sqlx::test]
async fn change_password_rejects_an_empty_old_password(pool: PgPool) {
    let user_id = seed_user(&pool, "ivan@example.com", "Hunter2!").await;

    let err = session::change_password(
        &pool,
        test_config(),
        claims(user_id, Uuid::new_v4()),
        PasswordChangeRequest {
            old_password: String::new(),
            new_password: "NewPass3!".into(),
        },
    )
    .await
    .expect_err("empty old password should fail validation");

    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "old_password"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}
