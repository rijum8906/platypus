//! Direct calls to [`auth_service::services::session::logout_all`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::{auth, session};
use common::error::api::ApiError;
use contracts::auth_service::auth::LoginRequest;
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

/// Logs `email` in and returns the id of the newest session.
async fn login(pool: &PgPool, user_id: Uuid, email: &str) -> Uuid {
    auth::login(
        pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some(email.into()),
            password: "Hunter2!".into(),
        },
        test_context(),
    )
    .await
    .expect("login should create a session");

    sqlx::query_scalar(
        "SELECT id FROM sessions WHERE user_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Number of sessions of `user_id` that are still not revoked.
async fn active_sessions(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::session::logout_all — POST /api/v1/auth/logout-all
// ============================================================

#[sqlx::test]
async fn logout_all_revokes_every_session_and_reports_the_count(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let first = login(&pool, user_id, "alice@example.com").await;
    let second = login(&pool, user_id, "alice@example.com").await;
    assert_eq!(active_sessions(&pool, user_id).await, 2);

    let resp = session::logout_all(&pool, claims(user_id, second))
        .await
        .expect("logout_all should succeed");

    assert_eq!(resp.device_count, 2);
    assert_eq!(active_sessions(&pool, user_id).await, 0);

    // The current session (the one named by `sid`) is revoked too.
    let current_active: bool =
        sqlx::query_scalar("SELECT revoked_at IS NULL FROM sessions WHERE id = $1")
            .bind(second)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!current_active);

    let _ = first;
}

#[sqlx::test]
async fn logout_all_with_no_sessions_returns_zero(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let resp = session::logout_all(&pool, claims(user_id, Uuid::new_v4()))
        .await
        .expect("logout_all with no sessions should succeed");

    assert_eq!(resp.device_count, 0);
}

#[sqlx::test]
async fn logout_all_counts_only_active_sessions(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let first = login(&pool, user_id, "bob@example.com").await;
    let second = login(&pool, user_id, "bob@example.com").await;

    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();

    let resp = session::logout_all(&pool, claims(user_id, second))
        .await
        .expect("logout_all should succeed");

    assert_eq!(resp.device_count, 1);
    assert_eq!(active_sessions(&pool, user_id).await, 0);
}

#[sqlx::test]
async fn logout_all_rejects_a_malformed_subject(pool: PgPool) {
    let err = session::logout_all(
        &pool,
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
