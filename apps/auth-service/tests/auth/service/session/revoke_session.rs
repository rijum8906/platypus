//! Direct calls to [`auth_service::services::session::revoke_session`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::{auth, session};
use common::error::api::ApiError;
use contracts::auth_service::auth::LoginRequest;
use sqlx::PgPool;
use uuid::Uuid;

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

/// Logs the user in and returns the id of the session just created.
async fn login(pool: &PgPool, user_id: Uuid, email: &str) -> Uuid {
    auth::login(
        pool,
        test_config(),
        LoginRequest {
            username: None,
            email: Some(email.into()),
            password: "hunter2".into(),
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

/// Whether a session is still active (`revoked_at IS NULL` and not expired).
async fn is_active(pool: &PgPool, session_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() FROM sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

// ============================================================
// services::session::revoke_session — DELETE /api/v1/auth/sessions/{session_id}
// ============================================================

#[sqlx::test]
async fn revoke_session_ends_another_device_and_keeps_the_current_one(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "hunter2").await;

    let other_device = login(&pool, user_id, "dave@example.com").await;
    let current_device = login(&pool, user_id, "dave@example.com").await;

    session::revoke_session(&pool, claims(user_id, current_device), other_device)
        .await
        .expect("revoking another device should succeed");

    assert!(!is_active(&pool, other_device).await);
    assert!(is_active(&pool, current_device).await);

    let sessions = session::list_sessions(&pool, claims(user_id, current_device))
        .await
        .expect("listing should succeed");
    assert_eq!(
        sessions
            .iter()
            .map(|s| Uuid::parse_str(&s.id).unwrap())
            .collect::<Vec<_>>(),
        [current_device]
    );
}

#[sqlx::test]
async fn revoke_session_is_idempotent_for_the_owner(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "hunter2").await;
    let session_id = login(&pool, user_id, "erin@example.com").await;

    session::revoke_session(&pool, claims(user_id, session_id), session_id)
        .await
        .expect("first revoke should succeed");
    session::revoke_session(&pool, claims(user_id, session_id), session_id)
        .await
        .expect("second revoke should succeed");

    assert!(!is_active(&pool, session_id).await);
}

#[sqlx::test]
async fn revoke_session_reports_an_unknown_session_as_not_found(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "hunter2").await;
    let session_id = login(&pool, user_id, "frank@example.com").await;

    let err = session::revoke_session(&pool, claims(user_id, session_id), Uuid::new_v4())
        .await
        .expect_err("an unknown session should fail");

    assert!(matches!(err, ApiError::SessionNotFound));
    assert!(is_active(&pool, session_id).await);
}

#[sqlx::test]
async fn revoke_session_hides_another_users_session(pool: PgPool) {
    let alice_id = seed_user(&pool, "alice@example.com", "hunter2").await;
    let bob_id = seed_user(&pool, "bob@example.com", "hunter2").await;

    let alices_session = login(&pool, alice_id, "alice@example.com").await;
    let bobs_session = login(&pool, bob_id, "bob@example.com").await;

    let err = session::revoke_session(&pool, claims(alice_id, alices_session), bobs_session)
        .await
        .expect_err("another user's session must not be revocable");

    // Same error as an unknown id: the response must not confirm the session exists.
    assert!(matches!(err, ApiError::SessionNotFound));
    assert!(is_active(&pool, bobs_session).await);
}

#[sqlx::test]
async fn revoke_session_rejects_a_malformed_subject(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "hunter2").await;
    let session_id = login(&pool, user_id, "grace@example.com").await;

    let err = session::revoke_session(
        &pool,
        AccessClaims {
            sub: "not-a-user-id".into(),
            sid: session_id.to_string(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
        session_id,
    )
    .await
    .expect_err("a malformed sub should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(is_active(&pool, session_id).await);
}
