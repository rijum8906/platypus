//! Direct calls to [`auth_service::services::session::logout`].
//!
//! The service trusts the claims it receives: token verification happens in
//! [`auth_service::middlewares::auth::require_auth`], so these tests build
//! [`AccessClaims`] directly instead of signing and decoding a JWT.

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::{auth, session};
use chrono::{DateTime, Utc};
use common::error::api::ApiError;
use contracts::auth::LoginRequest;
use uuid::Uuid;

use crate::common::{reset, seed_user, serial, test_config, test_context, test_pool};

/// Claims shaped like the ones the middleware attaches after verifying a token.
///
/// `exp` and `iat` are not read by `logout` — the middleware enforces them — so
/// fixed values keep the fixtures free of clock dependencies.
fn claims(user_id: Uuid, session_id: Uuid) -> AccessClaims {
    AccessClaims {
        sub: user_id.to_string(),
        sid: session_id.to_string(),
        exp: 0,
        iat: 0,
        kind: "access".to_string(),
    }
}

/// Logs `email` in and returns its user id plus the id of the created session.
async fn seed_session(pool: &sqlx::PgPool, email: &str) -> (Uuid, Uuid) {
    let user_id = seed_user(pool, email, "hunter2").await;

    auth::login(
        pool,
        &test_config(),
        LoginRequest {
            email: email.into(),
            password: "hunter2".into(),
        },
        test_context(),
    )
    .await
    .expect("login should seed a session");

    let session_id: Uuid = sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();

    (user_id, session_id)
}

/// Reads `revoked_at` for one session, failing if the row is missing.
async fn revoked_at(pool: &sqlx::PgPool, session_id: Uuid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT revoked_at FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn logout_revokes_the_session() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let (user_id, session_id) = seed_session(&pool, "alice@example.com").await;

    assert!(revoked_at(&pool, session_id).await.is_none());

    session::logout(&pool, claims(user_id, session_id))
        .await
        .expect("logout should succeed");

    assert!(revoked_at(&pool, session_id).await.is_some());
}

#[tokio::test]
async fn logout_is_idempotent() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let (user_id, session_id) = seed_session(&pool, "bob@example.com").await;

    session::logout(&pool, claims(user_id, session_id))
        .await
        .expect("first logout should succeed");
    let first = revoked_at(&pool, session_id)
        .await
        .expect("session revoked");

    session::logout(&pool, claims(user_id, session_id))
        .await
        .expect("second logout should also succeed");

    // The original revocation time wins; a second logout must not move it.
    assert_eq!(revoked_at(&pool, session_id).await, Some(first));
}

#[tokio::test]
async fn logout_leaves_other_sessions_of_the_same_user_alone() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let (user_id, first_session) = seed_session(&pool, "carol@example.com").await;

    // A second login from another device creates another session.
    auth::login(
        &pool,
        &test_config(),
        LoginRequest {
            email: "carol@example.com".into(),
            password: "hunter2".into(),
        },
        test_context(),
    )
    .await
    .expect("second login should succeed");
    let second_session: Uuid = sqlx::query_scalar(
        "SELECT id FROM sessions WHERE user_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(first_session, second_session);

    session::logout(&pool, claims(user_id, first_session))
        .await
        .expect("logout should succeed");

    assert!(revoked_at(&pool, first_session).await.is_some());
    assert!(revoked_at(&pool, second_session).await.is_none());
}

#[tokio::test]
async fn logout_rejects_a_session_owned_by_another_user() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let (_, victims_session) = seed_session(&pool, "dave@example.com").await;
    let (attacker_id, _) = seed_session(&pool, "mallory@example.com").await;

    let err = session::logout(&pool, claims(attacker_id, victims_session))
        .await
        .expect_err("logout must not cross user boundaries");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(
        revoked_at(&pool, victims_session).await.is_none(),
        "the victim's session must stay active"
    );
}

#[tokio::test]
async fn logout_succeeds_for_an_unknown_session() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let user_id = seed_user(&pool, "erin@example.com", "hunter2").await;

    // Already gone: the client's desired state holds, so this is not an error.
    session::logout(&pool, claims(user_id, Uuid::new_v4()))
        .await
        .expect("logout should be idempotent for a missing session");
}

#[tokio::test]
async fn logout_rejects_a_malformed_session_id() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let user_id = seed_user(&pool, "frank@example.com", "hunter2").await;

    let err = session::logout(
        &pool,
        AccessClaims {
            sub: user_id.to_string(),
            sid: "not-a-uuid".into(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
    )
    .await
    .expect_err("a malformed sid should fail");

    match err {
        ApiError::Validation(fields) => {
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0].field, "sid");
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[tokio::test]
async fn logout_rejects_a_malformed_subject() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    let (_, session_id) = seed_session(&pool, "grace@example.com").await;

    let err = session::logout(
        &pool,
        AccessClaims {
            sub: "not-a-user-id".into(),
            sid: session_id.to_string(),
            exp: 0,
            iat: 0,
            kind: "access".into(),
        },
    )
    .await
    .expect_err("a malformed sub should fail");

    assert!(matches!(err, ApiError::InvalidAuth));
    assert!(revoked_at(&pool, session_id).await.is_none());
}
