//! Direct calls to [`auth_service::services::auth::me`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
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

/// Logs `email` in and returns the id of the created session.
async fn seed_session(pool: &PgPool, user_id: Uuid, email: &str) -> Uuid {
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
    .expect("login should seed a session");

    sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::auth::me — GET /api/v1/auth/me
// ============================================================

#[sqlx::test]
async fn me_returns_the_user_and_profile(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let session_id = seed_session(&pool, user_id, "alice@example.com").await;

    let resp = auth::me(&pool, test_config(), claims(user_id, session_id))
        .await
        .expect("me should succeed");

    assert_eq!(resp.user.id, user_id);
    assert_eq!(resp.user.email, "alice@example.com");
    assert_eq!(resp.user.username, "alice");
    assert_eq!(resp.user.email_verified_at, None);
    assert_eq!(resp.profile.name, "alice");
    assert_eq!(resp.profile.display_name, "alice");
    assert_eq!(resp.profile.about, None);
    assert_eq!(resp.profile.avatar_url, None);

    // The profile returned belongs to the caller, not another user.
    let profile_id: Uuid = sqlx::query_scalar("SELECT id FROM profiles WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(resp.profile.id, profile_id);
}

#[sqlx::test]
async fn me_reports_a_user_without_a_profile_as_internal(pool: PgPool) {
    let user_id = seed_user(&pool, "noprofile@example.com", "Hunter2!").await;
    sqlx::query("DELETE FROM profiles WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::me(
        &pool,
        test_config(),
        claims(user_id, Uuid::new_v4()),
    )
    .await
    .expect_err("a missing profile is a data inconsistency");

    assert!(matches!(err, ApiError::Internal(_)));
}

#[sqlx::test]
async fn me_rejects_an_unknown_user(pool: PgPool) {
    let err = auth::me(
        &pool,
        test_config(),
        claims(Uuid::new_v4(), Uuid::new_v4()),
    )
    .await
    .expect_err("unknown user should fail");

    assert!(matches!(err, ApiError::TokenInvalid));
}

#[sqlx::test]
async fn me_rejects_a_malformed_subject(pool: PgPool) {
    let err = auth::me(
        &pool,
        test_config(),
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
