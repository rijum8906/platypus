//! Direct calls to [`auth_service::services::auth::refresh`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
use common::error::api::ApiError;
use contracts::auth_service::auth::{LoginRequest, LoginResponse, RefreshRequest};
use jsonwebtoken::{DecodingKey, Validation, decode};
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

/// Logs `email` in and returns its user id, session id, and refresh token.
async fn seed_login(pool: &PgPool, email: &str) -> (Uuid, Uuid, String) {
    let user_id = seed_user(pool, email, "Hunter2!").await;

    let resp = match auth::login(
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
    .expect("login should succeed")
    {
        LoginResponse::Auth(auth) => auth,
        other => panic!("expected tokens, got {other:?}"),
    };

    let session_id: Uuid = sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();

    (user_id, session_id, resp.refresh_token.value)
}

// ============================================================
// services::auth::refresh — POST /api/v1/auth/refresh
// ============================================================

#[sqlx::test]
async fn refresh_issues_a_new_access_token(pool: PgPool) {
    let (user_id, session_id, refresh_token) = seed_login(&pool, "alice@example.com").await;
    let cfg = test_config();

    let resp = auth::refresh(
        &pool,
        cfg.clone(),
        RefreshRequest {
            refresh_token: refresh_token.clone(),
        },
    )
    .await
    .expect("refresh should succeed");

    assert!(!resp.new_access_token.is_empty());

    // The new token names the same user and session as the session row.
    let data = decode::<AccessClaims>(
        &resp.new_access_token,
        &DecodingKey::from_secret(cfg.access_jwt_secret.as_bytes()).unwrap(),
        &Validation::default(),
    )
    .unwrap();
    assert_eq!(data.claims.sub, user_id.to_string());
    assert_eq!(data.claims.sid, session_id.to_string());
    assert_eq!(data.claims.kind, "access");

    // The new access token is accepted by an authenticated service call.
    let me = auth::me(&pool, cfg, data.claims)
        .await
        .expect("new access token must work");
    assert_eq!(me.user.id, user_id);
}

#[sqlx::test]
async fn refresh_rejects_an_unknown_token(pool: PgPool) {
    let err = auth::refresh(
        &pool,
        test_config(),
        RefreshRequest {
            refresh_token: "not-a-real-refresh-token".into(),
        },
    )
    .await
    .expect_err("unknown refresh token should fail");

    assert!(matches!(err, ApiError::TokenInvalid));
}

#[sqlx::test]
async fn refresh_rejects_a_revoked_session(pool: PgPool) {
    let (_, session_id, refresh_token) = seed_login(&pool, "bob@example.com").await;

    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(session_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::refresh(
        &pool,
        test_config(),
        RefreshRequest {
            refresh_token,
        },
    )
    .await
    .expect_err("revoked session should fail");

    assert!(matches!(err, ApiError::TokenRevoked));
}

#[sqlx::test]
async fn refresh_rejects_an_expired_session(pool: PgPool) {
    let (_, session_id, refresh_token) = seed_login(&pool, "carol@example.com").await;

    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(session_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = auth::refresh(
        &pool,
        test_config(),
        RefreshRequest {
            refresh_token,
        },
    )
    .await
    .expect_err("expired session should fail");

    assert!(matches!(err, ApiError::TokenExpired));
}

#[sqlx::test]
async fn refresh_rejects_an_empty_token(pool: PgPool) {
    let err = auth::refresh(
        &pool,
        test_config(),
        RefreshRequest {
            refresh_token: String::new(),
        },
    )
    .await
    .expect_err("empty refresh token should fail validation");

    assert!(matches!(err, ApiError::Validation(_)));
}
