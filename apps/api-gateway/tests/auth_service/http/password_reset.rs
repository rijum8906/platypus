//! `POST /api/v1/auth/password/reset` through the real router.

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::utils::jwt::sign_scoped_token;
use auth_service::utils::token::hash_token;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use chrono::{Duration, Utc};
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{app, seed_user, test_config};

/// Signs a password-reset token for `user_id` and stores its digest.
async fn reset_token(pool: &PgPool, user_id: Uuid) -> String {
    let cfg = test_config();
    let token = sign_scoped_token(
        user_id,
        Some("email@example.com"),
        TokenScope::PasswordReset,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    repositories::token::insert(
        pool,
        user_id,
        TokenScope::PasswordReset,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    token
}

/// Sends `POST /api/v1/auth/password/reset` with the given JSON body.
async fn reset_password(app: Router, body: serde_json::Value) -> axum::http::Response<Body> {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/password/reset")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// Sends `POST /api/v1/auth/login` and returns the response status.
async fn login_status(app: Router, email: &str, password: &str) -> StatusCode {
    let body = json!({"email": email, "password": password}).to_string();
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
    .status()
}

async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ============================================================
// handlers::auth::reset_password — POST /api/v1/auth/password/reset
// ============================================================

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_reset_password_returns_204_and_changes_the_password(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id).await;

    let resp = reset_password(
        app(pool.clone()).await,
        json!({"token": token, "new_password": "NewPass3!"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let app = app(pool.clone()).await;
    assert_eq!(
        login_status(app.clone(), "alice@example.com", "Hunter2!").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login_status(app, "alice@example.com", "NewPass3!").await,
        StatusCode::OK
    );

    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(used);
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_reset_password_returns_401_for_a_reused_token(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id).await;

    let first = reset_password(
        app(pool.clone()).await,
        json!({"token": token, "new_password": "NewPass3!"}),
    )
    .await;
    assert_eq!(first.status(), StatusCode::NO_CONTENT);

    let second = reset_password(
        app(pool).await,
        json!({"token": token, "new_password": "OtherPass4!"}),
    )
    .await;

    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(second).await["error"]["code"], "INVALID_AUTH");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_reset_password_returns_401_for_a_malformed_token(pool: PgPool) {
    let resp = reset_password(
        app(pool).await,
        json!({"token": "not-a-jwt", "new_password": "NewPass3!"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "INVALID_AUTH");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_reset_password_returns_400_for_a_weak_new_password(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let token = reset_token(&pool, user_id).await;

    let resp = reset_password(
        app(pool.clone()).await,
        json!({"token": token, "new_password": "password"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "new_password"));

    // The token was not consumed by the rejected request.
    let used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!used);
}
