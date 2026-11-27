//! End-to-end checks of `POST /api/v1/auth/login` through the real router.
//!
//! These drive the Axum stack (routing, JSON extraction, error rendering) on top
//! of the test database, so they cover the HTTP contract that unit tests on the
//! service layer cannot.

#[path = "./common/mod.rs"]
mod common;

use auth_service::{routes::router, state::AppState};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use common::{reset, seed_user, serial, test_config, test_pool};
use contracts::auth::login::LoginResponse;
use serde_json::json;
use tower::ServiceExt;

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState {
        db: pool,
        config: test_config(),
    };
    router(state)
}

#[tokio::test]
async fn http_login_returns_200_and_tokens() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "carol@example.com", "hunter2").await;

    let body = json!({"email": "carol@example.com", "password": "hunter2"}).to_string();
    let resp = app(pool)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let parsed: LoginResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.token_type, "Bearer");
    assert!(!parsed.access_token.is_empty());
}

#[tokio::test]
async fn http_login_returns_401_json_shape_on_bad_password() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "dave@example.com", "hunter2").await;

    let body = json!({"email": "dave@example.com", "password": "wrong"}).to_string();
    let resp = app(pool)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // Lock in the error contract shape
    assert_eq!(json["error"]["code"], "invalid_credentials");
    assert!(json["error"]["message"].is_string());
}
