//! `POST /api/v1/auth/login` through the real router.

use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth_service::auth::{AuthResponse, TokenKind};
use serde_json::json;
use tower::ServiceExt;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState::new(pool, test_config());
    router(state)
}

// ============================================================
// handlers::auth::login — POST /api/v1/auth/login
// ============================================================

#[sqlx::test]
async fn http_login_returns_200_and_tokens(pool: PgPool) {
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
    let parsed: AuthResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.access_token.kind, TokenKind::Bearer);
    assert!(!parsed.access_token.value.is_empty());
}

#[sqlx::test]
async fn http_login_returns_401_json_shape_on_bad_password(pool: PgPool) {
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
    assert_eq!(json["error"]["code"], "INVALID_CREDENTIALS");
    assert!(json["error"]["message"].is_string());
}
