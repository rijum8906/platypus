//! `POST /api/v1/auth/register` through the real router.

use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth::register::RegisterResponse;
use serde_json::json;
use tower::ServiceExt;

use crate::common::{reset, seed_user, serial, test_config, test_pool};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState {
        db: pool,
        config: test_config(),
    };
    router(state)
}

#[tokio::test]
async fn http_register_returns_201_and_tokens() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    let body = json!({
        "name": "Frank",
        "email": "frank@example.com",
        "username": "frank",
        "password": "hunter2",
    })
    .to_string();
    let resp = app(pool.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    print!("{}", resp.status());

    assert_eq!(resp.status(), StatusCode::CREATED);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let parsed: RegisterResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.token_type, "Bearer");
    assert!(!parsed.access_token.is_empty());
    assert!(!parsed.refresh_token.is_empty());

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn http_register_returns_409_on_duplicate_email() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "grace@example.com", "hunter2").await;

    let body = json!({
        "name": "Grace",
        "email": "grace@example.com",
        "username": "grace2",
        "password": "hunter2",
    })
    .to_string();
    let resp = app(pool)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CONFLICT);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "account_exists");
    assert!(json["error"]["message"].is_string());
}

#[tokio::test]
async fn http_register_returns_422_json_shape_on_empty_fields() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    let body = json!({"name": "", "email": "", "username": "", "password": ""}).to_string();
    let resp = app(pool)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "validation_failed");
    assert_eq!(json["error"]["fields"].as_array().unwrap().len(), 3);
}
