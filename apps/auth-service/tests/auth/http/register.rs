//! `POST /api/v1/auth/register` through the real router.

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
// handlers::auth::register — POST /api/v1/auth/register
// ============================================================

#[sqlx::test]
async fn http_register_returns_201_and_tokens(pool: PgPool) {
    let body = json!({
        "name": "Frank",
        "email": "frank@example.com",
        "username": "frank",
        "password": "Hunter2!",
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
    let parsed: AuthResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.access_token.kind, TokenKind::Bearer);
    assert!(!parsed.access_token.value.is_empty());
    assert!(!parsed.refresh_token.value.is_empty());

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[sqlx::test]
async fn http_register_rejects_weak_password(pool: PgPool) {
    let body = json!({
        "name": "Weak",
        "email": "weak@example.com",
        "username": "weakuser",
        "password": "password1",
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

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "password"));
}

#[sqlx::test]
async fn http_register_returns_409_on_duplicate_email(pool: PgPool) {
    seed_user(&pool, "grace@example.com", "hunter2").await;

    let body = json!({
        "name": "Grace",
        "email": "grace@example.com",
        "username": "grace2",
        "password": "Hunter2!",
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
    assert_eq!(json["error"]["code"], "ACCOUNT_ALREADY_EXISTS");
    assert!(json["error"]["message"].is_string());
}

#[sqlx::test]
async fn http_register_returns_400_json_shape_on_empty_fields(pool: PgPool) {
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

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    let field_names: Vec<&str> = fields
        .iter()
        .map(|f| f["field"].as_str().unwrap())
        .collect();
    assert!(field_names.contains(&"name"));
    assert!(field_names.contains(&"email"));
    assert!(field_names.contains(&"username"));
    assert!(field_names.contains(&"password"));
    assert_eq!(field_names.len(), 4);
}
