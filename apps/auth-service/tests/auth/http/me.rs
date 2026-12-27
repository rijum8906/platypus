//! `GET /api/v1/auth/me` through the real router.

use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth_service::auth::AuthResponse;
use serde_json::json;
use tower::ServiceExt;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState::new(pool, test_config());
    router(state)
}

/// Logs in through the router and returns the access token it issued.
async fn login(app: Router, email: &str, password: &str) -> String {
    let body = json!({"email": email, "password": password}).to_string();
    let resp = app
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
    parsed.access_token.value
}

/// Sends `GET /api/v1/auth/me` with an optional bearer token.
async fn me(app: Router, token: Option<&str>) -> axum::http::Response<Body> {
    let mut request = Request::builder().method("GET").uri("/api/v1/auth/me");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ============================================================
// handlers::auth::me — GET /api/v1/auth/me
// ============================================================

#[sqlx::test]
async fn http_me_returns_the_user_and_profile(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = me(app, Some(&token)).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let json = body_json(resp).await;
    assert_eq!(json["user"]["id"], user_id.to_string());
    assert_eq!(json["user"]["email"], "alice@example.com");
    assert_eq!(json["user"]["username"], "alice");
    assert_eq!(json["user"]["email_verified_at"], serde_json::Value::Null);
    assert_eq!(json["profile"]["name"], "alice");
    assert_eq!(json["profile"]["display_name"], "alice");
    assert!(json["user"].get("password_hash").is_none());
}

#[sqlx::test]
async fn http_me_without_a_token_returns_401(pool: PgPool) {
    let resp = me(app(pool), None).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}
