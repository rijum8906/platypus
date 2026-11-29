//! `POST /api/v1/auth/logout` through the real router, including the bearer
//! middleware.

use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth::LoginResponse;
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
    let parsed: LoginResponse = serde_json::from_slice(&bytes).unwrap();
    parsed.access_token
}

/// Sends `POST /api/v1/auth/logout` with an optional bearer token.
async fn logout(app: Router, token: Option<&str>) -> axum::http::Response<Body> {
    let mut request = Request::builder().method("POST").uri("/api/v1/auth/logout");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Whether the user's (single) session has been revoked.
async fn is_revoked(pool: &sqlx::PgPool, email: &str) -> bool {
    sqlx::query_scalar(
        "SELECT s.revoked_at IS NOT NULL
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE u.email = $1",
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn http_logout_revokes_the_session_and_returns_204() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "alice@example.com", "hunter2").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "alice@example.com", "hunter2").await;
    assert!(!is_revoked(&pool, "alice@example.com").await);

    let resp = logout(app, Some(&token)).await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(is_revoked(&pool, "alice@example.com").await);
}

#[tokio::test]
async fn http_logout_is_idempotent() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "bob@example.com", "hunter2").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "bob@example.com", "hunter2").await;

    let first = logout(app.clone(), Some(&token)).await;
    let second = logout(app, Some(&token)).await;

    assert_eq!(first.status(), StatusCode::NO_CONTENT);
    assert_eq!(second.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn http_logout_without_a_token_returns_401() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "carol@example.com", "hunter2").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "carol@example.com", "hunter2").await;
    let _ = token;

    let resp = logout(app, None).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "missing_auth");
    assert!(
        !is_revoked(&pool, "carol@example.com").await,
        "the session must stay active when logout is rejected"
    );
}

#[tokio::test]
async fn http_logout_with_a_garbage_token_returns_401() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "dave@example.com", "hunter2").await;

    let app = app(pool.clone());
    let _ = login(app.clone(), "dave@example.com", "hunter2").await;

    let resp = logout(app, Some("not-a-jwt")).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "invalid_auth");
    assert!(!is_revoked(&pool, "dave@example.com").await);
}
