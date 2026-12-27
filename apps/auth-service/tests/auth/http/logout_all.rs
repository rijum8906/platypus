//! `POST /api/v1/auth/logout-all` through the real router.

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

/// Sends `POST /api/v1/auth/logout-all` with an optional bearer token.
async fn logout_all(app: Router, token: Option<&str>) -> axum::http::Response<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/logout-all");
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
// handlers::auth::logout_all — POST /api/v1/auth/logout-all
// ============================================================

#[sqlx::test]
async fn http_logout_all_revokes_every_session(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let _first = login(app.clone(), "alice@example.com", "Hunter2!").await;
    let current = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = logout_all(app, Some(&current)).await;

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["device_count"], 2);

    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active, 0);
}

#[sqlx::test]
async fn http_logout_all_without_a_token_returns_401(pool: PgPool) {
    let resp = logout_all(app(pool), None).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}
