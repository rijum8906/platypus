//! `POST /api/v1/auth/password/change` through the real router.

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

/// Logs in through the router and returns the parsed response.
async fn login(app: Router, email: &str, password: &str) -> AuthResponse {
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
    serde_json::from_slice(&bytes).unwrap()
}

/// Sends `POST /api/v1/auth/password/change` with an optional bearer token.
async fn change_password(
    app: Router,
    token: Option<&str>,
    old_password: &str,
    new_password: &str,
) -> axum::http::Response<Body> {
    let body = json!({"old_password": old_password, "new_password": new_password}).to_string();
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/password/change")
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ============================================================
// handlers::auth::change_password — POST /api/v1/auth/password/change
// ============================================================

#[sqlx::test]
async fn http_change_password_returns_204_and_keeps_the_current_session(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let _other = login(app.clone(), "alice@example.com", "Hunter2!").await;
    let current = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = change_password(
        app.clone(),
        Some(&current.access_token.value),
        "Hunter2!",
        "NewPass3!",
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // One session (the current one) survives; the other is revoked.
    let revoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked, 1);

    // The old password is rejected and the new one works.
    let old_body = json!({"email": "alice@example.com", "password": "Hunter2!"}).to_string();
    let old_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(old_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_resp.status(), StatusCode::UNAUTHORIZED);

    let new_body = json!({"email": "alice@example.com", "password": "NewPass3!"}).to_string();
    let new_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(new_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_resp.status(), StatusCode::OK);
}

#[sqlx::test]
async fn http_change_password_returns_401_for_a_wrong_old_password(pool: PgPool) {
    seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let current = login(app.clone(), "bob@example.com", "Hunter2!").await;

    let resp = change_password(
        app,
        Some(&current.access_token.value),
        "wrong",
        "NewPass3!",
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "INVALID_AUTH");
}

#[sqlx::test]
async fn http_change_password_returns_400_for_a_weak_new_password(pool: PgPool) {
    seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let current = login(app.clone(), "carol@example.com", "Hunter2!").await;

    let resp = change_password(
        app,
        Some(&current.access_token.value),
        "Hunter2!",
        "password",
    )
    .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "new_password"));
}

#[sqlx::test]
async fn http_change_password_without_a_token_returns_401(pool: PgPool) {
    let resp = change_password(app(pool), None, "Hunter2!", "NewPass3!").await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}
