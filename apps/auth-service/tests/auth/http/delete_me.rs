//! `DELETE /api/v1/auth/me` through the real router.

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

/// Returns the status of a login attempt through the router.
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

/// Sends `DELETE /api/v1/auth/me` with an optional bearer and JSON body.
async fn delete_me(
    app: Router,
    token: Option<&str>,
    body: serde_json::Value,
) -> axum::http::Response<Body> {
    let mut request = Request::builder()
        .method("DELETE")
        .uri("/api/v1/auth/me")
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ============================================================
// handlers::auth::delete_me — DELETE /api/v1/auth/me
// ============================================================

#[sqlx::test]
async fn http_delete_me_returns_204_and_soft_deletes(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = self::app(pool.clone());
    let token = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = delete_me(app, Some(&token), json!({"password": "Hunter2!"})).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let (deleted, status): (bool, String) =
        sqlx::query_as("SELECT deleted_at IS NOT NULL, status FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(deleted);
    assert_eq!(status, "deleted");

    let app = self::app(pool);
    assert_eq!(
        login_status(app, "alice@example.com", "Hunter2!").await,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test]
async fn http_delete_me_returns_401_for_a_wrong_password(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let app = self::app(pool.clone());
    let token = login(app.clone(), "bob@example.com", "Hunter2!").await;

    let resp = delete_me(app, Some(&token), json!({"password": "WrongPass1!"})).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "INVALID_AUTH");

    let deleted: bool = sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!deleted);
}

#[sqlx::test]
async fn http_delete_me_without_a_token_returns_401(pool: PgPool) {
    let resp = delete_me(app(pool), None, json!({"password": "Hunter2!"})).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}

#[sqlx::test]
async fn http_delete_me_returns_400_for_an_empty_password(pool: PgPool) {
    let _user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let app = self::app(pool);
    let token = login(app.clone(), "carol@example.com", "Hunter2!").await;

    let resp = delete_me(app, Some(&token), json!({"password": ""})).await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "password"));
}
