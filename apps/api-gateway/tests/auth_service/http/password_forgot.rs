//! `POST /api/v1/auth/password/forgot` through the real router.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::json;
use tower::ServiceExt;

use sqlx::PgPool;

use crate::common::{app, seed_user};

/// Sends `POST /api/v1/auth/password/forgot` with the given JSON body.
async fn forgot_password(app: Router, body: serde_json::Value) -> axum::http::Response<Body> {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/password/forgot")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ============================================================
// handlers::auth::forgot_password — POST /api/v1/auth/password/forgot
// ============================================================

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_forgot_password_returns_204_and_stores_a_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let resp = forgot_password(
        app(pool.clone()).await,
        json!({"email": "alice@example.com"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let scope: String = sqlx::query_scalar("SELECT scope FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(scope, "password_reset");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_forgot_password_returns_204_for_an_unknown_account(pool: PgPool) {
    let resp = forgot_password(
        app(pool.clone()).await,
        json!({"email": "nobody@example.com"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_forgot_password_returns_400_for_missing_identifiers(pool: PgPool) {
    let resp = forgot_password(app(pool).await, json!({})).await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    assert!(json["error"]["details"].is_array());
}
