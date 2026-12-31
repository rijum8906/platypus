//! `POST /api/v1/auth/email/verify/request` and
//! `POST /api/v1/auth/email/verify` through the real router.

use auth_service::models::TokenScope;
use auth_service::repositories;
use auth_service::utils::jwt::sign_scoped_token;
use auth_service::utils::token::hash_token;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use chrono::{Duration, Utc};
use contracts::auth_service::auth::AuthResponse;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{app, seed_user, test_config};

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

/// Signs an email-verification token for `user_id` and stores its digest.
async fn verify_token(pool: &PgPool, user_id: Uuid) -> String {
    let cfg = test_config();
    let token = sign_scoped_token(
        user_id,
        Some("email@example.com"),
        TokenScope::EmailVerification,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    repositories::token::insert(
        pool,
        user_id,
        TokenScope::EmailVerification,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    token
}

/// Sends `POST /api/v1/auth/email/verify/request` with an optional bearer.
async fn request_verification(app: Router, token: Option<&str>) -> axum::http::Response<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/email/verify/request");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Sends `POST /api/v1/auth/email/verify` with the given JSON body.
async fn verify_email(app: Router, body: serde_json::Value) -> axum::http::Response<Body> {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/email/verify")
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
// handlers::auth::request_email_verification — POST /api/v1/auth/email/verify/request
// ============================================================

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_request_email_verification_returns_204_and_stores_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = app(pool.clone()).await;
    let token = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = request_verification(app, Some(&token)).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let scope: String = sqlx::query_scalar("SELECT scope FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(scope, "email_verification");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_request_email_verification_without_a_token_returns_401(pool: PgPool) {
    let resp = request_verification(app(pool).await, None).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}

// ============================================================
// handlers::auth::verify_email — POST /api/v1/auth/email/verify
// ============================================================

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_verify_email_returns_204_and_marks_verified(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let token = verify_token(&pool, user_id).await;

    let resp = verify_email(app(pool.clone()).await, json!({"token": token})).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(verified);
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_verify_email_returns_401_for_a_malformed_token(pool: PgPool) {
    let resp = verify_email(app(pool).await, json!({"token": "not-a-jwt"})).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "INVALID_AUTH");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_verify_email_returns_400_for_an_empty_token(pool: PgPool) {
    let resp = verify_email(app(pool).await, json!({"token": ""})).await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "token"));
}
