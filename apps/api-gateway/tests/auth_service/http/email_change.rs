//! `POST /api/v1/auth/email/change` and
//! `POST /api/v1/auth/email/change/confirm` through the real router.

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

/// Signs a change-email token for `user_id` and stores its digest.
async fn change_email_token(pool: &PgPool, user_id: Uuid, new_email: &str) -> String {
    let cfg = test_config();
    let token = sign_scoped_token(
        user_id,
        Some(new_email),
        TokenScope::ChangeEmail,
        &cfg.scoped_jwt_secret,
        cfg.scoped_token_ttl as i64,
    )
    .unwrap();

    repositories::token::insert(
        pool,
        user_id,
        TokenScope::ChangeEmail,
        &hash_token(&token),
        Utc::now() + Duration::seconds(cfg.scoped_token_ttl as i64),
    )
    .await
    .unwrap();

    token
}

/// Sends `POST /api/v1/auth/email/change` with an optional bearer and JSON body.
async fn change_email(
    app: Router,
    token: Option<&str>,
    body: serde_json::Value,
) -> axum::http::Response<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/email/change")
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

/// Sends `POST /api/v1/auth/email/change/confirm` with the given JSON body.
async fn confirm_change_email(app: Router, body: serde_json::Value) -> axum::http::Response<Body> {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/email/change/confirm")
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
// handlers::auth::change_email — POST /api/v1/auth/email/change
// ============================================================

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_change_email_returns_204_and_stores_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = app(pool.clone()).await;
    let token = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = change_email(
        app,
        Some(&token),
        json!({"password": "Hunter2!", "new_email": "newalice@example.com"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let scope: String = sqlx::query_scalar("SELECT scope FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(scope, "change_email");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_change_email_returns_401_for_a_wrong_password(pool: PgPool) {
    let _user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let app = app(pool).await;
    let token = login(app.clone(), "bob@example.com", "Hunter2!").await;

    let resp = change_email(
        app,
        Some(&token),
        json!({"password": "WrongPass1!", "new_email": "newbob@example.com"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "INVALID_AUTH");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_change_email_without_a_token_returns_401(pool: PgPool) {
    let resp = change_email(
        app(pool).await,
        None,
        json!({"password": "Hunter2!", "new_email": "new@example.com"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_change_email_returns_409_when_the_email_is_taken(pool: PgPool) {
    let _alice = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let _bob = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let app = app(pool).await;
    let token = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = change_email(
        app,
        Some(&token),
        json!({"password": "Hunter2!", "new_email": "bob@example.com"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "ACCOUNT_ALREADY_EXISTS"
    );
}

// ============================================================
// handlers::auth::confirm_change_email — POST /api/v1/auth/email/change/confirm
// ============================================================

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_confirm_change_email_returns_204_and_changes_the_email(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let token = change_email_token(&pool, user_id, "newcarol@example.com").await;

    let resp = confirm_change_email(app(pool.clone()).await, json!({"token": token})).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let (email, verified): (String, bool) = sqlx::query_as(
        "SELECT email::text, email_verified_at IS NOT NULL FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(email, "newcarol@example.com");
    assert!(verified);

    let app = app(pool).await;
    assert_eq!(
        login_status(app.clone(), "carol@example.com", "Hunter2!").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login_status(app, "newcarol@example.com", "Hunter2!").await,
        StatusCode::OK
    );
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_confirm_change_email_returns_401_for_a_malformed_token(pool: PgPool) {
    let resp = confirm_change_email(app(pool).await, json!({"token": "not-a-jwt"})).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "INVALID_AUTH");
}

#[sqlx::test(migrations = "../auth-service/migrations")]
async fn http_confirm_change_email_returns_400_for_an_empty_token(pool: PgPool) {
    let resp = confirm_change_email(app(pool).await, json!({"token": ""})).await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "token"));
}
