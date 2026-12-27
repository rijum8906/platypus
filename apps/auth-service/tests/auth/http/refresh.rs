//! `POST /api/v1/auth/refresh` through the real router.

use auth_service::middlewares::auth::AccessClaims;
use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth_service::auth::AuthResponse;
use jsonwebtoken::{DecodingKey, Validation, decode};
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

/// Sends `POST /api/v1/auth/refresh` with a refresh token in the body.
async fn refresh(app: Router, refresh_token: &str) -> axum::http::Response<Body> {
    let body = json!({"refresh_token": refresh_token}).to_string();
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/refresh")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

/// Sends `POST /api/v1/auth/logout` with a bearer token.
async fn logout(app: Router, token: &str) -> axum::http::Response<Body> {
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/logout")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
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
// handlers::auth::refresh — POST /api/v1/auth/refresh
// ============================================================

#[sqlx::test]
async fn http_refresh_returns_200_and_a_new_access_token(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let auth = login(app.clone(), "alice@example.com", "Hunter2!").await;

    let resp = refresh(app, &auth.refresh_token.value).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let json = body_json(resp).await;
    let token = json["new_access_token"].as_str().unwrap();
    assert!(!token.is_empty());

    let cfg = test_config();
    let data = decode::<AccessClaims>(
        token,
        &DecodingKey::from_secret(cfg.access_jwt_secret.as_bytes()).unwrap(),
        &Validation::default(),
    )
    .unwrap();
    assert_eq!(data.claims.sub, user_id.to_string());
    assert_eq!(data.claims.kind, "access");
}

#[sqlx::test]
async fn http_refresh_returns_401_for_an_unknown_token(pool: PgPool) {
    let resp = refresh(app(pool), "not-a-real-refresh-token").await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "TOKEN_INVALID");
}

#[sqlx::test]
async fn http_refresh_returns_401_for_a_revoked_session(pool: PgPool) {
    seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let auth = login(app.clone(), "bob@example.com", "Hunter2!").await;

    let logout_resp = logout(app.clone(), &auth.access_token.value).await;
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);

    let resp = refresh(app, &auth.refresh_token.value).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "TOKEN_REVOKED");
}

#[sqlx::test]
async fn http_refresh_returns_401_for_an_expired_session(pool: PgPool) {
    seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let app = app(pool.clone());
    let auth = login(app.clone(), "carol@example.com", "Hunter2!").await;

    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();

    let resp = refresh(app, &auth.refresh_token.value).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "TOKEN_EXPIRED");
}

#[sqlx::test]
async fn http_refresh_returns_400_for_an_empty_token(pool: PgPool) {
    let resp = refresh(app(pool), "").await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "refresh_token"));
}
