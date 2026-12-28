//! TOTP setup and enable through the real router.

use auth_service::routes::router;
use auth_service::state::AppState;
use auth_service::utils::totp;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth_service::auth::{
    AuthResponse, EnableTotpResponse, SetupTotpResponse,
};
use serde_json::json;
use tower::ServiceExt;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState::new(pool, test_config());
    router(state)
}

/// Logs in through the router and returns the access token.
async fn login_token(app: Router, email: &str, password: &str) -> String {
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"email": email, "password": password}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let parsed: AuthResponse = serde_json::from_slice(&bytes).unwrap();
    parsed.access_token.value
}

/// Posts JSON to `uri` with a bearer token.
async fn post_json(
    app: Router,
    uri: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> axum::http::Response<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

// ============================================================
// handlers::auth::setup_totp — POST /api/v1/auth/mfa/totp/setup
// ============================================================

#[sqlx::test]
async fn http_setup_totp_returns_secret_and_uri(pool: PgPool) {
    seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = self::app(pool);
    let token = login_token(app.clone(), "alice@example.com", "Hunter2!").await;
    let resp = post_json(
        app,
        "/api/v1/auth/mfa/totp/setup",
        Some(&token),
        json!({}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let parsed: SetupTotpResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.secret.len(), 32);
    assert!(parsed.otpauth_uri.contains(&format!("secret={}", parsed.secret)));
}

#[sqlx::test]
async fn http_setup_totp_returns_401_without_a_token(pool: PgPool) {
    let resp = post_json(
        self::app(pool),
        "/api/v1/auth/mfa/totp/setup",
        None,
        json!({}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ============================================================
// handlers::auth::enable_totp — POST /api/v1/auth/mfa/totp/enable
// ============================================================

#[sqlx::test]
async fn http_enable_totp_returns_recovery_codes(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;

    let app = self::app(pool.clone());
    let token = login_token(app.clone(), "bob@example.com", "Hunter2!").await;

    let setup = post_json(
        app.clone(),
        "/api/v1/auth/mfa/totp/setup",
        Some(&token),
        json!({}),
    )
    .await;
    assert_eq!(setup.status(), StatusCode::OK);
    let setup: SetupTotpResponse = serde_json::from_slice(
        &to_bytes(setup.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();

    let code = totp::code_at(&setup.secret, totp::now_secs()).unwrap();
    let resp = post_json(
        app,
        "/api/v1/auth/mfa/totp/enable",
        Some(&token),
        json!({"code": code}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let parsed: EnableTotpResponse = serde_json::from_slice(
        &to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(parsed.recovery_codes.len(), 8);

    let enabled: bool = sqlx::query_scalar("SELECT enabled FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(enabled);
}

#[sqlx::test]
async fn http_enable_totp_returns_401_for_a_wrong_code(pool: PgPool) {
    seed_user(&pool, "carol@example.com", "Hunter2!").await;

    let app = self::app(pool);
    let token = login_token(app.clone(), "carol@example.com", "Hunter2!").await;
    let setup = post_json(
        app.clone(),
        "/api/v1/auth/mfa/totp/setup",
        Some(&token),
        json!({}),
    )
    .await;
    let setup: SetupTotpResponse = serde_json::from_slice(
        &to_bytes(setup.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    let current = totp::code_at(&setup.secret, totp::now_secs()).unwrap();
    let wrong = if current == "000000" { "000001" } else { "000000" };

    let resp = post_json(
        app,
        "/api/v1/auth/mfa/totp/enable",
        Some(&token),
        json!({"code": wrong}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &to_bytes(resp.into_body(), usize::MAX).await.unwrap()
        )
        .unwrap()["error"]["code"],
        "INVALID_AUTH"
    );
}

#[sqlx::test]
async fn http_enable_totp_returns_400_for_a_malformed_code(pool: PgPool) {
    seed_user(&pool, "dave@example.com", "Hunter2!").await;

    let app = self::app(pool);
    let token = login_token(app.clone(), "dave@example.com", "Hunter2!").await;

    let resp = post_json(
        app,
        "/api/v1/auth/mfa/totp/enable",
        Some(&token),
        json!({"code": "abc"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_slice(
        &to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
}
