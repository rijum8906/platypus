//! MFA login challenge and `POST /api/v1/auth/mfa/verify` through the real
//! router.

use auth_service::routes::router;
use auth_service::state::AppState;
use auth_service::utils::totp;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth_service::auth::{AuthResponse, EnableTotpResponse, SetupTotpResponse};
use serde_json::json;
use tower::ServiceExt;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState::new(pool, test_config());
    router(state)
}

/// Posts JSON to `uri` with an optional bearer token.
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

/// Logs in and returns the access token from the normal token pair.
async fn login_access_token(app: Router, email: &str, password: &str) -> String {
    let resp = post_json(
        app,
        "/api/v1/auth/login",
        None,
        json!({"email": email, "password": password}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let parsed: AuthResponse = serde_json::from_slice(
        &to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    parsed.access_token.value
}

// ============================================================
// handlers::auth::login (MFA path) and handlers::auth::verify_mfa
// ============================================================

#[sqlx::test]
async fn http_login_returns_mfa_challenge_and_verify_returns_tokens(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    let app = self::app(pool.clone());
    let access_token = login_access_token(app.clone(), "alice@example.com", "Hunter2!").await;

    let setup = post_json(
        app.clone(),
        "/api/v1/auth/mfa/totp/setup",
        Some(&access_token),
        json!({}),
    )
    .await;
    assert_eq!(setup.status(), StatusCode::OK);
    let setup: SetupTotpResponse = serde_json::from_slice(
        &to_bytes(setup.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();

    let code = totp::code_at(&setup.secret, totp::now_secs()).unwrap();
    let enabled = post_json(
        app.clone(),
        "/api/v1/auth/mfa/totp/enable",
        Some(&access_token),
        json!({"code": code}),
    )
    .await;
    assert_eq!(enabled.status(), StatusCode::OK);
    let _: EnableTotpResponse = serde_json::from_slice(
        &to_bytes(enabled.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();

    let login = post_json(
        app.clone(),
        "/api/v1/auth/login",
        None,
        json!({"email": "alice@example.com", "password": "Hunter2!"}),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(
        &to_bytes(login.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(json["mfa_required"], true);
    assert!(json.get("access_token").is_none());
    let mfa_token = json["mfa_token"].as_str().unwrap().to_string();

    let sessions_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();

    let code = totp::code_at(&setup.secret, totp::now_secs()).unwrap();
    let verify = post_json(
        app.clone(),
        "/api/v1/auth/mfa/verify",
        None,
        json!({"mfa_token": mfa_token, "code": code}),
    )
    .await;
    assert_eq!(verify.status(), StatusCode::OK);
    let auth: AuthResponse = serde_json::from_slice(
        &to_bytes(verify.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert!(!auth.access_token.value.is_empty());

    // The new access token works.
    let me = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/auth/me")
                .header("authorization", format!("Bearer {}", auth.access_token.value))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);

    let sessions_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sessions_after, sessions_before + 1);

    // The challenge token cannot be used twice.
    let reuse = post_json(
        app,
        "/api/v1/auth/mfa/verify",
        None,
        json!({"mfa_token": mfa_token, "code": code}),
    )
    .await;
    assert_eq!(reuse.status(), StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn http_verify_mfa_returns_401_for_a_wrong_code(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let secret = totp::generate_secret();
    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, $2, true)")
        .bind(user_id)
        .bind(&secret)
        .execute(&pool)
        .await
        .unwrap();

    let app = self::app(pool.clone());
    let login = post_json(
        app.clone(),
        "/api/v1/auth/login",
        None,
        json!({"email": "bob@example.com", "password": "Hunter2!"}),
    )
    .await;
    let json: serde_json::Value = serde_json::from_slice(
        &to_bytes(login.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    let mfa_token = json["mfa_token"].as_str().unwrap().to_string();
    let current = totp::code_at(&secret, totp::now_secs()).unwrap();
    let wrong = if current == "000000" { "000001" } else { "000000" };

    let resp = post_json(
        app,
        "/api/v1/auth/mfa/verify",
        None,
        json!({"mfa_token": mfa_token, "code": wrong}),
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

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
}

#[sqlx::test]
async fn http_verify_mfa_returns_400_for_missing_or_malformed_fields(pool: PgPool) {
    let resp = post_json(
        self::app(pool),
        "/api/v1/auth/mfa/verify",
        None,
        json!({"mfa_token": "", "code": "123"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_slice(
        &to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    let fields = json["error"]["details"].as_array().unwrap();
    assert!(fields.iter().any(|f| f["field"] == "mfa_token"));
    assert!(fields.iter().any(|f| f["field"] == "code"));
}
