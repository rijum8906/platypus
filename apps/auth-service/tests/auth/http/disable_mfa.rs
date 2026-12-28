//! `POST /api/v1/auth/mfa/disable` through the real router.

use auth_service::routes::router;
use auth_service::state::AppState;
use auth_service::utils::totp;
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

/// Logs in through the router and returns the access token.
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
// handlers::auth::disable_mfa — POST /api/v1/auth/mfa/disable
// ============================================================

#[sqlx::test]
async fn http_disable_mfa_returns_204_and_allows_normal_login(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    let app = self::app(pool.clone());
    let access_token = login_access_token(app.clone(), "alice@example.com", "Hunter2!").await;

    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, 'SECRET', true)")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let resp = post_json(
        app.clone(),
        "/api/v1/auth/mfa/disable",
        Some(&access_token),
        json!({"password": "Hunter2!"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);

    // Login returns tokens directly, not a challenge.
    let login = post_json(
        app,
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
    assert!(json["access_token"]["value"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(json.get("mfa_required").is_none());
}

#[sqlx::test]
async fn http_disable_mfa_with_totp_code_returns_204(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let app = self::app(pool.clone());
    let access_token = login_access_token(app.clone(), "bob@example.com", "Hunter2!").await;

    let secret = totp::generate_secret();
    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, $2, true)")
        .bind(user_id)
        .bind(&secret)
        .execute(&pool)
        .await
        .unwrap();
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();

    let resp = post_json(
        app,
        "/api/v1/auth/mfa/disable",
        Some(&access_token),
        json!({"code": code}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test]
async fn http_disable_mfa_returns_401_for_a_wrong_password(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    let app = self::app(pool.clone());
    let access_token = login_access_token(app.clone(), "carol@example.com", "Hunter2!").await;

    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, 'SECRET', true)")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let resp = post_json(
        app,
        "/api/v1/auth/mfa/disable",
        Some(&access_token),
        json!({"password": "WrongPass1!"}),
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
    let enabled: bool = sqlx::query_scalar("SELECT enabled FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(enabled);
}

#[sqlx::test]
async fn http_disable_mfa_returns_400_for_missing_credentials(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let app = self::app(pool.clone());
    let access_token = login_access_token(app.clone(), "dave@example.com", "Hunter2!").await;

    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, 'SECRET', true)")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let resp = post_json(
        app,
        "/api/v1/auth/mfa/disable",
        Some(&access_token),
        json!({}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &to_bytes(resp.into_body(), usize::MAX).await.unwrap()
        )
        .unwrap()["error"]["code"],
        "VALIDATION_FAILED"
    );
}

#[sqlx::test]
async fn http_disable_mfa_without_a_token_returns_401(pool: PgPool) {
    let resp = post_json(
        self::app(pool),
        "/api/v1/auth/mfa/disable",
        None,
        json!({"password": "Hunter2!"}),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &to_bytes(resp.into_body(), usize::MAX).await.unwrap()
        )
        .unwrap()["error"]["code"],
        "MISSING_AUTHORIZATION_HEADER"
    );
}
