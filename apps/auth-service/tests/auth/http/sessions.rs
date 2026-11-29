//! `GET /api/v1/auth/sessions` and `DELETE /api/v1/auth/sessions/{session_id}`
//! through the real router, including the bearer middleware.

use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use contracts::auth::{LoginResponse, SessionResponse};
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

use crate::common::{reset, seed_user, serial, test_config, test_pool};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState {
        db: pool,
        config: test_config(),
    };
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
    let parsed: LoginResponse = serde_json::from_slice(&bytes).unwrap();
    parsed.access_token
}

/// Sends a request with an optional bearer token.
async fn send(
    app: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
) -> axum::http::Response<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Returns the id of the user's most recently created session.
async fn newest_session(pool: &sqlx::PgPool, email: &str) -> Uuid {
    sqlx::query_scalar(
        "SELECT s.id
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE u.email = $1
         ORDER BY s.created_at DESC, s.id DESC
         LIMIT 1",
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn is_active(pool: &sqlx::PgPool, session_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() FROM sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn http_sessions_lists_the_current_session() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "alice@example.com", "hunter2").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "alice@example.com", "hunter2").await;
    let session_id = newest_session(&pool, "alice@example.com").await;

    let resp = send(app, "GET", "/api/v1/auth/sessions", Some(&token)).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let sessions: Vec<SessionResponse> = serde_json::from_value(body_json(resp).await).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, session_id.to_string());
    assert!(sessions[0].current);
    assert_eq!(sessions[0].peer_ip, "0.0.0.0");
    assert!(sessions[0].created_at.ends_with("+00:00"));
    assert!(sessions[0].expires_at.ends_with("+00:00"));
}

#[tokio::test]
async fn http_sessions_requires_a_token() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;

    let resp = send(app(pool), "GET", "/api/v1/auth/sessions", None).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "missing_auth");
}

#[tokio::test]
async fn http_sessions_omits_revoked_sessions() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "bob@example.com", "hunter2").await;

    let app = app(pool.clone());
    let first_token = login(app.clone(), "bob@example.com", "hunter2").await;
    let first_session = newest_session(&pool, "bob@example.com").await;
    let second_token = login(app.clone(), "bob@example.com", "hunter2").await;
    let second_session = newest_session(&pool, "bob@example.com").await;

    let logout = send(
        app.clone(),
        "POST",
        "/api/v1/auth/logout",
        Some(&first_token),
    )
    .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    let resp = send(app, "GET", "/api/v1/auth/sessions", Some(&second_token)).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let sessions: Vec<SessionResponse> = serde_json::from_value(body_json(resp).await).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, second_session.to_string());
    assert!(sessions[0].current);
    assert_ne!(sessions[0].id, first_session.to_string());
}

#[tokio::test]
async fn http_revoke_session_returns_204_and_ends_the_other_device() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "carol@example.com", "hunter2").await;

    let app = app(pool.clone());
    let other_token = login(app.clone(), "carol@example.com", "hunter2").await;
    let other_session = newest_session(&pool, "carol@example.com").await;
    let current_token = login(app.clone(), "carol@example.com", "hunter2").await;
    let current_session = newest_session(&pool, "carol@example.com").await;
    assert_ne!(other_session, current_session);

    let resp = send(
        app,
        "DELETE",
        &format!("/api/v1/auth/sessions/{other_session}"),
        Some(&current_token),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(!is_active(&pool, other_session).await);
    assert!(is_active(&pool, current_session).await);

    // The revoked device's token is still cryptographically valid, but the
    // session is gone — a real logout flow would refresh and fail.
    let _ = other_token;
}

#[tokio::test]
async fn http_revoke_session_reports_unknown_ids_as_not_found() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "dave@example.com", "hunter2").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "dave@example.com", "hunter2").await;

    let resp = send(
        app,
        "DELETE",
        &format!("/api/v1/auth/sessions/{}", Uuid::new_v4()),
        Some(&token),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "session_not_found");
}

#[tokio::test]
async fn http_revoke_session_never_touches_another_users_session() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "alice@example.com", "hunter2").await;
    seed_user(&pool, "bob@example.com", "hunter2").await;

    let app = app(pool.clone());
    let alice_token = login(app.clone(), "alice@example.com", "hunter2").await;
    let bob_token = login(app.clone(), "bob@example.com", "hunter2").await;
    let bobs_session = newest_session(&pool, "bob@example.com").await;

    let resp = send(
        app,
        "DELETE",
        &format!("/api/v1/auth/sessions/{bobs_session}"),
        Some(&alice_token),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "session_not_found");
    assert!(is_active(&pool, bobs_session).await);
    let _ = bob_token;
}

#[tokio::test]
async fn http_revoke_session_returns_422_for_a_malformed_id() {
    let _guard = serial().await;
    let pool = test_pool().await;
    reset(&pool).await;
    seed_user(&pool, "erin@example.com", "hunter2").await;

    let app = app(pool.clone());
    let token = login(app.clone(), "erin@example.com", "hunter2").await;

    let resp = send(
        app,
        "DELETE",
        "/api/v1/auth/sessions/not-a-uuid",
        Some(&token),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "validation_failed");
    assert_eq!(json["error"]["fields"][0]["field"], "session_id");
}
