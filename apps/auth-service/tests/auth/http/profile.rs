//! `GET /api/v1/auth/profile/{profile_id}` through the real router.

use auth_service::routes::router;
use auth_service::state::AppState;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use tower::ServiceExt;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::{seed_user, test_config};

/// Builds the production router against `pool` and test configuration.
fn app(pool: sqlx::PgPool) -> Router {
    let state = AppState::new(pool, test_config());
    router(state)
}

/// Sends `GET /api/v1/auth/profile/{profile_id}` with no auth header.
async fn get_profile(app: Router, profile_id: &str) -> axum::http::Response<Body> {
    app.oneshot(
        Request::builder()
            .method("GET")
            .uri(format!("/api/v1/auth/profile/{profile_id}"))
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
// handlers::auth::profile — GET /api/v1/auth/profile/{profile_id}
// ============================================================

#[sqlx::test]
async fn http_profile_returns_only_public_fields(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    sqlx::query("UPDATE profiles SET about = $1, avatar_url = $2 WHERE user_id = $3")
        .bind("Hello there")
        .bind("https://example.com/avatar.png")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let profile_id: Uuid = sqlx::query_scalar("SELECT id FROM profiles WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let resp = get_profile(app(pool), &profile_id.to_string()).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let json = body_json(resp).await;
    assert_eq!(json["name"], "alice");
    assert_eq!(json["about"], "Hello there");
    assert_eq!(json["avatar_url"], "https://example.com/avatar.png");
    // Only the three public fields are present; internal columns stay hidden.
    let fields: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    let mut fields = fields;
    fields.sort_unstable();
    assert_eq!(fields, ["about", "avatar_url", "name"]);
    assert!(json.get("id").is_none());
    assert!(json.get("user_id").is_none());
    assert!(json.get("display_name").is_none());
    assert!(json.get("created_at").is_none());
    assert!(json.get("updated_at").is_none());
}

#[sqlx::test]
async fn http_profile_returns_null_for_unset_optional_fields(pool: PgPool) {
    let user_id = seed_user(&pool, "new@example.com", "Hunter2!").await;
    let profile_id: Uuid = sqlx::query_scalar("SELECT id FROM profiles WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let resp = get_profile(app(pool), &profile_id.to_string()).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let json = body_json(resp).await;
    assert_eq!(json["name"], "new");
    assert_eq!(json["about"], serde_json::Value::Null);
    assert_eq!(json["avatar_url"], serde_json::Value::Null);
}

#[sqlx::test]
async fn http_profile_returns_404_for_an_unknown_id(pool: PgPool) {
    let resp = get_profile(app(pool), &Uuid::new_v4().to_string()).await;

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "NOT_FOUND");
}

#[sqlx::test]
async fn http_profile_returns_400_for_a_malformed_id(pool: PgPool) {
    let resp = get_profile(app(pool), "not-a-uuid").await;

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json = body_json(resp).await;
    assert_eq!(json["error"]["code"], "VALIDATION_FAILED");
    assert_eq!(json["error"]["details"][0]["field"], "profile_id");
}
