//! Direct calls to [`auth_service::services::profile::profile`].

use auth_service::services::profile;
use common::error::api::ApiError;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::seed_user;

// ============================================================
// services::profile::profile — GET /api/v1/auth/profile/{profile_id}
// ============================================================

#[sqlx::test]
async fn profile_returns_the_public_fields(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;

    sqlx::query(
        "UPDATE profiles SET about = $1, avatar_url = $2, display_name = $3 WHERE user_id = $4",
    )
    .bind("Hello there")
    .bind("https://example.com/avatar.png")
    .bind("Alice")
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();

    let profile_id: Uuid = sqlx::query_scalar("SELECT id FROM profiles WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let resp = profile::profile(&pool, profile_id)
        .await
        .expect("profile lookup should succeed");

    assert_eq!(resp.name, "alice");
    assert_eq!(resp.about.as_deref(), Some("Hello there"));
    assert_eq!(
        resp.avatar_url.as_deref(),
        Some("https://example.com/avatar.png")
    );
}

#[sqlx::test]
async fn profile_returns_none_for_unset_optional_fields(pool: PgPool) {
    let user_id = seed_user(&pool, "new@example.com", "Hunter2!").await;
    let profile_id: Uuid = sqlx::query_scalar("SELECT id FROM profiles WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let resp = profile::profile(&pool, profile_id)
        .await
        .expect("profile lookup should succeed");

    assert_eq!(resp.name, "new");
    assert_eq!(resp.about, None);
    assert_eq!(resp.avatar_url, None);
}

#[sqlx::test]
async fn profile_reports_an_unknown_id_as_not_found(pool: PgPool) {
    let err = profile::profile(&pool, Uuid::new_v4())
        .await
        .expect_err("unknown profile should fail");

    assert!(matches!(err, ApiError::NotFound(_)));
}
