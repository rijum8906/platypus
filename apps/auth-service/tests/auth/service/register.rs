//! `POST /api/v1/auth/register` through the service layer.

use auth_service::services::auth;
use auth_service::utils::password::verify_password;
use common::error::api::ApiError;
use contracts::auth::RegisterRequest;

use sqlx::PgPool;

use crate::common::{seed_user, test_config, test_context};

fn request(email: &str, username: &str, password: &str) -> RegisterRequest {
    RegisterRequest {
        name: username.into(),
        email: email.into(),
        username: username.into(),
        password: password.into(),
    }
}

#[sqlx::test]
async fn register_creates_account_and_session(pool: PgPool) {
    let resp = auth::register(
        &pool,
        &test_config(),
        request("erin@example.com", "erin", "hunter2"),
        test_context(),
    )
    .await
    .expect("register should succeed");

    assert!(!resp.access_token.is_empty());
    assert!(!resp.refresh_token.is_empty());
    assert_eq!(resp.token_type, "Bearer");

    // Account was stored with a real Argon2 hash, not the plaintext.
    let (email, username, password_hash): (String, String, String) =
        sqlx::query_as("SELECT email, username, password_hash FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(email, "erin@example.com");
    assert_eq!(username, "erin");
    assert_ne!(password_hash, "hunter2");
    assert!(password_hash.starts_with("$argon2id$"));
    assert!(verify_password("hunter2", &password_hash));

    // Registration logged the account in: one session was issued.
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[sqlx::test]
async fn register_normalises_email_and_username(pool: PgPool) {
    auth::register(
        &pool,
        &test_config(),
        request("  Erin@Example.COM  ", "  erin  ", "hunter2"),
        test_context(),
    )
    .await
    .expect("register should succeed");

    let (email, username): (String, String) = sqlx::query_as("SELECT email, username FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(email, "erin@example.com");
    assert_eq!(username, "erin");
}

#[sqlx::test]
async fn register_rejects_duplicate_email(pool: PgPool) {
    seed_user(&pool, "dup@example.com", "hunter2").await;

    let err = auth::register(
        &pool,
        &test_config(),
        request("dup@example.com", "different", "hunter2"),
        test_context(),
    )
    .await
    .expect_err("duplicate email should fail");

    assert!(matches!(err, ApiError::AccountExists));

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test]
async fn register_rejects_duplicate_username(pool: PgPool) {
    // `seed_user` derives the username "taken" from the email.
    seed_user(&pool, "taken@example.com", "hunter2").await;

    let err = auth::register(
        &pool,
        &test_config(),
        request("new@example.com", "taken", "hunter2"),
        test_context(),
    )
    .await
    .expect_err("duplicate username should fail");

    assert!(matches!(err, ApiError::AccountExists));

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

/// A failure after the account insert must not leave a half-registered user
/// behind: registration writes the account, profile, and session in one
/// transaction, so the account insert has to roll back with the rest.
#[sqlx::test]
async fn register_rolls_back_when_profile_insert_fails(pool: PgPool) {
    // Failure injection: no value the request can carry is rejected by the
    // schema (`profiles` is all unbounded TEXT, and the FK is satisfied by the
    // account inserted in the same transaction), so a trigger is used to make
    // the second write fail deterministically after the first succeeded.
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION reject_profile_insert() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'profile insert rejected for test';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER reject_profile_insert
            BEFORE INSERT ON profiles
            FOR EACH ROW EXECUTE FUNCTION reject_profile_insert();
        "#,
    )
    .execute(&pool)
    .await
    .expect("failure-injection trigger should be created");

    let err = auth::register(
        &pool,
        &test_config(),
        request("rollback@example.com", "rollback", "hunter2"),
        test_context(),
    )
    .await
    .expect_err("profile insert failure should fail registration");

    assert!(matches!(err, ApiError::Internal(_)));

    // Nothing from the failed attempt survived.
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let profiles: i64 = sqlx::query_scalar("SELECT count(*) FROM profiles")
        .fetch_one(&pool)
        .await
        .unwrap();
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0, "account insert must roll back");
    assert_eq!(profiles, 0);
    assert_eq!(sessions, 0);
}

#[sqlx::test]
async fn register_rejects_empty_fields(pool: PgPool) {
    let err = auth::register(
        &pool,
        &test_config(),
        request("   ", "  ", ""),
        test_context(),
    )
    .await
    .expect_err("empty fields should fail");

    match err {
        ApiError::Validation(fields) => {
            let names: Vec<&str> = fields.iter().map(|f| f.field.as_str()).collect();
            assert_eq!(names, ["email", "username", "password"]);
        }
        other => panic!("expected Validation, got {other:?}"),
    }

    // Nothing was inserted.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
