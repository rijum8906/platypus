//! `POST /api/v1/auth/register` through the service layer.

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
use auth_service::utils::password::verify_password;
use common::error::api::ApiError;
use contracts::auth_service::auth::{RegisterRequest, TokenKind};
use jsonwebtoken::{DecodingKey, Validation, decode};
use uuid::Uuid;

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

// ============================================================
// services::auth::register — POST /api/v1/auth/register
// ============================================================

#[sqlx::test]
async fn register_creates_account_and_session(pool: PgPool) {
    let resp = auth::register(
        &pool,
        test_config(),
        request("erin@example.com", "erin", "Hunter2!"),
        test_context(),
    )
    .await
    .expect("register should succeed");

    assert!(!resp.access_token.value.is_empty());
    assert!(!resp.refresh_token.value.is_empty());
    assert_eq!(resp.access_token.kind, TokenKind::Bearer);

    // Account was stored with a real Argon2 hash, not the plaintext.
    let (user_id, email, username, password_hash): (Uuid, String, String, String) =
        sqlx::query_as("SELECT id, email, username, password_hash FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(email, "erin@example.com");
    assert_eq!(username, "erin");
    assert_ne!(password_hash, "Hunter2!");
    assert!(password_hash.starts_with("$argon2id$"));
    assert!(verify_password("Hunter2!", &password_hash).unwrap());

    // Profile was created in the same transaction and is linked to the user.
    let (profile_user_id, name, display_name): (Uuid, String, String) =
        sqlx::query_as("SELECT user_id, name, display_name FROM profiles")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(profile_user_id, user_id);
    assert_eq!(name, "erin");
    assert_eq!(display_name, "erin");

    // Registration logged the account in: one session was issued.
    let session_id: Uuid = sqlx::query_scalar("SELECT id FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();

    // The returned access token works and names the new user and session.
    let cfg = test_config();
    let data = decode::<AccessClaims>(
        &resp.access_token.value,
        &DecodingKey::from_secret(cfg.access_jwt_secret.as_bytes()).unwrap(),
        &Validation::default(),
    )
    .unwrap();
    assert_eq!(data.claims.sub, user_id.to_string());
    assert_eq!(data.claims.sid, session_id.to_string());
    assert_eq!(data.claims.kind, "access");
}

#[sqlx::test]
async fn register_rejects_invalid_email_and_username(pool: PgPool) {
    let err = auth::register(
        &pool,
        test_config(),
        request("  Erin@Example.COM  ", "  erin  ", "Hunter2!"),
        test_context(),
    )
    .await
    .expect_err("invalid email and username should fail");

    match err {
        ApiError::Validation(fields) => {
            let mut names: Vec<&str> = fields.iter().map(|f| f.field.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names, ["email", "username"]);
        }
        other => panic!("expected Validation, got {other:?}"),
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test]
async fn register_rejects_weak_passwords(pool: PgPool) {
    let too_long = format!("Aa1!{}", "a".repeat(125));
    let cases = [
        ("short@example.com", "Aa1!abc".to_string()),
        ("noupper@example.com", "aa1!aaaa".to_string()),
        ("nolower@example.com", "AA1!AAAA".to_string()),
        ("nodigit@example.com", "Aa!!aaaa".to_string()),
        ("nospecial@example.com", "Aa1aaaaa".to_string()),
        ("toolong@example.com", too_long),
    ];

    for (email, password) in cases {
        let err = auth::register(
            &pool,
            test_config(),
            request(email, "validuser", &password),
            test_context(),
        )
        .await
        .expect_err("weak password should fail validation");

        match err {
            ApiError::Validation(fields) => {
                assert!(
                    fields.iter().any(|f| f.field == "password"),
                    "expected a password error for {password:?}, got {fields:?}"
                );
            }
            other => panic!("expected Validation for {password:?}, got {other:?}"),
        }
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test]
async fn register_rejects_invalid_usernames(pool: PgPool) {
    let cases = ["ab", "Alice", "bad-name", "has space"];

    for username in cases {
        let err = auth::register(
            &pool,
            test_config(),
            request("user@example.com", username, "Hunter2!"),
            test_context(),
        )
        .await
        .expect_err("invalid username should fail validation");

        match err {
            ApiError::Validation(fields) => {
                assert!(
                    fields.iter().any(|f| f.field == "username"),
                    "expected a username error for {username:?}, got {fields:?}"
                );
            }
            other => panic!("expected Validation for {username:?}, got {other:?}"),
        }
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test]
async fn register_rejects_duplicate_email(pool: PgPool) {
    seed_user(&pool, "dup@example.com", "hunter2").await;

    let err = auth::register(
        &pool,
        test_config(),
        request("dup@example.com", "different", "Hunter2!"),
        test_context(),
    )
    .await
    .expect_err("duplicate email should fail");

    assert!(matches!(err, ApiError::AccountAlreadyExists));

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
        test_config(),
        request("new@example.com", "taken", "Hunter2!"),
        test_context(),
    )
    .await
    .expect_err("duplicate username should fail");

    assert!(matches!(err, ApiError::AccountAlreadyExists));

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
        test_config(),
        request("rollback@example.com", "rollback", "Hunter2!"),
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
        test_config(),
        request("   ", "  ", ""),
        test_context(),
    )
    .await
    .expect_err("empty fields should fail");

    match err {
        ApiError::Validation(fields) => {
            let mut names: Vec<&str> = fields.iter().map(|f| f.field.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names, ["email", "password", "username"]);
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

#[sqlx::test]
async fn register_concurrent_duplicate_email_lets_only_one_succeed(pool: PgPool) {
    let (first, second) = tokio::join!(
        auth::register(
            &pool,
            test_config(),
            request("same@example.com", "firstuser", "Hunter2!"),
            test_context(),
        ),
        auth::register(
            &pool,
            test_config(),
            request("same@example.com", "seconduser", "Hunter2!"),
            test_context(),
        ),
    );

    let successes = [first.is_ok(), second.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(successes, 1, "exactly one registration must win");

    for result in [first, second] {
        if let Err(err) = result {
            assert!(matches!(err, ApiError::AccountAlreadyExists));
        }
    }

    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 1);
}
