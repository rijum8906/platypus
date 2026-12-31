//! Shared fixtures for the integration tests.
//!
//! Tests use [`sqlx::test`], which creates a fresh database per test,
//! applies the crate's migrations to it, and drops it on exit (including on
//! panic). Every test therefore sees an empty schema and its own fixtures, so
//! the suite runs in parallel with no cross-test coordination — no truncation,
//! no advisory locks, no shared mutable state.
//!
//! `#[sqlx::test]` reads `DATABASE_URL`, set for all cargo commands by the
//! workspace `.cargo/config.toml`. It points at the ephemeral test Postgres
//! from `compose.test.yaml` (start it with `just test-db-up`); `sqlx` creates
//! sibling databases named `_sqlx_test_<n>` from it, so that role needs
//! `CREATEDB`. The database named in the URL must exist but is otherwise unused
//! — tables here would not be visible to the tests.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use argon2::password_hash::phc::SaltString;
use auth_service::config::Config;
use common::request::RequestContext;
use sqlx::PgPool;

/// Configuration with fixed test secrets and short token lifetimes.
///
/// The secrets are stable so a token signed in one test can be decoded by
/// another; they are never used outside the test suite.
pub fn test_config() -> Arc<Config> {
    Arc::new(Config {
        host: "127.0.0.1".into(),
        port: 0,
        pg_host: "localhost".into(),
        pg_port: 5435,
        pg_user: "postgres".into(),
        pg_pass: "postgres".into(),
        pg_db: "auth_service_test".into(),
        pg_sslmode: "disable".into(),
        access_jwt_secret: "test-access".into(),
        scoped_jwt_secret: "test-refresh".into(),
        totp_encryption_key: "test-totp-key".into(),
        access_token_ttl: 600,
        refresh_token_ttl: 1296000,
        scoped_token_ttl: 600,
    })
}

/// A stable [`RequestContext`] for tests that call the service layer directly.
///
/// The values are fixed so assertions on session metadata stay deterministic;
/// they are never used outside the test suite.
pub fn test_context() -> RequestContext {
    RequestContext {
        user_agent: Some("auth-service-tests/1.0".into()),
        peer_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        device_id: Some("test-device".into()),
    }
}

/// Inserts a user with `password` already hashed and returns its id.
///
/// Hashing goes through the same Argon2 defaults as production, so the login
/// tests verify the real verification path rather than a shortcut.
pub async fn seed_user(pool: &PgPool, email: &str, password: &str) -> uuid::Uuid {
    use argon2::password_hash::PasswordHasher;

    let salt = SaltString::generate();
    let hash = argon2::Argon2::default()
        .hash_password_with_salt(password.as_bytes(), salt.as_bytes())
        .unwrap()
        .to_string();

    // `username` is required and unique; tests only care about the email, so the
    // local part is enough to keep fixture rows distinct.
    let username = email.split('@').next().unwrap_or(email);

    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, username, password_hash) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(email)
    .bind(username)
    .bind(hash)
    .fetch_one(pool)
    .await
    .unwrap();

    let _ = sqlx::query(
        "INSERT INTO profiles
        (user_id, name, display_name)
        VALUES ($1, $2, $3)
        RETURNING id",
    )
    .bind(id)
    .bind(username)
    .bind(username)
    .fetch_one(pool)
    .await;

    id
}
