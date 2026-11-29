//! Shared fixtures for the integration tests.
//!
//! Tests run against a real Postgres instance (the `auth-db-test` compose
//! service on port 5435 by default) rather than mocks, so the SQL in the
//! repositories is exercised for real. Because the database is shared and every
//! test truncates it, tests must be serialised with [`serial`].
//!
//! Connection settings come from `PG_*` variables, optionally loaded from
//! `.env.test` in the crate root; missing values fall back to the compose
//! defaults.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, OnceLock},
};

use argon2::password_hash::phc::SaltString;
use auth_service::{config::Config, extractor::request_context::RequestContext};
use sqlx::{Connection, PgConnection, PgPool, migrate::Migrator, postgres::PgPoolOptions};
use tokio::sync::{Mutex, MutexGuard};

/// Migrations baked into the test binary at compile time.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Held for the duration of one test; dropping it releases the database lock.
pub struct SerialGuard {
    _local: MutexGuard<'static, ()>,
    _conn: PgConnection,
}

/// Every test truncates the shared database in `reset`, so they must not run
/// concurrently. Tests take this lock before touching the database.
///
/// Two locks are needed. The mutex orders tests inside this binary; the Postgres
/// advisory lock, held on its own connection, also orders this binary against a
/// second process using the same database (an IDE test runner beside
/// `cargo test`), which the mutex cannot see. Releasing the connection at the end
/// of the test releases the advisory lock.
pub async fn serial() -> SerialGuard {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    let local = LOCK.get_or_init(|| Mutex::new(())).lock().await;
    dotenvy::from_filename(".env.test").ok();

    let mut conn = PgConnection::connect(&database_url())
        .await
        .expect("test DB connection failed — is auth-db-test running?");

    // `pg_advisory_lock` blocks until the key is free; the key is scoped to this
    // database's server and must not collide with the application's own locks.
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SERIAL_LOCK_KEY)
        .execute(&mut conn)
        .await
        .expect("failed to acquire the test database lock");

    SerialGuard {
        _local: local,
        _conn: conn,
    }
}

/// Cross-process lock key, ASCII "authsess" as an `i64`.
const SERIAL_LOCK_KEY: i64 = 0x6175_7468_7365_7373;

/// Connection string for the test database, from `PG_*` with compose defaults.
fn database_url() -> String {
    format!(
        "postgres://{}:{}@{}:{}/{}?sslmode=disable",
        std::env::var("PG_USER").unwrap_or_else(|_| "postgres".into()),
        std::env::var("PG_PASS").unwrap_or_else(|_| "postgres".into()),
        std::env::var("PG_HOST").unwrap_or_else(|_| "localhost".into()),
        std::env::var("PG_PORT").unwrap_or_else(|_| "5435".into()),
        std::env::var("PG_DB").unwrap_or_else(|_| "auth_service_test".into()),
    )
}

/// Connects to the test database and brings the schema up to date.
///
/// Tests must call [`serial`] first; this opens its own pool rather than reusing
/// the advisory-lock connection.
///
/// Pool size is kept at two so a stalled test cannot exhaust the server's
/// connection limit; the correctness of the suite does not depend on
/// concurrency.
///
/// # Panics
///
/// Panics with an actionable message if the database is unreachable or a
/// migration fails, since neither can be recovered from inside a test.
pub async fn test_pool() -> PgPool {
    dotenvy::from_filename(".env.test").ok();

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .expect("test DB connection failed — is auth-db-test running?");

    MIGRATOR.run(&pool).await.expect("migrations failed");
    pool
}

/// Empties every table so each test starts from a known state.
///
/// `RESTART IDENTITY` keeps ids deterministic between tests and `CASCADE`
/// follows the foreign keys from `profiles` and `sessions`.
pub async fn reset(pool: &PgPool) {
    // Order matters — profiles and sessions have FKs to users
    sqlx::query("TRUNCATE sessions, profiles, users RESTART IDENTITY CASCADE")
        .execute(pool)
        .await
        .unwrap();
}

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
        refresh_jwt_secret: "test-refresh".into(),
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
        claimed_ip: None,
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

    id
}
