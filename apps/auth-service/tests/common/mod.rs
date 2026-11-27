use std::sync::{Arc, OnceLock};

use argon2::password_hash::phc::SaltString;
use auth_service::config::Config;
use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};
use tokio::sync::{Mutex, MutexGuard};

pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Every test truncates the shared database in `reset`, so they must not run
/// concurrently. Tests take this lock before touching the database.
pub async fn serial() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    LOCK.get_or_init(|| Mutex::new(())).lock().await
}

pub async fn test_pool() -> PgPool {
    dotenvy::from_filename(".env.test").ok();
    let db_url = format!(
        "postgres://{}:{}@{}:{}/{}?sslmode=disable",
        std::env::var("PG_USER").unwrap_or_else(|_| "postgres".into()),
        std::env::var("PG_PASS").unwrap_or_else(|_| "postgres".into()),
        std::env::var("PG_HOST").unwrap_or_else(|_| "localhost".into()),
        std::env::var("PG_PORT").unwrap_or_else(|_| "5435".into()),
        std::env::var("PG_DB").unwrap_or_else(|_| "auth_service_test".into()),
    );

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .expect("test DB connection failed — is auth-db-test running?");

    MIGRATOR.run(&pool).await.expect("migrations failed");
    pool
}

pub async fn reset(pool: &PgPool) {
    // Order matters — refresh_tokens has FK to users
    sqlx::query("TRUNCATE refresh_tokens, users RESTART IDENTITY CASCADE")
        .execute(pool)
        .await
        .unwrap();
}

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

pub async fn seed_user(pool: &PgPool, email: &str, password: &str) -> uuid::Uuid {
    use argon2::password_hash::PasswordHasher;

    let salt = SaltString::generate();
    let hash = argon2::Argon2::default()
        .hash_password_with_salt(password.as_bytes(), salt.as_bytes())
        .unwrap()
        .to_string();

    let id: uuid::Uuid =
        sqlx::query_scalar("INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id")
            .bind(email)
            .bind(hash)
            .fetch_one(pool)
            .await
            .unwrap();

    id
}
