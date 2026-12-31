//! Runtime configuration, loaded from environment variables.
//!
//! [`Config`] is deserialized by `common::config::env`, so every field name maps
//! to the uppercase environment variable of the same name (e.g. `PG_HOST`,
//! `ACCESS_JWT_SECRET`). Fields with a `#[serde(default = ..)]` attribute are the
//! only ones that may be omitted; the rest are required and cause startup to
//! fail when missing.

use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

/// Complete service configuration.
///
/// Instances are built once at startup and shared read-only through
/// [`crate::state::AppState`].
#[derive(Debug, Serialize, Deserialize)]
pub struct Config {
    // === Server ===
    /// Address to bind the HTTP listener to.
    #[serde(default = "default_host")]
    pub host: String,
    /// Port to bind the HTTP listener to.
    #[serde(default = "default_port")]
    pub port: u16,

    // === DB ===
    /// Postgres host.
    pub pg_host: String,
    /// Postgres port.
    pub pg_port: u16,
    /// Postgres user.
    pub pg_user: String,
    /// Postgres password.
    pub pg_pass: String,
    /// Database name.
    pub pg_db: String,
    /// Value for the `sslmode` connection parameter.
    #[serde(default = "default_ssl_mode")]
    pub pg_sslmode: String,

    // TODO(redis): uncomment together with the Redis client in `AppState`;
    // nothing reads these yet.
    // === REDIS ===
    // pub redis_host: String,
    // pub redis_port: String,
    // pub redis_user: String,
    // pub redis_pass: String,

    // === JWT ===
    /// HMAC secret used to sign access tokens.
    pub access_jwt_secret: String,
    /// HMAC secret used to sign scoped tokens (email verification, password
    /// reset, email change, MFA challenge).
    pub scoped_jwt_secret: String,
    /// Secret key used to encrypt TOTP secrets at rest in the database.
    pub totp_encryption_key: String,

    // === TTL (seconds) ===
    /// Lifetime of an access token, in seconds.
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl: u64,
    /// Lifetime of a refresh token, in seconds.
    #[serde(default = "default_refresh_token_ttl")]
    pub refresh_token_ttl: u64,
    /// Lifetime of a scoped token, in seconds.
    #[serde(default = "default_scoped_token_ttl")]
    pub scoped_token_ttl: u64,
    // TODO(config): uncomment once password hashing cost becomes configurable.
    // === PASSWORD ===
    // pub salt_rounds: u8,
}

impl Config {
    // TODO(config): use these accessors from the services instead of the raw
    // `u64` fields, then remove the `allow(dead_code)` attributes.
    /// Access-token lifetime as a [`Duration`] for token signing.
    #[allow(dead_code)]
    pub fn access_token_ttl(&self) -> Duration {
        Duration::from_secs(self.access_token_ttl)
    }
    /// Refresh-token lifetime as a [`Duration`] for token signing.
    #[allow(dead_code)]
    pub fn refresh_token_ttl(&self) -> Duration {
        Duration::from_secs(self.refresh_token_ttl)
    }
    /// Scoped-token lifetime as a [`Duration`] for token signing.
    #[allow(dead_code)]
    pub fn scoped_token_ttl(&self) -> Duration {
        Duration::from_secs(self.scoped_token_ttl)
    }

    /// Builds the Postgres connection URL from the individual fields.
    ///
    /// Percent-encoding is handled by [`Url`], so credentials containing `@`,
    /// `/` or `:` are safe to paste into the environment.
    ///
    /// # Panics
    ///
    /// Panics if a field cannot be represented in a URL (for example a hostname
    /// with a space). Configuration is validated once at startup, so this is
    /// treated as a programmer/config error rather than a recoverable one.
    pub fn pg_conn_url(&self) -> String {
        let mut url = Url::parse("postgres://localhost").expect("static URL is valid");
        // These setters percent-encode automatically.
        url.set_username(&self.pg_user)
            .expect("pg_user must be a valid URL username");
        url.set_password(Some(&self.pg_pass))
            .expect("pg_pass must be a valid URL password");
        url.set_host(Some(&self.pg_host))
            .expect("pg_host must be a valid hostname or IP");
        url.set_port(Some(self.pg_port))
            .expect("pg_port must be a valid port");
        url.set_path(&format!("/{}", self.pg_db));
        url.query_pairs_mut()
            .append_pair("sslmode", &self.pg_sslmode);
        url.to_string()
    }
}

/// Host used when `HOST` is not set.
fn default_host() -> String {
    "0.0.0.0".to_string()
}
/// Port used when `PORT` is not set.
fn default_port() -> u16 {
    3001
}
/// Access-token TTL used when `ACCESS_TOKEN_TTL` is not set (10 minutes).
fn default_access_token_ttl() -> u64 {
    10 * 60
}
/// Refresh-token TTL used when `REFRESH_TOKEN_TTL` is not set (15 days).
fn default_refresh_token_ttl() -> u64 {
    15 * 24 * 3600
}
/// Scoped-token TTL used when `SCOPED_TOKEN_TTL` is not set (10 minutes).
fn default_scoped_token_ttl() -> u64 {
    10 * 60
}
/// SSL mode used when `PG_SSLMODE` is not set.
fn default_ssl_mode() -> String {
    "disable".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            host: "localhost".into(),
            port: 3000,
            pg_host: "localhost".into(),
            pg_port: 5432,
            pg_user: "postgres".into(),
            pg_pass: "postgres".into(),
            pg_db: "postgres".into(),
            pg_sslmode: "disable".to_string(),
            access_jwt_secret: "secret".into(),
            scoped_jwt_secret: "secret".into(),
            totp_encryption_key: "secret".into(),
            access_token_ttl: 300,
            scoped_token_ttl: 300,
            refresh_token_ttl: 30000,
        }
    }

    #[test]
    fn pg_conn_url() {
        let cfg = config();
        assert_eq!(
            cfg.pg_conn_url(),
            "postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable"
        );
    }
}
