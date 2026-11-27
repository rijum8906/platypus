use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Debug, Serialize, Deserialize)]
pub struct Config {
    // === Server ===
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,

    // === DB ===
    pub pg_host: String,
    pub pg_port: u16,
    pub pg_user: String,
    pub pg_pass: String,
    pub pg_db: String,
    #[serde(default = "default_ssl_mode")]
    pub pg_sslmode: String,

    // TODO:
    // === REDIS ===
    // pub redis_host: String,
    // pub redis_port: String,
    // pub redis_user: String,
    // pub redis_pass: String,

    // === JWT ===
    pub access_jwt_secret: String,
    pub refresh_jwt_secret: String,

    // === TTL (seconds) ===
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl: u64,
    #[serde(default = "default_refresh_token_ttl")]
    pub refresh_token_ttl: u64,
    #[serde(default = "default_scoped_token_ttl")]
    pub scoped_token_ttl: u64,
    // TODO:
    // === PASSWORD ===
    // pub salt_rounds: u8,
}

impl Config {
    // TODO: use those methods and remove the `allow(dead_code)`
    #[allow(dead_code)]
    pub fn access_token_ttl(&self) -> Duration {
        Duration::from_secs(self.access_token_ttl)
    }
    #[allow(dead_code)]
    pub fn refresh_token_ttl(&self) -> Duration {
        Duration::from_secs(self.refresh_token_ttl)
    }
    #[allow(dead_code)]
    pub fn scoped_token_ttl(&self) -> Duration {
        Duration::from_secs(self.scoped_token_ttl)
    }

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

fn default_host() -> String {
    "0.0.0.0".to_string()
}
fn default_port() -> u16 {
    3001
}
fn default_access_token_ttl() -> u64 {
    10 * 60
}
fn default_refresh_token_ttl() -> u64 {
    15 * 24 * 3600
}
fn default_scoped_token_ttl() -> u64 {
    10 * 60
}
fn default_ssl_mode() -> String {
    "disable".to_string()
}
