use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Serialize, Deserialize)]
pub struct Config {
    // === Server ===
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,

    // === DB ===
    pub db_url: String,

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
