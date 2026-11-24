use thiserror::Error;

use crate::config::env::ConfigError;

#[derive(Debug, Error)]
pub enum AppError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error("db migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    #[error("{0} isn't initialized yet")]
    NotInitialized(String),

    #[error("database error")]
    Database(#[from] sqlx::Error),

    #[error("failed to bind to {addr}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },

    #[error("server error")]
    Serve(#[source] std::io::Error),
}

pub type AppResult<T = ()> = std::result::Result<T, AppError>;
