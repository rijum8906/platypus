use thiserror::Error;

use crate::config::env::ConfigError;

#[derive(Debug, Error)]
pub enum AppError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error("{0} isn't initialized yet")]
    NotInitialized(String),

    #[error("database error")]
    Database(#[from] sqlx::Error),

    #[error("failed to bind server")]
    Bind(#[source] std::io::Error),
}

pub type AppResult<T = ()> = std::result::Result<T, AppError>;
