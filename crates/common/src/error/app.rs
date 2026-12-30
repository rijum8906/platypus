//! Errors that can end the process during startup or while serving.

use thiserror::Error;

use crate::config::env::ConfigError;

/// Failure that should stop the service.
///
/// Variants carry the underlying source (via `#[from]` or `#[source]`) so the
/// printed error chain points at the real cause instead of only the wrapper.
#[derive(Debug, Error)]
pub enum AppError {
    /// Configuration could not be loaded or parsed.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// A database migration failed; the schema may be half-applied.
    #[error("db migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// A dependency was used before startup finished wiring it up.
    #[error("{0} isn't initialized yet")]
    NotInitialized(String),

    /// The database could not be reached or a query needed for startup failed.
    #[error("database error")]
    Database(#[from] sqlx::Error),

    /// The listen address is unavailable (port in use, bad interface).
    #[error("failed to bind to {addr}")]
    Bind {
        /// Address that failed to bind.
        addr: String,
        /// Underlying I/O error from the bind call.
        #[source]
        source: std::io::Error,
    },

    /// The server stopped with an I/O error.
    #[error("server error")]
    Serve(#[from] std::io::Error),

    /// The gRPC transport failed.
    #[error("transport error")]
    Transport(#[from] tonic::transport::Error),
}

/// Result alias used by `main` and the startup path.
pub type AppResult<T = ()> = std::result::Result<T, AppError>;
