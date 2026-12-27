//! Shared application state handed to every handler.

use std::sync::Arc;

use sqlx::PgPool;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use crate::config::Config;

/// State cloned into every request handler by the router.
///
/// `PgPool` is already reference-counted and cheap to clone; the configuration
/// is immutable after startup, so an [`Arc`] keeps the clone cost to two pointer
/// bumps per request.
#[derive(Clone)]
pub struct AppState {
    /// Connection pool used by the repositories.
    pub db: PgPool,
    /// Service configuration, fixed for the lifetime of the process.
    pub config: Arc<Config>,
    /// Cancellation token that can be triggered from anywhere to shut down the
    /// application.
    pub cancellation_token: CancellationToken,
    /// Time the server started serving; `None` until startup sets it.
    pub started_at: Option<Instant>,
}

impl AppState {
    /// Builds the shared state from the connection pool and configuration.
    ///
    /// A fresh cancellation token is created and `started_at` starts empty;
    /// the server fills it in when it begins serving.
    pub fn new(db: PgPool, config: Arc<Config>) -> Self {
        let cancellation_token = CancellationToken::new();
        Self {
            db,
            config,
            cancellation_token,
            started_at: None,
        }
    }
    
    /// Returns how many seconds the process has been running.
    ///
    /// Measured from the moment [`AppState`] was constructed.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0)
    }
}