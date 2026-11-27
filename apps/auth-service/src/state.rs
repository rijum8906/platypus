//! Shared application state handed to every handler.

use std::sync::Arc;

use sqlx::PgPool;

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
}
