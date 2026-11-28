//! Service startup: configuration, database connection, migrations, and the
//! HTTP server.

use std::sync::Arc;

use common::{
    config::env,
    error::app::{AppError, AppResult},
    logging,
};
use sqlx::postgres::PgPoolOptions;
use tower_http::trace::TraceLayer;

use crate::{config, routes::router, state::AppState};

/// Service name reported on every log line emitted by this process.
pub static APP_NAME: &str = "auth-service";

/// Boots the service and serves HTTP until the process is stopped.
///
/// The order below is deliberate: configuration must load before the database
/// can be reached, and migrations must run before any request can touch a table.
///
/// # Errors
///
/// Returns [`AppError`] when the configuration is missing or malformed, the
/// database is unreachable, a migration fails, the listen address cannot be
/// bound, or the server exits with an I/O error.
pub async fn run() -> AppResult {
    logging::init(APP_NAME);

    // `Arc` because every handler gets a clone of `AppState`; the config itself
    // is read-only after startup.
    let config = Arc::new(env::load::<config::Config>()?);
    tracing::info!(host = %config.host, port = config.port, "auth-service starting");

    let pg_conn_url = config.pg_conn_url();

    tracing::info!("connecting to database to {}", &pg_conn_url);
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&pg_conn_url)
        .await?;
    tracing::info!("database connected");

    tracing::info!("running migrations");
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    let app_state = AppState {
        db: pool,
        config: config.clone(),
    };
    let app = router(app_state)
        .layer(TraceLayer::new_for_http())
        .into_make_service_with_connect_info::<std::net::SocketAddr>();

    let addr = format!("{}:{}", config.host, config.port);
    // Bind explicitly so a port clash is reported before we claim to be serving.
    tracing::info!(%addr, "binding");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|source| AppError::Bind {
            addr: addr.clone(),
            source,
        })?;

    tracing::info!(%addr, "auth-service listening");
    axum::serve(listener, app).await.map_err(AppError::Serve)?;

    Ok(())
}
