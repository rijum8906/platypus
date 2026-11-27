use std::sync::Arc;

use common::{
    config::env,
    error::app::{AppError, AppResult},
    logging,
};
use sqlx::postgres::PgPoolOptions;
use tower_http::trace::TraceLayer;

use crate::{config, routes::router, state::AppState};

pub static APP_NAME: &str = "auth-service";

pub async fn run() -> AppResult {
    logging::init(APP_NAME);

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
    let app = router(app_state).layer(TraceLayer::new_for_http());

    let addr = format!("{}:{}", config.host, config.port);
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
