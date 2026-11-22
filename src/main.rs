mod error;

use axum::{Router, routing::get};
use error::AppError;
use tracing::debug;
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), AppError> {
    // initialize logging
    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    debug!("Logging Initalized");

    // App
    let app = Router::new().route("/", get(|| async { "Hello World" }));

    // TCP binding
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;

    // Axum Server
    axum::serve(listener, app).await?;

    Ok(())
}
