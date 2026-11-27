//! Minimal Axum server wrapper.

use axum::Router;

/// Address a service should listen on.
pub struct ServerConfig {
    /// Interface or hostname to bind, e.g. `0.0.0.0`.
    pub host: String,
    /// TCP port to bind.
    pub port: u16,
}

/// Binds `cfg` and serves `router` until the process is stopped.
///
/// # Errors
///
/// Returns an error when the address cannot be bound or `axum::serve` exits with
/// an I/O failure. The error is returned rather than logged so the caller decides
/// whether a failed listener is fatal.
pub async fn run(router: Router, cfg: &ServerConfig) -> anyhow::Result<()> {
    let addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "server listening");
    axum::serve(listener, router).await?;
    Ok(())
}
