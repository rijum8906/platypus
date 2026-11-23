use axum::Router;

pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

pub async fn run(router: Router, cfg: &ServerConfig) -> anyhow::Result<()> {
    let addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "server listening");
    axum::serve(listener, router).await?;
    Ok(())
}
