use common::{config::env::load, logging};

mod config;
use config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    logging::init("auth-service");

    let config = load::<Config>()?;

    tracing::info!(
        host = %config.host,
        port = config.port,
        "auth-service starting"
    );

    // TODO: next step — connect to DB, build router, serve
    Ok(())
}
