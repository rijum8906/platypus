mod config;

use common::{config::env, error::app::AppResult, logging};
use config::Config;

#[tokio::main]
async fn main() -> AppResult {
    logging::init("auth-service");

    let config = env::load::<Config>()?;

    tracing::info!(
        host = %config.host,
        port = config.port,
        "auth-service starting"
    );

    // TODO: next step — connect to DB, build router, serve
    Ok(())
}
