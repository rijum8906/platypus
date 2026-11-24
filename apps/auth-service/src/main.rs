mod config;
mod routes;
mod run;
mod state;

use common::error::app::AppResult;

use crate::run::run;

#[tokio::main]
async fn main() -> AppResult {
    run().await
}
