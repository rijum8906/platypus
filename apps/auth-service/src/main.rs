mod config;
mod handlers;
mod models;
mod repositories;
mod routes;
mod run;
mod services;
mod state;
mod utils;

use common::error::app::AppResult;

use crate::run::run;

#[tokio::main]
async fn main() -> AppResult {
    run().await
}
