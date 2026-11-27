use common::error::app::AppResult;

use auth_service::run::run;

#[tokio::main]
async fn main() -> AppResult {
    run().await
}
