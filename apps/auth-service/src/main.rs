//! Binary entry point for the `auth-service` executable.
//!
//! All startup logic lives in [`auth_service::run::run`]; `main` only installs
//! the Tokio runtime and returns the error chain if startup fails.

use common::error::app::AppResult;

use auth_service::run::run;

/// Starts the service and blocks until it stops or fails.
#[tokio::main]
async fn main() -> AppResult {
    run().await
}
