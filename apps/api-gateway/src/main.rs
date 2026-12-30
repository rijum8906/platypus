use std::sync::Arc;

use crate::config::Config;
use crate::routes::build_router;
use common::config::env;
use common::error::app::{AppError, AppResult};
use proto::auth_service::auth::v1::auth_service_client::AuthServiceClient;
use proto::auth_service::auth::v1::session_service_client::SessionServiceClient;
use proto::auth_service::auth::v1::user_service_client::UserServiceClient;
use crate::state::AppState;

mod config;
mod extractors;
mod handlers;
mod middlewares;
mod routes;
mod state;

#[tokio::main(flavor = "current_thread")]
async fn main() -> AppResult {
    let config = Arc::new(env::load::<Config>()?);

    let channel = tonic::transport::Endpoint::from_shared(config.auth_service_url.clone())
        .map_err(|e| AppError::NotInitialized(e.to_string()))?
        .connect()
        .await?;

    let app_state = AppState {
        auth_service: AuthServiceClient::new(channel.clone()),
        session_service: SessionServiceClient::new(channel.clone()),
        user_service: UserServiceClient::new(channel),
        config: config.clone(),
    };

    let router = build_router(app_state);

    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| AppError::Bind {
            addr: addr.clone(),
            source: e,
        })?;

    axum::serve(listener, router).await?;

    Ok(())
}
