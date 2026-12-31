use std::sync::Arc;

use api_gateway::config::Config;
use api_gateway::middlewares::rate_limit::RateLimiter;
use api_gateway::routes::build_router;
use api_gateway::state::AppState;
use common::config::env;
use common::error::app::{AppError, AppResult};
use proto::auth_service::auth::v1::auth_service_client::AuthServiceClient;
use proto::auth_service::session::v1::session_service_client::SessionServiceClient;
use proto::auth_service::user::v1::user_service_client::UserServiceClient;

#[tokio::main]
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
        rate_limiter: RateLimiter::new(),
    };

    let router = build_router(app_state);

    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| AppError::Bind {
            addr: addr.clone(),
            source: e,
        })?;

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}
