use std::sync::Arc;

use crate::config::Config;
use crate::middlewares::rate_limit::RateLimiter;
use proto::auth_service::auth::v1::auth_service_client::AuthServiceClient;
use proto::auth_service::session::v1::session_service_client::SessionServiceClient;
use proto::auth_service::user::v1::user_service_client::UserServiceClient;

#[derive(Debug, Clone)]
pub struct AppState {
    pub auth_service: AuthServiceClient<tonic::transport::Channel>,
    pub session_service: SessionServiceClient<tonic::transport::Channel>,
    pub user_service: UserServiceClient<tonic::transport::Channel>,
    pub config: Arc<Config>,
    pub rate_limiter: RateLimiter,
}
