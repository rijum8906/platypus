use std::sync::Arc;

use proto::auth_service::auth::v1::auth_service_client::AuthServiceClient;
use proto::auth_service::auth::v1::session_service_client::SessionServiceClient;
use proto::auth_service::auth::v1::user_service_client::UserServiceClient;

use crate::config::Config;

#[derive(Debug, Clone)]
pub struct AppState {
    pub auth_service: AuthServiceClient<tonic::transport::Channel>,
    pub session_service: SessionServiceClient<tonic::transport::Channel>,
    pub user_service: UserServiceClient<tonic::transport::Channel>,
    pub config: Arc<Config>,
}
