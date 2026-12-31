//! gRPC implementation of the user service.

use std::sync::Arc;

use crate::config::Config;
use crate::grpc::{access_claims, parse_uuid, success};
use crate::services;
use crate::state::AppState;
use contracts::auth_service::auth::DeleteAccountRequest;
use proto::auth_service::user::v1 as pb_user;
use proto::auth_service::user::v1::user_service_server::UserService;
use proto::common::v1::SuccessResponse;
use sqlx::PgPool;
use tonic::{Request, Response, Status};

pub struct UserServiceImpl {
    config: Arc<Config>,
    pg_pool: PgPool,
}

impl UserServiceImpl {
    pub fn new(state: &AppState) -> Self {
        Self {
            config: state.config.clone(),
            pg_pool: state.db.clone(),
        }
    }
}

#[tonic::async_trait]
impl UserService for UserServiceImpl {
    async fn me(&self, request: Request<()>) -> Result<Response<pb_user::MeResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let resp = services::user::me(&self.pg_pool, self.config.clone(), claims).await?;
        Ok(resp.into())
    }

    async fn delete_me(
        &self,
        request: Request<pb_user::DeleteAccountRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let req: DeleteAccountRequest = request.into_inner().into();
        services::user::delete_me(&self.pg_pool, claims, req).await?;
        Ok(success())
    }

    async fn profile(
        &self,
        request: Request<pb_user::ProfileRequest>,
    ) -> Result<Response<pb_user::ProfileResponse>, Status> {
        let profile_id = parse_uuid("profile_id", &request.into_inner().profile_id)?;
        let resp = services::user::profile(&self.pg_pool, profile_id).await?;
        Ok(resp.into())
    }
}
