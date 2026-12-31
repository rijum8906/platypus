//! gRPC implementation of the session service.

use std::sync::Arc;

use crate::config::Config;
use crate::grpc::{access_claims, parse_uuid, success};
use crate::services;
use crate::state::AppState;
use proto::auth_service::session::v1 as pb_session;
use proto::auth_service::session::v1::session_service_server::SessionService;
use proto::common::v1::SuccessResponse;
use sqlx::PgPool;
use tonic::{Request, Response, Status};

pub struct SessionServiceImpl {
    config: Arc<Config>,
    pg_pool: PgPool,
}

impl SessionServiceImpl {
    pub fn new(state: &AppState) -> Self {
        Self {
            config: state.config.clone(),
            pg_pool: state.db.clone(),
        }
    }
}

#[tonic::async_trait]
impl SessionService for SessionServiceImpl {
    async fn logout(&self, request: Request<()>) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        services::session::logout(&self.pg_pool, claims).await?;
        Ok(success())
    }

    async fn logout_all(
        &self,
        request: Request<()>,
    ) -> Result<Response<pb_session::LogoutAllResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let resp = services::session::logout_all(&self.pg_pool, claims).await?;
        Ok(resp.into())
    }

    async fn list_sessions(
        &self,
        request: Request<()>,
    ) -> Result<Response<pb_session::ListSessionsResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let sessions = services::session::list_sessions(&self.pg_pool, claims).await?;
        let sessions = sessions
            .into_iter()
            .map(pb_session::SessionResponse::from)
            .collect();
        Ok(Response::new(pb_session::ListSessionsResponse { sessions }))
    }

    async fn revoke_session(
        &self,
        request: Request<pb_session::RevokeSessionRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let session_id = parse_uuid("session_id", &request.into_inner().session_id)?;
        services::session::revoke_session(&self.pg_pool, claims, session_id).await?;
        Ok(success())
    }
}
