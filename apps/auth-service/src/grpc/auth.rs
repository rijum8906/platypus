//! gRPC implementation of the auth service.

use std::sync::Arc;

use contracts::auth_service::auth::{
    ChangeEmailConfirmRequest, ChangeEmailRequest, DisableMfaRequest, EmailVerifyRequest,
    EnableTotpRequest, ForgotPasswordRequest, LoginRequest, PasswordChangeRequest,
    PasswordResetRequest, RecoveryCodesRequest, RefreshRequest, RegisterRequest, VerifyMfaRequest,
};
use proto::auth_service::auth::v1 as pb;
use proto::auth_service::auth::v1::auth_service_server::AuthService;
use proto::common::v1::SuccessResponse;
use sqlx::PgPool;
use tonic::{Request, Response, Status};

use crate::config::Config;
use crate::grpc::{access_claims, request_context, success};
use crate::services;
use crate::state::AppState;
use proto::auth_service::common::v1 as pb_common;

pub struct AuthServiceImpl {
    config: Arc<Config>,
    pg_pool: PgPool,
}

impl AuthServiceImpl {
    pub fn new(state: &AppState) -> Self {
        Self {
            config: state.config.clone(),
            pg_pool: state.db.clone(),
        }
    }
}

#[tonic::async_trait]
impl AuthService for AuthServiceImpl {
    async fn login(
        &self,
        request: Request<pb::LoginRequest>,
    ) -> Result<Response<pb::LoginResponse>, Status> {
        let ctx = request_context(&request)?;
        let req: LoginRequest = request.into_inner().into();
        let resp = services::auth::login(&self.pg_pool, self.config.clone(), req, ctx).await?;
        Ok(resp.into())
    }

    async fn register(
        &self,
        request: Request<pb::RegisterRequest>,
    ) -> Result<Response<pb_common::AuthResponse>, Status> {
        let ctx = request_context(&request)?;
        let req: RegisterRequest = request.into_inner().into();
        let resp = services::auth::register(&self.pg_pool, self.config.clone(), req, ctx).await?;
        Ok(resp.into())
    }

    async fn refresh(
        &self,
        request: Request<pb::RefreshRequest>,
    ) -> Result<Response<pb::RefreshResponse>, Status> {
        let req: RefreshRequest = request.into_inner().into();
        let resp = services::auth::refresh(&self.pg_pool, self.config.clone(), req).await?;
        Ok(resp.into())
    }

    async fn change_password(
        &self,
        request: Request<pb::PasswordChangeRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let req: PasswordChangeRequest = request.into_inner().into();
        services::auth::change_password(&self.pg_pool, self.config.clone(), claims, req).await?;
        Ok(success())
    }

    async fn forgot_password(
        &self,
        request: Request<pb::ForgotPasswordRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let ctx = request_context(&request)?;
        let req: ForgotPasswordRequest = request.into_inner().into();
        services::auth::forgot_password(&self.pg_pool, self.config.clone(), ctx, req).await?;
        Ok(success())
    }

    async fn reset_password(
        &self,
        request: Request<pb::PasswordResetRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let ctx = request_context(&request)?;
        let req: PasswordResetRequest = request.into_inner().into();
        services::auth::reset_password(&self.pg_pool, self.config.clone(), ctx, req).await?;
        Ok(success())
    }

    async fn change_email(
        &self,
        request: Request<pb::ChangeEmailRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let req: ChangeEmailRequest = request.into_inner().into();
        services::auth::change_email(&self.pg_pool, self.config.clone(), claims, req).await?;
        Ok(success())
    }

    async fn confirm_change_email(
        &self,
        request: Request<pb::ChangeEmailConfirmRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let req: ChangeEmailConfirmRequest = request.into_inner().into();
        services::auth::confirm_change_email(&self.pg_pool, self.config.clone(), req).await?;
        Ok(success())
    }

    async fn request_email_verification(
        &self,
        request: Request<()>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        services::auth::request_email_verification(&self.pg_pool, self.config.clone(), claims)
            .await?;
        Ok(success())
    }

    async fn email_verify(
        &self,
        request: Request<pb::EmailVerifyRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let req: EmailVerifyRequest = request.into_inner().into();
        services::auth::verify_email(&self.pg_pool, self.config.clone(), req).await?;
        Ok(success())
    }

    async fn setup_totp(
        &self,
        request: Request<()>,
    ) -> Result<Response<pb::SetupTotpResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let resp = services::auth::setup_totp(&self.pg_pool, self.config.clone(), claims).await?;
        Ok(resp.into())
    }

    async fn enable_totp(
        &self,
        request: Request<pb::EnableTotpRequest>,
    ) -> Result<Response<pb::EnableTotpResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let req: EnableTotpRequest = request.into_inner().into();
        let resp =
            services::auth::enable_totp(&self.pg_pool, self.config.clone(), claims, req).await?;
        Ok(resp.into())
    }

    async fn verify_mfa(
        &self,
        request: Request<pb::VerifyMfaRequest>,
    ) -> Result<Response<pb_common::AuthResponse>, Status> {
        let ctx = request_context(&request)?;
        let req: VerifyMfaRequest = request.into_inner().into();
        let resp = services::auth::verify_mfa(&self.pg_pool, self.config.clone(), req, ctx).await?;
        Ok(resp.into())
    }

    async fn disable_mfa(
        &self,
        request: Request<pb::DisableMfaRequest>,
    ) -> Result<Response<SuccessResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let req: DisableMfaRequest = request.into_inner().into();
        services::auth::disable_mfa(&self.pg_pool, self.config.clone(), claims, req).await?;
        Ok(success())
    }

    async fn recovery_codes(
        &self,
        request: Request<pb::RecoveryCodesRequest>,
    ) -> Result<Response<pb::RecoveryCodesResponse>, Status> {
        let claims = access_claims(&request, &self.config)?;
        let req: RecoveryCodesRequest = request.into_inner().into();
        let resp =
            services::auth::recovery_codes(&self.pg_pool, self.config.clone(), claims, req).await?;
        Ok(resp.into())
    }
}
