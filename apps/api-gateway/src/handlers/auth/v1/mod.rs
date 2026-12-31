use crate::extractors::request_context::RequestContext;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use common::error::api::ApiResult;
use contracts::auth_service::auth::{
    AuthResponse, LoginRequest, LoginResponse, RefreshRequest, RefreshResponse, RegisterRequest,
};
use proto::auth_service::auth::v1 as pb;

pub mod email;
pub mod mfa;
pub mod password;

pub async fn register(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(register_request): Json<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<AuthResponse>)> {
    let mut req: tonic::Request<pb::RegisterRequest> = register_request.into();

    request_context.insert_into_metadata(req.metadata_mut());

    let resp = app_state.auth_service.register(req).await?;

    Ok((StatusCode::CREATED, Json(resp.into())))
}

pub async fn login(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(login_request): Json<LoginRequest>,
) -> ApiResult<(StatusCode, Json<LoginResponse>)> {
    let mut req: tonic::Request<pb::LoginRequest> = login_request.into();

    request_context.insert_into_metadata(req.metadata_mut());

    let resp = app_state.auth_service.login(req).await?;

    Ok((StatusCode::OK, Json(resp.into())))
}

pub async fn refresh(
    State(mut app_state): State<AppState>,
    Json(refresh_request): Json<RefreshRequest>,
) -> ApiResult<Json<RefreshResponse>> {
    let req: tonic::Request<pb::RefreshRequest> = refresh_request.into();
    let resp = app_state.auth_service.refresh(req).await?;
    Ok(Json(resp.into()))
}
