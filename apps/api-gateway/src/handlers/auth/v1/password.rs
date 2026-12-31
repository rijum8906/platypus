use crate::extractors::request_context::RequestContext;
use crate::handlers::add_auth_header;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use common::error::api::ApiResult;
use contracts::auth_service::auth::{
    ForgotPasswordRequest, PasswordChangeRequest, PasswordResetRequest,
};
use proto::auth_service::auth::v1 as pb;

pub async fn change_password(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(change_request): Json<PasswordChangeRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::PasswordChangeRequest> = change_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    app_state.auth_service.change_password(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn forgot_password(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(forgot_request): Json<ForgotPasswordRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::ForgotPasswordRequest> = forgot_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    app_state.auth_service.forgot_password(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reset_password(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(reset_request): Json<PasswordResetRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::PasswordResetRequest> = reset_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    app_state.auth_service.reset_password(req).await?;
    Ok(StatusCode::NO_CONTENT)
}
