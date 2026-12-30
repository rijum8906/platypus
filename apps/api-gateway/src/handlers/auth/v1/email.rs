use crate::handlers::{add_auth_header, empty_request};
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use crate::extractors::request_context::RequestContext;
use common::error::api::ApiResult;
use contracts::auth_service::auth::{
    ChangeEmailConfirmRequest, ChangeEmailRequest, EmailVerifyRequest,
};
use proto::auth_service::auth::v1 as pb;

pub async fn change_email(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(change_request): Json<ChangeEmailRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::ChangeEmailRequest> = change_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    app_state.auth_service.change_email(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn confirm_change_email(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(confirm_request): Json<ChangeEmailConfirmRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::ChangeEmailConfirmRequest> = confirm_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    app_state.auth_service.confirm_change_email(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn request_email_verification(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let req = empty_request::<()>(&request_context, &headers);
    app_state
        .auth_service
        .request_email_verification(req)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn verify_email(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(verify_request): Json<EmailVerifyRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::EmailVerifyRequest> = verify_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    app_state.auth_service.email_verify(req).await?;
    Ok(StatusCode::NO_CONTENT)
}
