use crate::handlers::{add_auth_header, empty_request};
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use crate::extractors::request_context::RequestContext;
use common::error::api::ApiResult;
use contracts::auth_service::auth::{
    AuthResponse, DisableMfaRequest, EnableTotpRequest, EnableTotpResponse, RecoveryCodesRequest,
    RecoveryCodesResponse, SetupTotpResponse, VerifyMfaRequest,
};
use proto::auth_service::auth::v1 as pb;

pub async fn setup_totp(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
) -> ApiResult<Json<SetupTotpResponse>> {
    let req = empty_request::<()>(&request_context, &headers);
    let resp = app_state.auth_service.setup_totp(req).await?;
    Ok(Json(resp.into()))
}

pub async fn enable_totp(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(enable_request): Json<EnableTotpRequest>,
) -> ApiResult<Json<EnableTotpResponse>> {
    let mut req: tonic::Request<pb::EnableTotpRequest> = enable_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    let resp = app_state.auth_service.enable_totp(req).await?;
    Ok(Json(resp.into()))
}

pub async fn verify_mfa(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    Json(verify_request): Json<VerifyMfaRequest>,
) -> ApiResult<Json<AuthResponse>> {
    let mut req: tonic::Request<pb::VerifyMfaRequest> = verify_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let resp = app_state.auth_service.verify_mfa(req).await?;
    Ok(Json(resp.into()))
}

pub async fn disable_mfa(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(disable_request): Json<DisableMfaRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb::DisableMfaRequest> = disable_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    app_state.auth_service.disable_mfa(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn recovery_codes(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(recovery_request): Json<RecoveryCodesRequest>,
) -> ApiResult<Json<RecoveryCodesResponse>> {
    let mut req: tonic::Request<pb::RecoveryCodesRequest> = recovery_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    let resp = app_state.auth_service.recovery_codes(req).await?;
    Ok(Json(resp.into()))
}
