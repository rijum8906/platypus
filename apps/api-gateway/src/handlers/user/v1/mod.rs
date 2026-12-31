use crate::extractors::request_context::RequestContext;
use crate::handlers::{add_auth_header, empty_request};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use common::error::api::ApiResult;
use contracts::auth_service::auth::{DeleteAccountRequest, MeResponse};
use contracts::auth_service::user::ProfileResponse;
use proto::auth_service::user::v1 as pb_user;

pub async fn me(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
) -> ApiResult<Json<MeResponse>> {
    let req = empty_request::<()>(&request_context, &headers);
    let resp = app_state.user_service.me(req).await?;
    Ok(Json(resp.into()))
}

pub async fn delete_me(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(delete_request): Json<DeleteAccountRequest>,
) -> ApiResult<StatusCode> {
    let mut req: tonic::Request<pb_user::DeleteAccountRequest> = delete_request.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    app_state.user_service.delete_me(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn profile(
    State(mut app_state): State<AppState>,
    Path(profile_id): Path<String>,
) -> ApiResult<Json<ProfileResponse>> {
    let req = tonic::Request::new(pb_user::ProfileRequest { profile_id });
    let resp = app_state.user_service.profile(req).await?;
    Ok(Json(resp.into()))
}
