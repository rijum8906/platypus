use crate::extractors::request_context::RequestContext;
use crate::handlers::{add_auth_header, empty_request};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use common::error::api::ApiResult;
use contracts::auth_service::session::LogoutAllResponse;
use contracts::auth_service::session::SessionResponse;

use proto::auth_service::session::v1 as pb_session;

pub async fn logout(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let req = empty_request::<()>(&request_context, &headers);
    app_state.session_service.logout(req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn logout_all(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
) -> ApiResult<Json<LogoutAllResponse>> {
    let req = empty_request::<()>(&request_context, &headers);
    let resp = app_state.session_service.logout_all(req).await?;
    Ok(Json(resp.into()))
}

pub async fn sessions(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<SessionResponse>>> {
    let req = empty_request::<()>(&request_context, &headers);
    let resp = app_state.session_service.list_sessions(req).await?;
    let sessions = resp
        .into_inner()
        .sessions
        .into_iter()
        .map(SessionResponse::from)
        .collect();
    Ok(Json(sessions))
}

pub async fn revoke_session(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> ApiResult<StatusCode> {
    let mut req = tonic::Request::new(pb_session::RevokeSessionRequest { session_id });
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    app_state.session_service.revoke_session(req).await?;
    Ok(StatusCode::NO_CONTENT)
}
