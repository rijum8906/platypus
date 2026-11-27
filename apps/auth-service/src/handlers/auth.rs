use axum::{Json, extract::State};
use common::error::api::ApiResult;
use contracts::auth::login::{LoginRequest, LoginResponse};

use crate::{services, state::AppState};

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let resp = services::auth::login(&state.db, &state.config, req).await?;
    Ok(Json(resp))
}
