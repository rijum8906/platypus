//! Bearer-token middleware: verifies the access JWT and stores its claims.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use common::auth::AccessClaims as CommonAccessClaims;
use common::auth::jwt::decode_token;
use common::error::api::ApiError;

use crate::extractors::access_claims::AccessClaims;
use crate::state::AppState;

pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::MissingAuthorizationHeader)?;

    let token = header
        .strip_prefix("Bearer ")
        .ok_or(ApiError::InvalidAuth)?;

    let claims = decode_token::<CommonAccessClaims>(token, &state.config.access_jwt_secret)
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => ApiError::TokenExpired,
            _ => ApiError::InvalidAuth,
        })?;

    if claims.kind != "access" {
        return Err(ApiError::TokenInvalid);
    }

    req.extensions_mut().insert(AccessClaims(claims));
    Ok(next.run(req).await)
}
