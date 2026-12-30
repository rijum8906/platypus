//! Bearer-token middleware: verifies the access JWT and stores its claims.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use common::auth::AccessClaims as CommonAccessClaims;
use common::error::api::ApiError;
use jsonwebtoken::{DecodingKey, Validation, decode};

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

    let key = DecodingKey::from_secret(state.config.access_jwt_secret.as_bytes())
        .map_err(ApiError::internal)?;

    let data = decode::<CommonAccessClaims>(token, &key, &Validation::default()).map_err(|e| {
        match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => ApiError::TokenExpired,
            _ => ApiError::InvalidAuth,
        }
    })?;

    if data.claims.kind != "access" {
        return Err(ApiError::TokenInvalid);
    }

    req.extensions_mut().insert(AccessClaims(data.claims));
    Ok(next.run(req).await)
}
