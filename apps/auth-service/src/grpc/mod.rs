//! gRPC service implementations.

pub mod auth;
pub mod session;
pub mod user;

use common::auth::AccessClaims;
use common::error::api::{ApiError, FieldError};
use common::request::RequestContext;
use jsonwebtoken::{DecodingKey, Validation, decode};
use proto::common::v1::SuccessResponse;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::config::Config;

pub(crate) fn success() -> Response<SuccessResponse> {
    Response::new(SuccessResponse { success: true })
}

pub(crate) fn request_context<T>(request: &Request<T>) -> Result<RequestContext, Status> {
    Ok(request.metadata().try_into()?)
}

pub(crate) fn access_claims<T>(
    request: &Request<T>,
    config: &Config,
) -> Result<AccessClaims, Status> {
    let header = request
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(Status::from(ApiError::MissingAuthorizationHeader))?;

    let token = header
        .strip_prefix("Bearer ")
        .ok_or(Status::from(ApiError::InvalidAuth))?;

    let key = DecodingKey::from_secret(config.access_jwt_secret.as_bytes())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("invalid JWT secret: {e}")))?;

    let data = decode::<AccessClaims>(token, &key, &Validation::default()).map_err(|e| match e
        .kind()
    {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => Status::from(ApiError::TokenExpired),
        _ => Status::from(ApiError::InvalidAuth),
    })?;

    if data.claims.kind != "access" {
        return Err(ApiError::TokenInvalid.into());
    }

    Ok(data.claims)
}

pub(crate) fn parse_uuid(field: &str, value: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value)
        .map_err(|_| ApiError::Validation(vec![FieldError::new(field, "not a valid UUID")]).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_uuid_returns_error() {
        let uuid = parse_uuid("profile_id", "profile-id");
        assert!(uuid.is_err());
    }
}