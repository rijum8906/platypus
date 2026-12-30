use std::ops::Deref;

use axum::{extract::FromRequestParts, http::request::Parts};
use common::auth::AccessClaims as CommonAccessClaims;
use common::error::api::ApiError;

#[derive(Debug, Clone)]
pub struct AccessClaims(pub CommonAccessClaims);

impl Deref for AccessClaims {
    type Target = CommonAccessClaims;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for AccessClaims
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AccessClaims>()
            .cloned()
            .ok_or(ApiError::MissingAuthorizationHeader)
    }
}
