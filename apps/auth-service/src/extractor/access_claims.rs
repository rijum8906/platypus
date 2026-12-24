//! Exposes verified access-token claims as a handler extractor.
//!
//! The claims are put into the request extensions by
//! [`crate::middlewares::auth::require_auth`]; this extractor only reads them, so
//! a handler that depends on it cannot run before that middleware has passed.

use axum::{extract::FromRequestParts, http::request::Parts};
use common::error::api::ApiError;

use crate::middlewares::auth::AccessClaims;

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
