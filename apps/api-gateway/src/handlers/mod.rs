use crate::extractors::request_context::RequestContext;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use tonic::metadata::MetadataValue;

pub mod auth;
pub mod session;
pub mod user;

pub(crate) fn add_auth_header<T>(
    mut req: tonic::Request<T>,
    headers: &HeaderMap,
) -> tonic::Request<T> {
    if let Some(value) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| MetadataValue::try_from(v).ok())
    {
        req.metadata_mut().insert("authorization", value);
    }
    req
}

pub(crate) fn empty_request<T>(
    request_context: &RequestContext,
    headers: &HeaderMap,
) -> tonic::Request<T>
where
    T: Default,
{
    let mut req = tonic::Request::new(T::default());
    request_context.insert_into_metadata(req.metadata_mut());
    add_auth_header(req, headers)
}
