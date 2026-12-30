use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::{Deref, DerefMut};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{
        header::{HeaderName, USER_AGENT},
        request::Parts,
    },
};
use common::request::RequestContext as CommonRequestContext;

const X_DEVICE_ID: HeaderName = HeaderName::from_static("x-device-id");

#[derive(Debug, Clone)]
pub struct RequestContext(pub CommonRequestContext);

impl Deref for RequestContext {
    type Target = CommonRequestContext;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RequestContext {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S> FromRequestParts<S> for RequestContext
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        let user_agent = parts
            .headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let device_id = parts
            .headers
            .get(&X_DEVICE_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        Ok(Self(CommonRequestContext {
            user_agent,
            peer_ip,
            device_id,
        }))
    }
}
