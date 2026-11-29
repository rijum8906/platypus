//! Per-request connection metadata: user agent, peer IP, claimed IP, device id.
//!
//! Extraction is infallible: a missing header becomes `None` and a missing
//! [`ConnectInfo`] falls back to the unspecified address, so every handler can
//! depend on a `RequestContext` existing.
//!
//! Does NOT belong here: deciding whether a client-supplied IP may be trusted.
//! That decision is [`RequestContext::effective_ip`], and it needs the configured
//! `trusted_proxies`; callers must not read `claimed_ip` directly for security
//! checks.

use std::net::{IpAddr, Ipv4Addr};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{
        header::{HeaderName, USER_AGENT},
        request::Parts,
    },
};
use sqlx::types::ipnetwork::IpNetwork;
use std::net::SocketAddr;

const X_DEVICE_ID: HeaderName = HeaderName::from_static("x-device-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Everything the service needs to know about *where* a request came from.
///
/// Built by a single `FromRequestParts` impl so handlers don't repeat
/// three header lookups and a `ConnectInfo` unwrap.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// User-Agent header value, if present and UTF-8.
    pub user_agent: Option<String>,
    /// TCP peer address — the only IP you can verify.
    pub peer_ip: IpAddr,
    /// IP the client *claims* to be, via X-Forwarded-For. May equal peer_ip
    /// when no proxy is in front. Never trust without checking peer_ip.
    pub claimed_ip: Option<IpAddr>,
    /// Client-supplied device id (`X-Device-Id`), if any. Opaque string;
    /// the service validates/normalizes it.
    pub device_id: Option<String>,
}

impl RequestContext {
    /// The IP to use for audit/rate-limiting under `trusted_proxies`.
    ///
    /// Returns `claimed_ip` only when `peer_ip` is inside one of the given
    /// CIDR ranges; otherwise returns `peer_ip` (never trust a header from
    /// an untrusted peer).
    pub fn effective_ip(&self, trusted_proxies: &[IpNetwork]) -> IpAddr {
        if let Some(claimed) = self.claimed_ip
            && trusted_proxies.iter().any(|net| net.contains(self.peer_ip))
        {
            return claimed;
        }
        self.peer_ip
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

        let claimed_ip = parts
            .headers
            .get(&X_FORWARDED_FOR)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse().ok());

        let device_id = parts
            .headers
            .get(&X_DEVICE_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        Ok(RequestContext {
            user_agent,
            peer_ip,
            claimed_ip,
            device_id,
        })
    }
}
