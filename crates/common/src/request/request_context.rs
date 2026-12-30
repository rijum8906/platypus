//! Per-request connection metadata: user agent, peer IP, claimed IP, device id.

use std::net::IpAddr;
use std::str::FromStr;

use tonic::metadata::MetadataMap;

use crate::error::api::ApiError;

/// Everything the service needs to know about *where* a request came from.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// User-Agent header value, if present and UTF-8.
    pub user_agent: Option<String>,
    /// TCP peer address — the only IP you can verify.
    pub peer_ip: IpAddr,
    /// Client-supplied device id (`X-Device-Id`), if any.
    pub device_id: Option<String>,
}

impl RequestContext {
    pub fn insert_into_metadata(&self, md: &mut MetadataMap) {
        let mut put = |k: &'static str, v: &Option<String>| {
            if let Some(v) = v {
                if let Ok(mv) = tonic::metadata::MetadataValue::try_from(v.as_str()) {
                    md.insert(k, mv);
                }
            }
        };
        put("user-agent", &self.user_agent);
        put("x-device-id", &self.device_id);
        put("x-forwarded-for", &Some(self.peer_ip.to_string()));
    }

    /// Rebuilds the context from gRPC metadata written by [`Self::insert_into_metadata`].
    pub fn get_from_metadata(md: &MetadataMap) -> Self {
        let get = |key: &str| {
            md.get(key)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };

        let user_agent = get("user-agent");
        let device_id = get("x-device-id");
        let peer_ip = get("x-forwarded-for")
            .and_then(|v| IpAddr::from_str(&v).ok())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        Self {
            user_agent,
            device_id,
            peer_ip,
        }
    }
}

impl TryFrom<&MetadataMap> for RequestContext {
    type Error = ApiError;

    fn try_from(value: &MetadataMap) -> Result<Self, Self::Error> {
        Ok(Self::get_from_metadata(value))
    }
}
