use crate::auth_service::auth::{from_pb_timestamp, parse_timestamp};
use crate::auth_service::session::wire::{LogoutAllResponse, SessionResponse};
use proto::auth_service::session::v1 as pb_session;

impl From<pb_session::SessionResponse> for SessionResponse {
    fn from(v: pb_session::SessionResponse) -> Self {
        Self {
            id: v.id,
            user_agent: v.user_agent,
            device_id: v.device_id,
            peer_ip: v.peer_ip,
            created_at: from_pb_timestamp(v.created_at).to_rfc3339(),
            expires_at: from_pb_timestamp(v.expires_at).to_rfc3339(),
            current: v.current,
        }
    }
}
impl From<SessionResponse> for pb_session::SessionResponse {
    fn from(v: SessionResponse) -> Self {
        Self {
            id: v.id,
            user_agent: v.user_agent,
            device_id: v.device_id,
            peer_ip: v.peer_ip,
            created_at: Some(parse_timestamp(&v.created_at)),
            expires_at: Some(parse_timestamp(&v.expires_at)),
            current: v.current,
        }
    }
}

impl From<pb_session::LogoutAllResponse> for LogoutAllResponse {
    fn from(value: pb_session::LogoutAllResponse) -> Self {
        Self {
            device_count: value.device_count as usize,
        }
    }
}

impl From<LogoutAllResponse> for pb_session::LogoutAllResponse {
    fn from(value: LogoutAllResponse) -> Self {
        Self {
            device_count: value.device_count as u32,
        }
    }
}
