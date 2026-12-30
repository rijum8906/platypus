use proto::auth_service::auth::v1 as pb;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct LogoutAllResponse {
    pub device_count: usize,
}

impl From<pb::LogoutAllResponse> for LogoutAllResponse {
    fn from(value: pb::LogoutAllResponse) -> Self {
        Self {
            device_count: value.device_count as usize,
        }
    }
}

impl From<LogoutAllResponse> for pb::LogoutAllResponse {
    fn from(value: LogoutAllResponse) -> Self {
        Self {
            device_count: value.device_count as u32,
        }
    }
}

impl From<tonic::Response<pb::LogoutAllResponse>> for LogoutAllResponse {
    fn from(value: tonic::Response<pb::LogoutAllResponse>) -> Self {
        value.into_inner().into()
    }
}

impl From<LogoutAllResponse> for tonic::Response<pb::LogoutAllResponse> {
    fn from(value: LogoutAllResponse) -> Self {
        tonic::Response::new(value.into())
    }
}