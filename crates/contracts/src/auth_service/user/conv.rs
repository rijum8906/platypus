use crate::auth_service::user::ProfileResponse;
use proto::auth_service::auth::v1 as pb;

impl From<pb::ProfileResponse> for ProfileResponse {
    fn from(value: pb::ProfileResponse) -> Self {
        Self {
            name: value.name,
            about: value.about,
            avatar_url: value.avatar_url,
        }
    }
}

impl From<ProfileResponse> for pb::ProfileResponse {
    fn from(value: ProfileResponse) -> Self {
        Self {
            name: value.name,
            about: value.about,
            avatar_url: value.avatar_url,
        }
    }
}