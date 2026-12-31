use crate::auth_service::user::ProfileResponse;
use proto::auth_service::user::v1 as pb_user;

impl From<pb_user::ProfileResponse> for ProfileResponse {
    fn from(value: pb_user::ProfileResponse) -> Self {
        Self {
            name: value.name,
            about: value.about,
            avatar_url: value.avatar_url,
        }
    }
}

impl From<ProfileResponse> for pb_user::ProfileResponse {
    fn from(value: ProfileResponse) -> Self {
        Self {
            name: value.name,
            about: value.about,
            avatar_url: value.avatar_url,
        }
    }
}
