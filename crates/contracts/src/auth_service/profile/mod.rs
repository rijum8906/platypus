//! Request and response bodies for profile endpoints.
//!
//! These types are the wire format: a renamed field is a breaking API change.
//! Only fields that may be shown to other users belong here; internal columns
//! such as `user_id` stay in the service.

use proto::auth_service::auth::v1 as pb;
use serde::{Deserialize, Serialize};

/// DTO to return when any user ask for other user's profile
#[derive(Debug, Serialize, Deserialize)]
pub struct ProfileResponse {
    /// Profile name.
    pub name: String,
    /// Free-text description written by the user, if any.
    pub about: Option<String>,
    /// Link to the profile picture, if any.
    pub avatar_url: Option<String>,
}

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

impl From<tonic::Response<pb::ProfileResponse>> for ProfileResponse {
    fn from(value: tonic::Response<pb::ProfileResponse>) -> Self {
        value.into_inner().into()
    }
}

impl From<ProfileResponse> for tonic::Response<pb::ProfileResponse> {
    fn from(value: ProfileResponse) -> Self {
        tonic::Response::new(value.into())
    }
}
