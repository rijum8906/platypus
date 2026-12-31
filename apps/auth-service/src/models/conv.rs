//! Conversions from database rows to API response types.

use contracts::auth_service::auth::{MyProfileResponse, MyUserResponse};
use contracts::auth_service::session::SessionResponse;

use super::{Profile, Session, User};

impl From<Profile> for MyProfileResponse {
    fn from(value: Profile) -> Self {
        Self {
            id: value.id,
            name: value.name,
            about: value.about,
            display_name: value.display_name,
            avatar_url: value.avatar_url,
            updated_at: value.updated_at,
        }
    }
}

impl From<User> for MyUserResponse {
    fn from(value: User) -> Self {
        Self {
            id: value.id,
            email: value.email,
            username: value.username,
            email_verified_at: value.email_verified_at,
            updated_at: value.updated_at,
            created_at: value.created_at,
        }
    }
}

impl From<&Session> for SessionResponse {
    fn from(value: &Session) -> Self {
        Self {
            id: value.id.into(),
            created_at: value.created_at.to_rfc2822().into(),
            expires_at: value.expires_at.to_rfc2822().into(),
            peer_ip: value.peer_ip.ip().to_string(),
            device_id: value.device_id.clone(),
            user_agent: value.user_agent.clone(),
            current: false,
        }
    }
}
