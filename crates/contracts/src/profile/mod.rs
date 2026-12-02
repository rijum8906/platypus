use serde::{Deserialize, Serialize};

/// DTO to return when any user ask for other user's profile
#[derive(Debug, Serialize, Deserialize)]
pub struct ProfileResponse {
    pub name: String,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub timezone: String,
}
