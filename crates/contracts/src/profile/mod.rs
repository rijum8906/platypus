use serde::{Deserialize, Serialize};

/// DTO to return when any user ask for other user's profile
#[derive(Debug, Serialize, Deserialize)]
pub struct ProfileResponse {
    pub name: String,
    pub about: Option<String>,
    pub avatar_url: Option<String>,
}
