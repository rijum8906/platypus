use serde::{Deserialize, Serialize};

/// DTO to return when any user ask for other user's user
#[derive(Debug, Serialize, Deserialize)]
pub struct ProfileResponse {
    /// Profile name.
    pub name: String,
    /// Free-text description written by the user, if any.
    pub about: Option<String>,
    /// Link to the user picture, if any.
    pub avatar_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateMe {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub about: Option<String>,
    pub avatar_url: Option<String>,
}
