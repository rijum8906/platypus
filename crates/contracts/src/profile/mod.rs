//! Request and response bodies for profile endpoints.
//!
//! These types are the wire format: a renamed field is a breaking API change.
//! Only fields that may be shown to other users belong here; internal columns
//! such as `user_id` stay in the service.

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
