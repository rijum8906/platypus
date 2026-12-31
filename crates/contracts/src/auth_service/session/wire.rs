use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct LogoutAllResponse {
    pub device_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionResponse {
    pub id: String,
    pub user_agent: Option<String>,
    pub device_id: Option<String>,
    pub peer_ip: String,
    pub created_at: String,
    pub expires_at: String,
    pub current: bool,
}
