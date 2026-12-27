use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct LogoutAllResponse {
    pub device_count: usize,
}