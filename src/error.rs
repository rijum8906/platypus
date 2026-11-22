#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Internal Error: {0}")]
    Internal(String),
}
