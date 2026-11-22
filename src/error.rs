#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Internal Error: {0}")]
    Internal(String),

    #[error("Io Error: {0}")]
    Io(#[from] std::io::Error),
}
