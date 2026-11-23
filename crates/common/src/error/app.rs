use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Serialize, Deserialize)]
pub enum AppError {
    #[error("Missing config: {0}")]
    MissingConfig(String),
    // TODO: add more
}
