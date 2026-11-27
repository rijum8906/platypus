//! Environment-backed configuration.
//!
//! Services describe their settings as a `serde` struct and hand the type to
//! [`load`] or [`load_from`]; `envy` maps each uppercase environment variable to
//! the field of the same name.

use serde::Deserialize;

/// Failure while reading configuration from the environment.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A required variable is missing or cannot be parsed into its field type.
    #[error("failed to load configuration from environment: {0}")]
    EnvConfigError(#[from] envy::Error),
}

/// Loads configuration from an explicit dotenv file, then the environment.
///
/// A missing or unreadable file is ignored on purpose: in containers the values
/// come from the real environment and no `.env` exists, which is not an error.
/// Variables already set in the process win over the file.
///
/// # Errors
///
/// Returns [`ConfigError::EnvConfigError`] when a required variable is missing or
/// has the wrong type.
pub fn load_from<T>(env_file: impl AsRef<std::path::Path>) -> Result<T, ConfigError>
where
    T: for<'de> Deserialize<'de>,
{
    let _ = dotenvy::from_path(env_file);
    Ok(envy::from_env::<T>()?)
}

/// Loads configuration from the default `.env` in the working directory, then
/// the environment.
///
/// # Errors
///
/// Returns [`ConfigError::EnvConfigError`] when a required variable is missing or
/// has the wrong type.
pub fn load<T>() -> Result<T, ConfigError>
where
    T: for<'de> Deserialize<'de>,
{
    let _ = dotenvy::dotenv();
    Ok(envy::from_env::<T>()?)
}
