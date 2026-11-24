use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to load configuration from environment: {0}")]
    EnvConfigError(#[from] envy::Error),
}

pub fn load_from<T>(env_file: impl AsRef<std::path::Path>) -> Result<T, ConfigError>
where
    T: for<'de> Deserialize<'de>,
{
    let _ = dotenvy::from_path(env_file);
    Ok(envy::from_env::<T>()?)
}

pub fn load<T>() -> Result<T, ConfigError>
where
    T: for<'de> Deserialize<'de>,
{
    let _ = dotenvy::dotenv();
    Ok(envy::from_env::<T>()?)
}
