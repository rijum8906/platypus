//! Tracing subscriber setup shared by all services.

use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

/// Installs the global tracing subscriber.
///
/// The filter comes from `RUST_LOG` and falls back to `info`. Initialisation is
/// best-effort: if another subscriber is already installed (tests calling this
/// twice, for example) the error is ignored instead of panicking, and the
/// remaining log line simply goes to whichever subscriber won.
pub fn init(service_name: &str) {
    let _ = tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .try_init();
    tracing::info!(service = service_name, "logging initialized");
}
