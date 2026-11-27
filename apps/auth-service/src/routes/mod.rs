//! HTTP routing table.
//!
//! All routes are mounted here so the full surface of the service can be read in
//! one place; handlers themselves stay free of path knowledge, which also lets
//! integration tests build a router with an in-memory or test database.

use axum::{
    Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};

use crate::{handlers, state::AppState};

/// Liveness probe used by container orchestration.
async fn health() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

/// Builds the complete router with `state` attached.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", api_v1())
        .with_state(state)
}

/// Routes under the `/api/v1` prefix.
///
/// Kept separate from [`router`] so versioned endpoints can be grouped and
/// mounted without repeating the prefix.
fn api_v1() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(handlers::auth::register))
        .route("/auth/login", post(handlers::auth::login))
}
