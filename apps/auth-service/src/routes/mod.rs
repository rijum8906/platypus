//! HTTP routing table.
//!
//! All routes are mounted here so the full surface of the service can be read in
//! one place; handlers themselves stay free of path knowledge, which also lets
//! integration tests build a router with an in-memory or test database.
//!
//! Does NOT belong here: request handling or middleware logic. A route maps a
//! path to a handler; anything else belongs to `handlers/` or `middlewares/`.

mod v1;

use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};

use crate::{routes::v1::api_v1, state::AppState};

/// Liveness probe used by container orchestration.
async fn health() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

/// Builds the complete router with `state` attached.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", api_v1(state.clone()))
        .with_state(state)
}
