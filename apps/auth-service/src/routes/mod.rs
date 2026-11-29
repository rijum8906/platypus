//! HTTP routing table.
//!
//! All routes are mounted here so the full surface of the service can be read in
//! one place; handlers themselves stay free of path knowledge, which also lets
//! integration tests build a router with an in-memory or test database.
//!
//! Does NOT belong here: request handling or middleware logic. A route maps a
//! path to a handler; anything else belongs to `handlers/` or `middlewares/`.

use axum::{
    Router,
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::{delete, get, post},
};

use crate::{handlers, middlewares::auth::require_auth, state::AppState};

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

/// Routes under the `/api/v1` prefix.
///
/// Kept separate from [`router`] so versioned endpoints can be grouped and
/// mounted without repeating the prefix.
fn api_v1(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(handlers::auth::register))
        .route("/auth/login", post(handlers::auth::login))
        .merge(authenticated_v1(state))
}

/// Routes that require a valid access token.
///
/// Kept as their own router because `route_layer` applies to every route in the
/// router it is called on — mounting the layer in [`api_v1`] would put
/// registration and login behind the very token they exist to mint.
fn authenticated_v1(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/logout", post(handlers::auth::logout))
        .route("/auth/sessions", get(handlers::auth::sessions))
        .route(
            "/auth/sessions/{session_id}",
            delete(handlers::auth::revoke_session),
        )
        .route_layer(middleware::from_fn_with_state(state, require_auth))
}
