//! /api/v1/auth

use axum::{
    Router, middleware,
    routing::{delete, get, post},
};

use crate::{handlers, middlewares, state::AppState};

/// Router under /api/v1/auth
pub fn api_v1_auth(state: AppState) -> Router<AppState> {
    let private = Router::new()
        .route("/logout", post(handlers::auth::logout))
        .route("/sessions", get(handlers::auth::sessions))
        .route(
            "/sessions/{session_id}",
            delete(handlers::auth::revoke_session),
        )
        .route_layer(middleware::from_fn_with_state(
            state,
            middlewares::auth::require_auth,
        ));

    Router::new()
        .route("/register", post(handlers::auth::register))
        .route("/login", post(handlers::auth::login))
        .merge(private)
}
