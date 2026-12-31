use crate::handlers;
use crate::middlewares;
use crate::state::AppState;
use axum::Router;
use axum::middleware;
use axum::routing::{delete, get, post};

pub fn session_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/sessions", get(handlers::session::v1::sessions))
        .route("/sessions/logout", post(handlers::session::v1::logout))
        .route(
            "/sessions/logout-all",
            post(handlers::session::v1::logout_all),
        )
        .route(
            "/sessions/{session_id}",
            delete(handlers::session::v1::revoke_session),
        )
        .route_layer(middleware::from_fn_with_state(
            state,
            middlewares::auth::require_auth,
        ))
}
