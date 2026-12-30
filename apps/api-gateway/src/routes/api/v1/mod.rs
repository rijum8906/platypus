use axum::Router;
use crate::routes::api::v1::auth::auth_routes;
use crate::routes::api::v1::session::session_routes;
use crate::routes::api::v1::user::user_routes;
use crate::state::AppState;

mod auth;
mod session;
mod user;

pub fn v1_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .nest("/auth", auth_routes(state.clone()))
        .merge(session_routes(state.clone()))
        .merge(user_routes(state))
}
