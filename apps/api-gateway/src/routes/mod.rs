use crate::routes::api::api_routes;
use crate::state::AppState;
use axum::Router;

mod api;

pub fn build_router(app_state: AppState) -> Router {
    Router::new()
        .nest("/api", api_routes(app_state.clone()))
        .with_state(app_state)
}
