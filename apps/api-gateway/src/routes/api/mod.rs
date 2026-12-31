use crate::routes::api::v1::v1_routes;
use crate::state::AppState;
use axum::Router;
use axum::routing::get;

mod health;
mod v1;

pub fn api_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/health", get(health::health))
        .nest("/v1", v1_routes(state))
}
