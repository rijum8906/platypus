use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};

use crate::state::AppState;

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .with_state(state)
}
