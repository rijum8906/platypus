use axum::{
    Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};

use crate::{handlers, state::AppState};

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "OK")
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", api_v1())
        .with_state(state)
}

fn api_v1() -> Router<AppState> {
    Router::new().route("/auth/login", post(handlers::auth::login))
}
