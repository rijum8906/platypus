use axum::Router;
use axum::routing::post;
use crate::handlers;
use crate::state::AppState;

pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/password/forgot",
            post(handlers::auth::v1::password::forgot_password),
        )
        .route(
            "/password/reset",
            post(handlers::auth::v1::password::reset_password),
        )
}

pub fn private_routes() -> Router<AppState> {
    Router::new().route(
        "/password/change",
        post(handlers::auth::v1::password::change_password),
    )
}
