use crate::handlers;
use crate::state::AppState;
use axum::Router;
use axum::routing::post;

pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/email/verify",
            post(handlers::auth::v1::email::verify_email),
        )
        .route(
            "/email/change/confirm",
            post(handlers::auth::v1::email::confirm_change_email),
        )
}

pub fn private_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/email/verify/request",
            post(handlers::auth::v1::email::request_email_verification),
        )
        .route(
            "/email/change",
            post(handlers::auth::v1::email::change_email),
        )
}
