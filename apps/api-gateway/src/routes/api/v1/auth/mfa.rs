use axum::Router;
use axum::routing::post;
use crate::handlers;
use crate::state::AppState;

pub fn public_routes() -> Router<AppState> {
    Router::new().route("/mfa/verify", post(handlers::auth::v1::mfa::verify_mfa))
}

pub fn private_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/mfa/totp/setup",
            post(handlers::auth::v1::mfa::setup_totp),
        )
        .route(
            "/mfa/totp/enable",
            post(handlers::auth::v1::mfa::enable_totp),
        )
        .route("/mfa/disable", post(handlers::auth::v1::mfa::disable_mfa))
        .route(
            "/mfa/recovery-codes",
            post(handlers::auth::v1::mfa::recovery_codes),
        )
}
