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
        .route("/logout-all", post(handlers::auth::logout_all))
        .route(
            "/me",
            get(handlers::auth::me).delete(handlers::auth::delete_me),
        )
        .route("/sessions", get(handlers::auth::sessions))
        .route(
            "/sessions/{session_id}",
            delete(handlers::auth::revoke_session),
        )
        .route(
            "/password/change",
            post(handlers::auth::change_password),
        )
        .route(
            "/email/verify/request",
            post(handlers::auth::request_email_verification),
        )
        .route("/email/change", post(handlers::auth::change_email))
        .route("/mfa/totp/setup", post(handlers::auth::setup_totp))
        .route("/mfa/totp/enable", post(handlers::auth::enable_totp))
        .route("/mfa/disable", post(handlers::auth::disable_mfa))
        .route("/mfa/recovery-codes", post(handlers::auth::recovery_codes))
        .route_layer(middleware::from_fn_with_state(
            state,
            middlewares::auth::require_auth,
        ));

    Router::new()
        .route("/register", post(handlers::auth::register))
        .route("/login", post(handlers::auth::login))
        .route("/refresh", post(handlers::auth::refresh))
        .route("/password/forgot", post(handlers::auth::forgot_password))
        .route("/password/reset", post(handlers::auth::reset_password))
        .route("/email/verify", post(handlers::auth::verify_email))
        .route("/mfa/verify", post(handlers::auth::verify_mfa))
        .route(
            "/email/change/confirm",
            post(handlers::auth::confirm_change_email),
        )
        .route("/profile/{profile_id}", get(handlers::auth::profile))
        .merge(private)
}
