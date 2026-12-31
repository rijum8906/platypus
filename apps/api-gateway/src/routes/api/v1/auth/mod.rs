use crate::handlers;
use crate::middlewares;
use crate::state::AppState;
use axum::Router;
use axum::middleware;
use axum::routing::post;

mod email;
mod mfa;
mod password;

pub fn auth_routes(state: AppState) -> Router<AppState> {
    let public: Router<AppState> = Router::new()
        .route("/register", post(handlers::auth::v1::register))
        .route("/login", post(handlers::auth::v1::login))
        .route("/refresh", post(handlers::auth::v1::refresh))
        .merge(email::public_routes())
        .merge(password::public_routes())
        .merge(mfa::public_routes())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            middlewares::rate_limit::limit,
        ));

    let private: Router<AppState> = Router::new()
        .merge(email::private_routes())
        .merge(password::private_routes())
        .merge(mfa::private_routes())
        .route_layer(middleware::from_fn_with_state(
            state,
            middlewares::auth::require_auth,
        ));

    public.merge(private)
}
