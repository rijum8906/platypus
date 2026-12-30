use axum::Router;
use axum::middleware;
use axum::routing::get;
use crate::handlers;
use crate::middlewares;
use crate::state::AppState;

pub fn user_routes(state: AppState) -> Router<AppState> {
    let private: Router<AppState> = Router::new()
        .route(
            "/users/me",
            get(handlers::user::v1::me).delete(handlers::user::v1::delete_me),
        )
        .route_layer(middleware::from_fn_with_state(
            state,
            middlewares::auth::require_auth,
        ));

    private.route(
        "/users/profile/{profile_id}",
        get(handlers::user::v1::profile),
    )
}
