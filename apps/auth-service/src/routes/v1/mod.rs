//! /api/v1

use axum::Router;

use crate::{routes::v1::auth::api_v1_auth, state::AppState};

mod auth;

/// Routes under the `/api/v1` prefix.
///
/// NOTE: Kept separate from [`router`] so versioned endpoints can be grouped and
/// mounted without repeating the prefix.
pub fn api_v1(state: AppState) -> Router<AppState> {
    Router::new().nest("/auth", api_v1_auth(state.clone()))
}
