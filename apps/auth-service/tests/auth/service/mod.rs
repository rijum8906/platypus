//! Direct service calls: business rules without the HTTP layer.
//!
//! The folders mirror `services::auth`, `services::session`, and
//! `services::profile`, and each file tests one service function.

pub mod auth;
pub mod profile;
pub mod session;
