//! Shared building blocks for every service in the workspace.
//!
//! The crate deliberately holds no business logic; it only provides the pieces
//! each service needs identically:
//!
//! - [`config`] — load typed configuration from the environment;
//! - [`error`] — one error type for startup ([`error::app`]) and one for HTTP
//!   responses ([`error::api`]);
//! - [`logging`] — tracing subscriber setup;
//! - [`server`] — a small Axum server helper.

pub mod auth;
pub mod config;
pub mod error;
pub mod logging;
pub mod request;
pub mod server;
