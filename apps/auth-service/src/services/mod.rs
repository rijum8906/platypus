//! Business logic, independent of HTTP.
//!
//! Services coordinate repositories and utilities and return [`common::error::api::ApiResult`],
//! so the same function can be driven from a handler or from a test without a
//! running HTTP server.
//!
//! Does NOT belong here: HTTP status codes, JSON extraction, or SQL. Errors are
//! domain variants; the handler lets [`common::error::api::ApiError`] pick the
//! status and `repositories/` owns the queries.

pub mod auth;
pub mod profile;
pub mod session;
