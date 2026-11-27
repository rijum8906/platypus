//! Business logic, independent of HTTP.
//!
//! Services coordinate repositories and utilities and return [`common::error::api::ApiResult`],
//! so the same function can be driven from a handler or from a test without a
//! running HTTP server.

pub mod auth;
