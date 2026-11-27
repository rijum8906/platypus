//! Integration tests for the authentication endpoints.
//!
//! Tests are grouped into the two kinds of test the suite has:
//!
//! - [`service`]: calls service functions directly, isolating business rules
//!   from HTTP.
//! - [`http`]: drives the real router, covering routing, JSON extraction, and
//!   error rendering.
//!
//! Each layer has one module per endpoint, and all tests share [`common`], which
//! owns the database fixtures.

#[path = "../common/mod.rs"]
mod common;

mod http;
mod service;
