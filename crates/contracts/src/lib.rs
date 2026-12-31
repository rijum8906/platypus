//! Wire contracts shared between services and their clients.
//!
//! Every type in this crate is a serialized payload, never a database row or an
//! internal domain object. Keeping them here lets other services (and future
//! client SDKs) depend on the exact request/response shape without pulling in a
//! service's implementation.
//!
//! Each resource lives in its own module so routes and payloads stay paired.

pub mod auth_service;
pub mod common;

pub mod conv;
