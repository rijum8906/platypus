//! Error types shared across services.
//!
//! [`app`] covers process startup and shutdown; [`api`] covers HTTP responses
//! and maps variants onto status codes and a stable JSON error body.

pub mod api;
pub mod app;
