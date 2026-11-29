//! Request extraction: turning HTTP parts into typed values handlers can use.
//!
//! Extractors here only read headers and connection metadata; they never touch
//! the database or the service layer.
//!
//! Does NOT belong here: authentication decisions. [`access_claims`] only reads
//! claims that [`crate::middlewares::auth`] already verified.

pub mod access_claims;
pub mod request_context;
