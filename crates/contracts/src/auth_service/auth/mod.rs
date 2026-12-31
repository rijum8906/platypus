//! Wire-format request and response bodies for the `/api/v1/auth` endpoints.
//!
//! These types are the wire format: a renamed field is a breaking API change.
//! Normalisation, hashing, and token issuing belong to the service, not here.
//!
//! Module layout:
//! - [`validation`] — field-level and cross-field validators, `FieldError`.
//! - [`wire`] — the serde/validator types the HTTP layer deserializes into.
//! - [`conv`] — `From` impls between `wire` types and `proto` types.
//! - [`tonic_conv`] — `From` impls between `wire` types and `tonic` requests/responses.

mod conv;
mod tonic_conv;
pub mod validation;
pub mod wire;

pub use conv::*;
pub use validation::FieldError;
pub use wire::*;
