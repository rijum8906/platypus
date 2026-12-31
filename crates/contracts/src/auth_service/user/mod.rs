//! Request and response bodies for user endpoints.
//!
//! These types are the wire format: a renamed field is a breaking API change.
//! Only fields that may be shown to other users belong here; internal columns
//! such as `user_id` stay in the service.
mod conv;
mod tonic_conv;
mod wire;

pub use wire::*;
