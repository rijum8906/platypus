//! Data access layer: the only modules that issue SQL.
//!
//! Functions take a [`sqlx::PgPool`] by reference and return plain row models, so
//! callers decide how to map a database failure into a domain error.
//!
//! Does NOT belong here: business rules, HTTP concerns, `RequestContext`, or
//! anything that knows what a request is. If a query needs one of those, the
//! caller is in the wrong layer — see `services/` and `extractor/`.

pub mod profile;
pub mod session;
pub mod user;

pub mod token;
