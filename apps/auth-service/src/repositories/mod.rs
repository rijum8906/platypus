//! Data access layer: the only modules that issue SQL.
//!
//! Functions take a [`sqlx::PgPool`] by reference and return plain row models, so
//! callers decide how to map a database failure into a domain error.

pub mod refresh_token;
pub mod user;
