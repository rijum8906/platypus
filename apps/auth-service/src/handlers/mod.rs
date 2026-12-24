//! HTTP layer: one module per resource, each containing thin handlers.
//!
//! Handlers extract, delegate, and choose a status code; nothing else.
//!
//! Does NOT belong here: business rules, SQL, or token handling — those live in
//! `services/`, `repositories/`, and `utils/`.

pub mod auth;
pub mod health;