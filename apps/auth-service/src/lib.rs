//! Auth service library root.
//!
//! The crate is split into thin layers so each one stays testable in isolation:
//!
//! - [`routes`] maps HTTP paths onto [`handlers`];
//! - [`handlers`] translate between HTTP and domain types, nothing more;
//! - [`services`] hold the business rules (currently login and token issuing);
//! - [`repositories`] are the only place that talks SQL;
//! - [`utils`] contains stateless helpers (JWT signing, password hashing);
//! - [`middlewares`] reject unauthenticated requests before they reach a handler;
//! - [`extractor`] turns request parts into typed handler arguments.
//!
//! Configuration comes from the environment via [`config::Config`] and is shared
//! with handlers through [`state::AppState`]. Startup wiring lives in [`run`].

extern crate core;

pub mod config;
pub mod extractor;
pub mod handlers;
pub mod middlewares;
pub mod models;
pub mod repositories;
pub mod routes;
pub mod run;
pub mod services;
pub mod state;
pub mod utils;
