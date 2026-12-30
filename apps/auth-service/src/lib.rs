//! Auth service library root.
//!
//! The crate is split into thin layers so each one stays testable in isolation:
//!
//! - [`grpc`] maps gRPC requests onto [`services`];
//! - [`services`] hold the business rules;
//! - [`repositories`] are the only place that talks SQL;
//! - [`utils`] contains stateless helpers (JWT signing, password hashing);
//!
//! Configuration comes from the environment via [`config::Config`] and is shared
//! with the gRPC service through [`state::AppState`]. Startup wiring lives in
//! [`run`].

extern crate core;

pub mod config;
pub mod grpc;
pub mod models;
pub mod repositories;
pub mod run;
pub mod services;
pub mod state;
pub mod utils;
