//! Stateless helpers shared by the service layer.
//!
//! Nothing here touches the database or the request context, which keeps these
//! modules trivially unit-testable.

pub mod jwt;
pub mod password;
pub mod queries;

pub mod token;
pub mod totp;
pub mod totp_crypto;
