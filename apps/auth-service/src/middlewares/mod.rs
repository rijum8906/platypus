//! Cross-cutting request layers applied to the router.
//!
//! A middleware here may reject a request, but it does not shape the response
//! body: rejections use [`common::error::api::ApiError`] like any other handler
//! error, so clients see one error format everywhere.
//!
//! Does NOT belong here: per-resource authorization. [`auth`] only proves the
//! access token is valid; whether the caller may act on a resource is decided in
//! the service layer, where the database is available.

pub mod auth;
