//! Data access layer: the only modules that issue SQL.
//!
//! Functions take a generic [`sqlx::PgExecutor`] so callers can pass a pool or
//! a transaction, and return [`common::error::api::ApiResult`] with the database
//! error already mapped, so services can use `?` without repeating the mapping.
//!
//! Does NOT belong here: business rules, HTTP concerns, `RequestContext`, or
//! anything that knows what a request is. If a query needs one of those, the
//! caller is in the wrong layer — see `services/` and `extractor/`.

use common::error::api::ApiError;

pub mod mfa;
pub mod profile;
pub mod session;
pub mod user;

pub mod token;

/// Maps a database error from an insert into an [`ApiError`].
///
/// A unique-constraint violation returns `conflict` (the insert collided with
/// an existing row); a foreign-key violation returns [`ApiError::NotFound`] for
/// `"user"` (the owning user does not exist). Every other failure uses the
/// generic [`From<sqlx::Error>`] conversion, which logs the error and returns
/// [`ApiError::Internal`].
pub(crate) fn map_insert_error(e: sqlx::Error, conflict: ApiError) -> ApiError {
    match e {
        sqlx::Error::Database(db) if db.is_unique_violation() => conflict,
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23503") => {
            ApiError::not_found("user")
        }
        other => ApiError::from(other),
    }
}
