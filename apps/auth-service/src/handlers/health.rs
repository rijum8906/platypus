//! Health check endpoint.
//!
//! The handler probes each dependency and reports the overall status. It does
//! not check business data; only whether dependencies answer within the probe
//! timeout.
//!
//! Does NOT belong here: business logic or database queries other than simple
//! connectivity probes.

use std::time::{Duration, Instant};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use sqlx::PgPool;
use contracts::common::{DependencyHealth, HealthResponse};
use crate::state::AppState;

/// `GET /health`
///
/// Probes every dependency and returns `200 OK` when all checks pass or
/// `503 Service Unavailable` when any dependency fails. The `503` lets load
/// balancers take a broken instance out of rotation.
pub async fn health(State(app): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let mut checks = Vec::new();

    checks.push(probe("postgres", pg_ping(&app.db)).await);
    // TODO(redis): checks.push(probe("redis", redis_ping(&app.redis)).await);

    let any_error = checks.iter().any(|c| c.status == "error");
    let status = if any_error { "degraded" } else { "ok" };
    let code = if any_error { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK };

    (
        code,
        Json(HealthResponse {
            status,
            version: env!("CARGO_PKG_VERSION"),
            uptime_seconds: app.uptime_secs(),
            checks,
        }),
    )
}

/// Runs one dependency probe with a two-second timeout.
///
/// Measures the latency and converts the probe result into a
/// [`DependencyHealth`] entry: `"ok"` on success, `"error"` on failure or
/// timeout.
async fn probe(
    name: &'static str,
    fut: impl std::future::Future<Output = Result<(), String>>,
) -> DependencyHealth {
    let start = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(2), fut).await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(Ok(())) => DependencyHealth { name, status: "ok", latency_ms, detail: None },
        Ok(Err(e)) => DependencyHealth { name, status: "error", latency_ms, detail: Some(e) },
        Err(_) => DependencyHealth {
            name,
            status: "error",
            latency_ms,
            detail: Some("timed out after 2s".into()),
        },
    }
}

/// Checks that Postgres accepts a trivial query.
///
/// Returns a plain error string so the probe layer can report it to callers.
async fn pg_ping(pool: &PgPool) -> Result<(), String> {
    sqlx::query("SELECT 1")
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
