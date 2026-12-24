use std::time::{Duration, Instant};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use sqlx::PgPool;
use common::error::api::ApiResult;
use contracts::common::{DependencyHealth, HealthResponse};
use crate::state::AppState;


pub async fn health(State(app): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let mut checks = Vec::new();

    checks.push(probe("postgres", pg_ping(&app.db)).await);
    // TODO(redis): checks.push(probe("redis", redis_ping(&app.redis)).await);

    let any_error = checks.iter().any(|c| c.status == "error");
    let status = if any_error { "degraded" } else { "ok" };
    // 503 if anything is down so load balancers pull the instance; 200 otherwise.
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

/// Wraps a probe: measures latency, converts Result<(), String> into DependencyHealth.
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

async fn pg_ping(pool: &PgPool) -> Result<(), String> {
    sqlx::query("SELECT 1")
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
