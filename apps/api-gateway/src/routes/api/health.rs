use axum::http::StatusCode;
use axum::Json;
use contracts::common::HealthResponse;

// TODO(health): fix
pub async fn health() -> (StatusCode, Json<HealthResponse>) {
    let checks = Vec::new();

    (StatusCode::OK, Json(HealthResponse{
        status: "okay",
        checks,
        version: "1",
        uptime_seconds: 23
    }))
}