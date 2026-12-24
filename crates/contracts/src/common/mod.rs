use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    /// "ok" | "degraded" | "down"
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_seconds: u64,
    pub checks: Vec<DependencyHealth>,
}

#[derive(Debug, Serialize)]
pub struct DependencyHealth {
    pub name: &'static str,
    /// "ok" | "error"
    pub status: &'static str,
    /// Round-trip time of the probe, in milliseconds.
    pub latency_ms: u64,
    /// Human-readable detail (error message, or a short note).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

