//! Simple in-memory rate limit for public auth routes.
//!
//! Each client IP gets a fixed number of requests per window. The limiter is
//! per gateway process; multiple gateway replicas do not share counts.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use common::error::api::ApiError;

use crate::state::AppState;

/// Maximum requests per client IP in one window.
const MAX_REQUESTS: u32 = 20;

/// Length of one rate-limit window.
const WINDOW: Duration = Duration::from_secs(60);

/// One client's current window.
#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    count: u32,
}

/// Rate-limit counter shared by the gateway router.
#[derive(Debug, Clone, Default)]
pub struct RateLimiter {
    inner: Arc<Mutex<HashMap<IpAddr, Window>>>,
}

impl RateLimiter {
    /// Builds an empty limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when `ip` may make another request.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    /// Returns `true` when `ip` may make another request at `now`.
    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if map.len() > 1024 {
            map.retain(|_, window| now.duration_since(window.started) < WINDOW);
        }

        let window = map.entry(ip).or_insert(Window {
            started: now,
            count: 0,
        });

        if now.duration_since(window.started) >= WINDOW {
            *window = Window {
                started: now,
                count: 0,
            };
        }

        if window.count >= MAX_REQUESTS {
            return false;
        }

        window.count += 1;
        true
    }
}

/// Rejects a request with 429 when the client IP is over its limit.
pub async fn limit(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    if !state.rate_limiter.allow(peer_ip) {
        return Err(ApiError::TooManyRequests);
    }

    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_limit_then_rejects() {
        let limiter = RateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let now = Instant::now();

        for _ in 0..MAX_REQUESTS {
            assert!(limiter.allow_at(ip, now));
        }
        assert!(!limiter.allow_at(ip, now));
    }

    #[test]
    fn resets_after_window() {
        let limiter = RateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let now = Instant::now();

        for _ in 0..MAX_REQUESTS {
            assert!(limiter.allow_at(ip, now));
        }

        let later = now + WINDOW;
        assert!(limiter.allow_at(ip, later));
    }

    #[test]
    fn counts_ips_separately() {
        let limiter = RateLimiter::new();
        let first = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let second = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let now = Instant::now();

        for _ in 0..MAX_REQUESTS {
            assert!(limiter.allow_at(first, now));
        }
        assert!(!limiter.allow_at(first, now));
        assert!(limiter.allow_at(second, now));
    }
}
