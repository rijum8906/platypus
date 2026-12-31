# ADR 0003: In-Memory Rate Limit

**Status:** Accepted

## Context

Public auth routes accept passwords, refresh tokens, and email addresses.
Without a limit, one client can try many passwords or request many reset
emails. The roadmap calls for a Redis-backed limiter so several gateway
instances share one count, but Redis is not part of the stack today.

The current setup has one `api-gateway` process in local runs and in Compose.
The project needs a small guard now without adding a new service.

## Decision

Limit public auth routes in the gateway with an in-memory fixed-window limiter.

- The limit is 20 requests per 60 seconds per client IP.
- All public auth routes share one counter per IP.
- The key is the TCP peer IP from `ConnectInfo<SocketAddr>`. The limiter does
  not read proxy headers.
- The limiter checks the request before the handler runs.
- A blocked request returns `429 Too Many Requests` with error code
  `TOO_MANY_REQUESTS`. It does not increase the counter and does not extend
  the window.
- The counter lives in `AppState` as a `HashMap` behind a `Mutex`. It resets
  when the process restarts.
- The constants `MAX_REQUESTS` and `WINDOW` live in
  `apps/api-gateway/src/middlewares/rate_limit.rs`. They are not environment
  variables.
- The limiter removes expired windows when the map has more than 1024 entries.
- Private auth routes, session routes, user routes, and `/api/health` are not
  limited.

See [docs/RATE_LIMIT.md](../RATE_LIMIT.md) for the route list and rules.

## Consequences

- The gateway needs no new dependency or external service.
- The limit protects a single gateway process.
- Each gateway replica keeps its own count. A client can send up to the limit
  to each replica in one window.
- A restart clears all counts.
- Behind a reverse proxy, clients can share the proxy IP and one limit. The
  limiter must not trust forwarded headers until a trusted proxy setup exists.
- The limit is not per route, per user, or per email address.
- If the service runs more than one gateway replica or behind a proxy, replace
  the store with Redis or another shared store. Keep the same rules and make
  the new store handle atomic increments and window expiry.
