# Rate Limiting

The API gateway limits requests to public auth routes. The limiter is in memory
and runs in the gateway process. It uses a fixed window per client IP address.

## Rules

| Rule | Value |
|------|-------|
| Limit | 20 requests |
| Window | 60 seconds |
| Key | Client IP address |
| Scope | All public auth routes share one counter per IP |
| Response when over the limit | `429 Too Many Requests` |

The window starts on the first allowed request from an IP address. It resets 60
seconds after that start time. A blocked request does not increase the counter
and does not extend the window.

Every request to a covered route counts, including requests with a bad body or
failed login. A request reaches the limiter before the handler runs.

## Covered routes

The limiter applies to all public routes under `/api/v1/auth`:

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/password/forgot`
- `POST /api/v1/auth/password/reset`
- `POST /api/v1/auth/email/verify`
- `POST /api/v1/auth/email/change/confirm`
- `POST /api/v1/auth/mfa/verify`

These routes are not rate limited:

- Private auth routes that need a bearer token, such as password change, email
  change, and MFA setup.
- Session routes under `/api/v1/sessions`.
- User routes under `/api/v1/users`, including the public profile route.
- The health route, `GET /api/health`.

## Response

When an IP address is over the limit, the gateway returns status `429` with the
standard error body:

```json
{
  "error": {
    "code": "TOO_MANY_REQUESTS",
    "message": "too many requests"
  }
}
```

The response has no `Retry-After` header and no rate-limit headers. A client
can retry after the current window ends.

## How it works

1. `apps/api-gateway/src/main.rs` serves the router with
   `into_make_service_with_connect_info::<SocketAddr>()`. This saves the TCP
   peer address on each request.
2. The auth router in `apps/api-gateway/src/routes/api/v1/auth/mod.rs` adds
   `middlewares::rate_limit::limit` to its public routes with `route_layer`.
3. `apps/api-gateway/src/middlewares/rate_limit.rs` reads the peer IP from
   `ConnectInfo<SocketAddr>`. If the address is missing, it uses `0.0.0.0`, so
   all such requests share one counter.
4. The middleware calls `AppState.rate_limiter.allow(ip)`.
5. The limiter keeps a `HashMap<IpAddr, Window>` behind a `Mutex`. Each entry
   stores the window start time and the request count. It resets an expired
   window, increments the count when the count is below 20, and returns `true`.
   When the count has reached 20, it returns `false`.
6. On `false`, the middleware returns `ApiError::TooManyRequests`. On `true`,
   the request goes to the handler.

The limiter constants `MAX_REQUESTS` and `WINDOW` are in
`apps/api-gateway/src/middlewares/rate_limit.rs`. They are not configurable by
environment variable. To change them, edit the constants and update the unit
tests in that file.

To limit memory, the limiter removes expired windows when the map has more than
1024 entries. Active windows stay in the map until they expire and a cleanup
runs.

## Limits and production notes

- **Per process only.** Each gateway process has its own counters. Two gateway
  replicas do not share limits, so a client can make up to 20 requests per
  minute to each replica. A restart also clears all counters.
- **Peer IP only.** The limiter does not read `X-Forwarded-For` or other proxy
  headers. Behind a reverse proxy, all clients can look like the proxy IP and
  share one limit. Do not trust proxy headers without a trusted proxy setup.
- **Shared IP addresses.** Clients behind the same NAT or corporate network
  share one limit.
- **One counter per IP.** The limit is not per route, per account, or per
  email address. Requests to all covered routes use the same bucket.
- **Multiple instances.** To enforce one shared limit across replicas, replace
  the in-memory store with a shared store such as Redis. This needs a design
  change and a new dependency. See
  [ADR 0003](decisions/003-in-memory-rate-limit.md).

## Tests

The unit tests in `apps/api-gateway/src/middlewares/rate_limit.rs` check that:

- 20 requests from one IP are allowed and the 21st is rejected.
- A request after the window ends is allowed again.
- Two IP addresses have separate counters.

Run only these tests with:

```bash
cargo test -p api-gateway rate_limit
```
