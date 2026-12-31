# Architecture

This document explains the workspace layout, the two services, the layers in
each one, the request flow, the data model, and how tokens and sessions work.

## Workspace layout

| Crate | Type | Role |
|-------|------|------|
| `apps/api-gateway` | binary + lib | HTTP API with Axum. Owns routes, handlers, extractors, middleware, and health. Calls `auth-service` over gRPC. |
| `apps/auth-service` | binary + lib | gRPC services, business logic, SQL, migrations, and service tests. Serves three gRPC services. |
| `crates/proto` | lib | Proto3 definitions and generated tonic client/server code. |
| `crates/contracts` | lib | JSON request and response bodies (wire format) plus conversions to and from the proto types. |
| `crates/common` | lib | Shared `RequestContext`, `AccessClaims`, `ApiError`/`AppError`, env config loader, and logging setup. |

`api-gateway` is the only HTTP entry point. `auth-service` speaks gRPC only and
has no HTTP server. `contracts` holds no database rows or domain types, so
clients can depend on the JSON shape without pulling in service code. `proto`
is the contract between the gateway and `auth-service`.

## Overall shape

```text
HTTP client
  -> api-gateway (Axum, default 0.0.0.0:8080)
       -> AuthService, SessionService, UserService (gRPC, default 0.0.0.0:3001)
            -> auth-service
                 -> PostgreSQL
```

`api-gateway` holds one tonic channel and three clients in `AppState`:
`AuthServiceClient`, `SessionServiceClient`, and `UserServiceClient`. The
service URL comes from `AUTH_SERVICE_URL` (default `http://localhost:3001`).

## Layers of api-gateway

```text
HTTP request
  -> routes/        path -> handler; public and private route groups
  -> middlewares/   verify the bearer JWT, insert AccessClaims
  -> extractors/    read headers, peer IP, and verified claims from HTTP
  -> handlers/      HTTP <-> gRPC: extract, forward metadata, call client, map response
  -> tonic clients  AuthService / SessionService / UserService
```

| Module | Role |
|--------|------|
| `routes/api/v1/` | Route modules. Auth routes are split into `email.rs`, `password.rs`, and `mfa.rs`. Session and user routes live in `session.rs` and `user.rs`. |
| `middlewares/auth.rs` | Private route guard. Checks `Authorization: Bearer`, verifies the access JWT, rejects the wrong token kind, and stores `AccessClaims`. |
| `extractors/` | Local newtype wrappers around `common::request::RequestContext` and `common::auth::AccessClaims`. They implement the Axum extractor traits. |
| `handlers/` | One handler per endpoint. Convert the request body to a proto request, add metadata, forward the bearer header, call the gRPC client, convert the reply to a contract type. |
| `state.rs` | `AppState`: the three gRPC clients and the gateway config. |
| `config.rs` | `Config`: `HOST`, `PORT`, `AUTH_SERVICE_URL`, `ACCESS_JWT_SECRET`. |
| `main.rs` | Startup: load config, connect the gRPC channel, build the router, bind and serve. |

The extractor wrappers exist because Rust's orphan rules do not let the
gateway implement Axum traits for types defined in `common`. Handlers use
`Deref` to reach the inner type.

The gateway does not touch the database. It does not call services. It
validates the JWT on private routes so a bad request never reaches the service
over the network.

## Layers of auth-service

```text
gRPC request
  -> grpc/          RPC method: read metadata, verify JWT, convert request, call service
  -> services/      business rules (register, login, logout, sessions, profile, MFA)
  -> repositories/  the only code that runs SQL
  -> PostgreSQL
```

| Module | Role |
|--------|------|
| `grpc/auth.rs` | `AuthServiceImpl`: login, register, refresh, password, email, and MFA RPCs. |
| `grpc/session.rs` | `SessionServiceImpl`: logout, logout-all, list sessions, revoke session RPCs. |
| `grpc/user.rs` | `UserServiceImpl`: me, delete account, public profile RPCs. |
| `grpc/mod.rs` | Shared helpers: `request_context`, `access_claims`, `parse_uuid`, `success`. |
| `services/` | Business logic, validation, transactions, and error mapping. |
| `repositories/` | SQL access. Each function is generic over `PgExecutor`. |
| `models/` | Row types that mirror database tables one-to-one. |
| `utils/` | Stateless helpers: JWT signing, password hashing, token hashing, TOTP. |
| `config.rs` | `Config`: typed values loaded from environment variables. |
| `state.rs` | `AppState`: pool, config, start time, shutdown token. |
| `run.rs` | Startup order: config, database, migrations, gRPC server. |

The rule for each module is in its `//!` doc comment: what it is for, and what
does not belong there. Follow those rules. For example, only `repositories/`
runs SQL.

### Shared types in common

- `RequestContext` carries user agent, peer IP, and device id. The gateway
  puts them into gRPC metadata with `insert_into_metadata`. The auth-service
  rebuilds them with `RequestContext::try_from(&MetadataMap)`.
- `AccessClaims` is the verified access JWT payload: `sub`, `sid`, `exp`,
  `iat`, `kind`.
- `ApiError` is the single error type for both services. It implements
  `IntoResponse` for the gateway and converts to and from `tonic::Status` for
  the gRPC boundary.

## Request flow

Example: `POST /api/v1/auth/login`

1. `routes::build_router` mounts `/api`, `api_routes` mounts `/v1` and the
   auth router. `/login` is a public route.
2. `handlers::auth::v1::login` extracts `AppState`, `RequestContext`, and the
   JSON `LoginRequest`. It converts the body to a proto request and adds
   `user-agent`, `x-device-id`, and `x-forwarded-for` metadata.
3. `AuthServiceClient::login` sends the gRPC call to `auth-service`.
4. `grpc::auth::AuthServiceImpl::login` reads `RequestContext` from metadata,
   converts the proto request to the contract type, and calls
   `services::auth::login`.
5. `services::auth::login` trims and lowercases the email, rejects empty
   fields, looks up the user by email, verifies the password with Argon2, and
   issues the token pair. It inserts a session row with only the refresh token
   digest.
6. The service returns `LoginResponse` as a contract type, the gRPC layer
   converts it to proto, and the gateway handler converts it back to the
   contract type and returns JSON.

Example: `GET /api/v1/sessions`

1. `middlewares::auth::require_auth` checks the `Authorization: Bearer`
   header, verifies the JWT signature, expiry, and `kind == "access"`, then
   stores `AccessClaims` in the request extensions.
2. `handlers::session::v1::sessions` extracts `RequestContext` and `HeaderMap`,
   builds an empty proto request with metadata and the `authorization`
   header, and calls `SessionServiceClient::list_sessions`.
3. `grpc::session::SessionServiceImpl::list_sessions` verifies the bearer
   metadata again with `access_claims`, parses `AccessClaims`, and returns
   `AccessClaims` to the service.
4. `services::session::list_sessions` confirms the current session is still
   active, filters out revoked and expired sessions, and marks the current
   session.
5. The gateway converts the proto sessions to contract `SessionResponse`
   values and returns a JSON array.

### Why the token is checked twice

The gateway verifies the JWT on private routes to return fast `401` responses
and to expose `AccessClaims` to handlers. `auth-service` verifies the same
`authorization` metadata on every protected RPC, so the service remains safe
if another client calls gRPC directly. Do not remove either check.

## Error model

`common::error::ApiError` is the single error type for services and handlers.
Each variant maps to one HTTP status, one stable `code` string, and one gRPC
status code. Services and repositories return `ApiResult`. Handlers never
build error JSON by hand.

At the gRPC boundary:

- `From<ApiError> for tonic::Status` sets the gRPC code, masks server error
  messages, and adds two metadata entries:
  - `error-code`: the stable `ApiError` code string.
  - `field-errors`: JSON array of field errors for `ApiError::Validation`.
- `From<tonic::Status> for ApiError` reads `error-code` (and `field-errors`)
  and rebuilds the exact same variant. If metadata is missing, it falls back
  to mapping the gRPC code.

This keeps the HTTP error response identical to the old in-process behavior.
The gateway JSON error shape is:

```json
{ "error": { "code": "SESSION_NOT_FOUND", "message": "session not found" } }
```

`Validation` adds a `details` array of field errors. 5xx errors log the full
source and send a generic message to the client.

`common::error::AppError` is for startup failures in either app: bad config,
database connection, migrations, bind, and serve errors.

## Tokens and sessions

| Item | Design |
|------|--------|
| Password | Argon2 PHC string in `users.password_hash`. |
| Access token | Signed JWT (`ACCESS_JWT_SECRET`) with `sub` (user id), `sid` (session id), `exp`, `iat`, `kind = "access"`. Default TTL: 600 s. |
| Refresh token | Opaque 256-bit random hex string. Only its SHA-256 digest is stored in `sessions.refresh_token_hash`. Default TTL: 1296000 s (15 days). |
| Session | A row in `sessions`. Active while `revoked_at IS NULL` and `expires_at` is in the future. |
| Scoped token | Signed JWT bound to a user (and optional target value), stored as a digest in `tokens`. Used for email verification, password reset, email change, and MFA challenge. |
| Logout | Revokes the session named by the access token's `sid`. Idempotent. |
| Revoke device | `DELETE /api/v1/sessions/{id}` scoped by the caller's user id. Unknown or foreign ids return `401` with `SESSION_NOT_FOUND`. |

Notes on the current state:

- The gateway middleware trusts the access token until it expires. It does not
  check the database. Revocation takes effect in the service layer:
  `list_sessions` rejects a revoked current session, and refresh rejects a
  revoked or expired session. See the TODO in `middlewares/auth.rs`.
- `SCOPED_JWT_SECRET` is stored in auth-service config as
  `scoped_jwt_secret` and signs scoped tokens today.
- `TOTP_ENCRYPTION_KEY` encrypts `mfa_settings.totp_secret` with AES-256-GCM
  before storage. Plaintext rows from before this change are still accepted.
- The gateway health route is `GET /api/health` and currently returns a fixed
  placeholder response.

## Data model

Defined in `apps/auth-service/migrations/20261127093941_initial_schema.up.sql`.

| Table | Key columns | Notes |
|-------|-------------|-------|
| `users` | `email` (citext, unique), `username` (unique, `^[a-z0-9._]{3,30}$`), `password_hash`, `status` (`active`/`deleted`/`suspended`) | Soft-delete column `deleted_at`, `email_verified_at`. |
| `profiles` | `user_id` (unique FK -> users) | One profile per account. See [ADR 0001](decisions/001-one-profile-per-account.md). `about` max 500 chars. |
| `sessions` | `user_id`, `refresh_token_hash` (unique), `peer_ip` (inet), `user_agent`, `device_id`, `revoked_at`, `expires_at`, `last_seen_at` | Active sessions have partial indexes. |
| `tokens` | `user_id`, `scope` (`email_verification`/`password_reset`/`change_email`/`mfa_challenge`), `token_hash` (unique), `expires_at`, `used_at` | Single-use, scoped tokens. |
| `oauth_accounts` | `user_id`, `provider`, `provider_user_id`, `provided_email` | Unique `(provider, provider_user_id)`. No flow uses this table yet. |
| `mfa_settings` | `user_id` (PK, FK -> users), `totp_secret` (encrypted at rest), `enabled`, `recovery_code_hashes` | One row per user with MFA configured. |

`updated_at` on `users`, `profiles`, `sessions`, and `mfa_settings` is set by
a trigger (`set_updated_at`). `tokens` and `oauth_accounts` have no `updated_at`
column.

## Tests

- Unit tests live in the modules (`#[cfg(test)]`). Run with `just test-unit`.
- Service integration tests live in `apps/auth-service/tests/auth/service/`
  and call service functions directly.
- HTTP integration tests live in `apps/api-gateway/tests/auth_service/http/`
  and drive the gateway router with `tower::ServiceExt::oneshot`. The shared
  harness starts an in-process auth-service gRPC server on a random port
  against the test pool, connects the gateway clients, and builds the router.
  Auth-service owns the migrations, so gateway tests use
  `#[sqlx::test(migrations = "../auth-service/migrations")]`.
- Each integration test uses `#[sqlx::test]`: a fresh database per test,
  migrations applied, database dropped on exit.
- `DATABASE_URL` is set in `.cargo/config.toml` and points at the test Postgres
  from `compose.test.yaml` on port 5435.
- `.cargo/config.toml` sets `RUST_TEST_THREADS = "4"`. sqlx shares a master
  pool of 20 connections across all `#[sqlx::test]` tests, and each test pool
  can open up to 5, so more parallel threads fail with `PoolTimedOut`.

## Decision records

Design decisions that are hard to reverse are recorded in `docs/decisions/`.
Read [ADR 0001](decisions/001-one-profile-per-account.md) before you change the
relationship between `users` and `profiles`,
[ADR 0002](decisions/002-gateway-grpc-auth-service.md) before you change the
gateway/auth-service split, and
[ADR 0003](decisions/003-in-memory-rate-limit.md) before you replace the
in-memory rate limiter with a shared store.
