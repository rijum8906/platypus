# Architecture

This document explains the workspace layout, the layers in `auth-service`, the
request flow, the data model, and how tokens and sessions work.

## Workspace layout

| Crate | Type | Role |
|-------|------|------|
| `apps/auth-service` | binary + lib | HTTP API, migrations, integration tests. |
| `crates/common` | lib | Env config loader, `AppError` and `ApiError`, logging setup, server helper. |
| `crates/contracts` | lib | Serialized request and response bodies (wire format). |

`common` holds no business logic. `contracts` holds no database rows or domain
types, so other services and clients can depend on the exact JSON shape without
pulling in the service code.

## Layers of auth-service

The service is split into thin layers. Each layer has one job.

```
request
  -> routes/        path -> handler; no logic
  -> middlewares/   verify the bearer JWT, insert AccessClaims
  -> extractor/     read headers, peer IP, and verified claims
  -> handlers/      HTTP <-> domain: status codes, JSON, path params
  -> services/      business rules (register, login, logout, sessions, profile)
  -> repositories/  the only code that runs SQL
  -> PostgreSQL
```

Supporting modules:

| Module | Role |
|--------|------|
| `models/` | Row types that mirror database tables one-to-one. |
| `utils/` | Stateless helpers: JWT signing, password hashing, shared queries. |
| `config.rs` | `Config`: typed values loaded from environment variables. |
| `state.rs` | `AppState`: pool, config, start time, shutdown token, shared by handlers. |
| `run.rs` | Startup order: config, database, migrations, router, listener. |

The rule for each module is in its `//!` doc comment: what it is for, and what
does not belong there. Follow those rules. For example, only `repositories/`
runs SQL.

## Request flow

Example: `POST /api/v1/auth/login`

1. `routes::router` mounts `/api/v1` and the `auth` router.
2. `handlers::auth::login` extracts `AppState`, `RequestContext`, and the JSON
   `LoginRequest`.
3. `services::auth::login` trims and lowercases the email, rejects empty
   fields, looks up the user by email, and verifies the password with Argon2.
4. `services::auth::helpers::issue_token_pair` inserts a session row (storing
   only the refresh token digest) and signs an access JWT that carries the new
   session id.
5. The handler returns `LoginResponse` as JSON.

Example: `GET /api/v1/auth/sessions`

1. `middlewares::auth::require_auth` checks the `Authorization: Bearer` header,
   verifies the JWT signature, expiry, and `kind == "access"`, then stores
   `AccessClaims` in the request extensions.
2. `handlers::auth::sessions` reads the claims and calls
   `services::session::list_sessions`.
3. The service confirms the current session is still active, then returns the
   caller's active sessions with the current one flagged.

## Tokens and sessions

| Item | Design |
|------|--------|
| Password | Argon2 PHC string in `users.password_hash`. |
| Access token | Signed JWT (`ACCESS_JWT_SECRET`) with `sub` (user id), `sid` (session id), `exp`, `iat`, `kind = "access"`. Default TTL: 600 s. |
| Refresh token | Opaque 256-bit random hex string. Only its SHA-256 digest is stored in `sessions.refresh_token_hash`. Default TTL: 1296000 s (15 days). |
| Session | A row in `sessions`. Active while `revoked_at IS NULL` and `expires_at` is in the future. |
| Logout | Revokes the session named by the access token's `sid`. Idempotent. |
| Revoke device | `DELETE /sessions/{id}` scoped by the caller's user id. Unknown or foreign ids return `404`. |

Notes on the current state:

- The middleware trusts the access token until it expires. It does not check
  the database. Revocation takes effect in the service layer: `list_sessions`
  rejects a revoked current session, and no new access token can be minted
  once a refresh flow exists. See the TODO in `middlewares/auth.rs`.
- There is no refresh endpoint yet. `REFRESH_JWT_SECRET` and
  `SCOPED_TOKEN_TTL` are loaded but not used.
- `handlers::auth::profile` and `services::profile::profile` exist, but no
  route is mounted for them yet.

## Data model

Defined in `apps/auth-service/migrations/20261127093941_initial_schema.up.sql`.

| Table | Key columns | Notes |
|-------|-------------|-------|
| `users` | `email` (citext, unique), `username` (unique, `^[a-z0-9._]{3,30}$`), `password_hash`, `status` (`active`/`deleted`/`suspended`) | Soft-delete column `deleted_at`. |
| `profiles` | `user_id` (unique FK -> users) | One profile per account. See [ADR 0001](decisions/001-one-profile-per-account.md). `about` max 500 chars. |
| `sessions` | `user_id`, `refresh_token_hash` (unique), `peer_ip` (inet), `user_agent`, `device_id`, `revoked_at`, `expires_at`, `last_seen_at` | Active sessions have partial indexes. |
| `tokens` | `user_id`, `scope` (`email_verification`/`password_reset`), `token_hash` (unique), `expires_at`, `used_at` | Single-use, scoped tokens. No flow uses this table yet. |
| `oauth_accounts` | `user_id`, `provider`, `provider_user_id`, `provider_email` | Unique `(provider, provider_user_id)`. No flow uses this table yet. |

`updated_at` on `users`, `profiles`, and `sessions` is set by a trigger
(`set_updated_at`). `tokens` has no `updated_at` column.

## Error model

`common::error::ApiError` is the single error type for services and handlers.
Each variant maps to one HTTP status and one stable `code` string. Handlers
never build error JSON by hand. The response shape is:

```json
{ "error": { "code": "session_not_found", "message": "session not found" } }
```

`Validation` adds a `fields` array. 5xx errors log the full source and send a
generic message to the client.

`common::error::AppError` is for startup failures: bad config, database
connection, migrations, bind, and serve errors.

## Tests

- Unit tests live in the modules (`#[cfg(test)]`). Run with `just test-unit`.
- Integration tests live in `apps/auth-service/tests/auth/`:
  - `service/` calls service functions directly.
  - `http/` calls the real router with `tower::ServiceExt::oneshot`.
- Each integration test uses `#[sqlx::test]`: a fresh database per test,
  migrations applied, database dropped on exit.
- `DATABASE_URL` is set in `.cargo/config.toml` and points at the test Postgres
  from `compose.test.yaml` on port 5435.

## Decision records

Design decisions that are hard to reverse are recorded in `docs/decisions/`.
Read [ADR 0001](decisions/001-one-profile-per-account.md) before you change the
relationship between `users` and `profiles`.
