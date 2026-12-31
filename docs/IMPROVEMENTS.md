# Project Improvement Analysis

This review covers the workspace after the move to `api-gateway` over gRPC
`auth-service`. It lists findings in priority order. No code was changed when
this review was written.

## 1. Fix now: the service will not start in Docker

Status: fixed. The env names, health checks, Dockerfiles, Compose gateway
service, `justfile` targets, and docs now match the new layout.

- **Secret name mismatch.** `Config` reads `SCOPED_JWT_SECRET` and `PG_PASS`
  (the field name maps to the uppercase env name). But `.env.example` has
  `PG_PASSWORD` and `REFRESH_JWT_SECRET`. `compose.yaml` sets
  `REFRESH_JWT_SECRET` and has no `SCOPED_JWT_SECRET`. So the container fails
  with a missing config error. The tests pass only because they build `Config`
  directly and skip the env loader. Also the `refresh_token_ttl` comment and the
  `scoped_jwt_secret` comment are wrong: `scoped_jwt_secret` is used for
  reset, verify, and MFA tokens.
- **`compose.yaml` health check is stale.** It calls
  `http://localhost:3001/health`, but auth-service no longer serves HTTP.
  Docker will mark it unhealthy. There is no `api-gateway` service and no
  Dockerfile for the gateway.
- **`justfile` is stale.** `smoke`, `run-docker`, and the
  `auth-service: http://localhost:3001` message still use the old HTTP API on
  port 3001. Health is now on gateway port 8080, not 3001.
- **`Dockerfile` is wrong for the new layout.** It has `EXPOSE 3000` (gRPC is
  on 3001) and copies `apps/${SERVICE}/migrations`. That fails for
  `api-gateway`, which has no migrations folder.

## 2. Security

Status: fixed. Database logs no longer include the password, `forgot_password`
returns the same success for unknown accounts, public auth routes are rate
limited per IP, TOTP secrets are encrypted at rest with AES-256-GCM (requires
`TOTP_ENCRYPTION_KEY`), JWT validation now checks issuer and audience through
one shared helper in `crates/common`, and the gateway sets body size, timeout,
CORS, and security-header limits.

- **Password in logs.** `run.rs` logs `pg_conn_url` at `info`, and that URL
  includes the Postgres password. Log the host and database only.
- **Account enumeration.** `forgot_password` returns `InvalidCredentials` for an
  unknown email, but 204 for a known one. Login carefully hides this.
  `forgot_password` should always return the same success response.
- **No rate limiting.** Login, refresh, MFA verify, and forgot-password have no
  limit. `ApiError::TooManyRequests` exists but nothing uses it. Brute force and
  email spam are open.
- **TOTP secret is stored in plaintext.** `mfa_settings.totp_secret` is a plain
  `TEXT` column. Encrypt it at rest (app-level key or KMS).
- **JWT checks are weak.** Both gateway and auth-service use
  `Validation::default()` with no issuer or audience. They also duplicate the
  decode code. Move one helper to `crates/common`. Also
  `verify_scoped_token` has `.unwrap()` on `DecodingKey`; avoid panics.
- **No request limits.** No body size limit, timeout, CORS, or security headers
  on the gateway. `tower-http` is in the workspace but the gateway does not use
  it.

## 3. Incomplete product flows

- **Emails are never sent.** All five `TODO(message_queue)` spots only store
  tokens in the DB. Password reset, email verify, and email change cannot finish
  for a real user. `forgot_password` returns only a 204, and the token goes
  nowhere.
- **Health endpoint is fake.** Gateway `/api/health` returns hardcoded
  `"okay"`, `"1"`, `uptime_seconds: 23`, and an empty check list. Make it report
  real uptime and an auth-service gRPC health check. Auth-service
  `AppState.started_at` is never set, so `uptime_secs()` always returns 0.
- **The gateway has no logging setup.** It never calls `common::logging::init`,
  so its logs and `ApiError::internal` errors are silent. Neither server handles
  graceful shutdown (SIGTERM drain).

## 4. Code hygiene

- **Unused or dead items:** root folders `proto/`, `scripts/`, and `tests/` are
  empty; `crates/common/src/server/mod.rs` is an Axum helper that nothing uses;
  `Config` accessors have `#[allow(dead_code)]`; the `scoped_jwt_secret` doc
  comment is false; `.env.example` has broken names.
- **Fragile `unwrap`:** `find_user_by_email_or_username` calls `username.unwrap()`
  when `email` is `None`. Validation probably blocks both-empty, but make it
  return a validation error instead of panicking.
- **Duplicated auth work:** the gateway verifies the JWT, then auth-service
  verifies it again on every call. That is a valid defense-in-depth choice, but
  share one verifier and document the reason.
- **Migrations run in each process at startup.** With two replicas they can
  race. Use a separate migration step or a Postgres advisory lock.
- **Error-code mapping is split.** The `ApiError` and `Status` mapping is a long
  manual match in two directions inside `crates/common/src/error/api.rs`. A
  small table or round-trip test would prevent drift when you add a variant.

## 5. Process and docs

- **No CI.** `.github/` has templates but no `workflows/`. You already have
  `just ci`; add a workflow that runs fmt, clippy, and tests with a Postgres
  service.
- **Test-thread workaround.** `.cargo/config.toml` limits tests to 4 threads to
  avoid pool exhaustion. It works, but it slows the suite and hides the root
  cause. A higher test master pool or a smaller per-test pool is cleaner.
- **Docs to fix after code changes:** `DEPLOYMENT.md` and `README.md` already
  list Compose and just as limitations. Update `justfile`, `compose.yaml`, and
  `.env.example` together so they match again.
- **`.claude/` is untracked.** Decide whether to ignore it in `.gitignore`.

## Summary

The core design is good: clear layers, repositories own all SQL, errors keep one
shape across gRPC, and the tests are well organized. Fix the config/Compose
mismatch and the password log first. Then add email delivery and rate limiting.
