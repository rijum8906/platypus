# Deployment

This guide covers the environment variables, the Docker Compose stack, the
database migrations, and what to change before you run the services in
production.

There are two apps:

- `api-gateway` serves the HTTP API on `HOST:PORT` (default `0.0.0.0:8080`).
- `auth-service` serves gRPC on `HOST:PORT` (default `0.0.0.0:3001`) and runs
  the database migrations.

The gateway connects to `auth-service` through `AUTH_SERVICE_URL`.

## How the services start

`apps/auth-service/src/run.rs` starts the auth service in this order:

1. Load config from the environment (and from `.env` in the working directory,
   if it exists).
2. Connect to PostgreSQL with a pool of up to 10 connections.
3. Run pending migrations from `apps/auth-service/migrations/`.
4. Bind `HOST:PORT` and serve three gRPC services: `AuthService`,
   `SessionService`, and `UserService`.

`apps/api-gateway/src/main.rs` starts the gateway in this order:

1. Load config from the environment.
2. Connect one tonic channel to `AUTH_SERVICE_URL`.
3. Build the Axum router with the three gRPC clients and config in `AppState`.
4. Bind `HOST:PORT` and serve HTTP.

If any step fails, the process exits with an error. Start `auth-service`
before `api-gateway`, because the gateway connects to it at startup.

The HTTP health route is `GET /api/health` on the gateway. `auth-service` has
no HTTP health route.

## Environment variables

### auth-service

The config loader maps each uppercase environment variable to the field of the
same name in `apps/auth-service/src/config.rs`. Use these exact names:

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `HOST` | no | `0.0.0.0` | gRPC listen address. |
| `PORT` | no | `3001` | gRPC listen port. |
| `PG_HOST` | yes | — | Postgres host. |
| `PG_PORT` | yes | — | Postgres port. |
| `PG_USER` | yes | — | Postgres user. |
| `PG_PASS` | yes | — | Postgres password. |
| `PG_DB` | yes | — | Database name. |
| `PG_SSLMODE` | no | `disable` | `sslmode` query parameter on the connection URL. |
| `ACCESS_JWT_SECRET` | yes | — | HMAC secret for access tokens. Must match the gateway. |
| `SCOPED_JWT_SECRET` | yes | — | HMAC secret for scoped tokens (email verify, password reset, email change, MFA challenge). |
| `TOTP_ENCRYPTION_KEY` | yes | — | Key used to encrypt TOTP secrets at rest in the database. |
| `ACCESS_TOKEN_TTL` | no | `600` | Access token lifetime in seconds. |
| `REFRESH_TOKEN_TTL` | no | `1296000` | Refresh token lifetime in seconds (15 days). |
| `SCOPED_TOKEN_TTL` | no | `600` | Scoped token lifetime in seconds. |
| `RUST_LOG` | no | `info` | Log filter for the tracing subscriber. |

### api-gateway

The config loader maps the same way in `apps/api-gateway/src/config.rs`:

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `HOST` | no | `0.0.0.0` | HTTP listen address. |
| `PORT` | no | `8080` | HTTP listen port. |
| `AUTH_SERVICE_URL` | no | `http://localhost:3001` | gRPC URL of `auth-service`. |
| `ACCESS_JWT_SECRET` | yes | — | HMAC secret for access tokens. Must match `auth-service`. |
| `RUST_LOG` | no | `info` | Log filter for the tracing subscriber. |

Process environment variables win over values in `.env`.

## Local run

```bash
just dev-db-up

# Terminal 1: gRPC auth service on :3001
cd apps/auth-service
cargo run

# Terminal 2: HTTP gateway on :8080
cd apps/api-gateway
ACCESS_JWT_SECRET=dev-access-secret-change-in-prod \
  AUTH_SERVICE_URL=http://localhost:3001 \
  PORT=8080 \
  cargo run
```

The HTTP API is then at `http://localhost:8080`.

## Docker Compose stack

`compose.yaml` starts three services:

| Service | Image / build | Ports | Notes |
|---------|---------------|-------|-------|
| `auth-db` | `postgres:16-alpine` | `5433:5432` | Named volume `auth-db_data`, health check with `pg_isready`. |
| `auth-service` | build from `apps/auth-service/Dockerfile` | `3001:80` | Waits for `auth-db` to be healthy. Serves gRPC on container port 80. Health check uses `nc -z`. |
| `api-gateway` | build from `apps/api-gateway/Dockerfile` | `8080:8080` | Waits for `auth-service` to be healthy. Calls `auth-service` gRPC at `http://auth-service`. |

The Compose file sets these values for `auth-service`: `PG_HOST=auth-db`,
`PG_PORT=5432`, `PG_USER=postgres`, `PG_PASS=postgres`, `PG_DB=auth_service`,
`HOST=0.0.0.0`, `PORT=80`, `ACCESS_JWT_SECRET`, `SCOPED_JWT_SECRET`, and
`TOTP_ENCRYPTION_KEY`.
The gateway gets `HOST=0.0.0.0`, `PORT=8080`, `AUTH_SERVICE_URL` and the same
`ACCESS_JWT_SECRET`.

Both Dockerfiles are multi-stage builds: `cargo-chef` caches the dependency
build, a release binary is compiled, and the runtime image is
`debian:bookworm-slim` with a non-root `app` user. The auth-service image
copies migrations to `/app/migrations`.

Useful commands:

```bash
just docker-build   # build images
just run-docker     # start the stack in the background
just docker-logs    # follow logs
just docker-down    # stop the stack, keep data
just docker-down-v  # stop the stack and delete volumes (destructive)
```

## Before production

- Replace `ACCESS_JWT_SECRET`, `SCOPED_JWT_SECRET`, and `TOTP_ENCRYPTION_KEY`
  with long random values
  (for example `openssl rand -hex 32`). The values in `compose.yaml` are for
  development only. Set the same `ACCESS_JWT_SECRET` on the gateway and
  `auth-service`.
- Replace the Postgres user and password. Do not use `postgres` / `postgres`.
- Do not publish the database port. Remove the `ports` entry on `auth-db` or
  bind it to `127.0.0.1`.
- Keep the `auth-service` gRPC port private. Only the gateway should reach it
  from outside the network. Set `AUTH_SERVICE_URL` to the internal service
  address.
- Set `PG_SSLMODE` for your database. The default is `disable`.
- Both services serve plain HTTP/2 (gRPC) without TLS. Put a TLS-terminating
  proxy in front of the gateway, and use mTLS or a private network for the
  gateway-to-auth-service link.
- Run a backup before you deploy, because migrations run automatically at
  `auth-service` startup.
- Never deploy `compose.test.yaml`. It uses an in-memory database and is for
  tests only.

## Migrations

`auth-service` applies pending migrations on startup. For manual work:

```bash
just migrate-new auth-service create_thing
just migrate-run auth-service
just migrate-info auth-service
just migrate-revert auth-service
```

Each migration has an `.up.sql` and a `.down.sql` file. Never edit a migration
that has already run on a shared database; add a new one.

The gateway tests use the auth-service migrations through
`#[sqlx::test(migrations = "../auth-service/migrations")]`. The gateway crate
has no migrations directory.

## Test database

`compose.test.yaml` starts `auth-db-test` on port 5435 with a temporary
filesystem, so its data is lost on stop. Integration tests read
`DATABASE_URL` from `.cargo/config.toml`, which points there. Start it with
`just test-db-up`; the test recipes do this for you.

`.cargo/config.toml` also sets `RUST_TEST_THREADS = "4"`. sqlx shares one
master pool of 20 connections across all `#[sqlx::test]` tests, and each test
pool can open up to 5. Higher parallelism causes `PoolTimedOut` failures.
