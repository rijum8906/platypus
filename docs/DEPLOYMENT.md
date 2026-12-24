# Deployment

This guide covers the environment variables, the Docker Compose stack, the
database migrations, and what to change before you run the service in
production.

## How the service starts

`apps/auth-service/src/run.rs` starts the service in this order:

1. Load config from the environment (and from `.env` in the working directory,
   if it exists).
2. Connect to PostgreSQL with a pool of up to 10 connections.
3. Run pending migrations from `apps/auth-service/migrations/`.
4. Bind `HOST:PORT` and serve HTTP.
5. Answer `GET /health` with `200 OK` while the process is up.

If any step fails, the process exits with an error.

## Environment variables

The config loader maps each uppercase environment variable to the field of the
same name in `apps/auth-service/src/config.rs`. Use these exact names:

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `HOST` | no | `0.0.0.0` | Listen address. |
| `PORT` | no | `3001` | Listen port. |
| `PG_HOST` | yes | — | Postgres host. |
| `PG_PORT` | yes | — | Postgres port. |
| `PG_USER` | yes | — | Postgres user. |
| `PG_PASS` | yes | — | Postgres password. |
| `PG_DB` | yes | — | Database name. |
| `PG_SSLMODE` | no | `disable` | `sslmode` query parameter on the connection URL. |
| `ACCESS_JWT_SECRET` | yes | — | HMAC secret for access tokens. |
| `REFRESH_JWT_SECRET` | yes | — | Loaded and required, but not used by any code yet. |
| `ACCESS_TOKEN_TTL` | no | `600` | Access token lifetime in seconds. |
| `REFRESH_TOKEN_TTL` | no | `1296000` | Refresh token lifetime in seconds (15 days). |
| `SCOPED_TOKEN_TTL` | no | `600` | Scoped token lifetime in seconds. No flow uses it yet. |
| `RUST_LOG` | no | `info` | Log filter for the tracing subscriber. |

Process environment variables win over values in `.env`.

The `.env.example` file in `apps/auth-service/` has `PG_PASSWORD`, but the code
reads `PG_PASS`. Set `PG_PASS`.

## Docker Compose stack

`compose.yaml` defines two services:

| Service | Image / build | Ports | Notes |
|---------|---------------|-------|-------|
| `auth-db` | `postgres:16-alpine` | `5433:5432` | Named volume `auth-db_data`, health check with `pg_isready`. |
| `auth-service` | build from `apps/auth-service/Dockerfile` | `3001:3001` | Waits for `auth-db` to be healthy. Health check calls `/health`. |

The Compose file sets these values for `auth-service`: `PG_HOST=auth-db`,
`PG_PORT=5432`, `PG_USER=postgres`, `PG_PASS=postgres`, `PG_DB=auth_service`,
`HOST=0.0.0.0`, `PORT=3001`, and development secrets for the two JWT settings.

The Dockerfile is a multi-stage build: `cargo-chef` caches the dependency
build, a release binary is compiled for one `SERVICE`, and the runtime image is
`debian:bookworm-slim` with a non-root `app` user. Migrations are copied to
`/app/migrations`.

Useful commands:

```bash
just docker-build   # build images
just run-docker     # start the stack in the background
just docker-logs    # follow logs
just smoke          # curl /health and a login probe against :3001
just docker-down    # stop the stack, keep data
just docker-down-v  # stop the stack and delete volumes (destructive)
```

`just run-docker` prints `http://localhost:3001` when it finishes.

## Before production

- Replace `ACCESS_JWT_SECRET` and `REFRESH_JWT_SECRET` with long random values
  (for example `openssl rand -hex 32`). The values in `compose.yaml` are for
  development only.
- Replace the Postgres user and password. Do not use `postgres` / `postgres`.
- Do not publish the database port. Remove the `ports` entry on `auth-db` or
  bind it to `127.0.0.1`.
- Set `PG_SSLMODE` for your database. The default is `disable`.
- The service serves plain HTTP. Put a TLS-terminating proxy in front of it.
- Run a backup before you deploy, because migrations run automatically at
  startup.
- Never deploy `compose.test.yaml`. It uses an in-memory database and is for
  tests only.

## Migrations

The service applies pending migrations on startup. For manual work:

```bash
just migrate-new auth-service create_thing
just migrate-run auth-service
just migrate-info auth-service
just migrate-revert auth-service
```

Each migration has an `.up.sql` and a `.down.sql` file. Never edit a migration
that has already run on a shared database; add a new one.

## Test database

`compose.test.yaml` starts `auth-db-test` on port 5435 with a temporary
filesystem, so its data is lost on stop. Integration tests read
`DATABASE_URL` from `.cargo/config.toml`, which points there. Start it with
`just test-db-up`; the test recipes do this for you.
