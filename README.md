# Platypus

Platypus is a Rust workspace for a set of backend services. Today it ships one
service, `auth-service`: an HTTP API for account registration, login, and
session management. It uses Axum, SQLx, and PostgreSQL.

## Repository layout

| Path | Purpose |
|------|---------|
| `apps/auth-service/` | The auth HTTP API, its migrations, and its tests. |
| `crates/common/` | Shared helpers: env config loader, error types, logging, server helper. |
| `crates/contracts/` | JSON request and response types shared by services and clients. |
| `docs/` | Architecture, deployment, comment rules, and decision records. |
| `compose.yaml` | Local Postgres and the auth-service container. |
| `compose.test.yaml` | Ephemeral test Postgres on port 5435. |
| `justfile` | Task shortcuts for build, test, migrations, and Docker. |

## Requirements

- Rust 1.100.0 (pinned in `rust-toolchain.toml`; `rustup` installs it for you).
- [`just`](https://github.com/casey/just) for the task recipes.
- Docker with Compose for the Postgres containers and the full stack.
- `sqlx-cli` only if you run migrations by hand with the `just migrate-*` recipes.

## Quick start

### Docker stack

```bash
just run-docker
curl http://localhost:3001/health
```

The API listens on `http://localhost:3001`. Stop it with `just docker-down`.
The Compose file starts Postgres on port 5433 and auth-service on port 3001.

### Local run

```bash
just dev-db-up
cd apps/auth-service
cargo run
```

Start the program from `apps/auth-service`, so it reads the `.env` file there.
The required variables are listed in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
The service runs pending migrations on startup.

## API overview

All routes are under `/api/v1/auth`, except the health probe.

| Method | Path | Auth | Result |
|--------|------|------|--------|
| `GET` | `/health` | none | `200 OK` with body `OK` |
| `POST` | `/api/v1/auth/register` | none | `201` with a token pair |
| `POST` | `/api/v1/auth/login` | none | `200` with a token pair |
| `POST` | `/api/v1/auth/logout` | Bearer | `204`, revokes the session named by the token |
| `GET` | `/api/v1/auth/sessions` | Bearer | `200` with the caller's active sessions |
| `DELETE` | `/api/v1/auth/sessions/{session_id}` | Bearer | `204`, revokes one of the caller's sessions |

Send the access token as `Authorization: Bearer <access_token>`.

### Register

```bash
curl -X POST http://localhost:3001/api/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"name":"Jane Doe","email":"jane@example.com","username":"jane.doe","password":"secret"}'
```

### Login

```bash
curl -X POST http://localhost:3001/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"jane@example.com","password":"secret"}'
```

Both endpoints return the same body:

```json
{
  "user": {
    "display_name": "Jane Doe",
    "username": "jane.doe",
    "email": "jane@example.com"
  },
  "access_token": "<short-lived JWT>",
  "refresh_token": "<opaque token>",
  "token_type": "Bearer"
}
```

The access token is a signed JWT. The refresh token is a random string; the
server stores only its SHA-256 digest. There is no refresh endpoint yet.

### Errors

Every error uses one JSON shape:

```json
{ "error": { "code": "invalid_credentials", "message": "missing or invalid credentials" } }
```

Validation errors add a `fields` list:

```json
{
  "error": {
    "code": "validation_failed",
    "message": "validation failed",
    "fields": [{ "field": "email", "message": "must not be empty" }]
  }
}
```

Clients should branch on `code`. The full list is in
[`crates/common/src/error/api.rs`](crates/common/src/error/api.rs).

## Tests

```bash
just test-unit            # unit tests, no database needed
just test-integration-all # integration tests, starts the test database
just ci                   # fmt-check + clippy + check + test-all
```

Integration tests use `#[sqlx::test]`. Each test gets its own database, applies
the migrations, and drops the database on exit. The test database URL is set in
`.cargo/config.toml` and points at port 5435.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): crates, request flow, data model, and token design.
- [Deployment](docs/DEPLOYMENT.md): environment variables, Compose stack, and production notes.
- [Commenting conventions](docs/COMMENTING.md): how to write code comments.
- [Decision records](docs/decisions/): why the design is the way it is.
- [Contributing](CONTRIBUTING.md): setup, checks, branch and commit rules.
- [Security policy](SECURITY.md): how to report a vulnerability.
- [Code of Conduct](CODE_OF_CONDUCT.md): expected behavior in the community.
- [Changelog](CHANGELOG.md): changes per release.

## License

MIT. See [LICENSE.md](LICENSE.md).
