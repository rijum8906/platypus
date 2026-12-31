# Platypus

Platypus is a Rust workspace for a set of backend services. Today it ships two
apps: `api-gateway` serves the HTTP API, and `auth-service` serves the auth
domain over gRPC. They sit on Axum, Tonic, SQLx, and PostgreSQL.

## Repository layout

| Path | Purpose |
|------|---------|
| `apps/api-gateway/` | HTTP API: Axum routes, handlers, extractors, JWT middleware, health. Calls services over gRPC. |
| `apps/auth-service/` | gRPC services (`AuthService`, `SessionService`, `UserService`), business logic, SQL, migrations. |
| `crates/proto/` | Proto3 definitions and generated tonic client/server code. |
| `crates/contracts/` | JSON request and response types plus proto conversions. |
| `crates/common/` | Shared `RequestContext`, `AccessClaims`, error types, env config loader, logging. |
| `docs/` | Architecture, deployment, comment rules, route guide, and decision records. |
| `compose.yaml` | Local Postgres, `auth-service`, and `api-gateway` containers. |
| `compose.test.yaml` | Ephemeral test Postgres on port 5435. |
| `justfile` | Task shortcuts for build, test, migrations, and Docker. |

## Requirements

- Rust 1.100.0 (pinned in `rust-toolchain.toml`; `rustup` installs it for you).
- [`just`](https://github.com/casey/just) for the task recipes.
- Docker with Compose for the Postgres containers and the auth-service image.
- `sqlx-cli` only if you run migrations by hand with the `just migrate-*` recipes.

## Quick start

### Local run

```bash
just dev-db-up

# Terminal 1: gRPC auth service on :3001
cd apps/auth-service
cargo run

# Terminal 2: HTTP gateway on :8080
cd apps/api-gateway
ACCESS_JWT_SECRET=dev-access-secret-change-in-prod \
  AUTH_SERVICE_URL=http://localhost:3001 \
  cargo run
```

Start each program from its app directory, so it reads the `.env` file there.
The required variables are listed in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
`auth-service` runs pending migrations on startup.

The API listens on `http://localhost:8080`. The Compose stack
(`just run-docker`) starts Postgres on port 5433, `auth-service` gRPC on
port 3001, and `api-gateway` HTTP on port 8080.

## API overview

All routes are under `/api/v1`, except the health probe. Public routes need no
token. Private routes need `Authorization: Bearer <access_token>`.

| Method | Path | Auth | Result |
|--------|------|------|--------|
| `GET` | `/api/health` | none | `200 OK` |
| `POST` | `/api/v1/auth/register` | none | `201` with a token pair |
| `POST` | `/api/v1/auth/login` | none | `200` with a token pair, or an MFA challenge |
| `POST` | `/api/v1/auth/refresh` | none | `200` with a new access token |
| `POST` | `/api/v1/auth/password/forgot` | none | `204` |
| `POST` | `/api/v1/auth/password/reset` | none | `204` |
| `POST` | `/api/v1/auth/email/verify` | none | `204` |
| `POST` | `/api/v1/auth/email/change/confirm` | none | `204` |
| `POST` | `/api/v1/auth/mfa/verify` | none | `200` with a token pair |
| `POST` | `/api/v1/auth/password/change` | Bearer | `204` |
| `POST` | `/api/v1/auth/email/verify/request` | Bearer | `204` |
| `POST` | `/api/v1/auth/email/change` | Bearer | `204` |
| `POST` | `/api/v1/auth/mfa/totp/setup` | Bearer | `200` with a secret and URI |
| `POST` | `/api/v1/auth/mfa/totp/enable` | Bearer | `200` with recovery codes |
| `POST` | `/api/v1/auth/mfa/disable` | Bearer | `204` |
| `POST` | `/api/v1/auth/mfa/recovery-codes` | Bearer | `200` with recovery codes |
| `GET` | `/api/v1/sessions` | Bearer | `200` with the caller's active sessions |
| `POST` | `/api/v1/sessions/logout` | Bearer | `204` |
| `POST` | `/api/v1/sessions/logout-all` | Bearer | `200` with the device count |
| `DELETE` | `/api/v1/sessions/{session_id}` | Bearer | `204` |
| `GET` | `/api/v1/users/me` | Bearer | `200` with the user and profile |
| `DELETE` | `/api/v1/users/me` | Bearer | `204` |
| `GET` | `/api/v1/users/profile/{profile_id}` | none | `200` with the public profile |

### Register

```bash
curl -X POST http://localhost:8080/api/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"name":"Jane Doe","email":"jane@example.com","username":"jane.doe","password":"secret"}'
```

### Login

```bash
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"jane@example.com","password":"secret"}'
```

A normal login returns the user and token pair:

```json
{
  "user": {
    "display_name": "Jane Doe",
    "username": "jane.doe",
    "email": "jane@example.com"
  },
  "access_token": { "value": "<short-lived JWT>", "expires_in": 600, "kind": "Bearer" },
  "refresh_token": { "value": "<opaque token>", "expires_in": 1296000, "kind": "Refresh" }
}
```

The access token is a signed JWT. The refresh token is a random string; the
server stores only its SHA-256 digest. The gateway checks the access JWT on
private routes, and `auth-service` checks it again on protected gRPC calls.

### Errors

Every error uses one JSON shape:

```json
{ "error": { "code": "INVALID_CREDENTIALS", "message": "invalid credentials" } }
```

Validation errors add a `details` list:

```json
{
  "error": {
    "code": "VALIDATION_FAILED",
    "message": "validation failed",
    "details": [{ "field": "email", "message": "must not be empty" }]
  }
}
```

Errors keep the same variant across the gRPC boundary: `auth-service` sends
the stable code in `error-code` metadata, and the gateway rebuilds the same
`ApiError`. Clients should branch on `code`. The full list is in
[`crates/common/src/error/api.rs`](crates/common/src/error/api.rs).

## Tests

```bash
just test-unit            # unit tests, no database needed
just test-integration-all # integration tests, starts the test database
just ci                   # fmt-check + clippy + check + test-all
```

- Service tests live in `apps/auth-service/tests/auth/service/`.
- HTTP tests live in `apps/api-gateway/tests/auth_service/http/`. Their harness
  starts an in-process auth-service gRPC server and uses the auth-service
  migrations.
- Integration tests use `#[sqlx::test]`. Each test gets its own database,
  applies the migrations, and drops the database on exit. The test database URL
  is set in `.cargo/config.toml` and points at port 5435.
- `.cargo/config.toml` sets `RUST_TEST_THREADS = "4"` so sqlx's shared test
  connection pool does not run out.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): crates, request flow, data model, and token design.
- [Adding a new route](docs/ADDING_A_NEW_ROUTE.md): contracts, proto, gRPC, gateway, and tests.
- [Deployment](docs/DEPLOYMENT.md): environment variables, Compose stack, and production notes.
- [Authentication flows](docs/AUTH_FLOWS.md): step-by-step flows for register, login, MFA, refresh, sessions, password reset, email, and account deletion.
- [Rate limiting](docs/RATE_LIMIT.md): rules, covered routes, and limits of the in-memory limiter.
- [Security model](docs/SECURITY_MODEL.md): how the system protects accounts, tokens, MFA, and requests, and its current limits.
- [Testing](docs/TESTING.md): test layers, test database, commands, and how to add tests.
- [Commenting conventions](docs/COMMENTING.md): how to write code comments.
- [Decision records](docs/decisions/): why the design is the way it is.
- [Contributing](CONTRIBUTING.md): setup, checks, branch and commit rules.
- [Security policy](SECURITY.md): how to report a vulnerability.
- [Code of Conduct](CODE_OF_CONDUCT.md): expected behavior in the community.
- [Changelog](CHANGELOG.md): changes per release.

## License

MIT. See [LICENSE.md](LICENSE.md).
