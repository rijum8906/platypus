# Testing

This guide explains the test layers, the test database, how to run the tests,
and how to add new tests. For setup and checks, see
[CONTRIBUTING.md](../CONTRIBUTING.md). For the route test checklist, see
[ADDING_A_NEW_ROUTE.md](ADDING_A_NEW_ROUTE.md).

## Test layers

The workspace has three kinds of tests.

| Layer | Location | Database |
|-------|----------|----------|
| Unit tests | `#[cfg(test)]` modules in `apps/` source files | No |
| Service integration tests | `apps/auth-service/tests/auth/service/` | Yes |
| HTTP integration tests | `apps/api-gateway/tests/auth_service/http/` | Yes |

### Unit tests

Unit tests live in the module they test and call functions directly. They do
not use a database. Current unit tests cover:

- `apps/auth-service/src/utils/password.rs`: password hashing and checks.
- `apps/auth-service/src/utils/totp.rs`: TOTP code generation and checks
  against RFC 6238 test vectors.
- `apps/auth-service/src/utils/totp_crypto.rs`: TOTP secret encryption,
  decryption, and legacy plaintext reads.
- `apps/auth-service/src/utils/jwt.rs`: access and scoped token claims, and
  rejection of a wrong signing secret.
- `apps/auth-service/src/config.rs`: database URL assembly.
- `apps/auth-service/src/grpc/mod.rs`: UUID parsing helper.
- `apps/api-gateway/src/middlewares/rate_limit.rs`: the fixed-window limiter.
  Tests check the 20-request limit, window reset, and separate IP counters.

### Service integration tests

Service tests call `auth_service::services::*` functions directly. The folders
mirror the service modules:

- `tests/auth/service/auth/`: register, login, refresh, password, email, and
  MFA functions. One file per service function.
- `tests/auth/service/session/`: logout, logout-all, list sessions, and revoke
  session.
- `tests/auth/service/user/`: me, delete me, and public profile.

These tests cover business rules, validation, error mapping, database writes,
transaction rollback, and parallel requests on the same token or account.
They do not use HTTP or gRPC.

### HTTP integration tests

HTTP tests drive the real Axum router with
`tower::ServiceExt::oneshot`. One file per endpoint group lives in
`apps/api-gateway/tests/auth_service/http/`. They cover routing, JSON parsing,
status codes, error JSON shape, the bearer-token middleware, and the response
from the gRPC service.

The shared harness in `apps/api-gateway/tests/auth_service/common/mod.rs` does
this for each test:

1. Builds an auth-service state with the test pool and a fixed test config.
2. Starts an in-process auth-service gRPC server on a random local port with
   all three services (`AuthService`, `SessionService`, `UserService`).
3. Connects the gateway's three tonic clients to that server.
4. Builds the gateway router with a new in-memory rate limiter.
5. Returns the router.

The test then sends a request to the router through `oneshot`. The gateway does
not bind an HTTP listener, so `ConnectInfo` is absent. The gateway request
context uses `0.0.0.0` as the peer IP in these tests. Each call to `app(pool)`
starts a fresh limiter, so tests do not share rate-limit counters.

## Test fixtures

Both test suites have a `common/mod.rs` file with shared fixtures.

- `test_config()` builds a config with fixed secrets: `test-access`,
  `test-refresh`, and `test-totp-key`. It sets the same default token
  lifetimes as production. Never use these values outside tests.
- `test_context()` in the auth-service tests returns a fixed user agent,
  device id, and peer IP for deterministic session metadata.
- `seed_user(pool, email, password)` inserts a user with an Argon2 hash using
  the production defaults. It also inserts a linked profile row. The username
  is taken from the local part of the email.

Gateway HTTP tests use
`#[sqlx::test(migrations = "../auth-service/migrations")]` because the gateway
has no migrations folder. Auth-service integration tests use plain
`#[sqlx::test]` and apply the crate's own migrations.

## Test database

Integration tests use the `auth-db-test` service from
[`compose.test.yaml`](../compose.test.yaml):

- Postgres 16 on port `5435`.
- The database name is `auth_service_test`.
- Data lives in `tmpfs`, so it is lost when the container stops.
- The Compose project name is `platypus-test`.

`.cargo/config.toml` sets two values for cargo commands:

```toml
DATABASE_URL = "postgres://postgres:postgres@localhost:5435/auth_service_test"
RUST_TEST_THREADS = "4"
```

`#[sqlx::test]` creates a new sibling database for each test. It applies the
migrations, runs the test, and drops the database on exit, including on a
panic. The test role needs `CREATEDB`. The database named in `DATABASE_URL`
must exist, but the tests do not use its tables.

Start, stop, and reset the test database:

```bash
just test-db-up       # start on :5435
just test-db-down     # stop the container
just test-db-reset    # recreate the container and drop its data
```

The `just` integration recipes call `test-db-up` for you. If you run
`cargo test` directly, start the database first.

`RUST_TEST_THREADS = "4"` is required. sqlx shares one master pool of 20
connections across all `#[sqlx::test]` tests, and each test pool can open up
to 5 connections. More parallel threads fail with `PoolTimedOut`. Leave the
value at 4 or lower.

## Run the tests

Use the `just` recipes from the repository root:

| Command | What it runs |
|---------|--------------|
| `just test-unit` | Unit tests in every crate with a library target |
| `just test-unit auth-service` | Unit tests in one crate |
| `just test-integration auth-service` | All auth-service service tests |
| `just test-integration auth-service login` | Tests whose name contains `login` |
| `just test-integration api-gateway` | All gateway HTTP tests |
| `just test-integration api-gateway http::login` | Gateway login HTTP tests |
| `just test-integration-all` | Every integration test target |
| `just test-all` | Every unit and integration test |
| `just ci` | Format check, clippy, check, and all tests |

The filter argument matches test names as a substring. Use a module path, a
function name, or part of one.

You can also run cargo directly:

```bash
just test-db-up
cargo test --workspace --lib
cargo test -p auth-service --test auth
cargo test -p api-gateway --test auth_service
cargo test -p api-gateway rate_limit
```

These commands read `DATABASE_URL` and `RUST_TEST_THREADS` from
`.cargo/config.toml`. To run one test, add its name as a filter, for example
`cargo test -p auth-service --test auth change_email_updates`.

Before you open a pull request, run the checks in
[CONTRIBUTING.md](../CONTRIBUTING.md):

```bash
just lint
just check
just test-all
```

## Coverage records

The service test folders keep a `TEST_COVERAGE.md` file that lists every test
and what it checks:

- [auth coverage](../apps/auth-service/tests/auth/service/auth/TEST_COVERAGE.md)
- [session coverage](../apps/auth-service/tests/auth/service/session/TEST_COVERAGE.md)
- [user coverage](../apps/auth-service/tests/auth/service/user/TEST_COVERAGE.md)

When you add or rename a service test, update its coverage file in the same
change. The coverage files also record current behavior notes, such as
refresh tokens not rotating and recovery-code login not being implemented.

## Add a test

Follow the checklist in
[ADDING_A_NEW_ROUTE.md](ADDING_A_NEW_ROUTE.md) section 10:

- Put a unit test in the module for pure helpers such as hashing, JWT claims,
  and TOTP math.
- Put a service test in `tests/auth/service/<area>/<function>.rs` for business
  rules, database writes, rollbacks, and concurrency.
- Put an HTTP test in `tests/auth_service/http/<endpoint>.rs` for routing,
  request validation, status codes, error JSON, and bearer auth.
- Use `#[sqlx::test]` for every test that uses a database. Do not share state
  between tests.
- Cover the happy path, each error branch, the security property, and the
  transaction rollback for multi-write operations.
- Add a test that fails without the fix for every bug fix.

## What the tests do not cover

- Email delivery is not implemented. Tests stop at token storage and do not
  exercise a mail server. The API does not return reset, verification, or
  email-change tokens to clients, so tests sign and insert them directly to
  cover the confirm steps.
- The HTTP tests do not start the gateway HTTP listener, the Compose stack, or
  a TLS proxy. They call the router directly and use an in-process gRPC server.
  The gateway startup path and graceful shutdown are not tested.
- Rate limiting is tested at the limiter unit level. There is no HTTP-level
  test for the `429` route response.
- The tests use fixed secrets and locally seeded users. They do not test real
  credential delivery, external identity providers, or OAuth.

## Related documents

- [CONTRIBUTING.md](../CONTRIBUTING.md): setup, checks, and test rules.
- [ADDING_A_NEW_ROUTE.md](ADDING_A_NEW_ROUTE.md): how to add a route and its
  tests.
- [ARCHITECTURE.md](ARCHITECTURE.md): layers, request flow, and data model.
- [AUTH_FLOWS.md](AUTH_FLOWS.md): the flows that the tests cover.
- [RATE_LIMIT.md](RATE_LIMIT.md): limiter rules and limits.
- [SECURITY_MODEL.md](SECURITY_MODEL.md): what the system protects.
