# ADR 0002: api-gateway over gRPC auth-service

**Status:** Accepted

## Context

`auth-service` originally served the HTTP API itself with Axum, handlers,
routes, extractors, and middleware all in one crate. The workspace wants more
services later, and clients need one HTTP entry point that does not couple
them to each service's internals.

## Decision

Split the runtime into two apps:

- `apps/api-gateway` owns HTTP: routes, handlers, extractors, middleware, and
  the health route. It talks to services over gRPC.
- `apps/auth-service` owns gRPC only. Its proto is split into three services:
  `AuthService` (login, register, refresh, password, email, MFA),
  `SessionService` (logout, logout-all, sessions), and `UserService` (me,
  delete account, public profile). Business logic, repositories, SQL, and
  migrations stay here.

Shared types live in `crates/common` (`RequestContext`, `AccessClaims`,
`ApiError`). Proto definitions live in `crates/proto`. JSON contracts and
their proto conversions live in `crates/contracts`.

The gateway verifies the access JWT on private routes and forwards the
`authorization` metadata. `auth-service` verifies it again on protected RPCs,
so direct gRPC callers get the same protection.

Errors cross the gRPC boundary with `error-code` (and `field-errors` for
validation) in `Status` metadata, so the gateway rebuilds the exact `ApiError`
variant and keeps one HTTP error shape.

## Consequences

- HTTP concerns and business logic are separated at a network boundary.
- `auth-service` can be called by other services over gRPC without going
  through HTTP.
- New endpoints need changes in proto, contracts, auth-service, and the
  gateway. [docs/ADDING_A_NEW_ROUTE.md](../ADDING_A_NEW_ROUTE.md) describes the
  steps.
- Gateway HTTP tests start an in-process auth-service gRPC server and use the
  auth-service migrations.
- The gateway must be configured with `AUTH_SERVICE_URL` and
  `ACCESS_JWT_SECRET`. Both apps need the same access JWT secret.
