# Changelog

All notable changes to this project are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-24

First working baseline: an authentication service with registration, login,
and session management.

### Added

- Cargo workspace with the `auth-service` app and the `common` and `contracts`
  libraries.
- `auth-service` startup: typed env config, PostgreSQL connection pool,
  automatic migrations, tracing logs, and the `/health` probe.
- `POST /api/v1/auth/register` and `POST /api/v1/auth/login`: Argon2 password
  hashing, email normalization, one session row per login, and a profile row
  per account.
- Token pair: a signed access JWT (`sub`, `sid`, `exp`, `iat`, `kind`) and an
  opaque 256-bit refresh token stored as a SHA-256 digest.
- Bearer-token middleware for protected routes.
- Session endpoints: `POST /api/v1/auth/logout`, `GET /api/v1/auth/sessions`,
  and `DELETE /api/v1/auth/sessions/{session_id}`.
- Request context extractor: user agent, peer IP, and `X-Device-Id` stored on
  session rows.
- Shared `ApiError` type with stable error codes and one JSON error shape.
- Shared `contracts` crate for request and response bodies.
- Database schema: `users`, `profiles`, `sessions`, `tokens`, and
  `oauth_accounts` tables with indexes and `updated_at` triggers.
- Unit tests, service-level integration tests, and HTTP integration tests
  using `#[sqlx::test]`.
- `justfile` recipes for build, lint, tests, migrations, and Docker.
- Docker Compose dev stack, test database overlay, and the service Dockerfile.

### Changed

- Consolidated auth and profile into `auth-service`; removed the planned
  `user-service`.
- Switched database config to individual `PG_*` variables with a built
  connection URL.

### Documentation

- Commenting conventions (`docs/COMMENTING.md`) and docs on workspace items.
- Decision record 0001: one profile per account.
- Code of Conduct, README, CONTRIBUTING, SECURITY, architecture, and deployment
  guides.

[Unreleased]: https://github.com/rijum8906/platypus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rijum8906/platypus/releases/tag/v0.1.0
