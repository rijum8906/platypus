# Security Model

This document explains how Platypus protects accounts, secrets, and requests.
It covers the current code. For how to report a vulnerability, see
[SECURITY.md](../SECURITY.md). For open security work, see
[IMPROVEMENTS.md](IMPROVEMENTS.md).

## System and trust boundaries

```text
HTTP client
  -> api-gateway (Axum, HTTP)
       -> auth-service (gRPC, internal)
            -> PostgreSQL
```

- `api-gateway` is the only HTTP entry point. It checks access tokens on
  private routes, applies rate limits and request limits, and forwards the
  bearer token and client metadata.
- `auth-service` holds the business rules, password checks, token issue, MFA,
  and all SQL. It checks the access token again on protected gRPC calls.
- `auth-service` skips the check on public RPCs (login, register, refresh,
  password reset, email confirm, MFA verify). Keep the gRPC port private.
- The gateway-to-service link uses plain gRPC without TLS or mutual TLS
  today. The HTTP listener also has no TLS. Use a TLS proxy in front of the
  gateway and a private network or mTLS for the internal link in production.
  See [DEPLOYMENT.md](DEPLOYMENT.md).

## Password protection

- Passwords are hashed with Argon2id, a slow and memory-hard password hashing
  function. Each hash uses a new random salt and is stored as a standard
  encoded hash string in `users.password_hash`.
- Plaintext passwords are never stored and never logged. Request types that
  hold a password redact it in their `Debug` output.
- Login uses one generic `INVALID_CREDENTIALS` result for an unknown account,
  a wrong password, a deleted account, and a suspended account. This prevents
  account discovery through the login response.
- New passwords for register, password change, and password reset must be
  8 to 128 characters and contain an upper-case letter, a lower-case letter,
  a digit, and a special character.
- A malformed or unreadable stored hash returns the same failed check as a
  wrong password. It does not become an internal error.
- `forgot_password` returns the same `204` response for a known account and an
  unknown account. The known-account branch stores a reset token. Email
  delivery is not implemented yet, so no token leaves the server.

## Tokens and sessions

| Item | Form | Stored form | Default life |
|------|------|-------------|--------------|
| Access token | Signed JSON Web Token (JWT), HS256 | Not stored | 600 seconds |
| Refresh token | Random 256-bit value, 64 hex characters | SHA-256 digest in `sessions` | 15 days |
| Scoped token | Signed JWT, HS256 | SHA-256 digest in `tokens` | 600 seconds |
| MFA challenge | Scoped token with scope `mfa_challenge` | SHA-256 digest in `tokens` | 600 seconds |

### Access token checks

Both the gateway and `auth-service` use one shared validation helper in
`crates/common/src/auth/jwt.rs`. It checks:

- the HS256 signature with `ACCESS_JWT_SECRET`;
- the `exp` claim;
- the `iss` claim, which must be `platypus`;
- the `aud` claim, which must be `platypus-api`.

Both callers also check that the `kind` claim is `access`. The token carries
`sub` (user id) and `sid` (session id). Private routes need
`Authorization: Bearer <token>`. A missing header, wrong scheme, expired
token, bad signature, wrong issuer or audience, or wrong token kind returns
`401`.

The gateway trusts a valid access token until it expires. It does not query
the database on every request. Logout and session revoke mark the session in
the database, but they do not cancel an access token that is already issued.
Keep the access token lifetime short.

### Refresh token checks

- Refresh tokens are random values, not JWTs. Only their SHA-256 digest is
  stored, so a database leak does not give a usable token.
- Refresh looks up the digest, then rejects a revoked or expired session.
- Refresh currently returns a new access token for the same session. It does
  not rotate the refresh token. The same refresh value works until it expires
  or the session is revoked.

### Session and token revocation

| Action | Effect |
|--------|--------|
| Logout | Revokes the session named by `sid`. Stops refresh for that session. |
| Logout all | Revokes every active session of the caller. |
| Revoke session | Revokes one session owned by the caller. Unknown ids and sessions of another user return the same `SESSION_NOT_FOUND` error. |
| Password change | Updates the password and revokes every other session in one transaction. The current session stays active. |
| Password reset | Consumes the reset token, updates the password, and revokes every session in one transaction. |
| Email change confirm | Consumes the token, updates the email, marks it verified, and revokes every session in one transaction. |
| Delete account | Confirms the password, soft-deletes the account, revokes every session, and deletes pending scoped tokens in one transaction. |

Session listing and `/users/me` use the caller's `sub` from the verified
token. A caller cannot list or revoke another user's session. The public
profile route looks up by profile id and returns only `name`, `about`, and
`avatar_url`.

### Scoped tokens

Scoped tokens authorize one action for one user. They are signed with
`SCOPED_JWT_SECRET` and use the same issuer, audience, algorithm, and expiry
rules. They carry `sub`, `scope`, `iat`, `exp`, `kind = "scoped"`, and, for
email change, the signed target email in `sub_email`.

On use, the service checks all of these:

1. The JWT signature, expiry, issuer, audience, and kind.
2. The stored token row by its SHA-256 digest.
3. That the signed scope equals the stored scope.
4. That the signed user id equals the stored user id.
5. That the token is unused and not expired.

The token row is consumed with one atomic update in the same transaction as
the action. Two parallel requests with the same token cannot both succeed.
The scopes are `email_verification`, `password_reset`, `change_email`, and
`mfa_challenge`.

A new forgot-password request adds a new reset token and does not cancel older
unused reset tokens. All tokens have a short default life of 600 seconds.

## Multi-factor authentication

- TOTP means time-based one-time password. A setup request creates a 160-bit
  base32 secret. MFA stays disabled until the user confirms a valid 6-digit
  code.
- Codes use SHA-1, 6 digits, and a 30-second step. Verification accepts the
  current step and one step before and after it, to handle small clock drift.
  The comparison uses a constant-time check.
- Enabling MFA returns eight recovery codes once. Recovery codes are 16 hex
  characters each. The server stores only their SHA-256 digests. Replacing
  recovery codes replaces every old hash.
- Recovery-code login is not implemented yet.
- A wrong TOTP code during login does not consume the MFA challenge, so the
  user can retry until the challenge expires.
- Disabling MFA or replacing recovery codes requires the current password or
  a valid TOTP code.

### TOTP secrets at rest

TOTP secrets are encrypted with AES-256-GCM before storage in
`mfa_settings.totp_secret`.

- The 32-byte encryption key is the SHA-256 digest of `TOTP_ENCRYPTION_KEY`.
- Each write uses a new random 96-bit nonce.
- Stored values use the format `v1:<nonce_hex>:<ciphertext_hex>`.
- Old plaintext values without the `v1:` prefix are still accepted on read.
  New writes always encrypt. There is no automatic migration of old rows yet.
- A wrong key or a malformed value fails with an internal error. It does not
  return a wrong code result.

## Request protection in the gateway

- **Rate limit:** Public auth routes allow 20 requests per 60 seconds per
  client IP. The limiter is in memory per gateway process, uses the TCP peer
  IP, and returns `429 TOO_MANY_REQUESTS`. Private auth routes, session routes,
  user routes, and health are not limited. It does not read proxy headers.
  See [RATE_LIMIT.md](RATE_LIMIT.md) and
  [ADR 0003](decisions/003-in-memory-rate-limit.md).
- **Body size:** Request bodies are limited to 1 MiB.
- **Timeout:** A request that takes more than 30 seconds returns `408`.
- **CORS:** The gateway allows any origin and the methods `GET`, `POST`, and
  `DELETE`, with the `Authorization` and `Content-Type` headers. It does not
  allow credentials. Review this before you add cookie-based browser auth.
- **Response headers:** Every response gets:
  - `x-content-type-options: nosniff`
  - `x-frame-options: DENY`
  - `referrer-policy: no-referrer`
  - `content-security-policy: default-src 'none'; frame-ancestors 'none'`
- **Input validation:** Request bodies are validated before service logic
  runs. Email, username, password, TOTP code, and credential rules live in
  `crates/contracts`.
- **Error masking:** Every error uses the same JSON shape with a stable code.
  Internal errors (`500`) send a generic message to the client and log the
  source. Validation errors list field names and messages. Database errors
  keep their details out of client responses.
- **SQL safety:** All SQL is in `auth-service/src/repositories/`. Queries use
  bound parameters. Dynamic sort options come from a closed enum, not from
  request text.

## Data at rest

| Data | Stored form |
|------|-------------|
| Password | Argon2id hash with a random salt |
| Refresh token | SHA-256 digest only |
| Scoped tokens and MFA challenges | SHA-256 digest only |
| TOTP secret | AES-256-GCM ciphertext with `v1:` prefix |
| Recovery codes | SHA-256 digests only |
| Session metadata | User agent, device id, peer IP, expiry, and revoke time |
| Email and profile | Plain database values |

Only the database row owner and the database server can read these values. Use
database access control, backups, and encrypted disks in production. Set
`PG_SSLMODE` so the service-to-database link is encrypted when the database
supports it; the default is `disable`.

## Secrets and configuration

These secrets are required for `auth-service`:

| Variable | Use |
|----------|-----|
| `ACCESS_JWT_SECRET` | Signs and verifies access tokens. The gateway must have the same value. |
| `SCOPED_JWT_SECRET` | Signs and verifies scoped tokens. Keep it different from the access secret. |
| `TOTP_ENCRYPTION_KEY` | Encrypts and decrypts TOTP secrets. Use a long random value. |
| `PG_PASS` | Database password. |

Rules:

- Use long random values in production, for example with
  `openssl rand -hex 32`.
- Do not use the development defaults in `compose.yaml` or `.env.example`.
- Do not commit real secrets or log them. `auth-service` logs the database
  host, port, and name, not the connection URL or password.
- Changing `ACCESS_JWT_SECRET` invalidates every access token.
- Changing `SCOPED_JWT_SECRET` invalidates every pending scoped token.
- Changing `TOTP_ENCRYPTION_KEY` makes existing encrypted TOTP secrets
  unreadable unless you decrypt and re-encrypt them first with the old key.
- The gateway only needs `ACCESS_JWT_SECRET` and `AUTH_SERVICE_URL`.
- Process environment variables override `.env`.

## Logging and monitoring

- `auth-service` starts the shared tracing logger. It logs startup events,
  security-relevant debug and warning events with ids, and internal error
  sources. It does not log passwords or raw tokens.
- Request types redact password fields in `Debug` output.
- Handlers do not log request bodies. Logging a route result with a request id
  is enough.
- Known gap: the gateway does not call `common::logging::init` yet. Gateway
  startup and internal error logs may be missing. Neither app handles graceful
  shutdown yet. See [IMPROVEMENTS.md](IMPROVEMENTS.md) section 3.

## Known limits

- Access tokens are stateless. Revocation stops refresh and session listing,
  but an issued access token can still work until it expires.
- Refresh tokens are not rotated on refresh.
- Rate limits are per gateway process and use the TCP peer IP only. Behind a
  proxy, all clients can share one limit. See [RATE_LIMIT.md](RATE_LIMIT.md).
- TOTP rows written before encryption stay plaintext until they are rewritten.
- Email delivery is not implemented. Password reset, email verification, and
  email change store tokens but do not send links. Email change confirm also
  does not send a notice to the old address yet.
- Recovery-code login, OAuth, admin roles, audit logs, passkeys, and magic
  links are not implemented yet. See
  [ROADMAP.md](../apps/auth-service/ROADMAP.md).
- The gateway has no logging initialization and neither app has graceful
  shutdown.
- There is no TLS in either app. Use a TLS proxy and a private internal
  network in production.
- The CORS policy allows any origin. Do not add cookie-based auth without
  tightening it.

## Related documents

- [SECURITY.md](../SECURITY.md): vulnerability reporting policy.
- [ARCHITECTURE.md](ARCHITECTURE.md): layers, request flow, and data model.
- [RATE_LIMIT.md](RATE_LIMIT.md): rate limit rules and limits.
- [DEPLOYMENT.md](DEPLOYMENT.md): environment, TLS notes, and production
  checklist.
- [ADR 0002](decisions/002-gateway-grpc-auth-service.md): gateway and
  auth-service split.
- [ADR 0003](decisions/003-in-memory-rate-limit.md): in-memory rate limit.
- [IMPROVEMENTS.md](IMPROVEMENTS.md): open fixes and features.
