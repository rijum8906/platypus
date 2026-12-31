# Authentication Flows

This document describes the authentication flows from the HTTP client to the
database. It covers the current code. For the route list, see the
[README](../README.md). For layer details, see
[ARCHITECTURE.md](ARCHITECTURE.md). For security rules, see
[SECURITY_MODEL.md](SECURITY_MODEL.md).

## Common rules

- All HTTP requests go to `api-gateway` on port `8080`. The gateway forwards
  auth calls to `auth-service` over gRPC.
- Public routes need no token. Private routes need
  `Authorization: Bearer <access_token>`. The gateway checks the token, then
  `auth-service` checks it again on protected gRPC calls.
- All public auth routes share one rate limit of 20 requests per 60 seconds
  per client IP. Other routes are not limited. See
  [RATE_LIMIT.md](RATE_LIMIT.md).
- Errors use one JSON shape:
  `{ "error": { "code": "CODE", "message": "message" } }`. Validation errors
  add a `details` list. Clients should branch on `code`.
- On register, login, and MFA verify, the gateway sends the user agent, the
  optional `x-device-id` header, and the TCP peer IP. It writes the peer IP to
  the gRPC `x-forwarded-for` metadata. It does not read the HTTP
  `X-Forwarded-For` header. New sessions store these values.
- Email values are unique and compared without case sensitivity. Usernames
  are case-sensitive and must match `^[a-z0-9._]{3,30}$`.

### Tokens

| Token | Form | Stored form | Default life | Used for |
|-------|------|-------------|--------------|----------|
| Access token | Signed JSON Web Token (JWT), HS256 | Not stored | 600 seconds | Private routes and protected gRPC calls |
| Refresh token | Random 64-character hex string | SHA-256 digest in `sessions` | 15 days | `POST /api/v1/auth/refresh` |
| Scoped token | Signed JWT, HS256 | SHA-256 digest in `tokens` | 600 seconds | Password reset, email verify, email change |
| MFA challenge | Scoped token with scope `mfa_challenge` | SHA-256 digest in `tokens` | 600 seconds | `POST /api/v1/auth/mfa/verify` |

The access token carries `sub` (user id), `sid` (session id), and
`kind = "access"`. Both services check the signature, expiry, issuer,
audience, and kind.

A successful register, login, or MFA verify returns this body:

```json
{
  "user": {
    "display_name": "Jane Doe",
    "username": "jane.doe",
    "email": "jane@example.com"
  },
  "access_token": { "value": "<jwt>", "expires_in": 600, "kind": "Bearer" },
  "refresh_token": { "value": "<hex>", "expires_in": 1296000, "kind": "Refresh" }
}
```

## Register

`POST /api/v1/auth/register` is public and rate limited.

Request body: `name`, `email`, `username`, `password`.

1. Validate the fields. `name` must be 1 to 255 characters. `email` must be
   valid. `username` must match the pattern above. The password must be 8 to
   128 characters and contain an upper-case letter, a lower-case letter, a
   digit, and a special character.
2. Start a database transaction.
3. Hash the password with Argon2id. Only the hash is stored.
4. Insert the user and its profile. The profile `name` and `display_name` both
   get the request `name`.
5. Create a session and issue the token pair. The session stores the refresh
   digest, user agent, device id, and peer IP.
6. Commit the transaction and return `201` with the auth response body.

A duplicate email or username returns `409` with code
`ACCOUNT_ALREADY_EXISTS`. Both cases use the same error. A failure in the
profile insert rolls back the whole transaction.

Register does not mark the email as verified and does not send an email.
Login does not require a verified email.

## Login

`POST /api/v1/auth/login` is public and rate limited.

Request body: `email` or `username` (exactly one), and `password`.

1. Validate the fields. Sending neither or both identifiers returns `400`
   with `VALIDATION_FAILED`.
2. Look up the user by email or username.
3. Check the account and password. An unknown account, a deleted account, a
   suspended account, and a wrong password all return `401` with
   `INVALID_CREDENTIALS`. No session is created.
4. If MFA is enabled, create a single-use challenge token, store its digest in
   `tokens` with scope `mfa_challenge`, and return `200`:

   ```json
   { "mfa_required": true, "mfa_token": "<scoped jwt>" }
   ```

   No session is created at this step.
5. If MFA is not enabled, start a transaction, create a new session, issue
   the token pair, commit, and return `200` with the auth response body.

Each normal login creates a new session. The service does not reuse or merge
sessions with the same device id.

## MFA login

### Verify the challenge

`POST /api/v1/auth/mfa/verify` is public and rate limited.

Request body: `mfa_token`, `code`.

1. Check the scoped JWT signature, expiry, issuer, audience, and kind.
2. Hash the token and find its row in `tokens`. The scope in the JWT and the
   row must both be `mfa_challenge`, and the user id in the JWT must match the
   row.
3. Confirm the user is active and MFA is enabled.
4. Decrypt the TOTP (time-based one-time password) secret and check the
   6-digit code. The service accepts the current 30-second step and one step
   before and after it.
5. A wrong code returns `401` with `INVALID_AUTH`. It does not consume the
   challenge, so the user can retry until the challenge expires.
6. A valid code consumes the token and creates a session and token pair in one
   transaction. It returns `200` with the auth response body.

The challenge is single use. If two requests present the same valid challenge
at the same time, only one can consume it. Recovery-code login is not
implemented.

### Set up MFA

`POST /api/v1/auth/mfa/totp/setup` is private. It needs no request body.

1. Load the caller from `sub` and confirm the user is active.
2. If MFA is already enabled, return `409` with `CONFLICT`.
3. Generate a 160-bit base32 secret. Encrypt it and store it with
   `enabled = false`.
4. Return `200` with `secret` and `otpauth_uri`.

A second setup while MFA is disabled replaces the pending secret.

### Enable MFA

`POST /api/v1/auth/mfa/totp/enable` is private.

Request body: `code` (6 digits).

1. Confirm the user is active and a pending setup exists. If no setup exists,
   return `400` with `BAD_REQUEST`. If MFA is already enabled, return `409`
   with `CONFLICT`.
2. Check the code against the pending secret. A wrong code returns `401` with
   `INVALID_AUTH` and leaves MFA disabled.
3. Enable MFA, create eight recovery codes, and store only their SHA-256
   digests.
4. Return `200` with `{ "recovery_codes": [ ... ] }`. This is the only time
   the raw codes are returned.

### Disable MFA and replace recovery codes

Both routes are private and need exactly one of `password` or `code`.

- `POST /api/v1/auth/mfa/disable` requires enabled MFA and a correct password
  or TOTP code. It deletes the `mfa_settings` row and returns `204`. The next
  login returns tokens directly. If MFA is not enabled, it returns `400` with
  `BAD_REQUEST`.
- `POST /api/v1/auth/mfa/recovery-codes` requires enabled MFA and a correct
  password or TOTP code. It returns `200` with eight new recovery codes and
  replaces all old hashes.

## Refresh an access token

`POST /api/v1/auth/refresh` is public and rate limited.

Request body: `refresh_token`.

1. Hash the presented value and find the session with that digest.
2. Reject the request with `401` when no session matches (`TOKEN_INVALID`),
   the session is revoked (`TOKEN_REVOKED`), or the session is expired
   (`TOKEN_EXPIRED`).
3. Sign a new access token for the same user and session and return `200`
   with `{ "new_access_token": "<jwt>" }`.

Refresh does not rotate the refresh token. It returns no new refresh token and
writes no database row. The same refresh token works until the session expires
or is revoked. Refresh checks the session only; it does not reload the user
row.

The gateway trusts a valid access token until it expires. Logout and session
revocation stop refresh for a session, but they do not cancel an access token
that is already issued.

## Sessions and logout

All session routes are private.

- `GET /api/v1/sessions` checks that the session named by `sid` exists,
  belongs to the caller, and is not expired. It returns `200` with up to 10
  active sessions (not revoked and not expired), newest first. Each entry has
  `id`, `user_agent`, `device_id`, `peer_ip`, `created_at`, `expires_at`, and
  `current`. Only the session named by `sid` has `current = true`.
- `POST /api/v1/sessions/logout` has no body. It revokes the session named by
  `sid` for the caller and returns `204`. It is idempotent: an unknown or
  already-revoked session of the caller also returns `204`. A signed token
  whose `sub` does not own `sid` returns `401` with `INVALID_AUTH`.
- `POST /api/v1/sessions/logout-all` has no body. It revokes every active
  session of the caller, including the current one, and returns `200` with
  `{ "device_count": <number of revoked active sessions> }`.
- `DELETE /api/v1/sessions/{session_id}` revokes one session owned by the
  caller and returns `204`. A malformed UUID returns `400` with
  `VALIDATION_FAILED`. An unknown id or another user's session returns `401`
  with `SESSION_NOT_FOUND`. Revoking an already-revoked session of the caller
  returns `204`.

Logout does not delete the session row. It sets `revoked_at`.

## Password change and reset

### Change password

`POST /api/v1/auth/password/change` is private.

Request body: `old_password`, `new_password`.

1. Validate the new password against the password policy.
2. Parse the user id and session id from the access token.
3. Load the user inside a transaction and check `old_password`. A wrong old
   password returns `401` with `INVALID_AUTH`.
4. Hash the new password and update the user row.
5. Revoke every other active session of the user. The current session stays
   active.
6. Commit and return `204`.

The transaction gives an all-or-nothing result: if the session revoke fails,
the password stays unchanged. The service currently accepts a new password
that equals the old one.

### Start password reset

`POST /api/v1/auth/password/forgot` is public and rate limited.

Request body: `email` or `username` (exactly one).

1. Validate the fields.
2. Look up the user. An unknown account returns `204` and stores no token, so
   the response does not show whether the account exists.
3. For a known account, sign a scoped token with scope `password_reset`, store
   its SHA-256 digest with a 600-second expiry, and return `204`.

The token is not returned in the HTTP response. Email delivery is not
implemented, so the token only exists in the database. A new request adds
another token and does not cancel older unused reset tokens. This lookup does
not reject deleted or suspended accounts today.

### Complete password reset

`POST /api/v1/auth/password/reset` is public and rate limited.

Request body: `token`, `new_password`.

1. Validate the new password against the password policy.
2. Check the scoped JWT signature, expiry, issuer, audience, and kind.
3. Find the token row by its SHA-256 digest. The row scope and the JWT scope
   must both be `password_reset`, and the user id in the JWT must match the
   row.
4. Start a transaction. Consume the token with one atomic update that requires
   `used_at IS NULL` and an unexpired row.
5. Hash the new password, update the user, and revoke all active sessions of
   the user.
6. Commit and return `204`.

A used, expired, mismatched, or unknown token returns `401` with
`INVALID_AUTH`, or with `TOKEN_EXPIRED` when the JWT itself is expired. Two
parallel resets with the same token cannot both succeed. After a reset, every
device must sign in again.

## Email verification and change

All scoped-token checks use the same rules as password reset: validate the
JWT, find the stored digest, check that the JWT scope and row scope match, and
check that the JWT user id and row user id match.

### Request and complete email verification

- `POST /api/v1/auth/email/verify/request` is private and has no body. It
  loads the active user. If `email_verified_at` is already set, it returns
  `204` and stores no token. Otherwise it signs an `email_verification` token,
  stores its digest with a 600-second expiry, and returns `204`. Email
  delivery is not implemented.
- `POST /api/v1/auth/email/verify` is public and rate limited. Request body:
  `token`. It consumes the token and sets `email_verified_at` in one
  transaction, then returns `204`. A reused, expired, mismatched, or unknown
  token returns `401` with `INVALID_AUTH`, or `TOKEN_EXPIRED` when the JWT is
  expired. It creates no session and does not change the email address.

### Request and confirm email change

- `POST /api/v1/auth/email/change` is private. Request body: `password`,
  `new_email`. It checks that the user is active and that `password` is
  correct. It trims and lowercases `new_email`. The address must differ from
  the current address without case sensitivity and must not belong to another
  account (`409` with `ACCOUNT_ALREADY_EXISTS`). It signs a `change_email`
  token that carries the new address in `sub_email`, stores its digest, and
  returns `204`. Email delivery is not implemented.
- `POST /api/v1/auth/email/change/confirm` is public and rate limited.
  Request body: `token`. It checks the token and reads the new address from
  the signed `sub_email` claim. In one transaction it consumes the token,
  updates the email, sets `email_verified_at`, and revokes all active sessions
  of the user. It returns `204`. A token without `sub_email` returns `401`
  with `INVALID_AUTH`. No notice is sent to the old address today.

After a confirmed email change, every device must sign in again.

## Account and public profile

- `GET /api/v1/users/me` is private. It loads the user and profile by the
  access token's `sub` and returns `200` with `user` and `profile` objects.
  `profile` includes `id`, `name`, `display_name`, `avatar_url`, `about`, and
  `updated_at`. `user` includes `id`, `username`, `email`,
  `email_verified_at`, `created_at`, and `updated_at`.
- `DELETE /api/v1/users/me` is private. Request body: `password`. It checks
  the active account and password. A wrong password returns `401` with
  `INVALID_AUTH`. In one transaction it sets `deleted_at` and
  `status = 'deleted'`, revokes all active sessions, and deletes all pending
  scoped tokens. It keeps the user row and returns `204`. A later login
  returns `INVALID_CREDENTIALS`.
- `GET /api/v1/users/profile/{profile_id}` is public. It returns `200` with
  `name`, `about`, and `avatar_url`. An unknown id returns `404` with
  `NOT_FOUND`. A malformed UUID returns `400` with `VALIDATION_FAILED`. The
  profiles table has no privacy flag, so every profile returns these public
  fields.

## Current limits

- Email delivery is not implemented. Password reset, email verification, and
  email change store tokens but send no email. The HTTP API does not return
  those tokens, so these flows cannot finish from HTTP alone today. Tests sign
  and insert tokens directly for the confirm steps.
- Refresh tokens are not rotated on refresh.
- An access token stays valid until its `exp`, even after logout, logout-all,
  password reset, email change, or account deletion. The default life is 600
  seconds.
- Recovery-code login is not implemented.
- MFA setup stores encrypted TOTP secrets, but old plaintext rows are still
  accepted on read. There is no automatic migration of old rows.
- Password change allows the new password to equal the old password.
- Forgot password does not reject deleted or suspended accounts.
- Rate limits are per gateway process and use the TCP peer IP only. Behind a
  proxy, clients can share one limit. See [RATE_LIMIT.md](RATE_LIMIT.md).

## Related documents

- [ARCHITECTURE.md](ARCHITECTURE.md): layers, request flow, and data model.
- [SECURITY_MODEL.md](SECURITY_MODEL.md): token checks, password rules, and
  protection limits.
- [RATE_LIMIT.md](RATE_LIMIT.md): covered routes and limiter rules.
- [TESTING.md](TESTING.md): test layers, fixtures, and commands.
- [DEPLOYMENT.md](DEPLOYMENT.md): environment variables and production notes.
