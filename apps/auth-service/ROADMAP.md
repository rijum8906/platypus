# Auth Service Roadmap

This plan lists the HTTP endpoints and code work needed to make `auth-service`
a complete authentication service. It describes the code as it is today, then
adds work in phases. Finish a phase before you start the next one.

Status key:

- **Done**: implemented, routed, and tested.
- **Partial**: routed, but some behavior is incomplete (for example, missing
  refresh-token rotation or email delivery).
- **Missing**: no code yet.

## 1. Current state

### Live endpoints

| Method | Path | Auth | Status | Notes |
|--------|------|------|--------|-------|
| `GET` | `/health` | None | Done | Liveness probe. |
| `POST` | `/api/v1/auth/register` | None | Done | Creates user, profile, and session in one transaction. |
| `POST` | `/api/v1/auth/login` | None | Done | Accepts email or username. Rejects deleted and non-active accounts. Returns access and refresh tokens. |
| `POST` | `/api/v1/auth/refresh` | None (refresh token body) | Partial | Issues a new access token. Does not rotate the refresh token or recheck account status yet. |
| `POST` | `/api/v1/auth/logout` | Bearer | Done | Revokes the session in the token `sid`. Idempotent. Access tokens stay valid until `exp`. |
| `POST` | `/api/v1/auth/logout-all` | Bearer | Done | Revokes every session of the caller, including the current one. |
| `GET` | `/api/v1/auth/me` | Bearer | Done | Returns the caller's account and profile. |
| `DELETE` | `/api/v1/auth/me` | Bearer | Done | Requires the current password. Soft-deletes the account, revokes all sessions, and deletes pending tokens. |
| `GET` | `/api/v1/auth/profile/{profile_id}` | None | Done | Returns only public fields: `name`, `about`, `avatar_url`. |
| `GET` | `/api/v1/auth/sessions` | Bearer | Done | Lists active sessions, newest first. |
| `DELETE` | `/api/v1/auth/sessions/{session_id}` | Bearer | Done | Revokes one session owned by the caller. |
| `POST` | `/api/v1/auth/password/change` | Bearer | Done | Verifies the current password, sets a new one, and revokes other sessions. |
| `POST` | `/api/v1/auth/password/forgot` | None | Partial | Stores a reset token. Email delivery is missing; unknown accounts get an error; no status or deleted check. |
| `POST` | `/api/v1/auth/password/reset` | None | Done | Consumes a reset token once, sets the new password, and revokes all sessions. |
| `POST` | `/api/v1/auth/email/change` | Bearer | Partial | Checks the current password and stores a `change_email` token with the new address. Email delivery is missing. |
| `POST` | `/api/v1/auth/email/change/confirm` | None | Done | Consumes the token once, sets the new email, marks it verified, and revokes all sessions. No notice to the old address yet. |
| `POST` | `/api/v1/auth/email/verify/request` | Bearer | Partial | Stores an email verification token. Email delivery is missing; verified accounts get `204` without a new token. |
| `POST` | `/api/v1/auth/email/verify` | None | Done | Consumes a verification token once and sets `email_verified_at`. |

### Existing pieces not wired yet

- The `tokens` table, `TokenScope` model, scoped-token helpers, and
  `SCOPED_TOKEN_TTL` config are used by password reset, email verification, and
  email change.
- The `oauth_accounts` table and `OauthAccount` model exist. No OAuth flow uses
  them yet. The migration column is `provided_email`, while the model field is
  `provider_email`; choose one name before you add the repository.
- `users.status`, `users.email_verified_at`, and `users.deleted_at` exist. Login
  checks `status` and `deleted_at`; refresh does not check them yet.
- `sessions.last_seen_at` exists but is never updated after login or refresh.
- `REFRESH_JWT_SECRET` is loaded but unused. Refresh tokens are opaque random
  strings, so remove this setting or document why it is reserved.
- Test coverage for the routes above is recorded in
  `tests/auth/service/{auth,session,profile}/TEST_COVERAGE.md`.

## 2. Phase 1: Core auth completion

Goal: a user can renew a session, recover a password, verify an email, manage
their own account, and blocked accounts cannot log in.

### Endpoints

| Method | Path | Auth | Purpose | Status |
|--------|------|------|---------|--------|
| `POST` | `/api/v1/auth/refresh` | None (refresh token body) | Rotate the refresh token and issue a new access token. | Partial |
| `GET` | `/api/v1/auth/me` | Bearer | Return the caller's account and profile. | Done |
| `PATCH` | `/api/v1/auth/me` | Bearer | Update `name`, `display_name`, `about`, or `avatar_url`. | Missing |
| `GET` | `/api/v1/auth/profile/{profile_id}` | None | Mount the existing public profile handler. Return only public fields. | Done |
| `POST` | `/api/v1/auth/logout-all` | Bearer | Revoke every session of the caller. | Done |
| `POST` | `/api/v1/auth/password/change` | Bearer | Verify the current password, set a new one, and revoke other sessions. | Done |
| `POST` | `/api/v1/auth/password/forgot` | None | Create a password reset token and send it by email. Always return the same response. | Partial |
| `POST` | `/api/v1/auth/password/reset` | None | Consume a reset token, set the new password, and revoke all sessions. | Done |
| `POST` | `/api/v1/auth/email/verify/request` | Bearer | Create an email verification token and send it to the caller's email. | Partial |
| `POST` | `/api/v1/auth/email/verify` | None | Consume a verification token and set `email_verified_at`. | Done |

### Code work

Done services:

- `services::auth::refresh` issues a new access token from a valid refresh token.
  Rotation is still missing: it must rotate the stored digest and expiry,
  update `last_seen_at`, and issue a new token pair.
- `services::auth::me`, `change_password`, `forgot_password`, `reset_password`,
  `request_email_verification`, `verify_email`, and `services::profile::profile`.
- `services::session::logout_all`.

Remaining services:

- `update_me` for `PATCH /api/v1/auth/me`.

Done repository functions:

- `repositories::token`: `insert`, `find_by_token_hash`, `use_token` (atomic
  `UPDATE ... WHERE used_at IS NULL AND expires_at > now()`), `delete_by_id`,
  and `delete_all_by_user_id`.
- `repositories::session::revoke_all_active_by_user_id` and
  `revoke_other_sessions`.
- `repositories::user::update_password_hash_by_id`, `mark_email_verified`, and
  `update_email_and_mark_verified`.
- `repositories::user::soft_delete` sets `deleted_at = now()` and
  `status = 'deleted'`.

Remaining repository functions:

- `repositories::session::rotate_refresh_token`: update
  `refresh_token_hash`, `expires_at`, `last_seen_at`, and `updated_at` for one
  active session.
- `repositories::user::update_status`.
- `repositories::profile::update`: update the caller's profile fields.
- `repositories::token::delete_expired`.

Done helpers and contracts:

- Scoped-token helpers: random token generation and SHA-256 digest. Use
  `config.scoped_token_ttl()`.
- Request and response types for refresh, me, profile, password change,
  password forgot, password reset, and email verify.
- Validation for new passwords in password change and reset.

Remaining helpers and contracts:

- An email sender service and config for the mail provider, sender address, and
  public base URL. Password reset and email verification flows cannot work end
  to end without it.
- Request and response types for profile update and a generic
  `MessageResponse`.
- Validation for profile fields (`about` max 500 characters, valid
  `avatar_url`).

Fix login and session rules:

- Done: reject login when `status` is not `active` or `deleted_at` is set.
- Missing: reject refresh when `status` is not `active` or `deleted_at` is set.
- Done: revoke sessions on password reset and password change.
- Missing: revoke sessions on account delete; make forgot password return the
  same response for unknown accounts; reject deleted or suspended accounts in
  forgot password.
- Missing: add rate limiting to login, register, refresh, forgot, and reset.
- Done: tests for implemented endpoints (success, invalid input, expired token,
  reused token, revoked session, wrong owner). Coverage is listed in
  `tests/auth/service/{auth,session,profile}/TEST_COVERAGE.md`.

## 3. Phase 2: Account security

Goal: protect accounts with email change, multi-factor authentication, and
account deletion.

### Endpoints

| Method | Path | Auth | Purpose | Status |
|--------|------|------|---------|--------|
| `DELETE` | `/api/v1/auth/me` | Bearer | Verify the password, soft-delete the account, set `status = 'deleted'`, revoke all sessions, and delete pending tokens. | Done |
| `POST` | `/api/v1/auth/email/change` | Bearer | Verify the password, create an email change token, and send it to the new address. | Partial |
| `POST` | `/api/v1/auth/email/change/confirm` | None | Consume the token, update the email, and mark it verified. | Done |
| `POST` | `/api/v1/auth/mfa/totp/setup` | Bearer | Start TOTP setup and return the secret and otpauth URI. | Done |
| `POST` | `/api/v1/auth/mfa/totp/enable` | Bearer | Verify a code, enable MFA, and return recovery codes once. | Done |
| `POST` | `/api/v1/auth/mfa/verify` | None (challenge token) | Finish login when MFA is enabled and issue tokens. | Done |
| `POST` | `/api/v1/auth/mfa/disable` | Bearer | Verify password or code, then disable MFA. | Done |
| `POST` | `/api/v1/auth/mfa/recovery-codes` | Bearer | Regenerate recovery codes after password or code verification. | Done |

### Code work

- Done: `services::auth::change_email` and `confirm_change_email`,
  `repositories::user::update_email_and_mark_verified`, the `change_email`
  token scope, contracts, handlers, routes, and tests. The confirm step revokes
  all sessions in the same transaction.
- Done: `services::auth::delete_me` for `DELETE /api/v1/auth/me`,
  `repositories::user::soft_delete`, contracts, handler, route, and tests. It
  checks the current password, revokes all sessions, and deletes pending tokens
  in one transaction.
- Missing: send the confirmation link to the new address, and send a notice to
  the old address after the change.
- Done: `mfa_settings` table in the initial schema (TOTP secret, enabled
  flag, recovery code hashes), `repositories::mfa`, `utils::totp`,
  `services::auth::setup_totp` and `enable_totp`, contracts, handlers, routes,
  and tests.
- Done: login returns an MFA challenge when MFA is enabled; `services::auth::verify_mfa`, the `mfa_challenge` token scope, contracts, handler, route, and tests consume the challenge and issue tokens after a valid code.
- Done: `services::auth::disable_mfa` and `recovery_codes`,
  `repositories::mfa::delete_by_user_id` and `replace_recovery_codes`,
  contracts, handlers, routes, and tests. Both accept a password or a TOTP
  code.
- Missing: accept recovery codes in `mfa/verify` so they work when the
  authenticator is unavailable.

## 4. Phase 3: OAuth and social login

Goal: users can log in with Google, Apple, or another provider, and can link
providers to an existing account.

### Endpoints

| Method | Path | Auth | Purpose | Status |
|--------|------|------|---------|--------|
| `GET` | `/api/v1/auth/oauth/{provider}/start` | None | Redirect the browser to the provider with state and PKCE. | Missing |
| `GET` | `/api/v1/auth/oauth/{provider}/callback` | None | Exchange the code, find or create the user, and issue tokens. | Missing |
| `GET` | `/api/v1/auth/oauth/accounts` | Bearer | List linked providers. | Missing |
| `GET` | `/api/v1/auth/oauth/{provider}/link/start` | Bearer | Start linking a provider to the current account. | Missing |
| `DELETE` | `/api/v1/auth/oauth/{provider}` | Bearer | Unlink a provider. Reject when it is the only login method. | Missing |

### Code work

- Fix the `oauth_accounts` column and model name mismatch.
- Add `repositories::oauth_account` and `services::oauth`.
- Add provider client ids, secrets, redirect URIs, and state storage (Redis).
- Verify email ownership rules when creating or linking an account. Do not link
  a provider to an existing account by email alone without proof.
- Add tests with a fake provider.

## 5. Phase 4: Operations and admin

Goal: run the service safely and let an admin manage accounts.

### Endpoints

| Method | Path | Auth | Purpose | Status |
|--------|------|------|---------|--------|
| `GET` | `/ready` | None | Report database and Redis readiness. | Missing |
| `GET` | `/metrics` | Internal only | Export metrics if the deployment uses them. | Missing |
| `GET` | `/api/v1/admin/users` | Admin | Search and list users with pagination. | Missing |
| `GET` | `/api/v1/admin/users/{user_id}` | Admin | Read one user and profile. | Missing |
| `PATCH` | `/api/v1/admin/users/{user_id}/status` | Admin | Suspend or reactivate an account. | Missing |
| `DELETE` | `/api/v1/admin/users/{user_id}` | Admin | Delete an account. Prefer soft delete. | Missing |
| `GET` | `/api/v1/admin/users/{user_id}/sessions` | Admin | List a user's sessions. | Missing |
| `DELETE` | `/api/v1/admin/users/{user_id}/sessions` | Admin | Revoke all sessions of a user. | Missing |
| `GET` | `/api/v1/admin/audit-logs` | Admin | List security events such as login, password change, and revoke. | Missing |

Admin endpoints are optional. Add them only when an admin UI or operator flow
exists. They need a separate role or scope check. Do not reuse user access
tokens as admin tokens.

### Code work

- Rate limit middleware backed by Redis for login, register, forgot, reset,
  refresh, and token verification. Add the Redis client to `AppState` and turn
  on the commented Redis config.
- Audit log table and service. Never store passwords or raw tokens.
- Cleanup job for expired tokens and sessions. Deletion endpoints can reuse
  `repositories::token::delete_expired`.
- OpenAPI spec, if clients need generated code.
- Structured logs with request id, user id, and session id; never log secrets.

## 6. Later ideas

These are optional and lower priority than the phases above:

- Passkey/WebAuthn login and registration endpoints.
- Magic-link login.
- Trusted devices and "remember this device" for MFA.
- Login alerts by email.
- Max active sessions per user.

## 7. Security rules for every new endpoint

- Return the same response for unknown email and wrong password. Do the same
  for forgot password, so attackers cannot enumerate accounts.
- Store only digests of refresh tokens and scoped tokens.
- Use scoped tokens once. Consume them with one atomic database statement.
- Reject expired, used, and wrong-scope tokens.
- Revoke sessions on password change, password reset, email change, and account
  delete.
- Validate all input in the contracts crate before the service runs.
- Rate limit endpoints that accept credentials or email addresses.
- If a browser stores the refresh token, use `HttpOnly`, `Secure`, and
  `SameSite` cookies, and add CSRF protection.
