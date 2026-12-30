# Auth Service Roadmap

Working list for the auth domain. `auth-service` serves the domain over gRPC
and `api-gateway` exposes the HTTP routes. Add what you need to build. Keep
each detail short.

## How to use

- Put new HTTP routes under **Routes to build**. Add the matching gRPC RPC in
  `auth-service`; see `docs/ADDING_A_NEW_ROUTE.md`.
- Put supporting code under **Functions to build** when a route needs it.
- Put larger ideas under **New features**.
- Change `[ ]` to `[~]` when partial, and to `[x]` when code, route, and tests are done.
- Keep each detail to one sentence.

## Routes to build or finish

| Done | Method | Path | Auth | Short details |
|------|--------|------|------|---------------|
| `[~]` | `POST` | `/api/v1/auth/refresh` | None (refresh token in body) | Rotate the refresh token. Return a new access and refresh token. Reject deleted or non-active users. |
| `[~]` | `POST` | `/api/v1/auth/password/forgot` | None | Return the same response for unknown accounts. Skip or reject deleted and suspended accounts. Send the reset email. |
| `[~]` | `POST` | `/api/v1/auth/email/change` | Bearer | Verify the password, store the token, and send the confirmation link to the new address. |
| `[~]` | `POST` | `/api/v1/auth/email/change/confirm` | None | Confirm the change, then send a notice to the old address. |
| `[~]` | `POST` | `/api/v1/auth/email/verify/request` | Bearer | Store the token and send the verification link to the caller's email. |
| `[ ]` | `PATCH` | `/api/v1/users/me` | Bearer | Update `name`, `display_name`, `about`, or `avatar_url`. |
| `[ ]` | `GET` | `/api/v1/auth/oauth/{provider}/start` | None | Redirect the browser to the provider with state and PKCE. |
| `[ ]` | `GET` | `/api/v1/auth/oauth/{provider}/callback` | None | Exchange the code, find or create the user, and issue tokens. |
| `[ ]` | `GET` | `/api/v1/auth/oauth/accounts` | Bearer | List linked providers. |
| `[ ]` | `GET` | `/api/v1/auth/oauth/{provider}/link/start` | Bearer | Start linking a provider to the current account. |
| `[ ]` | `DELETE` | `/api/v1/auth/oauth/{provider}` | Bearer | Unlink a provider. Reject when it is the only login method. |
| `[ ]` | `GET` | `/api/v1/admin/users` | Admin | Search and list users with pagination. |
| `[ ]` | `GET` | `/api/v1/admin/users/{user_id}` | Admin | Read one user and profile. |
| `[ ]` | `PATCH` | `/api/v1/admin/users/{user_id}/status` | Admin | Suspend or reactivate an account. |
| `[ ]` | `DELETE` | `/api/v1/admin/users/{user_id}` | Admin | Soft-delete an account. |
| `[ ]` | `GET` | `/api/v1/admin/users/{user_id}/sessions` | Admin | List a user's sessions. |
| `[ ]` | `DELETE` | `/api/v1/admin/users/{user_id}/sessions` | Admin | Revoke all sessions of a user. |
| `[ ]` | `GET` | `/api/v1/admin/audit-logs` | Admin | List security events such as login, password change, and session revoke. |
| `[ ]` | `GET` | `/ready` | None | Report database and Redis readiness. |
| `[ ]` | `GET` | `/metrics` | Internal only | Export service metrics. |

## Functions to build

| Done | Function | Short details |
|------|----------|---------------|
| `[ ]` | `repositories::session::rotate_refresh_token` | Update `refresh_token_hash`, `expires_at`, `last_seen_at`, and `updated_at` for one active session. |
| `[ ]` | `repositories::profile::update` | Update the caller's profile fields. |
| `[ ]` | `repositories::user::update_status` | Set a user's status to `active` or `suspended`. |
| `[ ]` | `repositories::token::delete_expired` | Delete expired and used one-time tokens. |
| `[ ]` | `repositories::mfa::use_recovery_code` | Consume one matching recovery code hash atomically. |
| `[ ]` | `services::auth::refresh` | Reject deleted or inactive users. Rotate the token pair and call `rotate_refresh_token`. |
| `[ ]` | `services::auth::forgot_password` | Return the same response for unknown accounts. Reject inactive or deleted users. Send the email. |
| `[ ]` | `services::auth::verify_mfa` | Accept a recovery code and consume its stored hash. |
| `[ ]` | `services::auth::update_me` | Validate and update the caller's profile. |
| `[ ]` | `services::auth::request_email_verification` | Send the verification token by email. |
| `[ ]` | `services::auth::change_email` | Send the confirmation link to the new address. |
| `[ ]` | `services::auth::confirm_change_email` | Send a notice to the old address after the change. |
| `[ ]` | `services::email::send` | Shared email sender with templates and config for provider, sender address, and public base URL. |
| `[ ]` | `services::oauth` | Handle provider config, state and PKCE, token exchange, and account link rules. |
| `[ ]` | `repositories::oauth_account` | Read, create, link, and unlink provider accounts. Fix the `provided_email` column and model name mismatch first. |
| `[ ]` | `services::admin` | List, inspect, suspend, reactivate, and delete users. List and revoke user sessions. |
| `[ ]` | `services::audit::record` | Write security events. Never store passwords or raw tokens. |
| `[ ]` | Rate limit middleware | Redis-backed limits for login, register, refresh, forgot, reset, email verify, and MFA verify. |
| `[ ]` | Redis client in `AppState` | Connect at startup and expose ping for rate limits, OAuth state, and readiness. |
| `[ ]` | Contracts and validation | Add request and response types for profile update and new routes. Limit `about` to 500 characters and validate `avatar_url`. |
| `[ ]` | Cleanup job | Periodically delete expired tokens and sessions. |

## New features

| Done | Feature | Short details |
|------|---------|---------------|
| `[ ]` | Email delivery | Send password reset, email verification, email change, and old-address notice emails. |
| `[ ]` | Rate limiting | Stop repeated credential and email attempts. Use Redis so limits work across instances. |
| `[ ]` | OAuth and social login | Let users sign in with Google, Apple, or another provider, and link providers to an existing account. Verify email ownership before linking. Add tests with a fake provider. |
| `[ ]` | Admin and audit logs | Give admins a separate role or scope. Do not reuse user access tokens as admin tokens. Log login, changes, and revokes. |
| `[ ]` | Passkey and WebAuthn | Add passkey registration and login endpoints. |
| `[ ]` | Magic-link login | Send a one-time login link by email. |
| `[ ]` | Trusted devices | Let users remember a device for MFA and skip the code on later logins. |
| `[ ]` | Login alerts | Send an email for a login from a new device or location. |
| `[ ]` | Session cap | Limit active sessions per user and revoke the oldest when the limit is reached. |
| `[ ]` | Operations | Add structured logs with request id, user id, and session id. Add a cleanup job and an OpenAPI spec if clients need generated code. |

## Current routes

These routes exist and are done unless listed under **Routes to build or finish**.

- `GET /api/health` — liveness probe on `api-gateway`.
- `POST /api/v1/auth/register` — create user, profile, and session in one transaction.
- `POST /api/v1/auth/login` — accept email or username. Return tokens, or an MFA challenge when MFA is enabled.
- `POST /api/v1/sessions/logout` — revoke the session in the token's `sid`.
- `POST /api/v1/sessions/logout-all` — revoke every session of the caller.
- `GET /api/v1/users/me` — return the caller's account and profile.
- `DELETE /api/v1/users/me` — verify the password, soft-delete the account, revoke sessions, and delete pending tokens.
- `GET /api/v1/users/profile/{profile_id}` — return public profile fields.
- `GET /api/v1/sessions` — list active sessions.
- `DELETE /api/v1/sessions/{session_id}` — revoke one session owned by the caller.
- `POST /api/v1/auth/password/change` — verify the current password, set a new one, and revoke other sessions.
- `POST /api/v1/auth/password/reset` — consume a reset token, set the new password, and revoke all sessions.
- `POST /api/v1/auth/email/verify` — consume a verification token and mark the email verified.
- `POST /api/v1/auth/mfa/totp/setup` — start TOTP setup and return the secret and URI.
- `POST /api/v1/auth/mfa/totp/enable` — verify a code, enable MFA, and return recovery codes once.
- `POST /api/v1/auth/mfa/verify` — consume an MFA challenge and issue tokens. TOTP only for now.
- `POST /api/v1/auth/mfa/disable` — verify a password or TOTP code, then disable MFA.
- `POST /api/v1/auth/mfa/recovery-codes` — verify a password or TOTP code, then replace recovery codes.

## Rules for new work

- Validate all input in `contracts` before the service runs.
- Follow the layers: contracts → proto → gateway handlers → gRPC → services →
  repositories → models. Keep SQL in repositories and HTTP types in the
  gateway.
- Store only digests of refresh and one-time tokens. Consume one-time tokens with one atomic statement.
- Reject deleted and suspended accounts on every credential check.
- Revoke sessions on password change, password reset, email change, and account delete.
- Return the same response for unknown accounts and wrong credentials where possible.
- Never log passwords, secrets, or raw tokens.
- Rate limit endpoints that accept credentials or email addresses.
- Update `TEST_COVERAGE.md` and mark the item done here after tests pass.
