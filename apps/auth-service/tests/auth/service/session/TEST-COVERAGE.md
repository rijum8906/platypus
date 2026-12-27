# Session service test coverage

Source: `apps/auth-service/src/services/session/mod.rs`

Functions covered: `logout`, `logout_all`, `list_sessions`, `revoke_session`, `change_password`, `forgot_password`, `reset_password`.

## `services::session::logout` — `POST /api/v1/auth/logout`

File: `logout.rs`

- `logout_revokes_the_session` : Logout sets `revoked_at` on the caller's session.
- `logout_is_idempotent` : A second logout succeeds and keeps the first `revoked_at` value.
- `logout_leaves_other_sessions_of_the_same_user_alone` : Logout only revokes the named session; other sessions stay active.
- `logout_rejects_a_session_owned_by_another_user` : A token naming another user's session returns `InvalidAuth`; that session stays active.
- `logout_succeeds_for_an_unknown_session` : An unknown session id succeeds, because the desired state already holds.
- `logout_rejects_a_malformed_session_id` : Non-UUID `sid` returns `Validation` with field `sid`.
- `logout_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`; the session stays active.

> Note: logout revokes the session (the refresh-token row). The access token is a stateless JWT and stays valid until its `exp`. There is no token denylist yet.

## `services::session::logout_all` — `POST /api/v1/auth/logout-all`

File: `logout_all.rs`

- `logout_all_revokes_every_session_and_reports_the_count` : Revokes all sessions, including the current one, and returns the count in `device_count`.
- `logout_all_counts_only_active_sessions` : Already-revoked sessions are not counted.
- `logout_all_with_no_sessions_returns_zero` : A user with no sessions gets `device_count = 0`, not an error.
- `logout_all_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.

## `services::session::list_sessions` — `GET /api/v1/auth/sessions`

File: `list_sessions.rs`

- `list_sessions_returns_active_sessions_newest_first` : Returns active sessions newest first with peer IP, user agent, and device id. Ordering is pinned with explicit `created_at` values, not the clock.
- `list_sessions_excludes_revoked_and_expired_sessions` : Revoked and expired sessions are not listed.
- `list_sessions_marks_only_the_current_session` : Only the session named by `sid` has `current = true`.
- `list_sessions_never_includes_another_users_sessions` : Only the caller's own sessions are returned.
- `list_sessions_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.

`limit` is fixed at 10 in the service, so there is no pagination branch to test here.

## `services::session::revoke_session` — `DELETE /api/v1/auth/sessions/{session_id}`

File: `revoke_session.rs`

- `revoke_session_ends_another_device_and_keeps_the_current_one` : Revokes the named session, keeps the current one, and removes it from the list.
- `revoke_session_is_idempotent_for_the_owner` : Revoking the same session twice succeeds.
- `revoke_session_reports_an_unknown_session_as_not_found` : Unknown id returns `SessionNotFound`; the current session stays active.
- `revoke_session_hides_another_users_session` : Another user's session returns `SessionNotFound` and stays active.
- `revoke_session_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`; the session stays active.

Path parsing is covered by the handler test `http_revoke_session_returns_400_for_a_malformed_id` in `tests/auth/http/sessions.rs`.

## `services::session::change_password` — `POST /api/v1/auth/password/change`

File: `change_password.rs`

- `change_password_updates_the_password_and_keeps_the_current_session` : Old password fails and new password works after the change; other sessions are revoked, the current one stays active.
- `change_password_rejects_a_wrong_old_password` : Wrong old password returns `InvalidAuth`, keeps the session active, and leaves the password unchanged.
- `change_password_rejects_a_weak_new_password` : Weak new password fails validation with field `new_password`.
- `change_password_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `change_password_rejects_an_unknown_user` : A valid-shaped token for a missing user returns `InvalidAuth`.
- `change_password_revokes_other_sessions_and_keeps_the_current_one` : With three sessions, only the current one stays active; a session revoked before the change keeps its original `revoked_at` time.
- `change_password_rolls_back_when_the_session_revoke_fails` : A trigger makes the session revoke fail after the password update; the password change rolls back, the old password still works, and sessions stay active.
- `change_password_rejects_a_malformed_session_id` : Non-UUID `sid` returns `Validation` with field `sid`.
- `change_password_rejects_an_empty_old_password` : Empty `old_password` fails validation with field `old_password`.

> Note: there is no check that the new password differs from the old one; setting the same password succeeds and rehashes it.

## `services::session::forgot_password` — `POST /api/v1/auth/password/forgot`

File: `forgot_password.rs`

- `forgot_password_stores_a_reset_token_for_the_email` : Stores one `password_reset` token for the email; it is unused and not expired.
- `forgot_password_accepts_a_username` : Lookup by username also stores a reset token.
- `forgot_password_rejects_an_unknown_account` : Unknown email returns `InvalidCredentials`.
- `forgot_password_rejects_missing_or_ambiguous_identifiers` : Neither or both of email and username fail validation and store no token.

> Notes: email delivery is not implemented yet (TODO in the service); these tests cover token storage only. A new request adds another token row and does not invalidate older unused tokens. There is no `deleted_at` or `status` check, so a deleted or suspended account can still get a reset token.

## `services::session::reset_password` — `POST /api/v1/auth/password/reset`

File: `reset_password.rs`

- `reset_password_updates_the_password_and_consumes_the_token` : Sets the new password, rejects the old one, and marks the token used.
- `reset_password_rejects_a_reused_token` : A second reset with the same token returns `InvalidAuth` and does not change the password.
- `reset_password_rejects_an_expired_token` : The JWT is still valid, but the stored row's `expires_at` is in the past; returns `InvalidAuth` and leaves the password unchanged.
- `reset_password_rejects_a_token_with_the_wrong_scope` : An `email_verification` token returns `InvalidAuth`.
- `reset_password_rejects_a_jwt_scope_that_differs_from_the_row` : The JWT claim says `email_verification` while the stored row says `password_reset`; returns `InvalidAuth`.
- `reset_password_rejects_a_token_for_another_user` : A token signed for Alice with a row stored for Bob returns `InvalidAuth`.
- `reset_password_rejects_a_malformed_token` : A non-JWT token returns `InvalidAuth`.
- `reset_password_rejects_a_weak_new_password` : Weak new password fails validation with field `new_password` and does not consume the token.
- `reset_password_rejects_an_unknown_token` : A valid signed token with no stored row returns `InvalidAuth`.
- `reset_password_revokes_all_sessions` : Two active sessions of the user are both revoked after the reset.
- `reset_password_rolls_back_the_token_when_the_password_update_fails` : A trigger makes the password update fail; the token stays unused and the old password still works.
- `reset_password_concurrent_same_token_lets_only_one_succeed` : Two resets with the same token run in parallel; exactly one succeeds and one returns `InvalidAuth`; the token ends up used.
- `reset_password_returns_internal_when_the_password_update_affects_no_rows` : A trigger skips the password update so it affects 0 rows; returns `Internal` and the token use rolls back.
