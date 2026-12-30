# Session service test coverage

Source: `apps/auth-service/src/services/session/mod.rs`

Functions covered: `logout`, `logout_all`, `list_sessions`, `revoke_session`.

## `services::session::logout` — `POST /api/v1/sessions/logout`

File: `logout.rs`

- `logout_revokes_the_session` : Logout sets `revoked_at` on the caller's session.
- `logout_is_idempotent` : A second logout succeeds and keeps the first `revoked_at` value.
- `logout_leaves_other_sessions_of_the_same_user_alone` : Logout only revokes the named session; other sessions stay active.
- `logout_rejects_a_session_owned_by_another_user` : A token naming another user's session returns `InvalidAuth`; that session stays active.
- `logout_succeeds_for_an_unknown_session` : An unknown session id succeeds, because the desired state already holds.
- `logout_rejects_a_malformed_session_id` : Non-UUID `sid` returns `Validation` with field `sid`.
- `logout_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`; the session stays active.

> Note: logout revokes the session (the refresh-token row). The access token is a stateless JWT and stays valid until its `exp`. There is no token denylist yet.

## `services::session::logout_all` — `POST /api/v1/sessions/logout-all`

File: `logout_all.rs`

- `logout_all_revokes_every_session_and_reports_the_count` : Revokes all sessions, including the current one, and returns the count in `device_count`.
- `logout_all_counts_only_active_sessions` : Already-revoked sessions are not counted.
- `logout_all_with_no_sessions_returns_zero` : A user with no sessions gets `device_count = 0`, not an error.
- `logout_all_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.

## `services::session::list_sessions` — `GET /api/v1/sessions`

File: `list_sessions.rs`

- `list_sessions_returns_active_sessions_newest_first` : Returns active sessions newest first with peer IP, user agent, and device id. Ordering is pinned with explicit `created_at` values, not the clock.
- `list_sessions_excludes_revoked_and_expired_sessions` : Revoked and expired sessions are not listed.
- `list_sessions_marks_only_the_current_session` : Only the session named by `sid` has `current = true`.
- `list_sessions_never_includes_another_users_sessions` : Only the caller's own sessions are returned.
- `list_sessions_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.

`limit` is fixed at 10 in the service, so there is no pagination branch to test here.

## `services::session::revoke_session` — `DELETE /api/v1/sessions/{session_id}`

File: `revoke_session.rs`

- `revoke_session_ends_another_device_and_keeps_the_current_one` : Revokes the named session, keeps the current one, and removes it from the list.
- `revoke_session_is_idempotent_for_the_owner` : Revoking the same session twice succeeds.
- `revoke_session_reports_an_unknown_session_as_not_found` : Unknown id returns `SessionNotFound`; the current session stays active.
- `revoke_session_hides_another_users_session` : Another user's session returns `SessionNotFound` and stays active.
- `revoke_session_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`; the session stays active.

Path parsing is covered by the gateway handler test `http_revoke_session_returns_400_for_a_malformed_id` in `apps/api-gateway/tests/auth_service/http/sessions.rs`.
