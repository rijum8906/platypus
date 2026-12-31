# User service test coverage

Source: `apps/auth-service/src/services/user/mod.rs`

This module holds the `UserService` functions: `me`, `delete_me`, and `profile`. 

## `services::user::profile` — `GET /api/v1/users/profile/{profile_id}`

File: `profile.rs`

- `profile_returns_the_public_fields` : Returns the profile name, about, and avatar URL.
- `profile_returns_none_for_unset_optional_fields` : A profile with `about` and `avatar_url` unset returns `None` for both.
- `profile_reports_an_unknown_id_as_not_found` : Unknown profile id returns `NotFound`.

The response type `ProfileResponse` only has `name`, `about`, and `avatar_url`, so internal fields (`id`, `user_id`, `display_name`, timestamps) cannot be returned. The HTTP test `http_profile_returns_only_public_fields` asserts those fields are absent from the JSON, and `http_profile_returns_null_for_unset_optional_fields` checks that unset fields serialize as `null`.

Path parsing and status codes are covered by gateway handler tests in `apps/api-gateway/tests/auth_service/http/profile.rs`:

- `http_profile_returns_400_for_a_malformed_id` : A non-UUID path segment returns `400` with code `VALIDATION_FAILED` and field `profile_id`.
- `http_profile_returns_404_for_an_unknown_id` : Unknown profile id returns `404`.

> Note: the `profiles` table has no privacy flag, so `profile` returns the public fields for every profile. A privacy check and test should be added only if the schema adds such a field.

## `services::user::me` — `GET /api/v1/users/me`

File: `me.rs`

- `me_returns_the_user_and_profile` : Returns the caller's user fields and profile fields, and the profile id belongs to the caller.
- `me_reports_a_user_without_a_profile_as_internal` : A user row with no profile row returns `Internal`.
- `me_rejects_an_unknown_user` : Unknown user id returns `TokenInvalid`.
- `me_rejects_a_malformed_subject` : Non-UUID `sub` claim returns `InvalidAuth`.

## `services::user::delete_me` — `DELETE /api/v1/users/me`

File: `delete_me.rs`

- `delete_me_soft_deletes_revokes_sessions_and_deletes_tokens` : Sets `deleted_at` and `status = 'deleted'`, keeps the user row, revokes all sessions, deletes pending tokens, and blocks later login with `InvalidCredentials`.
- `delete_me_rejects_a_wrong_password` : Wrong password returns `InvalidAuth`; the account stays active, sessions stay active, and tokens stay stored.
- `delete_me_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `delete_me_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `delete_me_rejects_an_empty_password` : Empty password fails validation with field `password`.
- `delete_me_rejects_an_already_deleted_user` : A user already marked deleted returns `InvalidAuth`.
- `delete_me_rolls_back_when_token_delete_fails` : A trigger makes token deletion fail; returns `Internal`, the soft delete rolls back, sessions stay active, and tokens stay stored.
- `delete_me_returns_internal_when_soft_delete_affects_no_rows` : A trigger skips the soft-delete update so it affects 0 rows; returns `Internal` and sessions and tokens stay unchanged.

