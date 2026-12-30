# Profile service test coverage

Source: `apps/auth-service/src/services/profile/mod.rs`

This module exposes only one function: `profile`. There is no update, delete, or list function in `services/profile` yet.

## `services::profile::profile` — `GET /api/v1/users/profile/{profile_id}`

File: `profile.rs`

- `profile_returns_the_public_fields` : Returns the profile name, about, and avatar URL.
- `profile_returns_none_for_unset_optional_fields` : A profile with `about` and `avatar_url` unset returns `None` for both.
- `profile_reports_an_unknown_id_as_not_found` : Unknown profile id returns `NotFound`.

The response type `ProfileResponse` only has `name`, `about`, and `avatar_url`, so internal fields (`id`, `user_id`, `display_name`, timestamps) cannot be returned. The HTTP test `http_profile_returns_only_public_fields` asserts those fields are absent from the JSON, and `http_profile_returns_null_for_unset_optional_fields` checks that unset fields serialize as `null`.

Path parsing and status codes are covered by gateway handler tests in `apps/api-gateway/tests/auth_service/http/profile.rs`:

- `http_profile_returns_400_for_a_malformed_id` : A non-UUID path segment returns `400` with code `VALIDATION_FAILED` and field `profile_id`.
- `http_profile_returns_404_for_an_unknown_id` : Unknown profile id returns `404`.

> Note: the `profiles` table has no privacy flag, so `profile` returns the public fields for every profile. A privacy check and test should be added only if the schema adds such a field.
