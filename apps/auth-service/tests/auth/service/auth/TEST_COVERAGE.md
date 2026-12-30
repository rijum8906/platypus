# Auth service test coverage

Source: `apps/auth-service/src/services/auth/`

Functions covered: `register`, `login`, `refresh`, `me`, `delete_me`, `setup_totp`, `enable_totp`, `verify_mfa`, `disable_mfa`, `recovery_codes`, `change_password`, `forgot_password`, `reset_password`, `change_email`, `confirm_change_email`, `request_email_verification`, `verify_email`.

## `services::auth::register` — `POST /api/v1/auth/register`

File: `register.rs`

- `register_creates_account_and_session` : Creates the account with an Argon2 hash, creates the linked profile row and one session, and returns bearer tokens whose claims decode to the new user id and session id.
- `register_rejects_invalid_email_and_username` : Invalid email and username fail as one validation error with both fields; no user is stored.
- `register_rejects_weak_passwords` : Rejects passwords that are short, too long, or missing upper, lower, digit, or special chars.
- `register_rejects_invalid_usernames` : Rejects usernames that are too short, have uppercase, a hyphen, or a space.
- `register_rejects_duplicate_email` : Duplicate email returns `AccountAlreadyExists`; the user count stays at one.
- `register_rejects_duplicate_username` : Duplicate username returns `AccountAlreadyExists`; the user count stays at one.
- `register_rolls_back_when_profile_insert_fails` : A profile insert failure returns `Internal`, and the account, profile, and session inserts all roll back.
- `register_rejects_empty_fields` : Empty email, username, and password fail validation for all three fields; no user is stored.
- `register_concurrent_duplicate_email_lets_only_one_succeed` : Two parallel registrations with the same email: exactly one succeeds and the other gets `AccountAlreadyExists`; one user row remains.

## `services::auth::login` — `POST /api/v1/auth/login`

File: `login.rs`

- `login_succeeds_with_valid_credentials` : Email and password return access and refresh tokens and write one session.
- `login_succeeds_with_username` : Username and password also log the user in and write one session.
- `login_rejects_missing_or_ambiguous_identifier` : Neither or both of email and username fail validation.
- `login_rejects_wrong_password_with_401_semantics` : Wrong password returns `InvalidCredentials` and writes no session.
- `login_rejects_unknown_email_with_same_error` : Unknown email returns the same `InvalidCredentials` as a wrong password.
- `login_rejects_a_corrupt_password_hash_as_invalid_credentials` : A stored hash that is not a valid PHC string returns `InvalidCredentials` and writes no session.
- `login_rejects_a_soft_deleted_user` : A user with `deleted_at` set and `status = 'deleted'` returns `InvalidCredentials` and writes no session.
- `login_rejects_a_suspended_user` : A user with `status = 'suspended'` returns `InvalidCredentials` and writes no session.
- `login_creates_a_separate_session_each_time` : Two logins create two separate session rows.
- `login_rejects_a_username_with_the_wrong_case` : Username lookup is case-sensitive; `Case` does not match `case`.

## `services::auth::refresh` — `POST /api/v1/auth/refresh`

File: `refresh.rs`

Note: this version does not rotate the refresh token. It issues a new access token for the same session and leaves the stored refresh token usable until it expires or the session is revoked.

- `refresh_issues_a_new_access_token` : A valid refresh token returns a new access token with the same user and session claims, and that token is accepted by `me`.
- `refresh_rejects_an_unknown_token` : Unknown refresh token returns `TokenInvalid`.
- `refresh_rejects_a_revoked_session` : Revoked session returns `TokenRevoked`.
- `refresh_rejects_an_expired_session` : Expired session returns `TokenExpired`.
- `refresh_rejects_an_empty_token` : Empty refresh token fails validation.

## `services::auth::me` — `GET /api/v1/users/me`

File: `me.rs`

- `me_returns_the_user_and_profile` : Returns the caller's user fields and profile fields, and the profile id belongs to the caller.
- `me_reports_a_user_without_a_profile_as_internal` : A user row with no profile row returns `Internal`.
- `me_rejects_an_unknown_user` : Unknown user id returns `TokenInvalid`.
- `me_rejects_a_malformed_subject` : Non-UUID `sub` claim returns `InvalidAuth`.

## `services::auth::delete_me` — `DELETE /api/v1/users/me`

File: `delete_me.rs`

- `delete_me_soft_deletes_revokes_sessions_and_deletes_tokens` : Sets `deleted_at` and `status = 'deleted'`, keeps the user row, revokes all sessions, deletes pending tokens, and blocks later login with `InvalidCredentials`.
- `delete_me_rejects_a_wrong_password` : Wrong password returns `InvalidAuth`; the account stays active, sessions stay active, and tokens stay stored.
- `delete_me_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `delete_me_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `delete_me_rejects_an_empty_password` : Empty password fails validation with field `password`.
- `delete_me_rejects_an_already_deleted_user` : A user already marked deleted returns `InvalidAuth`.
- `delete_me_rolls_back_when_token_delete_fails` : A trigger makes token deletion fail; returns `Internal`, the soft delete rolls back, sessions stay active, and tokens stay stored.
- `delete_me_returns_internal_when_soft_delete_affects_no_rows` : A trigger skips the soft-delete update so it affects 0 rows; returns `Internal` and sessions and tokens stay unchanged.

## `services::auth::setup_totp` — `POST /api/v1/auth/mfa/totp/setup`

File: `setup_totp.rs`

- `setup_totp_stores_a_pending_secret_and_returns_uri` : Generates a 32-character base32 secret, stores it with `enabled = false`, and returns an `otpauth://` URI that contains the secret and issuer.
- `setup_totp_replaces_an_old_pending_secret` : A second setup replaces the pending secret and keeps MFA disabled.
- `setup_totp_rejects_when_mfa_is_already_enabled` : An enabled MFA row returns `Conflict`.
- `setup_totp_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth`.
- `setup_totp_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `setup_totp_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.

## `services::auth::enable_totp` — `POST /api/v1/auth/mfa/totp/enable`

File: `enable_totp.rs`

- `enable_totp_enables_mfa_and_returns_hashed_recovery_codes` : A current TOTP code enables MFA, returns eight unique recovery codes, and stores only their SHA-256 digests.
- `enable_totp_rejects_a_wrong_code_and_keeps_mfa_disabled` : Wrong code returns `InvalidAuth` and leaves `enabled = false`.
- `enable_totp_rejects_when_setup_was_not_started` : No pending MFA row returns `BadRequest`.
- `enable_totp_rejects_when_already_enabled` : An enabled MFA row returns `Conflict`.
- `enable_totp_rejects_a_malformed_code` : Empty, short, long, and non-digit codes fail validation.
- `enable_totp_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth`.
- `enable_totp_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.

> Note: TOTP code generation and verification are unit-tested in `src/utils/totp.rs` against RFC 6238 vectors.

## `services::auth::verify_mfa` — `POST /api/v1/auth/mfa/verify`

File: `verify_mfa.rs`

- `verify_mfa_returns_tokens_and_consumes_the_challenge` : Login with MFA enabled returns a challenge and creates no session; verify with a valid TOTP code returns tokens, creates one session, marks the challenge used, and rejects reuse.
- `verify_mfa_rejects_a_wrong_code_without_consuming_the_challenge` : Wrong code returns `InvalidAuth`, leaves the challenge unused, and creates no session; retrying with the right code succeeds.
- `verify_mfa_rejects_an_expired_token_row` : The JWT is still valid, but the stored row's `expires_at` is in the past; returns `InvalidAuth` and creates no session.
- `verify_mfa_rejects_a_token_with_the_wrong_row_scope` : A `mfa_challenge` JWT with a `password_reset` row returns `InvalidAuth`.
- `verify_mfa_rejects_a_jwt_scope_that_differs_from_the_row` : The JWT claim says `password_reset` while the row says `mfa_challenge`; returns `InvalidAuth`.
- `verify_mfa_rejects_a_token_for_another_user` : A token signed for Alice with a row stored for Bob returns `InvalidAuth`.
- `verify_mfa_rejects_a_malformed_token` : A non-JWT token returns `InvalidAuth`.
- `verify_mfa_rejects_missing_or_malformed_fields` : Empty `mfa_token` and a short `code` fail validation with both fields.
- `verify_mfa_rejects_when_mfa_is_not_enabled` : A challenge token for a user without enabled MFA returns `InvalidAuth`.
- `verify_mfa_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth`.

> Note: login with enabled MFA returns `LoginResponse::MfaRequired`; the normal-token tests in `login.rs` cover the non-MFA path. Recovery-code login is not implemented yet.

## `services::auth::disable_mfa` — `POST /api/v1/auth/mfa/disable`

File: `disable_mfa.rs`

- `disable_mfa_with_password_deletes_settings_and_allows_normal_login` : Correct password deletes the `mfa_settings` row, and the next login returns tokens directly instead of a challenge.
- `disable_mfa_with_code_deletes_settings` : A current TOTP code also deletes the settings row.
- `disable_mfa_rejects_a_wrong_password` : Wrong password returns `InvalidAuth` and keeps the settings row.
- `disable_mfa_rejects_a_wrong_code` : Wrong TOTP code returns `InvalidAuth` and keeps MFA enabled.
- `disable_mfa_rejects_missing_or_ambiguous_credentials` : Neither or both of password and code fail validation.
- `disable_mfa_rejects_when_mfa_is_not_setup` : No MFA settings row returns `BadRequest`.
- `disable_mfa_rejects_when_mfa_setup_is_not_enabled` : A pending row returns `BadRequest` and stays stored.
- `disable_mfa_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `disable_mfa_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `disable_mfa_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth`.

## `services::auth::recovery_codes` — `POST /api/v1/auth/mfa/recovery-codes`

File: `recovery_codes.rs`

- `recovery_codes_with_password_returns_new_codes_and_replaces_old_hashes` : Correct password returns eight unique codes, replaces the old hashes, stores only SHA-256 hashes, and keeps MFA enabled.
- `recovery_codes_with_totp_code_replaces_hashes` : A current TOTP code also returns eight new codes and replaces the stored hashes.
- `recovery_codes_rejects_a_wrong_password` : Wrong password returns `InvalidAuth` and leaves the hashes unchanged.
- `recovery_codes_rejects_a_wrong_code` : Wrong TOTP code returns `InvalidAuth` and leaves the hashes unchanged.
- `recovery_codes_rejects_missing_or_ambiguous_credentials` : Neither or both of password and code fail validation.
- `recovery_codes_rejects_invalid_field_shapes` : Empty password and a short code fail validation.
- `recovery_codes_rejects_when_mfa_is_not_setup` : No MFA settings row returns `BadRequest`.
- `recovery_codes_rejects_when_mfa_setup_is_not_enabled` : A pending row returns `BadRequest` and keeps its hashes.
- `recovery_codes_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `recovery_codes_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `recovery_codes_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth`.

## `services::auth::change_password` — `POST /api/v1/auth/password/change`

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

## `services::auth::forgot_password` — `POST /api/v1/auth/password/forgot`

File: `forgot_password.rs`

- `forgot_password_stores_a_reset_token_for_the_email` : Stores one `password_reset` token for the email; it is unused and not expired.
- `forgot_password_accepts_a_username` : Lookup by username also stores a reset token.
- `forgot_password_rejects_an_unknown_account` : Unknown email returns `InvalidCredentials`.
- `forgot_password_rejects_missing_or_ambiguous_identifiers` : Neither or both of email and username fail validation and store no token.

> Notes: email delivery is not implemented yet (TODO in the service); these tests cover token storage only. A new request adds another token row and does not invalidate older unused tokens. There is no `deleted_at` or `status` check, so a deleted or suspended account can still get a reset token.

## `services::auth::reset_password` — `POST /api/v1/auth/password/reset`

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

## `services::auth::change_email` — `POST /api/v1/auth/email/change`

File: `change_email.rs`

- `change_email_stores_a_token` : Correct password stores one unused, unexpired `change_email` token for the caller.
- `change_email_rejects_a_wrong_password` : Wrong password returns `InvalidAuth` and stores no token.
- `change_email_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `change_email_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `change_email_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth` and gets no token.
- `change_email_rejects_a_suspended_user` : A suspended user returns `InvalidAuth` and gets no token.
- `change_email_rejects_missing_or_invalid_fields` : Empty password and invalid new email fail validation with both fields; no token is stored.
- `change_email_rejects_the_same_email` : The new email equals the current email (ignoring case); returns `Validation` with field `new_email` and stores no token.
- `change_email_rejects_an_email_already_in_use` : An email owned by another user returns `AccountAlreadyExists` and stores no token.

> Notes: email delivery is not implemented yet (TODO in the service); these tests cover token storage only. The new email is carried in the signed token claims (`sign_email_change_token`), checked by the JWT unit test `email_change_token_roundtrip`.

## `services::auth::confirm_change_email` — `POST /api/v1/auth/email/change/confirm`

File: `confirm_change_email.rs`

- `confirm_change_email_updates_email_verifies_and_revokes_sessions` : Sets the new email, sets `email_verified_at`, marks the token used, and revokes all active sessions.
- `confirm_change_email_rejects_a_reused_token` : A second confirm with the same token returns `InvalidAuth`.
- `confirm_change_email_rejects_an_expired_row` : The JWT is still valid, but the stored row's `expires_at` is in the past; returns `InvalidAuth`, keeps the old email, and keeps the token unused.
- `confirm_change_email_rejects_a_token_with_the_wrong_row_scope` : A token signed for `change_email` with a `password_reset` row returns `InvalidAuth`.
- `confirm_change_email_rejects_a_jwt_scope_that_differs_from_the_row` : The JWT claim says `password_reset` while the row says `change_email`; returns `InvalidAuth`.
- `confirm_change_email_rejects_a_token_without_a_new_email_claim` : Correct scope on both JWT and row, but no target email in the claims; returns `InvalidAuth`.
- `confirm_change_email_rejects_a_token_for_another_user` : A token signed for Alice with a row stored for Bob returns `InvalidAuth`.
- `confirm_change_email_rejects_a_malformed_token` : A non-JWT token returns `InvalidAuth`.
- `confirm_change_email_rejects_an_empty_token` : Empty token fails validation with field `token`.
- `confirm_change_email_rejects_an_unknown_token` : A valid signed token with no stored row returns `InvalidAuth`.
- `confirm_change_email_rejects_an_email_already_in_use_and_rolls_back` : The new email is taken by another user; returns `AccountAlreadyExists`, keeps the old email, and keeps the token unused.
- `confirm_change_email_rolls_back_token_when_update_fails` : A trigger makes the user update fail; returns `Internal`, keeps the token unused, and keeps the old email.
- `confirm_change_email_returns_internal_when_update_affects_no_rows` : A trigger skips the user update so it affects 0 rows; returns `Internal` and the token use rolls back.
- `confirm_change_email_concurrent_same_token_lets_only_one_succeed` : Two parallel confirms with the same token: exactly one succeeds and one returns `InvalidAuth`; the token ends up used.

> Note: a notice to the old email address is not sent yet (TODO in the service).

## `services::auth::request_email_verification` — `POST /api/v1/auth/email/verify/request`

File: `request_email_verification.rs`

- `request_email_verification_stores_a_token` : Stores one unused, unexpired `email_verification` token for the caller.
- `request_email_verification_skips_an_already_verified_email` : A user with `email_verified_at` set gets success and no new token.
- `request_email_verification_rejects_a_malformed_subject` : Non-UUID `sub` returns `InvalidAuth`.
- `request_email_verification_rejects_an_unknown_user` : A valid id with no user row returns `TokenInvalid`.
- `request_email_verification_rejects_a_deleted_user` : A soft-deleted user returns `InvalidAuth` and gets no token.
- `request_email_verification_rejects_a_suspended_user` : A suspended user returns `InvalidAuth` and gets no token.

> Note: email delivery is not implemented yet (TODO in the service); these tests cover token storage only.

## `services::auth::verify_email` — `POST /api/v1/auth/email/verify`

File: `verify_email.rs`

- `verify_email_marks_email_verified_and_consumes_token` : Sets `email_verified_at` and marks the token used.
- `verify_email_rejects_a_reused_token` : A second verify with the same token returns `InvalidAuth`.
- `verify_email_rejects_an_expired_row` : The JWT is still valid, but the stored row's `expires_at` is in the past; returns `InvalidAuth`, leaves `email_verified_at` unset, and keeps the token unused.
- `verify_email_rejects_a_password_reset_token` : A `password_reset` token row returns `InvalidAuth` and leaves the email unverified.
- `verify_email_rejects_a_jwt_scope_that_differs_from_the_row` : The JWT claim says `password_reset` while the row says `email_verification`; returns `InvalidAuth`.
- `verify_email_rejects_a_token_for_another_user` : A token signed for Alice with a row stored for Bob returns `InvalidAuth`.
- `verify_email_rejects_a_malformed_token` : A non-JWT token returns `InvalidAuth`.
- `verify_email_rejects_an_empty_token` : Empty token fails validation with field `token`.
- `verify_email_rejects_an_unknown_token` : A valid signed token with no stored row returns `InvalidAuth`.
- `verify_email_concurrent_same_token_lets_only_one_succeed` : Two parallel verifies with the same token: exactly one succeeds and one returns `InvalidAuth`; the token ends up used.
- `verify_email_rolls_back_token_when_update_fails` : A trigger makes the user update fail; returns `Internal`, the token stays unused, and the email stays unverified.
- `verify_email_returns_internal_when_update_affects_no_rows` : A trigger skips the user update so it affects 0 rows; returns `Internal` and the token use rolls back.
