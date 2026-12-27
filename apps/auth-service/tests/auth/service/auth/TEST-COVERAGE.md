# Auth service test coverage

Source: `apps/auth-service/src/services/auth/mod.rs`

Functions covered: `register`, `login`, `refresh`, `me`.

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

## `services::auth::me` — `GET /api/v1/auth/me`

File: `me.rs`

- `me_returns_the_user_and_profile` : Returns the caller's user fields and profile fields, and the profile id belongs to the caller.
- `me_reports_a_user_without_a_profile_as_internal` : A user row with no profile row returns `Internal`.
- `me_rejects_an_unknown_user` : Unknown user id returns `TokenInvalid`.
- `me_rejects_a_malformed_subject` : Non-UUID `sub` claim returns `InvalidAuth`.
