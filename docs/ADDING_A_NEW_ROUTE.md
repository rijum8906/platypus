# Adding a new route

This guide walks through adding an endpoint to `auth-service`, from the
request and response types down to the route and its tests. It follows the
layering the codebase uses:

```text
crates/contracts/  ← request/response types (shared with clients)
handlers/          ← HTTP: extract, call service, map to response
services/          ← business logic: transactions, rules, error mapping
repositories/      ← SQL: the only place that queries the database
models/            ← row structs (FromRow), not API contracts
```

The rule of thumb: **handlers do HTTP, services do business logic,
repositories do SQL.** If you are about to put a `SELECT` in a handler, or a
`StatusCode` in a service, you are in the wrong layer.

The examples below add a hypothetical display-name endpoint. Use the existing
code as a reference: `services::auth::register` and
`services::auth::change_password` for service patterns, and
`handlers::auth::change_email` for handler and route wiring.

---

## 1. Define the request and response types

Put them in `crates/contracts/src/auth_service/<area>/mod.rs`, not in the
service crate. Contracts are shared with clients, so they must not depend on
`sqlx` or any server-only type.

```rust
#[derive(Debug, Deserialize, Validate)]
pub struct SetDisplayNameRequest {
    #[validate(length(min = 1, max = 50))]
    pub display_name: String,
}

#[derive(Debug, Serialize)]
pub struct SetDisplayNameResponse {
    pub display_name: String,
}
```

Rules:

- **Request types** derive `Deserialize` and `Validate` when they take input
  that needs checking. Add `#[validate(...)]` field validators and, for
  cross-field rules, a `#[validate(schema(function = "..."))]` struct
  validator. See `LoginRequest` and `ForgotPasswordRequest` for the
  schema-validator pattern.
- **Response types** need `Serialize`. Add `Deserialize` only if a test needs
  to parse the response (for example `AuthResponse`).
- **Do not derive `Debug` on a request that holds a secret** (password,
  token). Implement `Debug` manually with `"[REDACTED]"` as `LoginRequest` and
  `ChangeEmailRequest` do, or omit it.
- **Prefer `Uuid` for ids over `String`.** Serde writes it as a hyphenated
  string, so the JSON is the same, but the server keeps the type. Some older
  responses still use `String`, such as the session id in `SessionResponse`.
- **Use `Option<T>` for genuinely optional fields**, and validate presence
  with a schema function when "at least one of" is the rule (see
  `validate_login_identifier`).

---

## 2. Add or extend the row model

If the endpoint reads a table that has no model struct yet, add one in
`apps/auth-service/src/models/mod.rs`. Models mirror the table columns and
derive `FromRow`. They are **not** API contracts: a model can hold
`password_hash`, `deleted_at`, and other fields a response must never expose.

If the table has a `CHECK` constraint over a text column (like
`users.status` or `tokens.scope`), map it to a Rust enum with
`#[derive(sqlx::Type)]`, `#[sqlx(type_name = "TEXT")]`, and
`#[sqlx(rename_all = "snake_case")]`. See `UserStatus` and `TokenScope`.
When the enum has a string form, update its `Display` impl too. When you add a
value, add it to the migration that creates the check constraint (or to a new
migration for existing databases).

---

## 3. Write the repository function(s)

Put the SQL in `apps/auth-service/src/repositories/<table>/mod.rs`. Every
function follows the same shape:

```rust
pub async fn find_by_id<'e, E>(executor: E, id: Uuid) -> ApiResult<Option<User>>
where
    E: PgExecutor<'e>,
{
    Ok(
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(executor)
            .await?,
    )
}
```

Rules:

- **Generic over `PgExecutor<'e>`**, not `&PgPool` or `&mut Transaction`.
  Callers can pass a pool or a transaction with the same function:

  ```rust
  find_by_id(pool, id).await?;         // pool
  find_by_id(&mut *tx, id).await?;     // transaction
  ```

- **Return `ApiResult<T>`**, not `sqlx::Result<T>`. Map database errors inside
  the repository so callers use `?` without repeating
  `.map_err(|e| ApiError::Internal(e.into()))`. A missing row is `Ok(None)`,
  not an error.
- **Writes use `map_insert_error`** to turn a unique violation into a conflict
  error and an FK violation into `NotFound("user")`:

  ```rust
  .map_err(|e| super::map_insert_error(e, ApiError::AccountAlreadyExists))
  ```

  See `repositories/user/mod.rs` and `repositories/token/mod.rs`.
- **Never interpolate user input into SQL.** For dynamic identifiers such as
  an `ORDER BY` column, use a closed `enum` with a `match` to `&'static str`
  and `QueryBuilder::push`, never a `String` from the request. See
  `repositories/session/mod.rs::OrderBy`.
- **Document every function** with `# Errors` listing the `ApiError` variants
  it can return.
- **No business logic here.** The repository returns rows; the service decides
  whether a session is valid, an owner is allowed, or a token is usable.

---

## 4. Write the service function

Put the business logic in `apps/auth-service/src/services/<area>/mod.rs`. The
service:

- validates the request with `req.validate()?`,
- opens a transaction when it does more than one write,
- maps "row not found", "wrong owner", and "wrong state" to the correct
  `ApiError`,
- returns a contract type, not a model.

```rust
pub async fn set_display_name(
    pool: &PgPool,
    access_claims: AccessClaims,
    req: SetDisplayNameRequest,
) -> ApiResult<SetDisplayNameResponse> {
    req.validate()?;

    let user_id = user_id(&access_claims)?;

    let profile = repositories::profile::find_by_user_id(pool, user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("profile"))?;

    repositories::profile::update_display_name(pool, profile.id, &req.display_name).await?;

    Ok(SetDisplayNameResponse {
        display_name: req.display_name,
    })
}
```

Rules:

- **Take `&PgPool`** (the service owns the transaction lifecycle) and the
  `AccessClaims` or `RequestContext` it needs. Do not take `HeaderMap`, `Json`,
  or return `StatusCode`.
- **Use `?` on repository calls.** Repositories return `ApiResult`, so the
  error is already mapped.
- **Open a transaction for more than one write**, and commit at the end:

  ```rust
  let mut tx = pool.begin().await?;
  // ... writes on &mut *tx ...
  tx.commit().await?;
  ```

  If a write fails, `?` returns early and `tx` drops and rolls back. Do not
  call `tx.rollback()` explicitly; a failed rollback can hide the real error.
- **Hash passwords after cheap checks.** Argon2 is slow, so validate the
  request and check the old password first. Do not hash a new password when
  the old password is wrong.
- **Document `# Errors`** with every `ApiError` variant the function can
  return and why. See `services::auth::change_password` and
  `services::auth::confirm_change_email` for the expected detail.
- **Never log secrets.** Do not log passwords, tokens, or hashes. Log
  security-relevant events with ids (user id, session id) through `tracing`;
  see the debug and warn logs in `services::session`.

---

## 5. Write the handler

Put the HTTP glue in `apps/auth-service/src/handlers/<area>.rs`. The handler is
thin: extract, call the service, return the response.

```rust
/// `POST /api/v1/auth/profile/display-name`
///
/// Sets the caller's display name.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the body is malformed.
/// - `404` ([`ApiError::NotFound`]) when the caller has no profile.
/// - `500` when the update fails.
pub async fn set_display_name(
    State(state): State<AppState>,
    access_claims: AccessClaims,
    Json(req): Json<SetDisplayNameRequest>,
) -> ApiResult<Json<SetDisplayNameResponse>> {
    let res =
        services::profile::set_display_name(&state.db, access_claims, req).await?;
    Ok(Json(res))
}
```

Rules:

- **Extractor order matters.** Put `State`, `AccessClaims`, `RequestContext`,
  `Path`, and `HeaderMap` first; put `Json` or another body extractor last.
  Axum checks this at compile time.
- **Call `req.validate()?` in the service**, not the handler. Validation is
  business logic.
- **Return `ApiResult<Json<T>>`**, or `ApiResult<StatusCode>` for `204 No
  Content`. `ApiError` implements `IntoResponse`, so do not map status codes
  by hand. Note that `ApiError::Validation` maps to `400`, not `422`.
- **Document the route, method, and `# Errors`** with the status code and the
  `ApiError` variant.
- **No business logic in the handler.** Permission checks and state rules
  belong in the service.
- **Do not log request bodies** that may contain passwords or tokens. Logging
  the route result with a request id is enough.

---

## 6. Wire the route

Routes live in `apps/auth-service/src/routes/v1/auth.rs`, not in the handler
file. The router functions take `AppState` and return `Router<AppState>`.
The root `routes::router(state)` function applies `.with_state(state)` once.

```rust
pub fn api_v1_auth(state: AppState) -> Router<AppState> {
    let private = Router::new()
        .route("/profile/display-name", post(handlers::auth::set_display_name))
        .route_layer(middleware::from_fn_with_state(
            state,
            middlewares::auth::require_auth,
        ));

    Router::new()
        .route("/login", post(handlers::auth::login))
        .merge(private)
}
```

Use the `private` router (or a new `Router` with the same `route_layer`) for
routes that need an `AccessClaims` argument. Put public routes in the merged
`Router::new()` chain. The middleware injects `AccessClaims`; the handler does
not extract the bearer token itself.

If you add a new route module, mount it in `src/routes/v1/mod.rs` with `.nest`
and pass `state` through.

The extractor types must match the router state. A handler that takes
`State<AppState>` needs a router whose state type is `AppState` before
`.with_state` is called. In this crate that is what `api_v1_auth` and
`api_v1` return; `router` then closes the state to `Router<()>`.

---

## 7. Write the tests

Follow the pattern in `apps/auth-service/tests/auth/`:

- Service tests go in `tests/auth/service/<area>/<function_name>.rs`. Each file
  tests one service function.
- HTTP tests go in `tests/auth/http/<endpoint>.rs`. They call the real router
  through `tower::ServiceExt::oneshot`.
- Register a new test module in the matching `mod.rs`.
- Shared fixtures live in `tests/common/mod.rs` (`seed_user`, `test_config`,
  `test_context`).

For each new service function, cover:

- **The happy path**, including the response and stored database state.
- **Every error branch** the function can return (`Validation`,
  `InvalidAuth`, `NotFound`, `AccountAlreadyExists`, `TokenExpired`, ...).
- **The security property.** If it revokes sessions, assert the sessions are
  revoked. If it consumes a token, assert a second use fails. If it is
  owner-scoped, assert another user's row is unchanged.
- **The transaction and rollback.** For multi-write functions, inject a
  failure at the second write with a trigger and assert the first write rolled
  back. See the rollback tests in `change_password.rs`, `reset_password.rs`,
  and `confirm_change_email.rs`.

Use `#[sqlx::test]` so every test gets a fresh database created from the
migrations. Each test file starts with the function label block used across
the suite:

```rust
// ============================================================
// services::auth::change_email — POST /api/v1/auth/email/change
// ============================================================
```

Update `tests/auth/service/<area>/TEST_COVERAGE.md` in the same change. Add
one line for every test:

```markdown
- `change_email_stores_a_token` : Correct password stores one unused,
  unexpired `change_email` token for the caller.
```

A reader should be able to see what is covered without opening the test file.

---

## 8. Run the checks

```sh
just migrate-new auth-service add_something   # only if you added a migration
just migrate-run auth-service                 # apply it to the dev database
just test-integration auth-service            # starts the test DB automatically
just test-unit auth-service
just lint                                     # fmt-check + clippy -D warnings
just check
```

`just test-integration auth-service <filter>` runs a subset, for example
`just test-integration auth-service change_email`. `just test-all` runs unit
and integration tests for the whole workspace.

Migrations live in `apps/auth-service/migrations/` and must be reversible. Run
both directions locally before you commit. Do not edit a migration that has
already been applied to a shared database; add a new one instead.

The crate uses plain `sqlx::query` and `query_as`, not the compile-time
`query!` macros, so there is no offline query metadata to prepare.

---

## Debugging

**`the trait bound ... Handler<_, _> is not satisfied`** — the handler
extractor types do not match the router state, or the response type does not
implement `IntoResponse`. Add `#[axum::debug_handler]` to the handler for a
concrete error. Common causes:

- The router is already `.with_state`-ed to `Router<()>`, but the handler takes
  `State<AppState>`. Build routes as `Router<AppState>` before the root
  `router(state)` calls `.with_state(state)`.
- The return type is `ApiResult<T>` where `T` does not implement
  `IntoResponse`; wrap JSON in `Json<T>` or return `StatusCode`.
- A non-`Send` value is held across an `.await`; the future is not `Send` and
  cannot be used as a handler.

**`ApiError::Internal(e.into())` does not compile** — `Internal` holds
`anyhow::Error`, so `e` must convert into it. Use `ApiError::internal(e)` to
log the error and capture the caller location, or rely on `?` from
`sqlx::Error` and `validator::ValidationErrors`. See `crates/common/src/error/api.rs`.

**A repository call does not accept `&mut tx`** — make the function generic
over `PgExecutor<'e>`, then pass `&mut *tx` to reborrow the `Transaction` as a
`&mut PgConnection`.

**A test fails with a missing table or extension** — `#[sqlx::test]` creates a
fresh database and runs migrations. Check that the migration is in
`apps/auth-service/migrations/` and that the test database is running
(`just test-integration` starts it; a direct `cargo test` needs
`just test-db-up` first).

---

## Layer cheat sheet

| Put this in... | Not here |
|---|---|
| `SELECT`, `INSERT`, `UPDATE`, `DELETE` | `services/` or `handlers/` |
| `pool.begin()` and `commit()` | `repositories/` (repositories take an executor) |
| `StatusCode`, `Json`, `HeaderMap`, `Path` | `services/` |
| Reading `AccessClaims` (`user_id(&claims)?`) | `repositories/` |
| Argon2 hash and verify | `contracts/` |
| `Uuid` for ids in new contracts | `String` ids in new request bodies |
| `ApiResult` with database errors mapped | `sqlx::Result` in service signatures |
| Request validation (`req.validate()?`) | `handlers/` |
| Transactions and multi-write rules | `repositories/` or `handlers/` |
| `# Errors` doc comments | every public service, repository, and handler function |
| Route definitions | `routes/v1/`, not inside handlers |
| Secrets, hashes, and raw tokens | logs, responses, or error messages |
