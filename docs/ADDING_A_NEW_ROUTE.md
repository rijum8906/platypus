# Adding a new route

This guide walks through adding an endpoint to the current architecture: an
HTTP route in `api-gateway` backed by a gRPC method in `auth-service`. It
follows the layers the workspace uses:

```text
crates/proto/       ← proto messages and the gRPC service definition
crates/contracts/   ← JSON request/response types + proto conversions
api-gateway/
  routes/           ← HTTP path -> handler, public and private route groups
  middlewares/      ← verify the bearer JWT, insert AccessClaims
  extractors/       ← read headers, peer IP, and verified claims from HTTP
  handlers/         ← HTTP <-> gRPC: extract, call client, map to response
auth-service/
  grpc/             ← gRPC request -> RequestContext/AccessClaims -> service
  services/         ← business logic: validation, transactions, rules
  repositories/     ← SQL: the only place that queries the database
  models/           ← row structs (FromRow), not API contracts
```

The rule of thumb: **`api-gateway` does HTTP, `auth-service` does business
logic, repositories do SQL.** The gateway never queries the database, and
`auth-service` never serves HTTP. If you put a `StatusCode` in `auth-service`
or a `SELECT` in the gateway, you are in the wrong layer.

The examples below add a hypothetical display-name endpoint
(`POST /api/v1/users/display-name`) to `UserService`. Use the existing code as
a reference: `services::profile::profile` for service patterns,
`grpc::user::UserServiceImpl` for gRPC methods, and
`handlers::user::v1::me` plus `routes::api::v1::user::user_routes` for
gateway wiring.

---

## 1. Define the request and response types

Put them in `crates/contracts/src/auth_service/<area>/mod.rs`, not in the
service crate. Contracts are the JSON wire shape shared by the gateway and
clients, so they must not depend on `sqlx` or any server-only type.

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

## 2. Add the proto message and RPC

Proto definitions live in `crates/proto/auth-service/auth/v1/`:

- `dto.proto` holds the request and response messages.
- `auth_service.proto`, `session_service.proto`, and `user_service.proto` hold
  the service definitions.

Add the messages to `dto.proto`:

```proto
message SetDisplayNameRequest {
  string display_name = 1;
}

message SetDisplayNameResponse {
  string display_name = 1;
}
```

Add the RPC to the matching service in `user_service.proto`:

```proto
service UserService {
  rpc SetDisplayName(SetDisplayNameRequest) returns (SetDisplayNameResponse);
  // ... existing RPCs
}
```

Pick the service that fits the area: `AuthService` for login, registration,
password, email, and MFA; `SessionService` for sessions and logout;
`UserService` for the current user, account deletion, and profiles.

`crates/proto/build.rs` compiles the listed proto files with
`tonic-prost-build` into Rust client and server code. Run `cargo check -p proto`
to regenerate and verify the messages.

Rules:

- **Use proto3 and lower_snake_case field names.** Field numbers are the wire
  contract; never reuse a number you deleted.
- **Use `google.protobuf.Timestamp` for timestamps** and convert them in
  `contracts`, not in the service.
- **Use `common.v1.SuccessResponse`** for RPCs with no response body instead
  of creating an empty message.
- If an RPC returns a message whose name does not end in `Response`, add
  `// buf:lint:ignore RPC_RESPONSE_STANDARD_NAME` as the existing RPCs do.

---

## 3. Add the proto/contract conversions

`contracts` is the only crate that knows both the proto types and the JSON
types. Implement `From` in both directions in the same module as the contract
types. For plain field-for-field messages, the `request_conv!` and
`response_conv!` macros in `crates/contracts/src/auth_service/auth/mod.rs`
generate the conversions, including `tonic::Request` and `tonic::Response`
wrappers:

```rust
request_conv!(SetDisplayNameRequest, pb::SetDisplayNameRequest, { display_name });
response_conv!(SetDisplayNameResponse, pb::SetDisplayNameResponse, { display_name });
```

The macros are private to `auth/mod.rs`. In other modules (`profile/mod.rs`,
`session.rs`), write the `impl From` blocks by hand, like `ProfileResponse`
does. Include `From<tonic::Response<pb::X>>` and `From<Local> for
tonic::Response<pb::X>` for responses, and `From<tonic::Request<pb::X>>` and
`From<Local> for tonic::Request<pb::X>` for requests. Then the gateway can
write `let req: tonic::Request<pb::X> = body.into();` and the gRPC layer can
write `Ok(resp.into())`.

Rules:

- Keep the JSON field names unchanged. Proto field names are snake_case, which
  matches the existing JSON contracts.
- Convert absent proto `optional` fields to `Option<T>` and absent message
  fields explicitly (see `MeResponse` and `AuthResponse`).
- Do not put validation or business logic in conversions.

---

## 4. Add or extend the row model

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

## 5. Write the repository function(s)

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

## 6. Write the service function

Put the business logic in `apps/auth-service/src/services/<area>/mod.rs`. The
service:

- validates the request with `req.validate()?`,
- opens a transaction when it does more than one write,
- maps "row not found", "wrong owner", and "wrong state" to the correct
  `ApiError`,
- returns a contract type, not a model or a proto type.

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

## 7. Add the gRPC method

Implement the RPC in the matching file under `apps/auth-service/src/grpc/`:
`auth.rs`, `session.rs`, or `user.rs`. The method is thin: read context,
convert the proto request, call the service, convert the response.

```rust
async fn set_display_name(
    &self,
    request: Request<pb::SetDisplayNameRequest>,
) -> Result<Response<pb::SetDisplayNameResponse>, Status> {
    let claims = access_claims(&request, &self.config)?;
    let req: SetDisplayNameRequest = request.into_inner().into();
    let resp = services::profile::set_display_name(&self.pg_pool, claims, req).await?;
    Ok(resp.into())
}
```

Rules:

- **Use the shared helpers in `grpc/mod.rs`**:
  - `request_context(&request)?` rebuilds `RequestContext` from metadata.
    Use it for RPCs that record the client IP, user agent, or device id.
  - `access_claims(&request, &self.config)?` reads the `authorization`
    metadata, verifies the access JWT, and returns `AccessClaims`. Use it for
    every protected RPC.
  - `parse_uuid("field", &value)?` turns a path id string into a `Uuid` and
    returns a validation error when it is malformed.
  - `success()` builds the `common.v1.SuccessResponse` reply.
- **Call services, not repositories.** The gRPC layer has no business logic.
- **Errors convert automatically.** The service returns `ApiError`. The `?`
  operator converts it to `tonic::Status` with `error-code` metadata (and
  `field-errors` for validation). Do not build `Status` values by hand.
- **No `StatusCode`, `Json`, or HTTP extractors here.** This crate serves gRPC
  only.

---

## 8. Write the gateway handler

Put the HTTP glue in `apps/api-gateway/src/handlers/<area>/v1/`. The handler
is thin: extract, forward metadata and the bearer header, call the gRPC
client, return the JSON response.

```rust
/// `POST /api/v1/users/display-name`
///
/// Sets the caller's display name.
///
/// # Errors
///
/// - `400` ([`ApiError::Validation`]) when the body is malformed.
/// - `404` ([`ApiError::NotFound`]) when the caller has no profile.
/// - `500` when the update fails.
pub async fn set_display_name(
    State(mut app_state): State<AppState>,
    request_context: RequestContext,
    headers: HeaderMap,
    Json(body): Json<SetDisplayNameRequest>,
) -> ApiResult<Json<SetDisplayNameResponse>> {
    let mut req: tonic::Request<pb::SetDisplayNameRequest> = body.into();
    request_context.insert_into_metadata(req.metadata_mut());
    let req = add_auth_header(req, &headers);
    let resp = app_state.user_service.set_display_name(req).await?;
    Ok(Json(resp.into()))
}
```

Rules:

- **Extractor order matters.** Put `State`, `RequestContext`, `AccessClaims`,
  `Path`, and `HeaderMap` first; put `Json` or another body extractor last.
  Axum checks this at compile time.
- **Forward the request context.** Call
  `request_context.insert_into_metadata(req.metadata_mut())` on every RPC
  that needs client metadata. It sends `user-agent`, `x-device-id`, and
  `x-forwarded-for` (the gateway's peer IP) as gRPC metadata.
- **Forward the bearer token.** For protected routes, call
  `add_auth_header(req, &headers)`. For a route with no request body, use the
  shared helper `empty_request::<()>(&request_context, &headers)`. Both helpers
  live in `apps/api-gateway/src/handlers/mod.rs`.
- **Call the right client** on `AppState`: `auth_service`, `session_service`,
  or `user_service`. The state holds all three gRPC clients.
- **Map gRPC errors automatically.** The `?` operator converts
  `tonic::Status` back to the original `ApiError` variant through the
  `error-code` metadata. Do not map status codes by hand.
- **Call `req.validate()?` in the service**, not the handler. Validation is
  business logic.
- **Return `ApiResult<Json<T>>`**, or `ApiResult<StatusCode>` for `204 No
  Content`. Note that `ApiError::Validation` maps to `400`, not `422`.
- **Document the route, method, and `# Errors`** with the status code and the
  `ApiError` variant.
- **Do not log request bodies** that may contain passwords or tokens. Logging
  the route result with a request id is enough.

The gateway extractors are local newtype wrappers
(`apps/api-gateway/src/extractors/request_context.rs` and
`access_claims.rs`) around the shared `common` types. Rust's orphan rules do
not allow the gateway to implement Axum traits for types from `common`. Use
`Deref` access to the inner `RequestContext` or `AccessClaims`.

---

## 9. Wire the route

Routes live in `apps/api-gateway/src/routes/api/v1/`. Auth routes are split
by area in `auth/{email,password,mfa}.rs`, sessions live in `session.rs`, and
users in `user.rs`. Each module exposes functions that take `AppState` and
return `Router<AppState>`, except the auth sub-modules, which return
`public_routes()` / `private_routes()` routers merged by `auth::auth_routes`.

Add the route to the private router when it needs an `AccessClaims` argument:

```rust
let private: Router<AppState> = Router::new()
    .route(
        "/users/me",
        get(handlers::user::v1::me).delete(handlers::user::v1::delete_me),
    )
    .route(
        "/users/display-name",
        post(handlers::user::v1::set_display_name),
    )
    .route_layer(middleware::from_fn_with_state(
        state,
        middlewares::auth::require_auth,
    ));
```

The private guard is
`middleware::from_fn_with_state(state, middlewares::auth::require_auth)`. It
rejects a missing, expired, or invalid access token with `401`, then inserts
`AccessClaims` into the request extensions. Public routes go in the merged
`Router::new()` chain without the layer. The gateway still forwards the
`authorization` header, and `auth-service` verifies the token again on its
protected RPCs. Do not drop either check.

Route prefixes:

| Area | Prefix | Route file |
|------|--------|------------|
| Auth | `/api/v1/auth` | `routes/api/v1/auth/{mod,email,password,mfa}.rs` |
| Sessions | `/api/v1/sessions` | `routes/api/v1/session.rs` |
| Users | `/api/v1/users` | `routes/api/v1/user.rs` |
| Health | `/api/health` | `routes/api/health.rs` |

If you add a new route module, mount it in
`apps/api-gateway/src/routes/api/v1/mod.rs` with `.nest` or `.merge` and pass
`state` through.

---

## 10. Write the tests

Service tests stay in `apps/auth-service/tests/auth/service/`. HTTP tests for
the gateway live in `apps/api-gateway/tests/auth_service/http/`.

### Service tests

Follow the existing pattern in `apps/auth-service/tests/auth/service/`:

- Put one file per service function in
  `tests/auth/service/<area>/<function_name>.rs`.
- Register the module in the matching `mod.rs`.
- Shared fixtures (`seed_user`, `test_config`, `test_context`) live in
  `apps/auth-service/tests/common/mod.rs`.
- Call the service function directly and use `#[sqlx::test]`.

### HTTP tests

Follow the existing pattern in `apps/api-gateway/tests/auth_service/http/`:

- Put one file per endpoint in `tests/auth_service/http/<endpoint>.rs` and
  register it in `http/mod.rs`.
- The shared harness in `apps/api-gateway/tests/auth_service/common/mod.rs`
  starts an in-process `auth-service` gRPC server on a random port against the
  test pool, connects the gateway clients, and builds the real gateway router.
  Use `crate::common::{app, seed_user, test_config}`.
- The gateway has no migrations directory. Use
  `#[sqlx::test(migrations = "../auth-service/migrations")]` so sqlx applies
  the auth-service migrations to the throwaway test database.
- Drive the router with `tower::ServiceExt::oneshot` and assert on status and
  JSON, same as before.

For each new function, cover:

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

Update `tests/auth/service/<area>/TEST_COVERAGE.md` in the same change. Add
one line for every test:

```markdown
- `change_email_stores_a_token` : Correct password stores one unused,
  unexpired `change_email` token for the caller.
```

A reader should be able to see what is covered without opening the test file.

### Test threads

`.cargo/config.toml` sets `RUST_TEST_THREADS = "4"`. sqlx shares one master
pool of 20 connections across all `#[sqlx::test]` tests, and each test pool
can open up to 5. With more threads, parallel runs fail with `PoolTimedOut`.
Leave this value at 4 or lower.

---

## 11. Run the checks

```sh
cargo check -p proto                    # regenerate and compile proto code
just migrate-new auth-service add_something   # only if you added a migration
just migrate-run auth-service                 # apply it to the dev database
just test-integration auth-service            # service tests, starts the test DB
just test-integration api-gateway             # gateway HTTP tests
just test-unit auth-service
just lint                                     # fmt-check + clippy -D warnings
just check
```

`just test-integration <crate> <filter>` runs a subset, for example
`just test-integration api-gateway login` or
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
  `build_router(state)` calls `.with_state(state)`.
- The return type is `ApiResult<T>` where `T` does not implement
  `IntoResponse`; wrap JSON in `Json<T>` or return `StatusCode`.
- A non-`Send` value is held across an `.await`; the future is not `Send` and
  cannot be used as a handler.

**`ApiError::Internal(e.into())` does not compile** — `Internal` holds
`anyhow::Error`, so `e` must convert into it. Use `ApiError::internal(e)` to
log the error and capture the caller location, or rely on `?` from
`sqlx::Error` and `validator::ValidationErrors`. See `crates/common/src/error/api.rs`.

**`From<pb::X> for X` is missing, or a handler cannot convert a request** —
you added the contract type or proto message but did not add the `From`
conversions in `crates/contracts`. Add both directions, including the
`tonic::Request`/`tonic::Response` wrappers. See step 3.

**The gateway returns `INTERNAL_SERVER_ERROR` with a generic message** — the
`tonic::Status` did not carry `error-code` metadata, so the gateway fell back
to mapping only the gRPC code. Check that the auth-service returns `ApiError`
through `?` and does not construct `Status` values by hand. See
`crates/common/src/error/api.rs`.

**A repository call does not accept `&mut tx`** — make the function generic
over `PgExecutor<'e>`, then pass `&mut *tx` to reborrow the `Transaction` as a
`&mut PgConnection`.

**A gateway test fails with a missing table or extension** — use
`#[sqlx::test(migrations = "../auth-service/migrations")]` on the test. The
gateway crate has no `migrations/` directory of its own.

**Integration tests fail with `PoolTimedOut`** — too many tests are running at
once for sqlx's shared master pool. Keep `RUST_TEST_THREADS` at 4 in
`.cargo/config.toml`, and start the test database
(`just test-db-up` or `just test-integration <crate>`).

---

## Layer cheat sheet

| Put this in... | Not here |
|---|---|
| Proto messages and RPCs | `contracts/` or services |
| `From` conversions between proto and contracts | services or handlers |
| `SELECT`, `INSERT`, `UPDATE`, `DELETE` | `services/`, `grpc/`, or `handlers/` |
| `pool.begin()` and `commit()` | `repositories/` (repositories take an executor) |
| Business rules and request validation (`req.validate()?`) | `grpc/`, `handlers/`, or `repositories/` |
| `RequestContext` / `AccessClaims` parsing from gRPC metadata | `services/` or `repositories/` |
| `StatusCode`, `Json`, `HeaderMap`, `Path` | `auth-service` (gRPC only) |
| `AccessClaims` (`user_id(&claims)?`) | `repositories/` |
| Argon2 hash and verify | `contracts/` or `api-gateway` |
| `ApiResult` with database errors mapped | `sqlx::Result` in service signatures |
| Route definitions | `routes/api/v1/`, not inside handlers |
| gRPC metadata forwarding and bearer header forwarding | `handlers/` in the gateway |
| `# Errors` doc comments | every public service, repository, handler, and gRPC function |
| Secrets, hashes, and raw tokens | logs, responses, or error messages |
