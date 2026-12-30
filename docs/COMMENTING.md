# Commenting conventions

Short version: **`///` documents the contract. `//` explains the decision. Nothing else.**

If a rule below doesn't resolve a specific case, the question to ask is:
"Would this note help a stranger using the function correctly, or a
maintainer changing it safely?" The first → `///`. The second → `//`. Neither → delete.

---

## 1. Doc comments (`///`) — the contract

Use `///` on **every `pub` item**: modules, structs, enums, fields,
variants, functions, traits, type aliases. The result of `cargo doc`
is the API reference; it should not need the source to be understood.

A doc comment answers, in this order:

1. **What does this do?** — one line, imperative mood, ends with a period.
   (`/// Authenticates a user and issues a fresh token pair.`)
2. **What does the caller need to know that the signature doesn't say?**
   — invariants, normalization, side effects, security properties.
3. **`# Errors`** — every error variant the function can return, and when.
4. **`# Panics`** — every condition that panics (excluding `unsafe` and
   `expect("…")` on compile-time-known invariants; those get an inline `//`).
5. **`# Safety`** — required for `unsafe fn` only.

Optional sections, only when they earn their space:

- **`# Flow`** — a numbered list of steps, for functions with 4+ stages where
  the *sequence* matters (e.g. login, logout, refresh). This is where
  numbered steps belong — not as inline `// 1. …` comments in the body.
- **`# Examples`** — doctests, when the item has a non-obvious usage. Doctests
  are compiled and run, so they don't rot. Prefer doctests over prose examples.
- **`# Security`** — when the function's correctness has security implications
  (token handling, password verification, session revocation). Use this
  sparingly; it loses weight if every function has one.

Do **not** put in `///`:

- Step-by-step narration of the body. That belongs inline if it's needed at all.
- Implementation details that would survive no refactor (`/// Uses a HashMap internally`).
- Links to private items. `/// See [`foo`]` where `foo` is `fn foo()` private
  breaks rustdoc unless `#![doc = …]`-tricks; link to public items only.
- TODO / FIXME. Those are `// TODO:` inline, not `///`.

### 1.1 Field and variant docs

Every field of a `pub struct` and every variant of a `pub enum` gets a `///`
line **if the field name alone doesn't say what it means**. Skip the doc for
`pub id: Uuid`, `pub email: String`. Document `pub kind: String` ("Token
family marker, currently `\"access\"`"), `pub ttl: u64` ("Duration in
seconds, not milliseconds — the config file uses seconds").

The rule: **if a reader has to look at the implementation to know what a
field means, document it.** Otherwise, save the noise.

---

## 2. Inline comments (`//`) — the decision

Inline comments explain **why**, not **what**. A comment that can be derived
from reading the next line is noise and should be deleted.

Inline comments are for:

### 2.1 Non-obvious decisions

```rust
// Lowercase before lookup, not after: `register` stores lowercase, so a
// mixed-case row would fail this query silently. The invariant is enforced
// at insert; don't relax it here.
let email = req.email.trim().to_lowercase();
```

The next line says *what* it does. The comment says *why* it's not the
obvious alternative (`to_lowercase()` after lookup, or not at all).

### 2.2 Constraints that a refactor might break

```rust
// Atomic revoke: the WHERE clause enforces ownership in the same statement
// as the update, so there is no TOCTOU window between the ownership check
// and the mutation. Do not "simplify" this into find + if + update.
let rows = repositories::session::revoke_by_id_and_user_id(pool, session_id, user_id).await?;
```

The phrase **"do not simplify"** is the highest-value comment in a
codebase. It exists because someone will try.

### 2.3 Workarounds

```rust
// `sqlx` does not accept `IpAddr` for an `INET` column; only `IpNetwork`
// implements Encode. The conversion is the boundary — don't widen the
// signature to `IpNetwork` to avoid it; `IpAddr` is the type callers use.
.bind(IpNetwork::from(peer_ip))
```

### 2.4 Non-obvious ordering

```rust
// `Json` must be last: it consumes the request body. Extractors that read
// `Parts` (headers, extensions) must precede it.
pub async fn register(
    State(state): State<AppState>,
    ctx: RequestContext,
    Json(req): Json<RegisterRequest>,
) -> ...
```

### 2.5 TODOs with a trigger

```rust
// TODO(redis): cache the revoked `sid` in the middleware so logout takes
// effect before `access_token_ttl` elapses. Depends on a Redis client in
// `AppState`; see docs/DECISIONS.md#logout-window.
```

The `TODO(scope):` form tells a reader when the TODO becomes actionable.
Bare `// TODO: fix this` is un-actionable and gets ignored. **Every TODO
names who/what unblocks it** — a ticket id, a dependency, a decision.

---

## 3. What not to write

Delete on sight:

- `// 1. Look up user` above `find_by_email`.
- `// Return Ok(())` above `Ok(())`.
- `// Increment i` above `i += 1`.
- `// This function returns a String` — the signature says so.
- `/// Returns the user's email` on `fn email(&self) -> &str`.

These are **narration**. They read as effort spent to say nothing. Their
effect on the reader is to train them to ignore comments, including the
good ones.

The single test: **if you delete the comment, does the reader's job get
harder?** If not, delete it.

---

## 4. Where to put the note

| Note | Place |
|------|-------|
| Contract, invariants, error variants, security property of a public item | `///` |
| Contract of a private function that's non-obvious | `//` above `fn`, or `///` if length warrants it |
| Why this line does the non-obvious thing | `//` above the line |
| Why a whole block exists | `//` before the block, one blank line separating |
| Why a branch exists (match/if arm) | `//` above the arm, or on the right `if short` |
| Sequence of a multi-step function | `# Flow` in the `///`, not inline |
| Workaround for an external crate's API | `//` above the call, naming the crate |
| TODO / FIXME | `// TODO(scope): …` above the line, not `///` |

---

## 5. Module-level docs

Every module (`mod.rs` or a module file) starts with a `//!` block that says
what the module is for and **what does not belong in it**. The negative
statement is what keeps modules honest.

```rust
//! Data access layer: the only modules that issue SQL.
//!
//! Functions take a [`sqlx::PgPool`] by reference and return plain row
//! models, so callers decide how to map a database failure into a domain
//! error.
//!
//! Does NOT belong here: business logic, HTTP concerns, `RequestContext`,
//! or anything that knows what a "request" is. If you need one of those,
//! you're in the wrong layer — see `services/` and the gateway's `extractors/`.
```

The `Does NOT belong here` line is what prevents the repository from
importing `RequestContext` "just this once" — a real bug that a comment
would have caught earlier.

---

## 6. The `# Errors` section

Every `pub fn` that returns `Result<_, E>` gets one. List each variant
the caller can observe, and the condition that produces it:

```rust
/// # Errors
///
/// - [`ApiError::Validation`] if `email` or `password` is empty.
/// - [`ApiError::InvalidCredentials`] if the email is unknown or the
///   password does not match.
/// - [`ApiError::Internal`] if the user lookup, token signing, or session
///   insert fails.
```

Do not write `/// # Errors /// Returns an error if the database fails` —
that's a restatement of the signature. Either list the cases, or omit the
section.

---

## 7. The `# Safety` section

Required for every `pub unsafe fn` and for every `unsafe { … }` block
longer than one line. `unsafe` without a `# Safety` section is a
review-blocking issue, not a style nit.

```rust
/// # Safety
///
/// `ptr` must be non-null, aligned to `align_of::<T>()`, and valid for
/// reads of `size_of::<T>()` bytes. The caller must ensure no aliasing
/// mutable reference exists for the duration of the returned reference.
pub unsafe fn from_raw<T>(ptr: *const T) -> &'static T { ... }
```

If the `unsafe` block is short and the reason is one line, the same content
can live as a `// SAFETY:` comment above the block:

```rust
// SAFETY: `uid` is a freshly-constructed `Uuid` from a 16-byte array,
// which `uuid` guarantees is valid for `from_bytes`.
let id = unsafe { Uuid::from_bytes_unchecked(buf) };
```

Either is fine, but **not neither**.

---

## 8. When in doubt

Ask: **who reads this next, and what do they need?** Then:

- "Someone using this function from another module" → `///`
- "Someone maintaining this function six months from now" → `//`
- "Nobody, the code says it" → nothing

A codebase where every function has a three-line `///` and every non-obvious
line has a one-line `//` is over-documented. A codebase where `pub` APIs have
contract docs and surprising lines have `why` comments is exactly right.

The rule this file exists to enforce: **public contracts are documented,
non-obvious decisions are explained, everything else is silence.**
