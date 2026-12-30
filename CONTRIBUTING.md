# Contributing to Platypus

Thanks for your interest in the project. This guide tells you how to set up the
repo, what checks must pass, and what rules apply to code, comments, and
commits.

By taking part, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Requirements

- Rust 1.100.0 (pinned in `rust-toolchain.toml`).
- [`just`](https://github.com/casey/just).
- Docker with Compose.
- `sqlx-cli` for manual migration recipes.

## Set up

```bash
just dev-db-up        # dev Postgres on :5433
just check            # cargo check for the whole workspace
```

To run the stack locally, start `auth-service` from `apps/auth-service`,
then start `api-gateway` from `apps/api-gateway` with the same
`ACCESS_JWT_SECRET`. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for every
variable.

## Run the checks before you open a pull request

```bash
just lint        # fmt-check + clippy with -D warnings
just check       # cargo check --workspace --all-targets
just test-all    # unit + integration tests
```

`just ci` runs all of the above in one command. Integration tests start the
test database and use `#[sqlx::test]` to give each test a fresh database.

Fix every warning. The workspace treats clippy warnings as errors.

## Code and comments

All code follows the rules in [docs/COMMENTING.md](docs/COMMENTING.md):

- `///` on every `pub` item: the contract, with `# Errors` and `# Flow` where they apply.
- `//` for non-obvious decisions and constraints, never for narration.
- `//!` at the top of every module: what it is for and what does not belong there.

Build the docs before you finish:

```bash
cargo doc --workspace --no-deps
```

Broken intra-doc links show up here.

## Design decisions

Write a short decision record in `docs/decisions/` when you make a choice that
is hard to reverse or needs an explanation. Copy the format of
[0001-one-profile-per-account.md](docs/decisions/001-one-profile-per-account.md):
`Status`, `Context`, `Decision`, `Consequences`. Use the next free number, for
example `002-your-title.md`.

## Migrations

Migrations live in `apps/auth-service/migrations/` and must be reversible.

```bash
just migrate-new auth-service add_something   # creates .up.sql and .down.sql
just migrate-run auth-service
just migrate-revert auth-service
```

Run both directions locally before you commit. Do not edit a migration that
has already been applied to a shared database; add a new one instead.

## Adding a route

To add a new endpoint, follow the step-by-step guide in
[docs/ADDING_A_NEW_ROUTE.md](docs/ADDING_A_NEW_ROUTE.md). A full endpoint now
touches `crates/proto`, `crates/contracts`, `auth-service` (service, repository,
and gRPC method), and `api-gateway` (handler and route). The guide covers all
of those layers and their tests.

## Tests

- Unit tests go in the module they test, under `#[cfg(test)]`.
- Service-level integration tests go in `apps/auth-service/tests/auth/service/`.
- HTTP integration tests go in `apps/api-gateway/tests/auth_service/http/`.
  Their harness starts an in-process auth-service gRPC server.
- Each test uses `#[sqlx::test]`; do not share state between tests. Gateway
  tests pass `migrations = "../auth-service/migrations"`.
- Leave `RUST_TEST_THREADS = "4"` in `.cargo/config.toml`; more parallel tests
  make sqlx's shared test pool time out.

Add a test when you fix a bug or add behavior. A bug fix should include a test
that fails without the fix.

## Branches and commits

Branch from `main`:

- `feat/<short-name>` for new behavior.
- `fix/<short-name>` for bug fixes.
- `docs/<short-name>` for docs only.
- `chore/<short-name>` or `refactor/<short-name>` for other work.

Use conventional commit messages with a scope:

```
feat(auth-service): add session refresh endpoint
fix(auth-service): reject tokens with the wrong kind
docs: add architecture overview
test(auth-service): cover logout of another device
refactor(error): split AppError from ApiError
chore(infra): bump Postgres image
```

Keep each commit focused on one change. Use the body to say why the change is
needed. Add `!` after the type and scope for a breaking change, for example
`refactor(workspace)!: convert to a Cargo workspace`.

## Pull requests

- Target the `main` branch.
- Fill in the pull request template.
- Explain what changed and how you tested it.
- Link related issues.
- Keep the pull request focused. Split unrelated changes into separate pull requests.
- Make sure all checks pass and the branch is up to date with `main`.

## Secrets

Never commit secrets, tokens, passwords, or a filled `.env` file. `.env` is in
`.gitignore`. The values in `compose.yaml` and `.env.example` are for local
development only.

## Security problems

Do not open a public issue for a security problem. Follow
[SECURITY.md](SECURITY.md).
