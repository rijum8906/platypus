# ---------------------------------------------------------------------------
# auth-service workspace — developer task launcher.
#
# Every recipe discovers crates and test targets via `cargo metadata`, so
# adding a new app or lib to the workspace requires no changes here.
#
# Run `just` or `just --list` for the full menu.
# ---------------------------------------------------------------------------

set shell := ["bash", "-euo", "pipefail", "-c"]

# --- Config -----------------------------------------------------------------
cargo         := env_var_or_default("CARGO", "cargo")
compose       := "docker compose"
compose_test  := "docker compose -f compose.yaml -f compose.test.yaml"

dev_db_port   := env_var_or_default("DEV_DB_PORT", "5433")
dev_db_name   := env_var_or_default("DEV_DB_NAME", "auth_service")
test_db_port  := env_var_or_default("TEST_DB_PORT", "5435")

# --- Meta -------------------------------------------------------------------
# Print the menu
default:
    @just --list

# List every crate in the workspace (the source of truth for all recipes below)
crates:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ cargo }} metadata --no-deps --format-version 1 \
        | jq -r '.packages[].name' \
        | sort

# --- Build & check ----------------------------------------------------------
# cargo check across the whole workspace
check:
    {{ cargo }} check --workspace --all-targets

# cargo build (debug)
build:
    {{ cargo }} build --workspace

# cargo build --release
build-release:
    {{ cargo }} build --workspace --release

# Format all code
fmt:
    {{ cargo }} fmt --all

# Fail if anything is unformatted (CI mode)
fmt-check:
    {{ cargo }} fmt --all -- --check

# Lint with clippy, deny warnings
clippy:
    {{ cargo }} clippy --workspace --all-targets -- -D warnings

# Build docs, deny broken intra-doc links
doc:
    RUSTDOCFLAGS="-D warnings" {{ cargo }} doc --workspace --no-deps --open

# fmt-check + clippy (what CI runs)
lint: fmt-check clippy

# --- Test -------------------------------------------------------------------
# Unit tests. No argument = every workspace member that has a lib target.
# `just test-unit <crate>` narrows to one crate.
test-unit crate="":
    #!/usr/bin/env bash
    set -euo pipefail

    # Build the list of crates that actually have a lib target. Purely
    # binary crates (rare in this workspace) are skipped: `cargo test --lib`
    # on them does nothing.
    if [[ -z "{{ crate }}" ]]; then
        crates=$({{ cargo }} metadata --no-deps --format-version 1 \
            | jq -r '.packages[] | select(.targets[] | .kind[] == "lib") | .name')
    else
        crates="{{ crate }}"
    fi

    if [[ -z "$crates" ]]; then
        echo "no crates with a lib target"
        exit 0
    fi

    for pkg in $crates; do
        echo "==> unit tests: $pkg"
        {{ cargo }} test -p "$pkg" --lib
    done

# Integration tests for one crate (tests/ in apps/<crate> or crates/<crate>).
# Discovered via cargo metadata; nothing hardcoded here.
#
# The optional second argument is a test-name filter, so it narrows to a
# module or a single test:
#   just test-integration auth-service
#   just test-integration auth-service service
#   just test-integration auth-service http::login
test-integration crate filter="": test-db-up
    #!/usr/bin/env bash
    set -euo pipefail
    crate="{{ crate }}"
    filter="{{ filter }}"

    meta=$({{ cargo }} metadata --no-deps --format-version 1)

    # Locate the crate's source dir. cargo metadata gives us the absolute
    # path; strip the workspace root to get a relative path for messages.
    manifest=$(jq -r --arg n "$crate" \
        '.packages[] | select(.name == $n) | .manifest_path' <<<"$meta")
    if [[ -z "$manifest" ]]; then
        echo "error: no such crate '$crate' in the workspace" >&2
        exit 1
    fi
    crate_dir=$(dirname "$manifest")

    # Test targets are discovered, not guessed: `tests/foo.rs` and
    # `tests/foo/main.rs` are both reported as a test target named `foo`.
    targets=$(jq -r --arg n "$crate" \
        '.packages[] | select(.name == $n) | .targets[]
         | select(.kind[] == "test") | .name' <<<"$meta" | sort -u)

    if [[ -z "$targets" ]]; then
        echo "no integration test targets in $crate_dir"
        exit 0
    fi

    flags=()
    for t in $targets; do
        flags+=(--test "$t")
    done

    if [[ -n "$filter" ]]; then
        echo "==> integration tests: $crate (filter: $filter)"
        {{ cargo }} test -p "$crate" "${flags[@]}" "$filter"
    else
        echo "==> integration tests: $crate"
        {{ cargo }} test -p "$crate" "${flags[@]}"
    fi

# Every integration suite, discovered from cargo metadata.
test-integration-all: test-db-up
    #!/usr/bin/env bash
    set -euo pipefail

    # Find every crate with a tests/ directory.
    crates_with_tests=$(
        {{ cargo }} metadata --no-deps --format-version 1 \
            | jq -r '.packages[] | . as $p | $p.targets[] | select(.kind[] == "test") | $p.name' \
            | sort -u
    )

    if [[ -z "$crates_with_tests" ]]; then
        echo "no integration test targets found"
        exit 0
    fi

    for crate in $crates_with_tests; do
        echo "==> integration tests: $crate"
        just test-integration "$crate"
    done

# Everything: unit + integration across the workspace
test-all: test-unit test-integration-all

# Re-run unit tests on file change
test-watch:
    {{ cargo }} watch -x 'test --lib'

# Re-run integration tests on file change
test-watch-integration:
    {{ cargo }} watch -x 'test --tests'

# --- Dev DB -----------------------------------------------------------------
# Start dev Postgres on :5433
dev-db-up:
    {{ compose }} up -d auth-db
    @echo "waiting for auth-db..."
    @until docker exec platypus-auth-db-1 pg_isready -U postgres >/dev/null 2>&1; do sleep 0.5; done
    @echo "auth-db ready on :{{ dev_db_port }}"

# Stop dev Postgres (data preserved)
dev-db-down:
    {{ compose }} stop auth-db

# Drop dev DB volume and restart (DESTRUCTIVE)
dev-db-reset:
    {{ compose }} down auth-db || true
    docker volume rm platypus_auth-db-data 2>/dev/null || true
    {{ compose }} up -d auth-db
    @echo "auth-db reset"

# --- Test DB ----------------------------------------------------------------
# Start test Postgres on :5435
test-db-up:
    {{ compose_test }} up -d auth-db-test
    @echo "waiting for auth-db-test..."
    @until docker exec platypus-test-auth-db-test-1 pg_isready -U postgres >/dev/null 2>&1; do sleep 0.5; done
    @echo "auth-db-test ready on :{{ test_db_port }}"

# Stop test Postgres
test-db-down:
    {{ compose_test }} stop auth-db-test

# Drop test DB and restart (safe — test DB is ephemeral)
test-db-reset:
    {{ compose_test }} down auth-db-test || true
    docker volume rm platypus_auth-db-test-data 2>/dev/null || true
    {{ compose_test }} up -d auth-db-test

# --- Migrations -------------------------------------------------------------
# Create a new reversible migration in a crate (usage: just migrate-new auth-service create_thing)
migrate-new crate name: dev-db-up
    #!/usr/bin/env bash
    set -euo pipefail
    crate="{{ crate }}"
    name="{{ name }}"

    manifest=$({{ cargo }} metadata --no-deps --format-version 1 \
        | jq -r --arg n "$crate" '.packages[] | select(.name == $n) | .manifest_path')
    if [[ -z "$manifest" ]]; then
        echo "error: no such crate '$crate'"
        exit 1
    fi
    crate_dir=$(dirname "$manifest")

    cd "$crate_dir"
    sqlx migrate add -r "$name"

# Apply pending migrations to the dev DB for one crate
migrate-run crate: dev-db-up
    #!/usr/bin/env bash
    set -euo pipefail
    crate="{{ crate }}"

    manifest=$({{ cargo }} metadata --no-deps --format-version 1 \
        | jq -r --arg n "$crate" '.packages[] | select(.name == $n) | .manifest_path')
    crate_dir=$(dirname "$manifest")

    cd "$crate_dir"
    DATABASE_URL="postgres://postgres:postgres@localhost:{{ dev_db_port }}/{{ dev_db_name }}" \
        sqlx migrate run

# Revert the most recent dev-DB migration for one crate
migrate-revert crate:
    #!/usr/bin/env bash
    set -euo pipefail
    crate="{{ crate }}"

    manifest=$({{ cargo }} metadata --no-deps --format-version 1 \
        | jq -r --arg n "$crate" '.packages[] | select(.name == $n) | .manifest_path')
    crate_dir=$(dirname "$manifest")

    cd "$crate_dir"
    DATABASE_URL="postgres://postgres:postgres@localhost:{{ dev_db_port }}/{{ dev_db_name }}" \
        sqlx migrate revert

# Show migration status for one crate
migrate-info crate:
    #!/usr/bin/env bash
    set -euo pipefail
    crate="{{ crate }}"

    manifest=$({{ cargo }} metadata --no-deps --format-version 1 \
        | jq -r --arg n "$crate" '.packages[] | select(.name == $n) | .manifest_path')
    crate_dir=$(dirname "$manifest")

    cd "$crate_dir"
    DATABASE_URL="postgres://postgres:postgres@localhost:{{ dev_db_port }}/{{ dev_db_name }}" \
        sqlx migrate info

# --- Run --------------------------------------------------------------------
# Run a service locally (starts dev DB, logs at debug)
run crate: dev-db-up
    RUST_LOG=debug {{ cargo }} run -p {{ crate }}

# Build + run the full stack in Docker
run-docker:
    {{ compose }} up -d --build
    @echo "api-gateway: http://localhost:8080"

# Rebuild all service images
docker-build:
    {{ compose }} build

# Tail logs of all services
docker-logs:
    {{ compose }} logs -f

# Stop all containers (data preserved)
docker-down:
    {{ compose }} down

# Stop all containers and delete volumes (DESTRUCTIVE)
docker-down-v:
    {{ compose }} down -v

# --- Smoke test -------------------------------------------------------------
# Curl /api/health and /api/v1/auth/login on the gateway (gateway must be running)
smoke:
    @echo "GET /api/health"
    @curl -fsS http://localhost:8080/api/health && echo
    @echo "POST /api/v1/auth/login (expect 401 — no seed user)"
    @curl -sS -o /dev/null -w "%{http_code}\n" \
        -X POST http://localhost:8080/api/v1/auth/login \
        -H 'content-type: application/json' \
        -d '{"email":"nobody@example.com","password":"x"}'

# --- CI shortcut ------------------------------------------------------------
# What CI runs, locally
ci: fmt-check clippy check test-all
    @echo "CI checks passed"

# --- Cleanup ----------------------------------------------------------------
# cargo clean
clean:
    {{ cargo }} clean

# cargo clean + kill all volumes (DESTRUCTIVE)
clean-all: clean docker-down-v test-db-reset
    @echo "everything cleaned"
