# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# 1. chef: install cargo-chef once
# ---------------------------------------------------------------------------
FROM rust:1.100-bookworm AS chef
RUN cargo install cargo-chef --locked
WORKDIR /app

# ---------------------------------------------------------------------------
# 2. planner: snapshot the dependency graph (fast — only reads Cargo.*)
# ---------------------------------------------------------------------------
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY apps/ ./apps
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

# ---------------------------------------------------------------------------
# 3. builder: compile deps once (cached layer) then only the gateway
# ---------------------------------------------------------------------------
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json -p api-gateway
COPY Cargo.toml Cargo.lock ./
COPY apps ./apps
COPY crates ./crates
RUN cargo build --release --bin api-gateway

# ---------------------------------------------------------------------------
# 4. runtime: minimal image, non-root user
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --system --create-home --shell /usr/sbin/nologin app
COPY --from=builder /app/target/release/api-gateway /usr/local/bin/service

USER app
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/service"]
