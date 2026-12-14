ARG RUST_VERSION=1-alpine

# Stage 1: Share the same Alpine Rust toolchain between dependency and application builds.
FROM lukemathwalker/cargo-chef:latest-rust-${RUST_VERSION} AS chef-base
RUN apk add --no-cache musl-dev
WORKDIR /app

# Stage 2: Plan the Rust dependency build.
FROM chef-base AS chef
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
RUN cargo chef prepare --recipe-path recipe.json

# Stage 3: Cache dependencies separately from the application source.
FROM chef-base AS builder
COPY --from=chef /app/recipe.json ./recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
RUN cargo build --release --frozen --bin my-oidc-gateway \
    && install -Dm755 target/release/my-oidc-gateway /out/my-oidc-gateway

# Stage 4: Minimal Alpine runtime image.
FROM alpine:3 AS runtime
RUN apk add --no-cache ca-certificates \
    && addgroup -S app \
    && adduser -S -G app -H app
WORKDIR /app
ENV CONFIG_PATH=/app/config/config.toml \
    RUST_LOG=my_oidc_gateway=info,tower_http=info
COPY --from=builder /out/my-oidc-gateway /app/my-oidc-gateway
USER app
EXPOSE 8080
ENTRYPOINT ["/app/my-oidc-gateway"]
