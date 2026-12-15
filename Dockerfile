
FROM rust:1-bookworm AS builder

WORKDIR /app

# Copy dependency manifests first
COPY Cargo.toml Cargo.lock ./

# Copy application source
COPY src ./src
COPY migrations ./migrations

# Compile the application
RUN cargo build --release

# Runtime image
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/target/release/rust-iam-service /app/rust-iam-service
COPY --from=builder /app/migrations ./migrations

EXPOSE 8000

CMD ["/app/rust-iam-service"]
