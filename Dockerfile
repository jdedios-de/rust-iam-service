FROM rust:1-bookworm AS builder

WORKDIR /app

# Copy dependency manifests first
COPY Cargo.toml Cargo.lock ./

# Copy application source
COPY src ./src
COPY migrations ./migrations

# Compile the application
RUN cargo build --release --bins

# Runtime image
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 iam && \
    useradd --system --uid 10001 --gid iam --home-dir /app --no-create-home iam

WORKDIR /app

COPY --from=builder --chown=10001:10001 /app/target/release/rust-iam-service /app/rust-iam-service
COPY --from=builder --chown=10001:10001 /app/target/release/iam_migrate /app/iam_migrate
COPY --from=builder --chown=10001:10001 /app/migrations ./migrations

USER 10001:10001

EXPOSE 8000

CMD ["/app/rust-iam-service"]
