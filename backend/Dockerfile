FROM rust:1.88-slim AS builder
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --bin ai-sanitization-gateway --bin ai-gateway

FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/ai-sanitization-gateway /usr/local/bin/ai-sanitization-gateway
COPY --from=builder /app/target/release/ai-gateway /usr/local/bin/ai-gateway
COPY config /app/config
COPY docker/entrypoint.sh /usr/local/bin/ai-gateway-entrypoint
RUN chmod +x /usr/local/bin/ai-gateway-entrypoint
ENTRYPOINT ["ai-gateway-entrypoint"]
