FROM rust:1.88-slim AS builder
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --bin mitm_proxy --bin ai-gateway

FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/mitm_proxy /usr/local/bin/mitm_proxy
COPY --from=builder /app/target/release/ai-gateway /usr/local/bin/ai-gateway
ENTRYPOINT ["mitm_proxy"]
