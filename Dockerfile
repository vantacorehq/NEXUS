FROM rust:1.75-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
COPY web ./web
COPY benches ./benches
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin nexus && install -d -o 10001 -g 10001 /var/lib/nexus
WORKDIR /app
COPY --from=builder /build/target/release/nexus /usr/local/bin/nexus
COPY config/policy.example.json /etc/nexus-policy.json
USER 10001:10001
ENV NEXUS_RATE_LIMIT_PER_MINUTE=600
EXPOSE 8080
VOLUME ["/var/lib/nexus"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD curl --fail --silent http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["nexus"]
CMD ["serve", "--db", "/var/lib/nexus/nexus.db", "--bind", "0.0.0.0:8080", "--policy", "/etc/nexus-policy.json"]
