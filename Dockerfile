FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin ap

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 appuser \
    && mkdir -p /workspace \
    && chown appuser:appuser /workspace
LABEL io.modelcontextprotocol.server.name="io.github.xgbtxy/ap" \
      org.opencontainers.image.source="https://github.com/xgbtxy/ap" \
      org.opencontainers.image.licenses="MIT"
COPY --from=builder /src/target/release/ap /usr/local/bin/ap
USER appuser
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/ap", "mcp"]

