# =========================================================================
# PQ-TLS Server — multi-stage Docker build
# =========================================================================
# Debian 13 ships OpenSSL 3.5, which implements the hybrid ML-KEM TLS groups
# (X25519MLKEM768, SecP256r1MLKEM768) natively, so the image needs no
# oqs-provider. liboqs is still built (pinned, see scripts/deps.env) for the
# crypto-agility registry and the benchmark subcommands.
#
# Build:
#   docker build -t pq-tls-server .
#
# Run (certificates from scripts/gen-certs.sh in ./certs; --user lets the
# container read the 0600 key; host.docker.internal needs --add-host on
# Linux):
#   docker run --user "$(id -u):$(id -g)" \
#     --add-host=host.docker.internal:host-gateway \
#     -p 8443:8443 -p 127.0.0.1:9090:9090 \
#     -v ./certs:/etc/pq-tls-server/certs:ro \
#     pq-tls-server --backend host.docker.internal:8080
#
# The image configuration is deploy/docker/pq-tls-server.conf. The server
# runs with a writable copy of it in the volume /var/lib/pq-tls-server (made
# on the first start, see deploy/docker/entrypoint.sh), where the dashboard
# saves the admin account and its settings; mount a named volume there to
# keep them (-v pq-tls-state:/var/lib/pq-tls-server).
# =========================================================================

# --- Stage 1: build ------------------------------------------------------
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build git ca-certificates curl \
        libssl-dev pkg-config python3 openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Dependencies first, so this layer is cached across source changes.
COPY scripts/deps.env scripts/build-deps.sh scripts/
RUN VENDOR_DIR=/opt/pq-tls/vendor scripts/build-deps.sh --no-provider

COPY . .
# The dashboard's Chart.js is committed; refuse a modified copy. The build
# uses the committed src/mgmt/static_assets.c and fails if it is stale.
RUN . scripts/deps.env \
    && f=src/mgmt/static/vendor/chart.min.js \
    && if [ -e "$f" ]; then echo "$CHARTJS_SHA256  $f" | sha256sum -c -; fi \
    && cmake -S . -B build -GNinja -DCMAKE_BUILD_TYPE=Release \
        -DOQS_INCLUDE_DIR=/opt/pq-tls/vendor/liboqs/include \
        -DOQS_LIBRARY=/opt/pq-tls/vendor/liboqs/lib/liboqs.so \
    && ninja -C build \
    && ctest --test-dir build --output-on-failure \
    && LD_LIBRARY_PATH=/opt/pq-tls/vendor/liboqs/lib tests/e2e/e2e.sh build/bin/pq-tls-server

# --- Stage 2: runtime ----------------------------------------------------
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/pq-tls/vendor/liboqs/lib/ /app/vendor/liboqs/lib/
RUN echo "/app/vendor/liboqs/lib" > /etc/ld.so.conf.d/pq-tls.conf && ldconfig

COPY --from=builder /src/build/bin/pq-tls-server /app/bin/pq-tls-server
COPY deploy/docker/pq-tls-server.conf /etc/pq-tls-server/pq-tls-server.conf
COPY deploy/docker/entrypoint.sh /app/bin/docker-entrypoint
COPY deploy/docker/healthcheck.sh /app/bin/healthcheck

# Fixed numeric UID/GID so Kubernetes runAsNonRoot can verify it. The state
# directory is writable for any --user (sticky, like /tmp); the entrypoint
# creates the config copy there with mode 0600.
RUN groupadd --system --gid 10001 pq-tls \
    && useradd --system --uid 10001 --gid 10001 --no-create-home \
               --shell /usr/sbin/nologin pq-tls \
    && mkdir -p /etc/pq-tls-server/certs /var/log/pq-tls-server /var/lib/pq-tls-server \
    && chown pq-tls:pq-tls /var/log/pq-tls-server /var/lib/pq-tls-server \
    && chmod 1777 /var/lib/pq-tls-server \
    && chmod 0755 /app/bin/docker-entrypoint /app/bin/healthcheck

LABEL org.opencontainers.image.title="pq-tls-server" \
      org.opencontainers.image.description="Post-quantum TLS 1.3 termination reverse proxy (hybrid ML-KEM)" \
      org.opencontainers.image.source="https://github.com/vamshikrishnaDoddikadi/pq-tls-server" \
      org.opencontainers.image.licenses="MIT"

EXPOSE 8443 9090
VOLUME /var/lib/pq-tls-server
# Relative paths in a configuration resolve here.
WORKDIR /etc/pq-tls-server
USER 10001:10001

# GET /health on the [health] port of the configuration the server runs with
# (also a mounted one); a TCP connect to the TLS port only without one, as
# that is logged and counted as a failed TLS handshake every interval.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/app/bin/healthcheck"]

# SIGTERM triggers a graceful drain (drain_timeout, default 10 s). The
# entrypoint execs the server, so it is PID 1 and receives it.
STOPSIGNAL SIGTERM
ENTRYPOINT ["/app/bin/docker-entrypoint"]
