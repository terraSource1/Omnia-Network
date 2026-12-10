# Omnia-Network: the Rust binary and the frontend/ site (no Python)
# Build from the repository root: docker build -f backend/deploy/Dockerfile .  (docker-compose.yml does it)
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY backend/Cargo.toml backend/Cargo.lock backend/
COPY backend/src backend/src
# the licence, the third-party notices and the terms of use are built into the binary (backend/src/about.rs)
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY docs/TERMS_OF_USE.md docs/
RUN cargo build --release --locked --manifest-path backend/Cargo.toml

FROM debian:bookworm-slim

# System network tools (ping, arp, ip) for LAN discovery, ssh for remote scans, curl for the health check
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    iputils-ping \
    net-tools \
    iproute2 \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Omnia runs as an ordinary user, never as root. 10001 is the default; docker-compose.yml can
# run it as the owner of the data folder instead (OMNIA_UID / OMNIA_GID).
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin omnia

WORKDIR /app
COPY --from=build /src/backend/target/release/omnia_backend_rust /usr/local/bin/omnia_backend_rust
COPY frontend frontend
COPY backend/deploy/config backend/deploy/config
# YARA rules of the malware engine, read by path (malware_engine::RULES_DIR)
COPY backend/rules backend/rules
# licence and third-party notices for "About Omnia" (session 20a; the [d] lets the build pass before the notices exist)
COPY LICENSE THIRD_PARTY_NOTICES.m[d] ./

# Loopback is the compiled default (OMNIA_GATEWAY_ADDR is not set here). With `network_mode: host`,
# docker-compose.yml passes OMNIA_GATEWAY_ADDR from the .env file; with a published port
# (`docker run -p 127.0.0.1:8000:8000`) set OMNIA_GATEWAY_ADDR=0.0.0.0:8000 inside the container.
ENV DOCKER_CONTAINER=1 \
    MALLOC_ARENA_MAX=2 \
    OMNIA_PROJECT_ROOT=/app
RUN mkdir -p /app/data /app/logs && chown -R omnia:omnia /app/data /app/logs
USER omnia
EXPOSE 8000

# Administrator recovery: docker exec -it omnia-network omnia_backend_rust reset-admin
CMD ["omnia_backend_rust"]
