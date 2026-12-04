# syntax=docker/dockerfile:1
# Multi-stage: build static musl Rust binary, then a minimal Alpine + Python runtime.
FROM rust:1.95-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p naksheap-cli --locked \
    && cp /src/target/release/naksheap /usr/local/bin/naksheap

FROM alpine:3.21
RUN apk add --no-cache python3 ca-certificates \
    && adduser -D -u 10001 -s /sbin/nologin naksheap \
    && mkdir -p /data && chown naksheap:naksheap /data
WORKDIR /srv
COPY --from=build /usr/local/bin/naksheap /usr/local/bin/naksheap
COPY --chown=naksheap:naksheap deploy/server.py /srv/server.py
USER naksheap
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NAKSHEAP_BIN=naksheap \
    NAKSHEAP_ARTIFACTS=/data \
    NAKSHEAP_UPLOAD_DIR=/data/.uploads \
    NAKSHEAP_PORT=8080
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["python3", "/srv/server.py"]
