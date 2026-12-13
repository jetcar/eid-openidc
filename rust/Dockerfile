# syntax=docker/dockerfile:1
FROM rust:1.98.1-slim-trixie AS toolchain
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src

FROM toolchain AS ui-build
RUN rustup target add wasm32-unknown-unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry cargo install wasm-bindgen-cli --version 0.2.130 --locked
RUN curl -fLsS https://github.com/trunk-rs/trunk/releases/download/v0.22.2/trunk-x86_64-unknown-linux-gnu.tar.gz -o /tmp/trunk.tar.gz \
    && echo '26fca8a9952e46cd7d8b8b9a2e2c1786c090fc14b8e10b6678ab4d0f9f1a385f  /tmp/trunk.tar.gz' | sha256sum -c - \
    && tar -xzf /tmp/trunk.tar.gz -C /usr/local/bin \
    && rm -f /tmp/trunk.tar.gz
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY ui ./ui
WORKDIR /src/ui
ENV CARGO_PROFILE_RELEASE_STRIP=none
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    trunk build index.html --release --public-url /eid-oidc-provider/ --dist /src/dist

FROM toolchain AS server-build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --locked --release -p eid-provider -p eid-mock -p oidc-test \
    && mkdir -p /out && cp target/release/eid-provider target/release/eid-mock target/release/oidc-test /out/

FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 eid && useradd --uid 10001 --gid eid --no-create-home eid
WORKDIR /app
ENV SSL_ENABLED=false
USER 10001:10001

FROM runtime AS provider
COPY --from=server-build /out/eid-provider /usr/local/bin/eid-provider
COPY --from=ui-build /src/dist /app/static
ENV STATIC_DIR=/app/static SERVER_PORT=8443
EXPOSE 8443
ENTRYPOINT ["eid-provider"]

FROM runtime AS mock
COPY --from=server-build /out/eid-mock /usr/local/bin/eid-mock
ENV SERVER_PORT=8083
EXPOSE 8083
ENTRYPOINT ["eid-mock"]

FROM runtime AS client
COPY --from=server-build /out/oidc-test /usr/local/bin/oidc-test
ENV SERVER_PORT=8082
EXPOSE 8082
ENTRYPOINT ["oidc-test"]
