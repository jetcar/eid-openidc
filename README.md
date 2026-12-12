# Estonian eID OpenID Connect — Rust

Rust implementation of the OIDC provider, WebAssembly login interface, eID mock
service and demo OIDC client. Supports Mobile-ID, Smart-ID and Web eID/ID-card.

## Start

```sh
docker compose up --build
```

Open **https://localhost/oidc-test/**. Existing development certificates must be in
`haproxy-certs/combined.pem`, provider configuration in `eid-oidc-provider/config`,
and mock signing authority in `eid-mock/config`. The default Compose credentials
are development examples; registered client credentials must match the demo client.

Configure a synthetic mock identity before signing in:

```sh
curl -X POST 'http://localhost:8083/mock-config/60001019906/OK?delaySeconds=0'
```

Choose Smart-ID with Estonia and personal code `60001019906`, or Mobile-ID with
that code and a test phone number. ID-card requires the Web eID browser extension
and a card trusted by the configured authority.

- [Rust source, build, tests and migration details](rust/README.md)
- [Certificate and signature validation](rust/crates/eid-crypto/README.md)
- [Mock API and settings](rust/crates/eid-mock/README.md)
- [Demo OIDC client](rust/crates/oidc-test/README.md)

Java/React sources are preserved in the original submodules. Their previous
configuration is saved as `docker-compose.java.yml`, with documentation in
[README.java.md](README.java.md). Run it explicitly with
`docker compose -f docker-compose.java.yml up --build` when needed. Do not start
both stacks on the same host ports.

Rust uses separate Redis keys and a separate volume. Existing sessions and tokens
are not migrated; cutover requires a new login. Tests use synthetic identities,
not real accounts or devices. The mock setup is for development.

## Components

| Component | Implementation |
| --- | --- |
| Provider | Rust / Axum / OpenSSL / Redis |
| Authentication UI | Rust / Yew / WebAssembly |
| Mock identity service | Rust / Axum / OpenSSL / Redis |
| Demo OIDC client | Rust / Axum, server-rendered HTML |

All application logic is Rust. Web eID retains its upstream JavaScript extension
bridge; HTML and CSS remain browser assets. CI checks formatting, Clippy, unit and
Redis integration tests, then builds all three runtime container images.
