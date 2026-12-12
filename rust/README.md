# eID OIDC in Rust

The active implementation is one Cargo workspace. Java and React sources remain in
the original submodules for comparison and rollback; runtime containers do not use
them. The browser application is Rust compiled to WebAssembly. Its only handwritten
JavaScript is the small adapter to the upstream Web eID browser-extension library
(vendored with its license in `ui/`). HTML and CSS remain web assets.

| Crate | Role |
| --- | --- |
| `eid-provider` | OIDC, Mobile-ID, Smart-ID v2, Web eID, Redis sessions and grants |
| `eid-auth-ui` | Yew/WASM authentication interface |
| `eid-mock` | Configurable eID protocol simulator with signed test certificates |
| `oidc-test` | Server-rendered demo OIDC relying party |
| `eid-crypto` | Certificate, signature, identity and OCSP validation |

## Build and test

Use Rust 1.98.1, a C toolchain, pkg-config and OpenSSL development headers. On
Windows, the Docker build is the supported server build environment. The browser
crate also builds with the Windows Rust toolchain.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
# Use a disposable Redis; these tests write only expiring test keys, never FLUSHDB.
TEST_REDIS_URL=redis://localhost:6379/ REDIS_TEST_URL=redis://localhost:6379/ \
  cargo test --locked --workspace -- --include-ignored
cargo build --locked --release -p eid-provider -p eid-mock -p oidc-test
```

The ignored tests exercise real Redis, atomic concurrent redemption and completion,
signed Web eID through token/UserInfo issuance, PKCE preservation, and mock protocol
responses. Crypto tests generate their own keys and certificates, including negative
signature, trust, validity, key-usage, origin, nonce and OCSP vectors. They do not use
personal certificates or contact real identity services.

To build the UI, install Trunk 0.22.2, wasm-bindgen-cli 0.2.130 and the
`wasm32-unknown-unknown` target, then run from `rust/ui`:

```sh
CARGO_PROFILE_RELEASE_STRIP=none trunk build --release
```

Do not strip WASM feature metadata before wasm-opt runs. Output is `rust/dist`.
The Dockerfile pins the tools and verifies the downloaded Trunk archive checksum.

Mutation testing of authorization-context and PKCE logic:

```sh
cargo install cargo-mutants --version 27.1.0 --locked
mkdir -p test-results
cargo mutants -p eid-provider -f crates/provider/src/model.rs \
  --test-workspace false --leak-dirs --output test-results -- --lib
```

This command deliberately reports the model-module scope; it is not a claim of
whole-workspace mutation coverage. Scratch directories are retained. Run
`cargo mutants --workspace --leak-dirs` for a broader, substantially longer audit.

Verified on 2026-12-12 with Rust 1.98.1 and Redis 8.8.6: all 48 workspace tests
passed, including the six Redis-backed provider contracts; native and WASM Clippy
passed with warnings denied. The model-module mutation run tested 63 mutants:
61 caught, 2 unviable, none missed. Provider, mock and demo Docker images built and
started successfully. Browser checks used synthetic identities on a loopback-only
test stack: Smart-ID and Mobile-ID completed authorization, PKCE token exchange,
verified user-info display and logout. Refused authentication displayed an error;
cancelling a delayed request prevented a later redirect after upstream completion.
No real identity account or device was used.

## Runtime configuration

The default root Compose file builds the Rust services. TLS terminates at HAProxy;
application ports stay inside the Docker network. `SSL_ENABLED=true` is rejected
instead of silently starting an unencrypted listener. The mock configuration API
is exposed on loopback only. This bundled stack is a development setup.

OIDC clients retain the `{"clients":[{"clientId":...,"clientSecret":...,"redirectUri":...
,"scope":...}]}` configuration, accepting a string or array for `redirectUri`.
Only exact registered HTTP(S) callbacks without fragments or userinfo are accepted.
Set `OIDC_ISSUER` to the externally visible provider URL, including its proxy path.
Discovery and tokens use that same value; caller-controlled forwarded headers do
not determine the issuer or callback destinations.

PKCS12 signing/trust files are loaded in memory; no private key conversion or file
replacement is necessary. A signing PKCS12 must contain its matching RSA private
key. CA trust bundles may contain multiple authorities. Configure separate
`MID_API_TRUST_STORE_PATH` / `SMARTID_API_TRUST_STORE_PATH` for upstream HTTPS pins.
Built-in public roots are disabled for those clients. Certificate trust and HTTPS
trust are separate. See the [crypto contract](crates/eid-crypto/README.md),
[mock settings](crates/eid-mock/README.md), and [demo settings](crates/oidc-test/README.md).

Web eID uses the origin (scheme, host, port) of `OIDC_ISSUER`, a random stored
challenge and a verified certificate. `WEBEID_OCSP_ENABLED=true` enables strict
OCSP with `WEBEID_OCSP_TIMEOUT` and optional `WEBEID_OCSP_URL`; invalid, revoked,
unknown, stale, unsigned, missing-nonce or unavailable responses fail closed.
The development Compose stack explicitly disables OCSP for generated mock identities.

## Migration and compatibility

- Rust provider state uses `eid:rust:v1:` and mock state uses `rust:mock:`. The new
  Compose stack also has a separate Redis volume. Existing Redis data is preserved.
  In-flight Java login sessions and Java access tokens are not imported: schedule
  cutover and require a new login. Keep Java instances for an overlap period if old
  tokens must remain usable until expiry; do not mix both providers behind one
  uncoordinated load balancer.
- Authentication endpoints retain the existing paths, query parameters, JSON
  session/code/redirect fields and OIDC authorization-code flow. Smart-ID now starts
  its upstream session once on `/start`, then polls it; repeated `/check` does not
  launch multiple approvals. Signed certificate identity must match the requested
  personal code and country.
- Only implemented `code` response type is advertised. Token endpoint supports
  `client_secret_basic`, exact redirect/client binding, optional plain/S256 PKCE,
  RS256 JWTs and 3600-second access tokens. Invalid exchanges do not consume grants;
  successful session completions and grant exchanges are atomic single-use.
- `/userinfo` retains `givenname`/`surname` and adds standard name aliases. Invalid
  tokens now return HTTP 401. Authentication errors return HTTP 400; the WASM UI
  stops on terminal errors and bounds transient polling retries.
- The Return button uses the validated registered `redirect_uri`; historical
  arbitrary return aliases are ignored. Both `/` and `/index.html` validate the
  OIDC request before serving the login interface.
- The demo uses bounded expiring process-local sessions and therefore one replica.
  Its cookies are HttpOnly/SameSite=Lax and Secure on HTTPS; logout requires CSRF.
- Java Swagger/debug pages are not authentication contracts. Rust exposes
  `/actuator/health`; API paths and configuration are documented here and in the
  crate READMEs. No unauthenticated debug endpoint exposes identity or secrets.

The generated tests and mock round trips do not certify live Mobile-ID, Smart-ID,
or physical-card interoperability. Those services require the operator's accounts,
trust material and a real-device acceptance run before a production cutover.

## Sources

- [Axum handlers and state](https://docs.rs/axum/latest/axum/)
- [Redis asynchronous connections](https://docs.rs/redis/latest/redis/aio/)
- [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [PKCE and its test vector](https://www.rfc-editor.org/rfc/rfc7636)
- [Mobile-ID protocol and verification codes](https://github.com/SK-EID/MID)
- [Smart-ID v2 Java reference](https://github.com/SK-EID/smart-id-java-client/tree/v2.3)
- [Web eID validation reference](https://github.com/web-eid/web-eid-authtoken-validation-java)
