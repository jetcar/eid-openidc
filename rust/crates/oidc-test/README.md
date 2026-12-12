# Rust OIDC demo client

Run `cargo run -p oidc-test` from `rust/`. Listen port: `SERVER_PORT` (8082). TLS terminates at the reverse proxy; `SSL_ENABLED=true` is rejected.

Configuration:

| Variable | Default / purpose |
| --- | --- |
| OAUTH2_CLIENT_ID | demo-client-id |
| OAUTH2_CLIENT_SECRET | demo-client-secret |
| OIDC_ISSUER | https://localhost:8443; must exactly match the ID token |
| OIDC_AUTHORIZATION_URI | https://localhost:8443/authorize; browser-facing |
| OIDC_TOKEN_URI | https://localhost:8443/token |
| OIDC_USERINFO_URI | https://localhost:8443/userinfo |
| OIDC_JWKS_URI | https://localhost:8443/.well-known/jwks.json |
| OIDC_PUBLIC_BASE_URL | http://localhost:8082; set to the external URL including `/oidc-test` when behind a proxy |
| OIDC_REDIRECT_URI | optional exact callback override, same origin as public base |
| TRUST_FORWARD_HEADERS | false; when true and configured base has no path, accept a validated X-Forwarded-Prefix (host and scheme still come from configured public base) |
| OIDC_CA_PEM_PATH | optional PEM trust bundle for backend HTTPS |
| TRUST_STORE_PATH / TRUST_STORE_PASSWORD | optional PKCS12 trust bundle / changeit |

Provider endpoints can use internal HTTP addresses when the network is private; browser authorization and callback URLs use the external HTTPS origin. TLS certificate verification is always enabled on HTTPS requests. Defaults are for local development; set deployment credentials explicitly.

Routes preserve `/`, `/login`, `/oauth2/authorization/demo`, `/login/oauth2/code/demo`, `/userinfo`, `/logout` and `/actuator/health`. Logout GET displays a confirmation form; POST requires a session CSRF token.

Authorization uses random state, nonce and S256 PKCE. Pending state expires in five minutes and is bound to an HttpOnly SameSite=Lax browser cookie. Callback consumes it atomically, exchanges the code with HTTP Basic client authentication, verifies RS256 signature/JWKS kid, issuer, audience/azp, exp, iat, nbf, subject, nonce and at_hash when present, then requires UserInfo subject agreement. Tokens are never sent to client-side JavaScript or saved in browser storage. Session cookies are Secure on HTTPS, scoped to the application path, and rotated after login. HTML output escapes provider data and responses have no-store/CSP protections.

State is bounded to 10,000 pending + authenticated sessions in memory, with expiration and cleanup on access. Sessions live for at most one hour and never beyond the ID token expiry. This demo intentionally supports one process: restarts invalidate sessions; multiple replicas require sticky sessions or a shared store.

`cargo test -p oidc-test` includes an in-process authorization callback round trip with a real RSA signing provider, PKCE and Basic credential checks, browser binding/replay rejection, escaped UserInfo rendering, and CSRF-protected logout. Unit tests cover JWT tampering, issuer/audience/nonce/time rejection, session expiration, cookie attributes and forwarded-prefix injection.
