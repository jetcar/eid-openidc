# Rust eID mock

Run `cargo run -p eid-mock` from `rust/`. The service listens on `SERVER_PORT` (8083). TLS terminates at the reverse proxy; `SSL_ENABLED=true` is rejected.

## Configuration

- Redis: `REDIS_URL`, or `REDIS_HOST` (localhost), `REDIS_PORT` (6379), `REDIS_PASSWORD` (empty). Configuration expires after 24 hours; sessions after five minutes. Rust keys use the `rust:mock:` namespace and do not read Java serialized values.
- Signing authority: `CA_KEYSTORE_PATH` (eid-mock/config/smartid_mock.p12), `CA_KEYSTORE_PASSWORD` (changeit), or `CA_CERT_PEM_PATH` and `CA_KEY_PEM_PATH`. PKCS12 must contain one signing private key and its matching certificate. Java alias variables are unnecessary with that single-key format. No signing key is generated implicitly.

The original paths remain available: `POST /authentication/etsi/PNOEE-{personalCode}`, `GET /session/{sessionID}`, `POST /mid-api/authentication`, `GET /mid-api/authentication/session/{sessionID}`, `GET /certificatechoice/pno/{country}/{personalCode}`, and all `/mock-config` CRUD paths. `/actuator/health` checks Redis.

Register a synthetic identity before authentication:

```sh
curl -X POST 'http://localhost:8083/mock-config/60001019906/OK?delaySeconds=0'
```

`PUT /mock-config/{personalCode}` supports a JSON body with `personalCode`, `endResult`, `delaySeconds`, `givenName`, `surname`, `country`, `certificateLevel` (`QUALIFIED` or `ADVANCED`), and `certificateValidDays`. Defaults are `OK`, random 5–34 second delay, MOCK/MOBILE and USER-last4 names, request country, QUALIFIED, and 365 days. Negative validity generates an expired certificate for rejection tests. Delay zero completes immediately; maximum delay is 299 seconds. End results: OK, USER_REFUSED, USER_REFUSED_INTERACTION, WRONG_VC, TIMEOUT.

Generated certificates contain country, givenName, surname, commonName, PNO serialNumber, digitalSignature key usage and clientAuth extended key usage. Requests accept SHA256, SHA384, SHA512 digests and sign their DigestInfo directly with RSA PKCS#1 v1.5. Pending sessions are immutable snapshots: changing a configuration affects new sessions. Unknown identities return 404. Signature/certificate data appears only on successful completed sessions.

This is a test service: configuration routes are deliberately unauthenticated. Expose them only to the development/test network, never as a production identity authority.

## Tests

`cargo test -p eid-mock` runs validation and RSA prehash tests. For the real Redis route round trip, use a disposable Redis instance:

```sh
REDIS_TEST_URL=redis://localhost:6379/ cargo test -p eid-mock -- --include-ignored
```

The integration test writes expiring synthetic records; it never flushes Redis.
