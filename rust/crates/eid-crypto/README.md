# eid-crypto

Blocking cryptographic validation used by the Rust provider. Async callers must use
`tokio::task::spawn_blocking` so OCSP network I/O does not block the async executor.

## Contract

`Trust::from_pkcs12(bytes, password, check_ocsp)` loads explicitly configured CA
certificates, deduplicating anchors and excluding non-CA TLS identities in mixed
containers. A container without a suitable CA fails. `from_certificates` remains
strict and rejects non-CA entries in its in-memory trusted CA configuration. It
does not load operating-system trust roots. Intermediate trust anchors are allowed.

`validate_prehashed` accepts DER leaf/intermediate certificates, `SHA256`, `SHA384`
or `SHA512`, the **original server-stored digest**, and binary signature. RSA uses
PKCS#1 v1.5 DigestInfo; ECDSA uses fixed-width unsigned R||S. This matches Mobile-ID
and the project's Smart-ID v2 RSA authentication flow. Smart-ID v3 device-link
authentication has a different transcript and is outside this API.

`validate_webeid` accepts the Web eID JSON token, the configured HTTPS ASCII origin
without trailing slash, and the original stored challenge string. It supports
RS256/384/512, PS256/384/512 and ES256/384/512, validates their key type/curve,
and checks the signed hash of `hash(origin) || hash(challenge)`.

All entry points validate certificate chain, time, digitalSignature key usage,
clientAuth EKU when present, non-CA leaf status, duplicate/malformed extensions,
RSA >=2048 bits and EC >=256 bits. Web eID additionally rejects the same four
Mobile-ID certificate policies as the upstream validator. Only validated
certificate subject fields populate `Identity`; country and person-number prefix
must agree. Missing or ambiguous required attributes fail authentication.

The caller remains responsible for provider `endResult`, Smart-ID requested versus
returned certificate assurance, matching the requested person, server-side challenge
expiry, atomic single use, authorization-session binding, and replay prevention.
Cryptographic verification alone does not consume challenges.

## OCSP

When enabled, OCSP uses the verified certificate's AIA URL or the configured
`OcspOptions.responder_url`. Requests contain a new 256-bit nonce and responses
must echo it. Response signature, issuer/responder authority, certificate ID, GOOD
status and freshness are mandatory. Timeouts, missing responders, missing nonce,
revocation, unknown status and malformed replies all deny authentication.

Defaults match the upstream Web eID timing settings: five-second request timeout,
two-minute maximum thisUpdate age and fifteen-minute clock skew. `with_ocsp` allows
bounded overrides. There is no soft-fail mode. Responders that do not support the
nonce extension are deliberately unsupported and fail closed.

Transport allows only HTTP(S), forbids embedded credentials and redirects, disables
environment proxies, checks DNS results against local/special address ranges and
pins those results for the request. Response bodies are limited to 128 KiB.
Private-network OCSP responders are deliberately unsupported. DNS resolution uses
the system resolver; its timeout is controlled by the operating system, separate
from the bounded HTTP timeout. No live personal certificates or external production
authentication sessions are exercised by the tests.

`validate_ocsp_response` verifies supplied response bytes without a request nonce;
the network path additionally checks the nonce against its live request. It is not
an alternative authentication entry point.

## Validation and sources

Generated-certificate tests exercise valid and tampered RSA/EC prehash signatures,
all Web eID algorithms, origin/challenge substitution, unknown authority, invalid
time, wrong certificate usage, weak RSA, malformed inputs, PKCS12 passwords and
OCSP good/revoked/forged/wrong-ID/stale results. OCSP fixtures use the OpenSSL CLI
against temporary generated certificates; no existing user data is used.

Authoritative implementation references:

- [Web eID authentication protocol](https://github.com/web-eid/web-eid-system-architecture-doc)
- [Web eID signature validator](https://github.com/web-eid/web-eid-authtoken-validation-java/blob/main/src/main/java/eu/webeid/security/validator/AuthTokenSignatureValidator.java)
- [Web eID certificate purpose](https://github.com/web-eid/web-eid-authtoken-validation-java/blob/main/src/main/java/eu/webeid/security/validator/certvalidators/SubjectCertificatePurposeValidator.java)
- [Web eID OCSP configuration](https://github.com/web-eid/web-eid-authtoken-validation-java/blob/main/src/main/java/eu/webeid/security/validator/AuthTokenValidationConfiguration.java)
- [Mobile-ID prehash verification](https://github.com/SK-EID/mid-rest-java-client/blob/master/src/main/java/ee/sk/mid/MidSignatureVerifier.java)
- [Smart-ID v2.3 authentication verification](https://github.com/SK-EID/smart-id-java-client/blob/2.3/src/main/java/ee/sk/smartid/AuthenticationResponseValidator.java)
- [OpenSSL raw public-key verification](https://docs.rs/openssl/latest/openssl/pkey_ctx/struct.PkeyCtx.html)
- [OpenSSL OCSP response verification](https://docs.rs/openssl/latest/openssl/ocsp/struct.OcspBasicResponseRef.html)
- [OpenSSL nonce API](https://docs.openssl.org/3.0/man3/OCSP_request_add1_nonce/)
