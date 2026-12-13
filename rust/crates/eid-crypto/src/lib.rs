//! Certificate and signature validation for Mobile-ID, Smart-ID v2 and Web eID.
//!
//! The caller owns single-use challenge storage, expiry, authorization-session binding,
//! provider result/assurance-level checks and matching the requested person to the result.
//! OCSP uses the verified certificate's AIA responder (or an operator-configured override),
//! checks responder authority, signature, certificate ID and freshness, and fails closed.
//! Validation is blocking; async applications must execute it on a blocking worker.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    bn::BigNum,
    ecdsa::EcdsaSig,
    hash::{MessageDigest, hash},
    md::Md,
    nid::Nid,
    ocsp::{OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus},
    pkcs12::Pkcs12,
    pkey::{Id, PKey, Public},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    sign::RsaPssSaltlen,
    stack::Stack,
    x509::{
        X509, X509StoreContext,
        store::{X509Store, X509StoreBuilder},
        verify::X509VerifyFlags,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    time::Duration,
};
use x509_parser::{extensions::ParsedExtension, parse_x509_certificate};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid certificate or trust configuration")]
    Certificate,
    #[error("certificate chain is not trusted or is outside its validity period")]
    UntrustedCertificate,
    #[error("certificate cannot be used for authentication")]
    CertificatePurpose,
    #[error("invalid or missing certificate identity")]
    Identity,
    #[error("unsupported or inconsistent signature algorithm")]
    Algorithm,
    #[error("signature validation failed")]
    Signature,
    #[error("invalid Web eID token or origin")]
    Token,
    #[error("OCSP status is unavailable; authentication denied")]
    RevocationUnavailable,
    #[error("certificate revoked, unknown, or OCSP response invalid")]
    RevocationInvalid,
    #[error("cryptographic operation failed")]
    Crypto(#[from] openssl::error::ErrorStack),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub sub: String,
    pub given_name: String,
    pub surname: String,
    pub country: String,
    pub date_of_birth: Option<String>,
    pub cert: String,
}

pub struct Trust {
    store: X509Store,
    check_ocsp: bool,
    ocsp: OcspOptions,
}

#[derive(Debug, Clone)]
pub struct OcspOptions {
    /// None selects the first HTTP(S) AIA responder of the already verified certificate.
    pub responder_url: Option<String>,
    pub timeout: Duration,
    /// Maximum age of thisUpdate, also when the responder omits nextUpdate.
    pub max_age: Duration,
    pub clock_skew: Duration,
}
impl Default for OcspOptions {
    fn default() -> Self {
        Self {
            responder_url: None,
            timeout: Duration::from_secs(5),
            max_age: Duration::from_secs(120),
            clock_skew: Duration::from_secs(900),
        }
    }
}

impl Trust {
    /// Extracts CA trust anchors from a PKCS12 container, which may also contain
    /// unrelated TLS identities. Non-CA entries never become authentication anchors.
    pub fn from_pkcs12(bytes: &[u8], password: &str, check_ocsp: bool) -> Result<Self> {
        let parsed = Pkcs12::from_der(bytes)?.parse2(password)?;
        let mut certificates = Vec::new();
        if let Some(cert) = parsed.cert {
            certificates.push(cert);
        }
        if let Some(ca) = parsed.ca {
            certificates.extend(ca);
        }
        let mut anchors = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for certificate in certificates {
            let der = certificate.to_der()?;
            let (_, parsed) = parse_x509_certificate(&der).map_err(|_| Error::Certificate)?;
            if !parsed
                .basic_constraints()
                .map_err(|_| Error::Certificate)?
                .is_some_and(|basic| basic.value.ca)
            {
                continue;
            }
            if parsed
                .key_usage()
                .map_err(|_| Error::Certificate)?
                .is_some_and(|usage| !usage.value.key_cert_sign())
            {
                continue;
            }
            if seen.insert(der) {
                anchors.push(certificate);
            }
        }
        Self::from_certificates(anchors, check_ocsp)
    }

    /// Only explicitly configured CA certificates are trusted. No system roots are loaded.
    /// Intermediate trust anchors are supported, as required by Web eID.
    pub fn from_certificates(certificates: Vec<X509>, check_ocsp: bool) -> Result<Self> {
        if certificates.is_empty() {
            return Err(Error::Certificate);
        }
        let mut store = X509StoreBuilder::new()?;
        store.set_flags(X509VerifyFlags::PARTIAL_CHAIN | X509VerifyFlags::TRUSTED_FIRST)?;
        for cert in certificates {
            let der = cert.to_der()?;
            let (_, parsed) = parse_x509_certificate(&der).map_err(|_| Error::Certificate)?;
            let basic = parsed.basic_constraints().map_err(|_| Error::Certificate)?;
            if !basic.is_some_and(|b| b.value.ca) {
                return Err(Error::CertificatePurpose);
            }
            if let Some(ku) = parsed.key_usage().map_err(|_| Error::Certificate)?
                && !ku.value.key_cert_sign()
            {
                return Err(Error::CertificatePurpose);
            }
            store.add_cert(cert)?;
        }
        Ok(Self {
            store: store.build(),
            check_ocsp,
            ocsp: OcspOptions::default(),
        })
    }

    /// Configures and enables OCSP. This does not permit bypassing failed revocation checks.
    pub fn with_ocsp(mut self, options: OcspOptions) -> Result<Self> {
        if options.timeout.is_zero()
            || options.timeout > Duration::from_secs(60)
            || options.max_age.is_zero()
            || options.max_age > Duration::from_secs(86400)
            || options.clock_skew > Duration::from_secs(900)
        {
            return Err(Error::Certificate);
        }
        if let Some(url) = &options.responder_url {
            ocsp_url(url)?;
        }
        self.check_ocsp = true;
        self.ocsp = options;
        Ok(self)
    }

    pub fn validate_prehashed(
        &self,
        cert_der: &[u8],
        intermediates_der: &[Vec<u8>],
        hash_type: &str,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<Identity> {
        let certificate = self.validate_certificate(cert_der, intermediates_der, false)?;
        let key = certificate.public_key()?;
        let hash_bits = hash_bits(hash_type)?;
        let family = match key.id() {
            Id::RSA => Family::Rsa,
            Id::EC => Family::Ec,
            _ => return Err(Error::Algorithm),
        };
        verify_digest(&key, family, hash_bits, digest, signature, false)?;
        identity(&certificate)
    }

    pub fn validate_webeid(&self, token_json: &str, origin: &str, nonce: &str) -> Result<Identity> {
        if token_json.len() > 64 * 1024 || nonce.is_empty() || nonce.len() > 4096 {
            return Err(Error::Token);
        }
        validate_origin(origin)?;
        let token: WebEidToken = serde_json::from_str(token_json).map_err(|_| Error::Token)?;
        let minor = token
            .format
            .strip_prefix("web-eid:1.")
            .ok_or(Error::Token)?;
        if minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Token);
        }
        let (family, bits) = match token.algorithm.as_str() {
            "RS256" => (Family::Rsa, 256),
            "RS384" => (Family::Rsa, 384),
            "RS512" => (Family::Rsa, 512),
            "PS256" => (Family::Pss, 256),
            "PS384" => (Family::Pss, 384),
            "PS512" => (Family::Pss, 512),
            "ES256" => (Family::Ec, 256),
            "ES384" => (Family::Ec, 384),
            "ES512" => (Family::Ec, 512),
            _ => return Err(Error::Algorithm),
        };
        let der = decode_base64(&token.unverified_certificate)?;
        let certificate = self.validate_certificate(&der, &[], true)?;
        let mut data = hash(md(bits)?, origin.as_bytes())?.to_vec();
        data.extend_from_slice(&hash(md(bits)?, nonce.as_bytes())?);
        let digest = hash(md(bits)?, &data)?;
        verify_digest(
            &certificate.public_key()?,
            family,
            bits,
            &digest,
            &decode_base64(&token.signature)?,
            true,
        )?;
        identity(&certificate)
    }

    fn validate_certificate(
        &self,
        der: &[u8],
        intermediates: &[Vec<u8>],
        web_eid: bool,
    ) -> Result<X509> {
        if der.len() > 32 * 1024 || intermediates.len() > 10 {
            return Err(Error::Certificate);
        }
        let (remaining, parsed) = parse_x509_certificate(der).map_err(|_| Error::Certificate)?;
        if !remaining.is_empty() {
            return Err(Error::Certificate);
        }
        // Duplicate extension OIDs, malformed extensions and CA leaf certificates are rejected.
        parsed.extensions_map().map_err(|_| Error::Certificate)?;
        if parsed
            .basic_constraints()
            .map_err(|_| Error::Certificate)?
            .is_some_and(|v| v.value.ca)
        {
            return Err(Error::CertificatePurpose);
        }
        let usage = parsed
            .key_usage()
            .map_err(|_| Error::Certificate)?
            .ok_or(Error::CertificatePurpose)?;
        if !usage.value.digital_signature() {
            return Err(Error::CertificatePurpose);
        }
        if let Some(eku) = parsed
            .extended_key_usage()
            .map_err(|_| Error::Certificate)?
            && !eku.value.client_auth
        {
            return Err(Error::CertificatePurpose);
        }
        for extension in parsed.extensions() {
            match extension.parsed_extension() {
                ParsedExtension::ParseError { .. } => return Err(Error::Certificate),
                ParsedExtension::CertificatePolicies(policies) if web_eid => {
                    // Same Mobile-ID policy exclusions as the official Web eID validator.
                    for policy in policies {
                        if matches!(
                            policy.policy_id.to_id_string().as_str(),
                            "1.3.6.1.4.1.10015.1.3"
                                | "1.3.6.1.4.1.10015.1.3.1"
                                | "1.3.6.1.4.1.10015.1.3.2"
                                | "1.3.6.1.4.1.10015.1.3.3"
                        ) {
                            return Err(Error::CertificatePurpose);
                        }
                    }
                }
                _ => {}
            }
        }
        let certificate = X509::from_der(der)?;
        let mut chain = Stack::new()?;
        for intermediate in intermediates {
            chain.push(X509::from_der(intermediate)?)?;
        }
        let mut verified_chain = Vec::new();
        let valid = X509StoreContext::new()?.init(&self.store, &certificate, &chain, |ctx| {
            let valid = ctx.verify_cert()?;
            if valid && let Some(chain) = ctx.chain() {
                verified_chain.extend(chain.iter().map(|cert| cert.to_owned()));
            }
            Ok(valid)
        })?;
        if !valid {
            return Err(Error::UntrustedCertificate);
        }
        if self.check_ocsp {
            let issuer = verified_chain.get(1).ok_or(Error::RevocationUnavailable)?;
            self.check_certificate_ocsp(&certificate, issuer)?;
        }
        Ok(certificate)
    }

    fn check_certificate_ocsp(&self, certificate: &X509, issuer: &X509) -> Result<()> {
        let responder = match &self.ocsp.responder_url {
            Some(url) => url.clone(),
            None => certificate
                .ocsp_responders()
                .map_err(|_| Error::RevocationUnavailable)?
                .iter()
                .find_map(|s| {
                    let url = s.to_string();
                    ocsp_url(&url).ok().map(|_| url)
                })
                .ok_or(Error::RevocationUnavailable)?,
        };
        let url = ocsp_url(&responder)?;
        let host = url.host_str().ok_or(Error::RevocationUnavailable)?;
        let port = url
            .port_or_known_default()
            .ok_or(Error::RevocationUnavailable)?;
        // Pin the checked DNS results and disable redirects/proxies to prevent AIA SSRF.
        let addresses: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|_| Error::RevocationUnavailable)?
            .collect();
        if addresses.is_empty() || addresses.iter().any(|a| !public_address(a.ip())) {
            return Err(Error::RevocationUnavailable);
        }
        let client = reqwest::blocking::Client::builder()
            .timeout(self.ocsp.timeout)
            .connect_timeout(self.ocsp.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .resolve_to_addrs(host, &addresses)
            .build()
            .map_err(|_| Error::RevocationUnavailable)?;
        let mut request = OcspRequest::new()?;
        // SHA-1 is the RFC 6960 certificate-ID hash, not a signature algorithm.
        request.add_id(OcspCertId::from_cert(
            MessageDigest::sha1(),
            certificate,
            issuer,
        )?)?;
        add_ocsp_nonce(&mut request)?;
        let response = client
            .post(url)
            .header("Content-Type", "application/ocsp-request")
            .header("Accept", "application/ocsp-response")
            .body(request.to_der()?)
            .send()
            .map_err(|_| Error::RevocationUnavailable)?;
        if !response.status().is_success() {
            return Err(Error::RevocationUnavailable);
        }
        let mut bytes = Vec::new();
        response
            .take(128 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::RevocationUnavailable)?;
        if bytes.len() > 128 * 1024 {
            return Err(Error::RevocationInvalid);
        }
        self.validate_ocsp_response(certificate, issuer, &bytes)?;
        let response = OcspResponse::from_der(&bytes).map_err(|_| Error::RevocationInvalid)?;
        let basic = response.basic().map_err(|_| Error::RevocationInvalid)?;
        check_ocsp_nonce(&request, &basic)
    }

    /// Validates a fetched OCSP response. Caller-supplied issuer must be the verified chain's
    /// direct issuer; both the certificate signature and issuer's trust are checked here.
    /// This method validates a response without a request nonce. Network validation additionally
    /// requires the response to echo its freshly generated 256-bit request nonce.
    pub fn validate_ocsp_response(
        &self,
        certificate: &X509,
        issuer: &X509,
        der: &[u8],
    ) -> Result<()> {
        let issuer_key = issuer.public_key()?;
        if der.len() > 128 * 1024 || !certificate.verify(&issuer_key)? {
            return Err(Error::RevocationInvalid);
        }
        let response = OcspResponse::from_der(der).map_err(|_| Error::RevocationInvalid)?;
        if response.status() != OcspResponseStatus::SUCCESSFUL {
            return Err(Error::RevocationInvalid);
        }
        let basic = response.basic().map_err(|_| Error::RevocationInvalid)?;
        let mut issuers = Stack::new()?;
        issuers.push(issuer.clone())?;
        // No NOVERIFY, NOCHECKS, TRUSTOTHER or NOSIGS flags: OpenSSL must establish
        // the responder's trust and its authority to speak for this certificate issuer.
        basic
            .verify(&issuers, &self.store, OcspFlag::empty())
            .map_err(|_| Error::RevocationInvalid)?;
        let id = OcspCertId::from_cert(MessageDigest::sha1(), certificate, issuer)?;
        let status = basic.find_status(&id).ok_or(Error::RevocationInvalid)?;
        if status.status != OcspCertStatus::GOOD {
            return Err(Error::RevocationInvalid);
        }
        status
            .check_validity(
                self.ocsp.clock_skew.as_secs() as u32,
                Some(self.ocsp.max_age.as_secs() as u32),
            )
            .map_err(|_| Error::RevocationInvalid)
    }
}

// OpenSSL's safe wrapper does not yet expose these two stable OCSP nonce functions.
// Signatures are from OpenSSL 3's <openssl/ocsp.h>; object ownership stays with openssl.
unsafe extern "C" {
    fn OCSP_request_add1_nonce(
        request: *mut openssl_sys::OCSP_REQUEST,
        value: *mut u8,
        len: i32,
    ) -> i32;
    fn OCSP_check_nonce(
        request: *mut openssl_sys::OCSP_REQUEST,
        response: *mut openssl_sys::OCSP_BASICRESP,
    ) -> i32;
}
fn add_ocsp_nonce(request: &mut OcspRequest) -> Result<()> {
    let mut nonce = [0u8; 32];
    openssl::rand::rand_bytes(&mut nonce)?;
    // SAFETY: pointers are valid for the call; OpenSSL copies the 32-byte nonce.
    let status = unsafe {
        OCSP_request_add1_nonce(request.as_ptr(), nonce.as_mut_ptr(), nonce.len() as i32)
    };
    if status != 1 {
        return Err(Error::RevocationUnavailable);
    }
    Ok(())
}
fn check_ocsp_nonce(
    request: &openssl::ocsp::OcspRequestRef,
    response: &openssl::ocsp::OcspBasicResponseRef,
) -> Result<()> {
    // SAFETY: both owned objects remain alive; this OpenSSL function only reads extensions.
    let status = unsafe { OCSP_check_nonce(request.as_ptr(), response.as_ptr()) };
    // Only 1 means both nonces are present and identical. Missing nonce is not accepted.
    if status != 1 {
        return Err(Error::RevocationInvalid);
    }
    Ok(())
}

fn ocsp_url(value: &str) -> Result<url::Url> {
    let url = url::Url::parse(value).map_err(|_| Error::RevocationUnavailable)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::RevocationUnavailable);
    }
    Ok(url)
}
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && a != 0
                && a < 240
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
                && !(a == 192 && b == 0)
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => public_address(IpAddr::V4(v4)),
            None => {
                let first = ip.segments()[0];
                (first & 0xe000) == 0x2000
                    && first != 0x2002
                    && !(first == 0x2001 && (ip.segments()[1] < 0x200 || ip.segments()[1] == 0xdb8))
            }
        },
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebEidToken {
    unverified_certificate: String,
    algorithm: String,
    signature: String,
    format: String,
}

#[derive(Clone, Copy)]
enum Family {
    Rsa,
    Pss,
    Ec,
}

fn hash_bits(name: &str) -> Result<u16> {
    match name {
        "SHA256" | "SHA-256" => Ok(256),
        "SHA384" | "SHA-384" => Ok(384),
        "SHA512" | "SHA-512" => Ok(512),
        _ => Err(Error::Algorithm),
    }
}
fn md(bits: u16) -> Result<MessageDigest> {
    match bits {
        256 => Ok(MessageDigest::sha256()),
        384 => Ok(MessageDigest::sha384()),
        512 => Ok(MessageDigest::sha512()),
        _ => Err(Error::Algorithm),
    }
}
fn verify_digest(
    key: &PKey<Public>,
    family: Family,
    bits: u16,
    digest: &[u8],
    signature: &[u8],
    jwa: bool,
) -> Result<()> {
    if digest.len() != usize::from(bits / 8) {
        return Err(Error::Signature);
    }
    let signature_md = match bits {
        256 => Md::sha256(),
        384 => Md::sha384(),
        512 => Md::sha512(),
        _ => return Err(Error::Algorithm),
    };
    let mut ctx = PkeyCtx::new(key)?;
    ctx.verify_init()?;
    let encoded;
    let signature = match family {
        Family::Rsa | Family::Pss => {
            if key.id() != Id::RSA || key.bits() < 2048 {
                return Err(Error::Algorithm);
            }
            ctx.set_signature_md(signature_md)?;
            if matches!(family, Family::Pss) {
                ctx.set_rsa_padding(Padding::PKCS1_PSS)?;
                ctx.set_rsa_mgf1_md(signature_md)?;
                ctx.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            } else {
                ctx.set_rsa_padding(Padding::PKCS1)?;
            }
            signature
        }
        Family::Ec => {
            if key.id() != Id::EC || key.bits() < 256 {
                return Err(Error::Algorithm);
            }
            let ec = key.ec_key()?;
            let width = ec.group().degree().div_ceil(8) as usize;
            if jwa {
                let expected = match bits {
                    256 => Nid::X9_62_PRIME256V1,
                    384 => Nid::SECP384R1,
                    512 => Nid::SECP521R1,
                    _ => return Err(Error::Algorithm),
                };
                if ec.group().curve_name() != Some(expected) {
                    return Err(Error::Algorithm);
                }
                if signature.len() != width * 2 {
                    return Err(Error::Signature);
                }
                encoded = EcdsaSig::from_private_components(
                    BigNum::from_slice(&signature[..width])?,
                    BigNum::from_slice(&signature[width..])?,
                )?
                .to_der()?;
                &encoded
            } else if EcdsaSig::from_der(signature).is_ok() {
                signature
            } else if signature.len() == width * 2 {
                encoded = EcdsaSig::from_private_components(
                    BigNum::from_slice(&signature[..width])?,
                    BigNum::from_slice(&signature[width..])?,
                )?
                .to_der()?;
                &encoded
            } else {
                return Err(Error::Signature);
            }
        }
    };
    if !ctx
        .verify(digest, signature)
        .map_err(|_| Error::Signature)?
    {
        return Err(Error::Signature);
    }
    Ok(())
}

fn decode_base64(value: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| URL_SAFE_NO_PAD.decode(value))
        .map_err(|_| Error::Token)
}
fn validate_origin(origin: &str) -> Result<()> {
    let url = url::Url::parse(origin).map_err(|_| Error::Token)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.origin().ascii_serialization() != origin
    {
        return Err(Error::Token);
    }
    Ok(())
}
fn identity(cert: &X509) -> Result<Identity> {
    let field = |nid| -> Result<String> {
        let mut entries = cert.subject_name().entries_by_nid(nid);
        let entry = entries.next().ok_or(Error::Identity)?;
        if entries.next().is_some() {
            return Err(Error::Identity);
        }
        let value = entry.data().to_string()?;
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(Error::Identity);
        }
        Ok(value)
    };
    let country = field(Nid::COUNTRYNAME)?;
    if country.len() != 2 || !country.bytes().all(|c| c.is_ascii_uppercase()) {
        return Err(Error::Identity);
    }
    let raw = field(Nid::SERIALNUMBER)?;
    let prefix = format!("PNO{country}-");
    let sub = raw.strip_prefix(&prefix).unwrap_or(&raw).to_owned();
    if raw.starts_with("PNO") && !raw.starts_with(&prefix) {
        return Err(Error::Identity);
    }
    if sub.is_empty() {
        return Err(Error::Identity);
    }
    Ok(Identity {
        date_of_birth: certificate_date_of_birth(cert)?.or_else(|| date_of_birth(&country, &sub)),
        sub,
        given_name: field(Nid::GIVENNAME)?,
        surname: field(Nid::SURNAME)?,
        country,
        cert: STANDARD.encode(cert.to_der()?),
    })
}

fn certificate_date_of_birth(certificate: &X509) -> Result<Option<String>> {
    let der = certificate.to_der()?;
    let (_, parsed) = parse_x509_certificate(&der).map_err(|_| Error::Certificate)?;
    let Some(extension) = parsed
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == "2.5.29.9")
    else {
        return Ok(None);
    };
    let (remaining, attributes) =
        der_parser::der::parse_der(extension.value).map_err(|_| Error::Identity)?;
    if !remaining.is_empty() {
        return Err(Error::Identity);
    }
    let mut found = None;
    for attribute in attributes.as_sequence().map_err(|_| Error::Identity)? {
        let fields = attribute.as_sequence().map_err(|_| Error::Identity)?;
        if fields.len() != 2 {
            return Err(Error::Identity);
        }
        if fields[0]
            .as_oid()
            .map_err(|_| Error::Identity)?
            .to_id_string()
            != "1.3.6.1.5.5.7.9.1"
        {
            continue;
        }
        if found.is_some() {
            return Err(Error::Identity);
        }
        let values = fields[1].as_set().map_err(|_| Error::Identity)?;
        if values.len() != 1 {
            return Err(Error::Identity);
        }
        let der_parser::ber::BerObjectContent::GeneralizedTime(date) = &values[0].content else {
            return Err(Error::Identity);
        };
        let date = chrono::NaiveDate::from_ymd_opt(
            date.year as i32,
            u32::from(date.month),
            u32::from(date.day),
        )
        .ok_or(Error::Identity)?;
        found = Some(date.to_string());
    }
    Ok(found)
}

fn date_of_birth(country: &str, code: &str) -> Option<String> {
    let digits = code.as_bytes();
    if matches!(country, "EE" | "LT") && digits.len() == 11 && digits.iter().all(u8::is_ascii_digit)
    {
        let century = match digits[0] {
            b'1' | b'2' => 1800,
            b'3' | b'4' => 1900,
            b'5' | b'6' => 2000,
            b'7' | b'8' => 2100,
            _ => return None,
        };
        let year = century + code[1..3].parse::<i32>().ok()?;
        return chrono::NaiveDate::from_ymd_opt(
            year,
            code[3..5].parse().ok()?,
            code[5..7].parse().ok()?,
        )
        .map(|d| d.to_string());
    }
    if country == "LV" {
        let compact: String = code.chars().filter(|c| *c != '-').collect();
        let digits = compact.as_bytes();
        if digits.len() == 11 && digits.iter().all(u8::is_ascii_digit) && &compact[..2] < "32" {
            let century = match digits[6] {
                b'0' => 1800,
                b'1' => 1900,
                b'2' => 2000,
                _ => return None,
            };
            let year = century + compact[4..6].parse::<i32>().ok()?;
            return chrono::NaiveDate::from_ymd_opt(
                year,
                compact[2..4].parse().ok()?,
                compact[..2].parse().ok()?,
            )
            .map(|d| d.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ocsp::OcspBasicResponse;
    unsafe extern "C" {
        fn OCSP_basic_add1_nonce(
            response: *mut openssl_sys::OCSP_BASICRESP,
            value: *mut u8,
            len: i32,
        ) -> i32;
    }
    #[test]
    fn nonce_requires_exact_echo_and_never_accepts_missing_values() {
        let request = OcspRequest::new().unwrap();
        // SAFETY: allocation returns a new object; after null checking ownership is
        // transferred exactly once to the Rust wrapper, which frees it on drop.
        let pointer = unsafe { openssl_sys::OCSP_BASICRESP_new() };
        assert!(!pointer.is_null());
        let response = unsafe { OcspBasicResponse::from_ptr(pointer) };
        assert!(check_ocsp_nonce(&request, &response).is_err());
        let mut nonce = [42u8; 32];
        // SAFETY: all pointers point to live OpenSSL objects or in-bounds nonce bytes.
        unsafe {
            assert_eq!(
                OCSP_request_add1_nonce(request.as_ptr(), nonce.as_mut_ptr(), 32),
                1
            );
        }
        assert!(check_ocsp_nonce(&request, &response).is_err());
        unsafe {
            assert_eq!(
                OCSP_basic_add1_nonce(response.as_ptr(), nonce.as_mut_ptr(), 32),
                1
            );
        }
        check_ocsp_nonce(&request, &response).unwrap();
        nonce[0] ^= 1;
        unsafe {
            assert_eq!(
                OCSP_basic_add1_nonce(response.as_ptr(), nonce.as_mut_ptr(), 32),
                1
            );
        }
        assert!(check_ocsp_nonce(&request, &response).is_err());
    }
    #[test]
    fn ocsp_rejects_private_and_special_network_destinations() {
        for value in [
            "127.0.0.1",
            "10.1.1.1",
            "169.254.169.254",
            "192.168.1.1",
            "0.0.0.0",
            "100.64.1.1",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
            "2002:7f00:1::1",
        ] {
            assert!(!public_address(value.parse().unwrap()), "{value}");
        }
        assert!(public_address("8.8.8.8".parse().unwrap()));
        assert!(public_address("2001:4860:4860::8888".parse().unwrap()));
    }
    #[test]
    fn baltic_date_extraction_checks_calendar_and_supports_new_latvian_codes() {
        assert_eq!(
            date_of_birth("LV", "010100-21234").as_deref(),
            Some("2000-01-01")
        );
        assert_eq!(date_of_birth("LV", "320000-11234"), None);
        assert_eq!(date_of_birth("EE", "60002319906"), None);
        assert_eq!(date_of_birth("EE", "invalid"), None);
    }
}
