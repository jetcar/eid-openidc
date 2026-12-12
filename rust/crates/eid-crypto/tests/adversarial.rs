use base64::{Engine, engine::general_purpose::STANDARD};
use eid_crypto::{Error, OcspOptions, Trust};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    hash::{MessageDigest, hash},
    md::Md,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Signer},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    },
};
use serde_json::json;
use std::{process::Command, time::Duration};

fn rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}
fn ec(nid: Nid) -> PKey<Private> {
    PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap()).unwrap()
}
fn certificate(
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    serial: u32,
    purpose: &str,
    validity: (i64, i64),
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(
        Nid::COMMONNAME,
        &format!("Generated test certificate {serial}"),
    )
    .unwrap();
    name.append_entry_by_nid(Nid::COUNTRYNAME, "EE").unwrap();
    name.append_entry_by_nid(Nid::GIVENNAME, "TEST").unwrap();
    name.append_entry_by_nid(Nid::SURNAME, "PERSON").unwrap();
    name.append_entry_by_nid(Nid::SERIALNUMBER, "PNOEE-60001019906")
        .unwrap();
    let name = name.build();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder
        .set_issuer_name(issuer.map(|(cert, _)| cert.subject_name()).unwrap_or(&name))
        .unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now + validity.0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now + validity.1).unwrap())
        .unwrap();
    if purpose == "ca" {
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
    } else {
        if purpose != "legacy-tls" {
            builder
                .append_extension(BasicConstraints::new().critical().build().unwrap())
                .unwrap();
        }
        let usage = if purpose == "encipherment" {
            KeyUsage::new().key_encipherment().build()
        } else {
            KeyUsage::new().digital_signature().build()
        };
        builder.append_extension(usage.unwrap()).unwrap();
        if purpose != "noeku" {
            let eku = if matches!(purpose, "server" | "legacy-tls") {
                ExtendedKeyUsage::new().server_auth().build()
            } else {
                ExtendedKeyUsage::new().client_auth().build()
            };
            builder.append_extension(eku.unwrap()).unwrap();
        }
    }
    if purpose == "dob" {
        // SubjectDirectoryAttributes: dateOfBirth OID, SET { GeneralizedTime }.
        let mut der = vec![
            0x30, 0x1f, 0x30, 0x1d, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x09, 0x01,
            0x31, 0x11, 0x18, 0x0f,
        ];
        der.extend_from_slice(b"19990102000000Z");
        builder
            .append_extension(
                openssl::x509::X509Extension::new_from_der(
                    &openssl::asn1::Asn1Object::from_str("2.5.29.9").unwrap(),
                    false,
                    &openssl::asn1::Asn1OctetString::new_from_bytes(&der).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
    }
    builder
        .sign(
            issuer.map(|(_, key)| key).unwrap_or(key),
            MessageDigest::sha256(),
        )
        .unwrap();
    builder.build()
}
fn ca() -> (X509, PKey<Private>) {
    let key = rsa();
    let cert = certificate(&key, None, 1, "ca", (-60, 86400));
    (cert, key)
}
fn prehash_sign(key: &PKey<Private>, digest: &[u8], bits: u16) -> Vec<u8> {
    if key.id() == openssl::pkey::Id::EC {
        let sig = EcdsaSig::sign(digest, &key.ec_key().unwrap()).unwrap();
        let width = key.ec_key().unwrap().group().degree().div_ceil(8) as i32;
        let mut bytes = sig.r().to_vec_padded(width).unwrap();
        bytes.extend(sig.s().to_vec_padded(width).unwrap());
        bytes
    } else {
        let mut ctx = PkeyCtx::new(key).unwrap();
        ctx.sign_init().unwrap();
        ctx.set_rsa_padding(Padding::PKCS1).unwrap();
        ctx.set_signature_md(match bits {
            256 => Md::sha256(),
            384 => Md::sha384(),
            _ => Md::sha512(),
        })
        .unwrap();
        let mut signature = Vec::new();
        ctx.sign_to_vec(digest, &mut signature).unwrap();
        signature
    }
}
fn token(key: &PKey<Private>, cert: &X509, alg: &str, origin: &str, nonce: &str) -> String {
    let md = match &alg[2..] {
        "256" => MessageDigest::sha256(),
        "384" => MessageDigest::sha384(),
        _ => MessageDigest::sha512(),
    };
    let mut data = hash(md, origin.as_bytes()).unwrap().to_vec();
    data.extend_from_slice(&hash(md, nonce.as_bytes()).unwrap());
    let mut signer = Signer::new(md, key).unwrap();
    if alg.starts_with("PS") {
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer.set_rsa_mgf1_md(md).unwrap();
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
    }
    let mut signature = signer.sign_oneshot_to_vec(&data).unwrap();
    if alg.starts_with("ES") {
        let sig = EcdsaSig::from_der(&signature).unwrap();
        let width = key.ec_key().unwrap().group().degree().div_ceil(8) as i32;
        signature = sig.r().to_vec_padded(width).unwrap();
        signature.extend(sig.s().to_vec_padded(width).unwrap());
    }
    json!({"unverifiedCertificate":STANDARD.encode(cert.to_der().unwrap()),"algorithm":alg,
        "signature":STANDARD.encode(signature),"format":"web-eid:1.0"})
    .to_string()
}

#[test]
fn prehashed_rsa_and_ec_signatures_bind_exact_digest() {
    let (ca, ca_key) = ca();
    let trust = Trust::from_certificates(vec![ca.clone()], false).unwrap();
    for key in [rsa(), ec(Nid::X9_62_PRIME256V1)] {
        let cert = certificate(&key, Some((&ca, &ca_key)), 2, "client", (-30, 600));
        for (hash_type, bits, md) in [
            ("SHA256", 256, MessageDigest::sha256()),
            ("SHA512", 512, MessageDigest::sha512()),
        ] {
            let digest = hash(md, b"random server authentication challenge").unwrap();
            let mut signature = prehash_sign(&key, &digest, bits);
            let id = trust
                .validate_prehashed(&cert.to_der().unwrap(), &[], hash_type, &digest, &signature)
                .unwrap();
            assert_eq!(id.sub, "60001019906");
            assert_eq!(id.date_of_birth.as_deref(), Some("2000-01-01"));
            let bad_digest = hash(md, b"another challenge").unwrap();
            assert!(
                trust
                    .validate_prehashed(
                        &cert.to_der().unwrap(),
                        &[],
                        hash_type,
                        &bad_digest,
                        &signature
                    )
                    .is_err()
            );
            signature[0] ^= 1;
            assert!(
                trust
                    .validate_prehashed(
                        &cert.to_der().unwrap(),
                        &[],
                        hash_type,
                        &digest,
                        &signature
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn rejects_unknown_authority_expired_future_wrong_purpose_and_ca_leaf() {
    let (ca, ca_key) = ca();
    let (other_ca, other_ca_key) = crate::ca();
    let trust = Trust::from_certificates(vec![ca.clone()], false).unwrap();
    let key = rsa();
    let digest = hash(MessageDigest::sha256(), b"challenge").unwrap();
    let signature = prehash_sign(&key, &digest, 256);
    for cert in [
        certificate(
            &key,
            Some((&other_ca, &other_ca_key)),
            2,
            "client",
            (-60, 600),
        ),
        certificate(&key, Some((&ca, &ca_key)), 2, "client", (-600, -60)),
        certificate(&key, Some((&ca, &ca_key)), 2, "client", (600, 1200)),
        certificate(&key, Some((&ca, &ca_key)), 2, "server", (-60, 600)),
        certificate(&key, Some((&ca, &ca_key)), 2, "encipherment", (-60, 600)),
        certificate(&key, Some((&ca, &ca_key)), 2, "ca", (-60, 600)),
    ] {
        assert!(
            trust
                .validate_prehashed(&cert.to_der().unwrap(), &[], "SHA256", &digest, &signature)
                .is_err()
        );
    }
    assert!(Trust::from_certificates(vec![], false).is_err());
    let noeku = certificate(&key, Some((&ca, &ca_key)), 2, "noeku", (-60, 600));
    assert!(
        trust
            .validate_prehashed(&noeku.to_der().unwrap(), &[], "SHA256", &digest, &signature)
            .is_ok()
    );
}

#[test]
fn all_nine_webeid_algorithms_bind_origin_nonce_and_key_type() {
    let (ca, ca_key) = ca();
    let trust = Trust::from_certificates(vec![ca.clone()], false).unwrap();
    let rsa_key = rsa();
    for alg in [
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
    ] {
        let key = match alg {
            "ES256" => ec(Nid::X9_62_PRIME256V1),
            "ES384" => ec(Nid::SECP384R1),
            "ES512" => ec(Nid::SECP521R1),
            _ => rsa_key.clone(),
        };
        let cert = certificate(&key, Some((&ca, &ca_key)), 2, "client", (-60, 600));
        let encoded = token(
            &key,
            &cert,
            alg,
            "https://identity.example",
            "single-use-random-nonce",
        );
        trust
            .validate_webeid(
                &encoded,
                "https://identity.example",
                "single-use-random-nonce",
            )
            .unwrap();
        assert!(
            trust
                .validate_webeid(
                    &encoded,
                    "https://attacker.example",
                    "single-use-random-nonce"
                )
                .is_err()
        );
        assert!(
            trust
                .validate_webeid(&encoded, "https://identity.example", "replayed-other-nonce")
                .is_err()
        );
        assert!(
            trust
                .validate_webeid(
                    &encoded,
                    "https://identity.example/",
                    "single-use-random-nonce"
                )
                .is_err()
        );
        let mut changed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        changed["algorithm"] = json!(if alg.starts_with("ES") {
            "RS256"
        } else {
            "ES256"
        });
        assert!(
            trust
                .validate_webeid(
                    &changed.to_string(),
                    "https://identity.example",
                    "single-use-random-nonce"
                )
                .is_err()
        );
        changed["algorithm"] = json!("none");
        assert!(
            trust
                .validate_webeid(
                    &changed.to_string(),
                    "https://identity.example",
                    "single-use-random-nonce"
                )
                .is_err()
        );
    }
}

#[test]
fn rejects_token_corruption_unknown_version_weak_rsa_and_bad_digest_size() {
    let (ca, ca_key) = ca();
    let trust = Trust::from_certificates(vec![ca.clone()], false).unwrap();
    let key = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let cert = certificate(&key, Some((&ca, &ca_key)), 2, "client", (-60, 600));
    let encoded = token(&key, &cert, "RS256", "https://example.test", "challenge");
    assert!(
        trust
            .validate_webeid(&encoded, "https://example.test", "challenge")
            .is_err()
    );
    for raw in ["{}", "null", "{", "[]"] {
        assert!(
            trust
                .validate_webeid(raw, "https://example.test", "challenge")
                .is_err()
        );
    }
    let key = rsa();
    let cert = certificate(&key, Some((&ca, &ca_key)), 3, "client", (-60, 600));
    let mut encoded: serde_json::Value = serde_json::from_str(&token(
        &key,
        &cert,
        "RS256",
        "https://example.test",
        "challenge",
    ))
    .unwrap();
    encoded["format"] = json!("web-eid:2.0");
    assert!(
        trust
            .validate_webeid(&encoded.to_string(), "https://example.test", "challenge")
            .is_err()
    );
    assert!(
        trust
            .validate_prehashed(&cert.to_der().unwrap(), &[], "SHA1", &[0; 20], &[0; 256])
            .is_err()
    );
    assert!(
        trust
            .validate_prehashed(&cert.to_der().unwrap(), &[], "SHA256", &[0; 31], &[0; 256])
            .is_err()
    );
}

#[test]
fn loads_password_protected_pkcs12_and_denies_ocsp_without_responder() {
    let (ca, ca_key) = ca();
    let p12 = Pkcs12::builder()
        .name("test authority")
        .pkey(&ca_key)
        .cert(&ca)
        .build2("test password")
        .unwrap()
        .to_der()
        .unwrap();
    assert!(Trust::from_pkcs12(&p12, "wrong password", false).is_err());
    let mut anchors = openssl::stack::Stack::new().unwrap();
    anchors.push(ca.clone()).unwrap();
    let certificates_only = Pkcs12::builder()
        .ca(anchors)
        .build2("trust password")
        .unwrap()
        .to_der()
        .unwrap();
    Trust::from_pkcs12(&certificates_only, "trust password", false).unwrap();
    let trust = Trust::from_pkcs12(&p12, "test password", true).unwrap();
    let key = rsa();
    let cert = certificate(&key, Some((&ca, &ca_key)), 2, "client", (-60, 600));
    let digest = hash(MessageDigest::sha256(), b"nonce").unwrap();
    let signature = prehash_sign(&key, &digest, 256);
    assert!(matches!(
        trust.validate_prehashed(&cert.to_der().unwrap(), &[], "SHA256", &digest, &signature),
        Err(Error::RevocationUnavailable)
    ));
}

#[test]
fn mixed_pkcs12_uses_only_unique_ca_anchors_and_never_its_tls_identity() {
    let (ca, ca_key) = ca();
    let tls_key = rsa();
    let tls = certificate(&tls_key, None, 4, "legacy-tls", (-60, 600));
    let mut additional = openssl::stack::Stack::new().unwrap();
    additional.push(ca.clone()).unwrap();
    additional.push(ca.clone()).unwrap();
    let p12 = Pkcs12::builder()
        .name("localhost")
        .pkey(&tls_key)
        .cert(&tls)
        .ca(additional)
        .build2("test password")
        .unwrap()
        .to_der()
        .unwrap();
    let trust = Trust::from_pkcs12(&p12, "test password", false).unwrap();
    let key = rsa();
    let genuine = certificate(&key, Some((&ca, &ca_key)), 2, "client", (-60, 600));
    let forged = certificate(&key, Some((&tls, &tls_key)), 3, "client", (-60, 600));
    let digest = hash(MessageDigest::sha256(), b"server challenge").unwrap();
    let signature = prehash_sign(&key, &digest, 256);
    trust
        .validate_prehashed(
            &genuine.to_der().unwrap(),
            &[],
            "SHA256",
            &digest,
            &signature,
        )
        .unwrap();
    assert!(
        trust
            .validate_prehashed(
                &forged.to_der().unwrap(),
                &[],
                "SHA256",
                &digest,
                &signature
            )
            .is_err()
    );
    assert!(Trust::from_certificates(vec![ca, tls], false).is_err());
}

#[test]
fn pkcs12_with_only_leaf_certificates_cannot_establish_trust() {
    let key = rsa();
    for purpose in ["legacy-tls", "client"] {
        let leaf = certificate(&key, None, 2, purpose, (-60, 600));
        let p12 = Pkcs12::builder()
            .name("leaf only")
            .pkey(&key)
            .cert(&leaf)
            .build2("test password")
            .unwrap()
            .to_der()
            .unwrap();
        assert!(Trust::from_pkcs12(&p12, "test password", false).is_err());
    }
}

fn ocsp_fixture(ca: &X509, ca_key: &PKey<Private>, cert: &X509, revoked: bool) -> Vec<u8> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    std::fs::write(path.join("ca.pem"), ca.to_pem().unwrap()).unwrap();
    std::fs::write(
        path.join("ca.key"),
        ca_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    std::fs::write(path.join("leaf.pem"), cert.to_pem().unwrap()).unwrap();
    let index = if revoked {
        "R\t350101000000Z\t250101000000Z\t02\tunknown\t/CN=Generated test certificate\n"
    } else {
        "V\t350101000000Z\t\t02\tunknown\t/CN=Generated test certificate\n"
    };
    std::fs::write(path.join("index"), index).unwrap();
    let output = Command::new("openssl")
        .current_dir(path)
        .args([
            "ocsp",
            "-index",
            "index",
            "-rsigner",
            "ca.pem",
            "-rkey",
            "ca.key",
            "-CA",
            "ca.pem",
            "-issuer",
            "ca.pem",
            "-cert",
            "leaf.pem",
            "-respout",
            "response.der",
            "-resp_no_certs",
            "-ndays",
            "1",
        ])
        .output()
        .expect("openssl CLI is required for OCSP integration fixtures");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(path.join("response.der")).unwrap()
}

#[test]
fn ocsp_checks_signature_status_certificate_id_and_freshness() {
    let (ca, ca_key) = ca();
    let key = rsa();
    let cert = certificate(&key, Some((&ca, &ca_key)), 2, "client", (-60, 600));
    let trust = Trust::from_certificates(vec![ca.clone()], true).unwrap();
    let good = ocsp_fixture(&ca, &ca_key, &cert, false);
    trust.validate_ocsp_response(&cert, &ca, &good).unwrap();
    let revoked = ocsp_fixture(&ca, &ca_key, &cert, true);
    assert!(trust.validate_ocsp_response(&cert, &ca, &revoked).is_err());
    let another = certificate(&key, Some((&ca, &ca_key)), 3, "client", (-60, 600));
    assert!(trust.validate_ocsp_response(&another, &ca, &good).is_err());
    let unknown = ocsp_fixture(&ca, &ca_key, &another, false);
    assert!(
        trust
            .validate_ocsp_response(&another, &ca, &unknown)
            .is_err()
    );
    let mut corrupt = good.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(trust.validate_ocsp_response(&cert, &ca, &corrupt).is_err());
    let (other_ca, _) = crate::ca();
    let other_trust = Trust::from_certificates(vec![other_ca], true).unwrap();
    assert!(
        other_trust
            .validate_ocsp_response(&cert, &ca, &good)
            .is_err()
    );
    let strict = Trust::from_certificates(vec![ca.clone()], true)
        .unwrap()
        .with_ocsp(OcspOptions {
            max_age: Duration::from_secs(1),
            clock_skew: Duration::ZERO,
            ..OcspOptions::default()
        })
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(strict.validate_ocsp_response(&cert, &ca, &good).is_err());
}

#[test]
fn supports_verified_intermediates_and_explicit_intermediate_trust_anchors() {
    let (ca, ca_key) = ca();
    let intermediate_key = rsa();
    let intermediate = certificate(
        &intermediate_key,
        Some((&ca, &ca_key)),
        2,
        "ca",
        (-60, 1200),
    );
    let key = rsa();
    let leaf = certificate(
        &key,
        Some((&intermediate, &intermediate_key)),
        3,
        "client",
        (-60, 600),
    );
    let digest = hash(MessageDigest::sha256(), b"server challenge").unwrap();
    let signature = prehash_sign(&key, &digest, 256);
    let root_trust = Trust::from_certificates(vec![ca], false).unwrap();
    root_trust
        .validate_prehashed(
            &leaf.to_der().unwrap(),
            &[intermediate.to_der().unwrap()],
            "SHA256",
            &digest,
            &signature,
        )
        .unwrap();
    assert!(
        root_trust
            .validate_prehashed(&leaf.to_der().unwrap(), &[], "SHA256", &digest, &signature)
            .is_err()
    );
    let intermediate_trust = Trust::from_certificates(vec![intermediate], false).unwrap();
    intermediate_trust
        .validate_prehashed(&leaf.to_der().unwrap(), &[], "SHA256", &digest, &signature)
        .unwrap();
}

#[test]
fn explicit_certificate_birth_date_takes_precedence_over_person_number() {
    let (ca, ca_key) = ca();
    let trust = Trust::from_certificates(vec![ca.clone()], false).unwrap();
    let key = rsa();
    let cert = certificate(&key, Some((&ca, &ca_key)), 2, "dob", (-60, 600));
    let digest = hash(MessageDigest::sha256(), b"server nonce").unwrap();
    let signature = prehash_sign(&key, &digest, 256);
    let identity = trust
        .validate_prehashed(&cert.to_der().unwrap(), &[], "SHA256", &digest, &signature)
        .unwrap();
    assert_eq!(identity.date_of_birth.as_deref(), Some("1999-01-02"));
}
