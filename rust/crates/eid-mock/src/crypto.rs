use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    rsa::{Padding, Rsa},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    },
};

#[derive(Clone)]
pub struct Authority {
    pub cert: X509,
    pub key: PKey<Private>,
}
impl Authority {
    pub fn from_env() -> Result<Self> {
        let authority = if let Ok(path) = std::env::var("CA_CERT_PEM_PATH") {
            Self {
                cert: X509::from_pem(&std::fs::read(path)?)?,
                key: PKey::private_key_from_pem(&std::fs::read(std::env::var(
                    "CA_KEY_PEM_PATH",
                )?)?)?,
            }
        } else {
            let path = std::env::var("CA_KEYSTORE_PATH")
                .unwrap_or("eid-mock/config/smartid_mock.p12".into());
            let parsed = Pkcs12::from_der(&std::fs::read(path)?)?
                .parse2(&std::env::var("CA_KEYSTORE_PASSWORD").unwrap_or("changeit".into()))?;
            Self {
                cert: parsed.cert.context("PKCS12 missing CA certificate")?,
                key: parsed.pkey.context("PKCS12 missing private key")?,
            }
        };
        if !authority.cert.public_key()?.public_eq(&authority.key) {
            bail!("CA certificate and key do not match")
        }
        Ok(authority)
    }
    pub fn issue(
        &self,
        code: &str,
        country: &str,
        given: &str,
        surname: &str,
        valid_days: i32,
    ) -> Result<(X509, PKey<Private>)> {
        let key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_nid(Nid::COUNTRYNAME, country)?;
        name.append_entry_by_nid(Nid::GIVENNAME, given)?;
        name.append_entry_by_nid(Nid::SURNAME, surname)?;
        name.append_entry_by_nid(Nid::COMMONNAME, &format!("{given} {surname}"))?;
        name.append_entry_by_nid(Nid::SERIALNUMBER, &format!("PNO{country}-{code}"))?;
        let mut cert = X509::builder()?;
        let mut serial = BigNum::new()?;
        serial.rand(128, MsbOption::MAYBE_ZERO, false)?;
        cert.set_version(2)?;
        cert.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
        cert.set_subject_name(&name.build())?;
        cert.set_issuer_name(self.cert.subject_name())?;
        cert.set_pubkey(&key)?;
        let now = crate::now() as i64;
        let start = now - 86400 * (i64::from(valid_days).unsigned_abs() as i64 + 1);
        cert.set_not_before(Asn1Time::from_unix(start)?.as_ref())?;
        cert.set_not_after(Asn1Time::from_unix(now + i64::from(valid_days) * 86400)?.as_ref())?;
        cert.append_extension(BasicConstraints::new().critical().build()?)?;
        cert.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        cert.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
        cert.sign(&self.key, MessageDigest::sha256())?;
        Ok((cert.build(), key))
    }
}

/// The protocol sends a digest, so encode DigestInfo and apply PKCS#1 v1.5
/// directly. Hashing it again would produce an incompatible signature.
pub fn sign_hash(hash: &str, hash_type: &str, key: &PKey<Private>) -> Result<String> {
    let digest = STANDARD.decode(hash)?;
    let (length, oid, sequence_len) = match hash_type {
        "SHA256" => (32, 1, 0x31),
        "SHA384" => (48, 2, 0x41),
        "SHA512" => (64, 3, 0x51),
        _ => bail!("unsupported hashType"),
    };
    if digest.len() != length {
        bail!("invalid digest length")
    }
    let mut der = vec![
        0x30,
        sequence_len,
        0x30,
        0x0d,
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x02,
        oid,
        0x05,
        0x00,
        0x04,
        length as u8,
    ];
    der.extend(digest);
    let rsa = key.rsa()?;
    let mut out = vec![0; rsa.size() as usize];
    let size = rsa.private_encrypt(&der, &mut out, Padding::PKCS1)?;
    Ok(STANDARD.encode(&out[..size]))
}
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::sign::Verifier;
    #[test]
    fn prehashed_signatures_verify_as_original_message() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        for (name, md) in [
            ("SHA256", MessageDigest::sha256()),
            ("SHA384", MessageDigest::sha384()),
            ("SHA512", MessageDigest::sha512()),
        ] {
            let digest = openssl::hash::hash(md, b"protocol challenge").unwrap();
            let signature = sign_hash(&STANDARD.encode(digest), name, &key).unwrap();
            let mut verify = Verifier::new(md, &key).unwrap();
            verify.update(b"protocol challenge").unwrap();
            assert!(verify.verify(&STANDARD.decode(signature).unwrap()).unwrap());
        }
        assert!(sign_hash(&STANDARD.encode([0; 31]), "SHA256", &key).is_err());
        assert!(sign_hash("!", "SHA512", &key).is_err());
    }
}
