use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{
    hash::MessageDigest,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    sign::Signer,
};
use serde_json::{Value, json};

pub struct Keys {
    private: PKey<Private>,
    pub jwks: Value,
}
impl Keys {
    pub fn from_pkcs12(bytes: &[u8], password: &str) -> anyhow::Result<Self> {
        let p = Pkcs12::from_der(bytes)?.parse2(password)?;
        Self::new(
            p.pkey
                .ok_or_else(|| anyhow::anyhow!("PKCS12 signing key missing"))?,
        )
    }
    pub fn new(private: PKey<Private>) -> anyhow::Result<Self> {
        let rsa = private.rsa()?;
        anyhow::ensure!(
            rsa.size() >= 256,
            "Signing RSA key must be at least 2048 bits"
        );
        let jwks = json!({"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"springboot","n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec())}]});
        Ok(Self { private, jwks })
    }
    pub fn sign(&self, claims: &Value) -> anyhow::Result<String> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"springboot","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let input = format!("{header}.{payload}");
        let mut signer = Signer::new(MessageDigest::sha256(), &self.private)?;
        signer.update(input.as_bytes())?;
        Ok(format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(signer.sign_to_vec()?)
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jwt_signature_matches_exported_key() {
        let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let public = PKey::public_key_from_pem(&key.public_key_to_pem().unwrap()).unwrap();
        let keys = Keys::new(key).unwrap();
        let token = keys.sign(&json!({"sub":"123","nonce":"n"})).unwrap();
        let (data, sig) = token.rsplit_once('.').unwrap();
        let mut v = openssl::sign::Verifier::new(MessageDigest::sha256(), &public).unwrap();
        v.update(data.as_bytes()).unwrap();
        assert!(v.verify(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap());
        assert_eq!(keys.jwks["keys"][0]["kid"], "springboot");
        assert_eq!(
            serde_json::from_slice::<Value>(
                &URL_SAFE_NO_PAD
                    .decode(data.split('.').nth(1).unwrap())
                    .unwrap()
            )
            .unwrap()["nonce"],
            "n"
        );
    }
}
