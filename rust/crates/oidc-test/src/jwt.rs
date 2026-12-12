use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{bn::BigNum, hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::Verifier};
use serde_json::Value;

pub fn verify_id_token(
    token: &str,
    jwks: &Value,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    access_token: &str,
    now: u64,
) -> Result<Value> {
    ensure!(token.len() < 32768, "ID token is too large");
    let parts: Vec<&str> = token.split('.').collect();
    ensure!(parts.len() == 3, "invalid JWT");
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0])?)?;
    ensure!(
        header["alg"] == "RS256",
        "only RS256 ID tokens are accepted"
    );
    ensure!(
        header.get("crit").is_none(),
        "unsupported critical JWT extension"
    );
    let kid = header["kid"].as_str().context("missing kid")?;
    let keys = jwks["keys"].as_array().context("invalid JWKS")?;
    let matching: Vec<_> = keys
        .iter()
        .filter(|k| k["kid"].as_str() == Some(kid) && k["kty"] == "RSA")
        .collect();
    ensure!(matching.len() == 1, "unknown or duplicate signing key");
    let key = matching[0];
    ensure!(
        key.get("use").is_none_or(|v| v == "sig") && key.get("alg").is_none_or(|v| v == "RS256"),
        "invalid key usage"
    );
    if let Some(ops) = key.get("key_ops") {
        ensure!(
            ops.as_array()
                .is_some_and(|a| a.iter().any(|v| v == "verify")),
            "key cannot verify"
        )
    }
    let n = BigNum::from_slice(
        &URL_SAFE_NO_PAD.decode(key["n"].as_str().context("missing modulus")?)?,
    )?;
    ensure!(n.num_bits() >= 2048, "RSA key is too small");
    let e = BigNum::from_slice(
        &URL_SAFE_NO_PAD.decode(key["e"].as_str().context("missing exponent")?)?,
    )?;
    let public = PKey::from_rsa(Rsa::from_public_components(n, e)?)?;
    let mut verifier = Verifier::new(MessageDigest::sha256(), &public)?;
    verifier.update(format!("{}.{}", parts[0], parts[1]).as_bytes())?;
    ensure!(
        verifier.verify(&URL_SAFE_NO_PAD.decode(parts[2])?)?,
        "invalid JWT signature"
    );
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1])?)?;
    ensure!(claims["iss"].as_str() == Some(issuer), "issuer mismatch");
    let audience = match &claims["aud"] {
        Value::String(v) => vec![v.as_str()],
        Value::Array(a) => a
            .iter()
            .map(|v| v.as_str().context("invalid audience"))
            .collect::<Result<Vec<_>>>()?,
        _ => bail!("missing audience"),
    };
    ensure!(audience.contains(&client_id), "audience mismatch");
    if audience.len() > 1 || claims.get("azp").is_some() {
        ensure!(
            claims["azp"].as_str() == Some(client_id),
            "authorized party mismatch"
        )
    }
    ensure!(
        claims["exp"].as_u64().is_some_and(|exp| exp > now),
        "token has expired"
    );
    ensure!(
        claims["iat"]
            .as_u64()
            .is_some_and(|iat| iat <= now.saturating_add(60)),
        "invalid issued-at"
    );
    if let Some(nbf) = claims.get("nbf") {
        ensure!(
            nbf.as_u64().is_some_and(|v| v <= now.saturating_add(60)),
            "token not yet valid"
        )
    }
    ensure!(
        claims["sub"].as_str().is_some_and(|s| !s.is_empty()),
        "missing subject"
    );
    let actual = claims["nonce"].as_str().context("missing nonce")?;
    ensure!(crate::constant_eq(actual, nonce), "nonce mismatch");
    if let Some(at_hash) = claims.get("at_hash") {
        let digest = openssl::sha::sha256(access_token.as_bytes());
        ensure!(
            at_hash.as_str() == Some(&URL_SAFE_NO_PAD.encode(&digest[..16])),
            "access token hash mismatch"
        )
    }
    Ok(claims)
}
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::sign::Signer;
    use serde_json::json;
    fn fixture() -> (PKey<openssl::pkey::Private>, Value, Value) {
        let rsa = Rsa::generate(2048).unwrap();
        let jwks = json!({"keys":[{"kty":"RSA","kid":"key","n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec())}]});
        (
            PKey::from_rsa(rsa).unwrap(),
            jwks,
            json!({"iss":"https://issuer","sub":"user","aud":"client","exp":1100,"iat":999,"nonce":"challenge"}),
        )
    }
    fn signed(key: &PKey<openssl::pkey::Private>, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"key"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
        );
        let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
        signer.update(input.as_bytes()).unwrap();
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(signer.sign_to_vec().unwrap())
        )
    }
    #[test]
    fn validates_signature_and_required_binding() {
        let (key, jwks, claims) = fixture();
        let token = signed(&key, &claims);
        assert!(
            verify_id_token(
                &token,
                &jwks,
                "https://issuer",
                "client",
                "challenge",
                "a",
                1000
            )
            .is_ok()
        );
        for (field, value) in [
            ("iss", json!("other")),
            ("aud", json!("other")),
            ("nonce", json!("other")),
            ("exp", json!(1000)),
            ("iat", json!(2000)),
            ("sub", json!("")),
            ("azp", json!("other")),
        ] {
            let mut changed = claims.clone();
            changed[field] = value;
            assert!(
                verify_id_token(
                    &signed(&key, &changed),
                    &jwks,
                    "https://issuer",
                    "client",
                    "challenge",
                    "a",
                    1000
                )
                .is_err(),
                "{field}"
            );
        }
        let (other, _, _) = fixture();
        assert!(
            verify_id_token(
                &signed(&other, &claims),
                &jwks,
                "https://issuer",
                "client",
                "challenge",
                "a",
                1000
            )
            .is_err()
        );
        assert!(
            verify_id_token(
                "eyJhbGciOiJub25lIn0.e30.",
                &jwks,
                "https://issuer",
                "client",
                "challenge",
                "a",
                1000
            )
            .is_err()
        );
    }
}
