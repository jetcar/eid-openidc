use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub type Params = HashMap<String, String>;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Client {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: serde_json::Value,
    pub scope: String,
}
impl Client {
    pub fn allows_redirect(&self, uri: &str) -> bool {
        self.redirect_uri.as_str() == Some(uri)
            || self
                .redirect_uri
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(uri)))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Context {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub scope: String,
}
impl Context {
    pub fn validate(p: &Params, clients: &[Client]) -> Result<Self, &'static str> {
        let client_id = required(p, "client_id")?;
        let redirect_uri = required(p, "redirect_uri")?;
        let client = clients
            .iter()
            .find(|c| c.client_id == client_id && c.allows_redirect(redirect_uri))
            .ok_or("invalid_client")?;
        let uri = url::Url::parse(redirect_uri).map_err(|_| "invalid_request")?;
        if uri.fragment().is_some()
            || !matches!(uri.scheme(), "https" | "http")
            || !uri.username().is_empty()
            || uri.password().is_some()
        {
            return Err("invalid_request");
        }
        let scope = required(p, "scope")?.split_whitespace().collect::<Vec<_>>();
        let allowed = client.scope.split_whitespace().collect::<Vec<_>>();
        if !scope.contains(&"openid") || !scope.iter().all(|s| allowed.contains(s)) {
            return Err("invalid_scope");
        }
        if required(p, "response_type")? != "code" {
            return Err("unsupported_response_type");
        }
        Ok(Self {
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            state: p.get("state").cloned(),
            nonce: p.get("nonce").cloned(),
            scope: scope.join(" "),
        })
    }
    pub fn matches(&self, p: &Params) -> bool {
        p.get("client_id") == Some(&self.client_id)
            && p.get("redirect_uri") == Some(&self.redirect_uri)
            && p.get("state") == self.state.as_ref()
            && p.get("nonce") == self.nonce.as_ref()
            && p.get("scope")
                .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
                .as_ref()
                == Some(&self.scope)
            && p.get("response_type").is_some_and(|v| v == "code")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pkce {
    pub challenge: String,
    pub method: String,
}
impl Pkce {
    pub fn parse(p: &Params) -> Result<Option<Self>, &'static str> {
        match p.get("code_challenge") {
            None if p.contains_key("code_challenge_method") => Err("invalid_request"),
            None => Ok(None),
            Some(c) => {
                let method = p
                    .get("code_challenge_method")
                    .map(String::as_str)
                    .unwrap_or("plain");
                if !valid_verifier(c)
                    || !matches!(method, "plain" | "S256")
                    || (method == "S256" && c.len() != 43)
                {
                    return Err("invalid_request");
                }
                Ok(Some(Self {
                    challenge: c.clone(),
                    method: method.into(),
                }))
            }
        }
    }
    pub fn verify(&self, verifier: &str) -> bool {
        if !valid_verifier(verifier) {
            return false;
        }
        let expected = match self.method.as_str() {
            "plain" => verifier.to_owned(),
            "S256" => URL_SAFE_NO_PAD.encode(openssl::sha::sha256(verifier.as_bytes())),
            _ => return false,
        };
        secure_eq(expected.as_bytes(), self.challenge.as_bytes())
    }
}
pub fn valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
pub fn secure_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a, b)
}
pub fn required<'a>(p: &'a Params, k: &str) -> Result<&'a str, &'static str> {
    p.get(k)
        .filter(|v| !v.is_empty())
        .map(String::as_str)
        .ok_or("invalid_request")
}
pub fn random_token() -> anyhow::Result<String> {
    let mut b = [0; 32];
    openssl::rand::rand_bytes(&mut b)?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}
pub fn append_query(
    uri: &str,
    pairs: impl IntoIterator<Item = (String, String)>,
) -> Result<String, &'static str> {
    if uri.contains('#') {
        return Err("invalid_request");
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    if query.is_empty() {
        return Ok(uri.into());
    }
    let sep = if !uri.contains('?') {
        "?"
    } else if uri.ends_with('?') || uri.ends_with('&') {
        ""
    } else {
        "&"
    };
    Ok(format!("{uri}{sep}{query}"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Session {
    pub context: Context,
    pub pkce: Option<Pkce>,
    pub method: String,
    pub hash: String,
    pub upstream_id: Option<String>,
    pub personal_code: Option<String>,
    pub country: Option<String>,
    pub phone: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Grant {
    pub context: Context,
    pub pkce: Option<Pkce>,
    pub user: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_redirect_string_and_array_are_exact() {
        let mut c = client();
        c.redirect_uri = serde_json::json!("https://client/cb");
        assert!(c.allows_redirect("https://client/cb"));
        assert!(!c.allows_redirect("https://client/cb/"));
        c.redirect_uri = serde_json::json!(["https://client/cb"]);
        assert!(c.allows_redirect("https://client/cb"));
        assert!(!c.allows_redirect("https://client/other"));
    }
    #[test]
    fn malformed_registered_callbacks_still_fail_validation() {
        for uri in [
            "https://client/cb#x",
            "ftp://client/cb",
            "https://user@client/cb",
            "https://user:pass@client/cb",
            "not a URL",
        ] {
            let mut c = client();
            c.redirect_uri = serde_json::json!(uri);
            let mut p = params();
            p.insert("redirect_uri".into(), uri.into());
            assert!(Context::validate(&p, &[c]).is_err(), "{uri}");
        }
        for key in ["client_id", "redirect_uri", "scope", "response_type"] {
            let mut p = params();
            p.remove(key);
            assert!(Context::validate(&p, &[client()]).is_err());
            p.insert(key.into(), String::new());
            assert!(Context::validate(&p, &[client()]).is_err());
        }
    }
    #[test]
    fn pkce_request_combinations() {
        let mut p = Params::new();
        assert!(Pkce::parse(&p).unwrap().is_none());
        p.insert("code_challenge_method".into(), "S256".into());
        assert!(Pkce::parse(&p).is_err());
        p.insert("code_challenge".into(), "a".repeat(43));
        assert_eq!(Pkce::parse(&p).unwrap().unwrap().method, "S256");
        p.insert("code_challenge".into(), "a".repeat(44));
        assert!(Pkce::parse(&p).is_err());
        p.remove("code_challenge_method");
        assert_eq!(Pkce::parse(&p).unwrap().unwrap().method, "plain");
        p.insert("code_challenge_method".into(), "unknown".into());
        assert!(Pkce::parse(&p).is_err());
        p.remove("code_challenge_method");
        for value in [
            "".to_owned(),
            "a".repeat(42),
            "a".repeat(129),
            "!".repeat(43),
        ] {
            p.insert("code_challenge".into(), value);
            assert!(Pkce::parse(&p).is_err());
        }
        assert!(valid_verifier(&format!("{}-._~", "a".repeat(39))));
        assert!(!secure_eq(b"a", b"ab"));
        assert!(!secure_eq(b"a", b"b"));
        assert!(secure_eq(b"a", b"a"));
    }
    #[test]
    fn query_separators_preserve_empty_and_existing_queries() {
        for (uri, expected) in [
            ("/cb", "/cb?code=x"),
            ("/cb?", "/cb?code=x"),
            ("/cb?old=1&", "/cb?old=1&code=x"),
            ("/cb?old=1", "/cb?old=1&code=x"),
        ] {
            assert_eq!(
                append_query(uri, [("code".into(), "x".into())]).unwrap(),
                expected
            );
        }
    }
    fn client() -> Client {
        Client {
            client_id: "demo".into(),
            client_secret: "secret".into(),
            redirect_uri: serde_json::json!(["https://client/cb?x=1"]),
            scope: "openid profile".into(),
        }
    }
    fn params() -> Params {
        [
            ("client_id", "demo"),
            ("redirect_uri", "https://client/cb?x=1"),
            ("scope", "openid  profile"),
            ("response_type", "code"),
            ("state", "s"),
            ("nonce", "n"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect()
    }
    #[test]
    fn exact_context_binding() {
        let p = params();
        let c = Context::validate(&p, &[client()]).unwrap();
        assert!(c.matches(&p));
        for k in [
            "client_id",
            "redirect_uri",
            "state",
            "nonce",
            "scope",
            "response_type",
        ] {
            let mut changed = p.clone();
            changed.insert(k.into(), "other".into());
            assert!(!c.matches(&changed), "{k}");
            changed.remove(k);
            assert!(!c.matches(&changed), "missing {k}");
        }
    }
    #[test]
    fn rejects_unregistered_redirect_and_scope() {
        for (k, v) in [
            ("redirect_uri", "https://evil/cb"),
            ("redirect_uri", "https://client/cb?x=1#fragment"),
            ("scope", "profile"),
            ("scope", "openid admin"),
            ("response_type", "token"),
        ] {
            let mut p = params();
            p.insert(k.into(), v.into());
            assert!(Context::validate(&p, &[client()]).is_err());
        }
    }
    #[test]
    fn pkce_rfc7636_vector() {
        let p = Pkce {
            challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            method: "S256".into(),
        };
        assert!(p.verify("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert!(!p.verify(&"a".repeat(43)));
        for n in [0, 42, 129] {
            assert!(!p.verify(&"a".repeat(n)));
        }
    }
    #[test]
    fn pkce_plain_and_unknown() {
        for n in [43, 128] {
            let v = "a".repeat(n);
            assert!(
                Pkce {
                    challenge: v.clone(),
                    method: "plain".into()
                }
                .verify(&v)
            );
        }
        assert!(!valid_verifier(&"é".repeat(43)));
        assert!(
            !Pkce {
                challenge: "a".repeat(43),
                method: "other".into()
            }
            .verify(&"a".repeat(43))
        );
    }
    #[test]
    fn preserves_encoded_callback_query() {
        assert_eq!(
            append_query(
                "https://c/cb?x=a%2Bb",
                [
                    ("code".into(), "a+b /".into()),
                    ("state".into(), "x&y".into())
                ]
            )
            .unwrap(),
            "https://c/cb?x=a%2Bb&code=a%2Bb+%2F&state=x%26y"
        );
        assert!(append_query("https://c/#x", []).is_err());
        assert_eq!(append_query("/index.html", []).unwrap(), "/index.html");
    }
    #[test]
    fn token_is_url_safe_and_unpredictable() {
        let a = random_token().unwrap();
        assert_eq!(a.len(), 43);
        assert_ne!(a, random_token().unwrap());
        assert!(valid_verifier(&a));
    }
}
