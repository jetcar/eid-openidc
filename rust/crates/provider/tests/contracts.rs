//! Run with TEST_REDIS_URL pointing to an isolated test Redis; no keys are flushed.
use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use eid_crypto::Trust;
use eid_provider::{
    config::{State, Upstream},
    keys::Keys,
    model::*,
    store::Store,
};
use http_body_util::BodyExt;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    },
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn certificate(ca: Option<(&X509, &PKey<Private>)>) -> (X509, PKey<Private>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    for (k, v) in [
        ("CN", if ca.is_none() { "Test CA" } else { "Test User" }),
        ("C", "EE"),
        ("givenName", "TEST"),
        ("surname", "USER"),
        ("serialNumber", "PNOEE-60001019906"),
    ] {
        name.append_entry_by_text(k, v).unwrap();
    }
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(if ca.is_some() { 2 } else { 1 })
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(ca.map(|(c, _)| c.subject_name()).unwrap_or(&name))
        .unwrap();
    cert.set_pubkey(&key).unwrap();
    let before = Asn1Time::days_from_now(0).unwrap();
    let after = Asn1Time::days_from_now(1).unwrap();
    cert.set_not_before(&before).unwrap();
    cert.set_not_after(&after).unwrap();
    if ca.is_none() {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    } else {
        cert.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        cert.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
        cert.append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
            .unwrap();
    }
    cert.sign(ca.map(|(_, k)| k).unwrap_or(&key), MessageDigest::sha256())
        .unwrap();
    (cert.build(), key)
}
struct Fixture {
    app: Router,
    state: Arc<State>,
    cert: X509,
    key: PKey<Private>,
    context: Context,
    upstream: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.upstream.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        let url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL is required for ignored Redis tests");
        let (ca, ca_key) = certificate(None);
        let (cert, key) = certificate(Some((&ca, &ca_key)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_url = format!("http://{}", listener.local_addr().unwrap());
        // Upstream stub never approves: successful grants below require actual signed Web eID.
        let app=Router::new().route("/authentication",post(||async{Json(json!({"sessionID":"external-session"}))})).route("/authentication/session/{id}",get(||async{Json(json!({"state":"COMPLETE","result":"OK","cert":"invalid","signature":{"value":"invalid","algorithm":"sha256WithRSAEncryption"}}))}));
        let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client {
            client_id: random_token().unwrap(),
            client_secret: "test secret: +".into(),
            redirect_uri: json!([
                "https://client.test/cb?existing=a%2Bb",
                "https://client.test/other"
            ]),
            scope: "openid profile".into(),
        };
        let context = Context {
            client_id: client.client_id.clone(),
            redirect_uri: "https://client.test/cb?existing=a%2Bb".into(),
            state: Some("state+&=".into()),
            nonce: Some("oidc-nonce".into()),
            scope: "openid profile".into(),
        };
        let make_up = || Upstream {
            url: up_url.clone(),
            uuid: "test".into(),
            name: "test".into(),
            http: reqwest::Client::new(),
            trust: Trust::from_certificates(vec![ca.clone()], false).unwrap(),
            level: "QUALIFIED".into(),
        };
        let state = Arc::new(State {
            clients: vec![client],
            issuer: "https://issuer.test/provider".into(),
            origin: "https://issuer.test".into(),
            public_path: "/provider".into(),
            store: Store::connect(&url).await.unwrap(),
            keys: Keys::new(ca_key).unwrap(),
            mid: make_up(),
            smart: make_up(),
            web_trust: Trust::from_certificates(vec![ca], false).unwrap(),
            static_dir: "/nonexistent".into(),
        });
        Self {
            app: eid_provider::http::router(state.clone()),
            state,
            cert,
            key,
            context,
            upstream,
        }
    }
    fn query(&self) -> Params {
        let mut p = Params::new();
        for (k, v) in [
            ("client_id", self.context.client_id.clone()),
            ("redirect_uri", self.context.redirect_uri.clone()),
            ("scope", self.context.scope.clone()),
            ("response_type", "code".into()),
            ("state", self.context.state.clone().unwrap()),
            ("nonce", self.context.nonce.clone().unwrap()),
        ] {
            p.insert(k.into(), v);
        }
        p
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        p: Params,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let uri = append_query(path, p).unwrap();
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("Content-Type", "application/json")
            .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
            .unwrap();
        let response = self.app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
    async fn challenge(&self) -> (String, String) {
        let (s, v) = self
            .request("GET", "/idlogin/challenge", self.query(), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        (
            v["sessionId"].as_str().unwrap().into(),
            v["nonce"].as_str().unwrap().into(),
        )
    }
    fn web_token(&self, nonce: &str) -> Value {
        let mut bytes = openssl::sha::sha256(self.state.origin.as_bytes()).to_vec();
        bytes.extend(openssl::sha::sha256(nonce.as_bytes()));
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
        signer.update(&bytes).unwrap();
        json!({"authToken":{"format":"web-eid:1.0","algorithm":"RS256","unverifiedCertificate":STANDARD.encode(self.cert.to_der().unwrap()),"signature":STANDARD.encode(signer.sign_to_vec().unwrap())}})
    }
    fn web_token_with_session(&self, id: &str, nonce: &str) -> Value {
        let mut payload = self.web_token(nonce);
        payload["sessionId"] = json!(id);
        payload
    }
    async fn login(&self, id: &str, nonce: &str) -> (StatusCode, Value) {
        self.request(
            "POST",
            "/idlogin/login",
            self.query(),
            Some(self.web_token_with_session(id, nonce)),
        )
        .await
    }
    async fn grant(&self) -> String {
        let (id, nonce) = self.challenge().await;
        let (s, v) = self.login(&id, &nonce).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["authorized"], true);
        let url = url::Url::parse(v["redirectUrl"].as_str().unwrap()).unwrap();
        assert!(url.as_str().contains("existing=a%2Bb"));
        let p: Params = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(p["state"], self.context.state.as_ref().unwrap().as_str());
        p["code"].clone()
    }
    async fn exchange(
        &self,
        code: &str,
        redirect: &str,
        verifier: Option<&str>,
    ) -> (StatusCode, Value) {
        let c = &self.state.clients[0];
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let basic = STANDARD.encode(format!(
            "{}:{}",
            encode(&c.client_id),
            encode(&c.client_secret)
        ));
        let mut pairs = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
        ];
        if let Some(v) = verifier {
            pairs.push(("code_verifier", v));
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        let req = Request::builder()
            .method("POST")
            .uri("/token")
            .header("Authorization", format!("Basic {basic}"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = self.app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }
}

#[tokio::test]
#[ignore = "requires isolated TEST_REDIS_URL"]
async fn signed_webeid_to_tokens_and_userinfo() {
    let f = Fixture::new().await;
    let code = f.grant().await;
    let (s, v) = f.exchange(&code, &f.context.redirect_uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(v["id_token"].as_str().unwrap().split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], f.state.issuer);
    assert_eq!(claims["aud"], f.context.client_id);
    assert_eq!(claims["nonce"], "oidc-nonce");
    assert_eq!(claims["sub"], "60001019906");
    let req = Request::builder()
        .uri("/userinfo")
        .header(
            "Authorization",
            format!("Bearer {}", v["access_token"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    let r = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let user: Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(user["givenname"], "TEST");
    assert_eq!(user["country"], "EE");
    assert!(user.get("cert").is_none());
    let query_req = Request::builder()
        .uri(format!(
            "/userinfo?access_token={}",
            v["access_token"].as_str().unwrap()
        ))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        f.app.clone().oneshot(query_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.exchange(&code, &f.context.redirect_uri, None).await.1["error"],
        "invalid_grant"
    );
}

#[tokio::test]
#[ignore = "requires isolated TEST_REDIS_URL"]
async fn invalid_exchange_does_not_burn_code_and_concurrency_has_one_winner() {
    let f = Fixture::new().await;
    let code = f.grant().await;
    assert_eq!(
        f.exchange(&code, "https://client.test/other", None).await.1["error"],
        "invalid_grant"
    );
    let (a, b) = tokio::join!(
        f.exchange(&code, &f.context.redirect_uri, None),
        f.exchange(&code, &f.context.redirect_uri, None)
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|&&s| s == StatusCode::OK).count(),
        1
    );
}

#[tokio::test]
#[ignore = "requires isolated TEST_REDIS_URL"]
async fn session_cannot_be_rebound_replayed_or_signed_for_other_challenge() {
    let f = Fixture::new().await;
    let (id, nonce) = f.challenge().await;
    let mut p = f.query();
    p.insert("state".into(), "tampered".into());
    assert_eq!(
        f.request(
            "POST",
            "/idlogin/login",
            p,
            Some(f.web_token_with_session(&id, &nonce))
        )
        .await
        .1["error"],
        "invalid_authorization_context"
    );
    let (_, other) = f.challenge().await;
    assert_eq!(
        f.login(&id, &other).await.1["error"],
        "identity_validation_failed"
    );
    // Failed Web eID verification consumes the challenge so it cannot be replayed.
    assert_ne!(f.login(&id, &nonce).await.0, StatusCode::OK);
    let (fresh_id, fresh_nonce) = f.challenge().await;
    let (a, b) = tokio::join!(
        f.login(&fresh_id, &fresh_nonce),
        f.login(&fresh_id, &fresh_nonce)
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|&&s| s == StatusCode::OK).count(),
        1
    );
    assert_ne!(f.login(&fresh_id, &fresh_nonce).await.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires isolated TEST_REDIS_URL"]
async fn pkce_survives_authentication_and_bad_verifier_preserves_grant() {
    let f = Fixture::new().await;
    let verifier = "v".repeat(43);
    let mut p = f.query();
    p.insert(
        "code_challenge".into(),
        URL_SAFE_NO_PAD.encode(openssl::sha::sha256(verifier.as_bytes())),
    );
    p.insert("code_challenge_method".into(), "S256".into());
    let (_, v) = f.request("GET", "/idlogin/challenge", p, None).await;
    let (s, v) = f
        .login(
            v["sessionId"].as_str().unwrap(),
            v["nonce"].as_str().unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let uri = url::Url::parse(v["redirectUrl"].as_str().unwrap()).unwrap();
    let code = uri
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(
        f.exchange(&code, &f.context.redirect_uri, None).await.1["error"],
        "invalid_grant"
    );
    assert_eq!(
        f.exchange(&code, &f.context.redirect_uri, Some(&"x".repeat(43)))
            .await
            .1["error"],
        "invalid_grant"
    );
    assert_eq!(
        f.exchange(&code, &f.context.redirect_uri, Some(&verifier))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
#[ignore = "requires isolated TEST_REDIS_URL"]
async fn forged_upstream_success_never_issues_grant() {
    let f = Fixture::new().await;
    let (s, v) = f
        .request(
            "POST",
            "/mobileid/start",
            f.query(),
            Some(json!({
                "personalCode": "60001019906",
                "countryCode": "+372",
                "phoneNumber": "55555555"
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = f
        .request(
            "POST",
            "/mobileid/check",
            f.query(),
            Some(json!({
                "sessionId": v["sessionId"].as_str().unwrap()
            })),
        )
        .await;
    assert_ne!(s, StatusCode::OK);
    assert!(v["redirectUrl"].is_null());
}

#[tokio::test]
#[ignore = "requires isolated TEST_REDIS_URL"]
async fn discovery_and_authorization_use_configured_issuer_not_host_headers() {
    let f = Fixture::new().await;
    let req = Request::builder()
        .uri("/.well-known/openid-configuration")
        .header("X-Forwarded-Host", "evil.test")
        .header("X-Forwarded-Prefix", "//evil.test")
        .body(Body::empty())
        .unwrap();
    let r = f.app.clone().oneshot(req).await.unwrap();
    let v: Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["issuer"], f.state.issuer);
    assert_eq!(v["response_types_supported"], json!(["code"]));
    let uri = append_query("/authorize", f.query()).unwrap();
    let req = Request::builder()
        .uri(uri)
        .header("X-Forwarded-Prefix", "//evil.test")
        .body(Body::empty())
        .unwrap();
    let r = f.app.clone().oneshot(req).await.unwrap();
    assert!(
        r.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with("/provider/index.html?")
    );
}
