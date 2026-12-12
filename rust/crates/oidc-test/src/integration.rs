use super::*;
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
};
use tower::ServiceExt;
#[derive(Clone)]
struct Provider {
    key: PKey<Private>,
    jwks: Value,
    nonce: Arc<Mutex<String>>,
    challenge: Arc<Mutex<String>>,
}
async fn token(
    State(p): State<Provider>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    use base64::engine::general_purpose::STANDARD;
    assert_eq!(
        headers[header::AUTHORIZATION],
        format!("Basic {}", STANDARD.encode("client:secret"))
    );
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(
        form["redirect_uri"],
        "https://client.test/oidc-test/login/oauth2/code/demo"
    );
    assert_eq!(form["code"], "test-code");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(openssl::sha::sha256(form["code_verifier"].as_bytes())),
        *p.challenge.lock().await
    );
    let claims = json!({"iss":"https://issuer.test","aud":"client","sub":"user-123","nonce":p.nonce.lock().await.clone(),"iat":now(),"exp":now()+300});
    let message = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"test"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let mut signer = Signer::new(MessageDigest::sha256(), &p.key).unwrap();
    signer.update(message.as_bytes()).unwrap();
    let token = format!(
        "{message}.{}",
        URL_SAFE_NO_PAD.encode(signer.sign_to_vec().unwrap())
    );
    Json(json!({"access_token":"access","token_type":"Bearer","id_token":token}))
}
async fn call(
    router: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: &str,
) -> Response {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie)
    }
    router
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}
fn response_cookie(res: &Response, name: &str) -> String {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .into()
}
#[tokio::test]
async fn authorization_callback_userinfo_logout_flow() {
    let rsa = Rsa::generate(2048).unwrap();
    let provider = Provider {
        jwks: json!({"keys":[{"kty":"RSA","kid":"test","alg":"RS256","n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec())}]}),
        key: PKey::from_rsa(rsa).unwrap(),
        nonce: Arc::new(Mutex::new(String::new())),
        challenge: Arc::new(Mutex::new(String::new())),
    };
    let endpoints=Router::new().route("/token",axum::routing::post(token)).route("/jwks",get(|State(p):State<Provider>|async move{Json(p.jwks)})).route("/userinfo",get(|headers:HeaderMap|async move{assert_eq!(headers[header::AUTHORIZATION],"Bearer access");Json(json!({"sub":"user-123","givenname":"<script>bad</script>","surname":"Example"}))})).with_state(provider.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, endpoints).await.unwrap() });
    let endpoint = |path: &str| Url::parse(&format!("http://{address}{path}")).unwrap();
    let config = Config {
        client_id: "client".into(),
        client_secret: "secret".into(),
        issuer: "https://issuer.test".into(),
        authorization: Url::parse("https://issuer.test/authorize").unwrap(),
        token: endpoint("/token"),
        userinfo: endpoint("/userinfo"),
        jwks: endpoint("/jwks"),
        base: Url::parse("https://client.test/oidc-test").unwrap(),
        redirect: None,
        trust_prefix: false,
    };
    let app = App {
        config: Arc::new(config),
        client: reqwest::Client::new(),
        sessions: Arc::new(Mutex::new(Sessions::default())),
    };
    let routes = router(app.clone());
    let login = call(&routes, "GET", "/oauth2/authorization/demo", None, "").await;
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    let browser = response_cookie(&login, "OIDC_LOGIN");
    let location = Url::parse(login.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let parameters: HashMap<_, _> = location
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(parameters["code_challenge_method"], "S256");
    *provider.nonce.lock().await = parameters["nonce"].clone();
    *provider.challenge.lock().await = parameters["code_challenge"].clone();
    let callback = format!(
        "/login/oauth2/code/demo?state={}&code=test-code",
        parameters["state"]
    );
    assert_eq!(
        call(&routes, "GET", &callback, Some("OIDC_LOGIN=wrong"), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let response = call(&routes, "GET", &callback, Some(&browser), "").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        "https://client.test/oidc-test/userinfo"
    );
    let cookie = response_cookie(&response, "OIDC_SESSION");
    assert_eq!(
        call(&routes, "GET", &callback, Some(&browser), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let response = call(&routes, "GET", "/userinfo", Some(&cookie), "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("&lt;script&gt;bad&lt;/script&gt;"));
    assert!(!body.contains("<script>"));
    assert_eq!(
        call(&routes, "POST", "/logout", Some(&cookie), "csrf=wrong")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let token = app
        .sessions
        .lock()
        .await
        .users
        .values()
        .next()
        .unwrap()
        .csrf
        .clone();
    let response = call(
        &routes,
        "POST",
        "/logout",
        Some(&cookie),
        &format!("csrf={token}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(app.sessions.lock().await.users.is_empty());
    assert!(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .all(|v| v.to_str().unwrap().contains("Max-Age=0"))
    );
    assert_eq!(
        call(&routes, "GET", "/userinfo", Some(&cookie), "")
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    server.abort();
}
