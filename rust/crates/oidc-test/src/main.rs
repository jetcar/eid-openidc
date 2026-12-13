mod jwt;
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use url::Url;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn random() -> Result<String> {
    let mut b = [0; 32];
    openssl::rand::rand_bytes(&mut b)?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}
fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a.as_bytes(), b.as_bytes())
}
fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
#[derive(Clone)]
struct Config {
    client_id: String,
    client_secret: String,
    issuer: String,
    authorization: Url,
    token: Url,
    userinfo: Url,
    jwks: Url,
    base: Url,
    redirect: Option<String>,
    trust_prefix: bool,
}
impl Config {
    fn from_env() -> Result<Self> {
        let c = Self {
            client_id: env("OAUTH2_CLIENT_ID", "demo-client-id"),
            client_secret: env("OAUTH2_CLIENT_SECRET", "demo-client-secret"),
            issuer: env("OIDC_ISSUER", "https://localhost:8443"),
            authorization: Url::parse(&env(
                "OIDC_AUTHORIZATION_URI",
                "https://localhost:8443/authorize",
            ))?,
            token: Url::parse(&env("OIDC_TOKEN_URI", "https://localhost:8443/token"))?,
            userinfo: Url::parse(&env("OIDC_USERINFO_URI", "https://localhost:8443/userinfo"))?,
            jwks: Url::parse(&env(
                "OIDC_JWKS_URI",
                "https://localhost:8443/.well-known/jwks.json",
            ))?,
            base: Url::parse(&env("OIDC_PUBLIC_BASE_URL", "http://localhost:8082"))?,
            redirect: std::env::var("OIDC_REDIRECT_URI").ok(),
            trust_prefix: env("TRUST_FORWARD_HEADERS", "false") == "true",
        };
        for url in [&c.authorization, &c.token, &c.userinfo, &c.jwks, &c.base] {
            ensure!(
                ["http", "https"].contains(&url.scheme())
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "invalid endpoint URL"
            )
        }
        ensure!(c.base.query().is_none(), "public base cannot contain query");
        if let Some(redirect) = &c.redirect {
            let url = Url::parse(redirect)?;
            ensure!(
                url.origin() == c.base.origin() && url.fragment().is_none(),
                "redirect URI must use the public origin"
            )
        }
        Ok(c)
    }
    fn base_for(&self, headers: &HeaderMap) -> Result<String> {
        let mut base = self.base.as_str().trim_end_matches('/').to_owned();
        if self.trust_prefix
            && self.base.path() == "/"
            && let Some(prefix) = headers.get("x-forwarded-prefix")
        {
            let prefix = prefix.to_str()?;
            ensure!(safe_prefix(prefix), "invalid forwarded prefix");
            base.push_str(prefix.trim_end_matches('/'));
        }
        Ok(base)
    }
}
fn safe_prefix(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && !p.contains("..")
        && p.len() <= 256
        && p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-_".contains(&c))
}
#[derive(Clone)]
struct Pending {
    expires: u64,
    browser: String,
    nonce: String,
    verifier: String,
    redirect: String,
    base: String,
}
#[derive(Clone)]
struct Session {
    expires: u64,
    claims: Value,
    userinfo: Value,
    csrf: String,
    base: String,
}
#[derive(Default)]
struct Sessions {
    pending: HashMap<String, Pending>,
    users: HashMap<String, Session>,
}
impl Sessions {
    fn prune(&mut self) {
        let t = now();
        self.pending.retain(|_, v| v.expires > t);
        self.users.retain(|_, v| v.expires > t);
    }
    fn ensure_pending_slot(&mut self) {
        self.prune();
        if self.pending.len() >= 10000
            && let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, v)| v.expires)
                .map(|(k, _)| k.clone())
        {
            self.pending.remove(&oldest);
        }
    }
    fn user_capacity(&mut self) -> Result<()> {
        self.prune();
        ensure!(self.users.len() < 10000, "session capacity exceeded");
        Ok(())
    }
    fn consume(&mut self, state: &str, browser: &str) -> Option<Pending> {
        self.prune();
        if self
            .pending
            .get(state)
            .is_some_and(|p| constant_eq(&p.browser, browser))
        {
            self.pending.remove(state)
        } else {
            None
        }
    }
}
#[derive(Clone)]
struct App {
    config: Arc<Config>,
    client: reqwest::Client,
    sessions: Arc<Mutex<Sessions>>,
}
struct Error(StatusCode);
impl From<anyhow::Error> for Error {
    fn from(_: anyhow::Error) -> Self {
        Self(StatusCode::BAD_GATEWAY)
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (
            self.0,
            Html(page(
                "Sign-in error",
                "<p>Sign-in could not be completed. Return to the application and start again.</p>",
            )),
        )
            .into_response()
    }
}
type Api<T> = std::result::Result<T, Error>;
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><style>body{{font:17px system-ui;max-width:760px;margin:6vh auto;padding:24px;color:#18323a;background:#f6faf9}}main{{background:white;padding:32px;border-radius:16px;box-shadow:0 10px 40px #18323a15}}a,button{{color:#00594a}}button{{padding:10px 18px;font:inherit;cursor:pointer}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;font-size:14px}}dt{{font-weight:bold}}dd{{margin:0 0 16px}}</style><main><h1>{}</h1>{body}</main></html>",
        escape(title),
        escape(title)
    )
}
fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.into())
}
fn set_cookie(
    response: &mut Response,
    name: &str,
    value: &str,
    base: &str,
    age: u64,
) -> Result<()> {
    let url = Url::parse(base)?;
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let secure = if url.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={age}{secure}"
        ))?,
    );
    Ok(())
}
async fn security_headers(req: axum::extract::Request, next: middleware::Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("pragma", HeaderValue::from_static("no-cache"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("content-security-policy",HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
    res
}
async fn index(State(app): State<App>, headers: HeaderMap) -> Api<Html<String>> {
    let base = app.config.base_for(&headers)?;
    Ok(Html(page(
        "OIDC Test App",
        &format!(
            "<p>Sign in securely with your electronic identity.</p><a href=\"{}/oauth2/authorization/demo\">Login with OIDC</a>",
            escape(&base)
        ),
    )))
}
async fn login(State(app): State<App>, headers: HeaderMap) -> Api<Response> {
    let base = app.config.base_for(&headers)?;
    let state = random()?;
    let browser = random()?;
    let nonce = random()?;
    let verifier = random()?;
    let redirect = app
        .config
        .redirect
        .clone()
        .unwrap_or_else(|| format!("{base}/login/oauth2/code/demo"));
    let challenge = URL_SAFE_NO_PAD.encode(openssl::sha::sha256(verifier.as_bytes()));
    let mut url = app.config.authorization.clone();
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", app.config.client_id.as_str()),
        ("redirect_uri", &redirect),
        ("scope", "openid profile email"),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let mut store = app.sessions.lock().await;
    store.ensure_pending_slot();
    store.pending.insert(
        state,
        Pending {
            expires: now() + 300,
            browser: browser.clone(),
            nonce,
            verifier,
            redirect,
            base: base.clone(),
        },
    );
    drop(store);
    let mut res = Redirect::to(url.as_str()).into_response();
    set_cookie(&mut res, "OIDC_LOGIN", &browser, &base, 300)?;
    Ok(res)
}
async fn read_json(mut res: reqwest::Response) -> Result<Value> {
    ensure!(res.status().is_success(), "OIDC endpoint rejected request");
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 1024 * 1024,
            "OIDC response is too large"
        );
        bytes.extend_from_slice(&chunk)
    }
    Ok(serde_json::from_slice(&bytes)?)
}
#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}
async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(query): Query<Callback>,
) -> Api<Response> {
    let state = query
        .state
        .filter(|v| v.len() == 43)
        .ok_or(Error(StatusCode::BAD_REQUEST))?;
    let browser = cookie_value(&headers, "OIDC_LOGIN").ok_or(Error(StatusCode::BAD_REQUEST))?;
    let pending = app
        .sessions
        .lock()
        .await
        .consume(&state, &browser)
        .ok_or(Error(StatusCode::BAD_REQUEST))?;
    if query.error.is_some() {
        return Err(Error(StatusCode::UNAUTHORIZED));
    }
    let code = query
        .code
        .filter(|c| !c.is_empty() && c.len() < 8192)
        .ok_or(Error(StatusCode::BAD_REQUEST))?;
    let encode = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let token = read_json(
        app.client
            .post(app.config.token.clone())
            .basic_auth(
                encode(&app.config.client_id),
                Some(encode(&app.config.client_secret)),
            )
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &pending.redirect),
                ("code_verifier", &pending.verifier),
            ])
            .send()
            .await
            .map_err(anyhow::Error::from)?,
    )
    .await?;
    let access = token["access_token"]
        .as_str()
        .context("missing access token")?;
    ensure_api(
        token["token_type"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("bearer")),
    )?;
    let id = token["id_token"].as_str().context("missing ID token")?;
    let jwks = read_json(
        app.client
            .get(app.config.jwks.clone())
            .send()
            .await
            .map_err(anyhow::Error::from)?,
    )
    .await?;
    let claims = jwt::verify_id_token(
        id,
        &jwks,
        &app.config.issuer,
        &app.config.client_id,
        &pending.nonce,
        access,
        now(),
    )?;
    let userinfo = read_json(
        app.client
            .get(app.config.userinfo.clone())
            .bearer_auth(access)
            .send()
            .await
            .map_err(anyhow::Error::from)?,
    )
    .await?;
    ensure_api(userinfo["sub"] == claims["sub"])?;
    let session_id = random()?;
    let expires = claims["exp"].as_u64().unwrap_or(now()).min(now() + 3600);
    let csrf = random()?;
    let mut sessions = app.sessions.lock().await;
    sessions.user_capacity()?;
    if let Some(old) = cookie_value(&headers, "OIDC_SESSION") {
        sessions.users.remove(&old);
    }
    sessions.users.insert(
        session_id.clone(),
        Session {
            expires,
            claims,
            userinfo,
            csrf,
            base: pending.base.clone(),
        },
    );
    drop(sessions);
    let mut res = Redirect::to(&format!("{}/userinfo", pending.base)).into_response();
    set_cookie(
        &mut res,
        "OIDC_SESSION",
        &session_id,
        &pending.base,
        expires.saturating_sub(now()),
    )?;
    set_cookie(&mut res, "OIDC_LOGIN", "", &pending.base, 0)?;
    Ok(res)
}
fn ensure_api(value: bool) -> Api<()> {
    if value {
        Ok(())
    } else {
        Err(Error(StatusCode::BAD_GATEWAY))
    }
}
async fn session(app: &App, headers: &HeaderMap) -> Option<Session> {
    let id = cookie_value(headers, "OIDC_SESSION")?;
    let mut sessions = app.sessions.lock().await;
    sessions.prune();
    sessions.users.get(&id).cloned()
}
async fn userinfo(State(app): State<App>, headers: HeaderMap) -> Api<Response> {
    let Some(s) = session(&app, &headers).await else {
        return Ok(
            Redirect::to(&format!("{}/login", app.config.base_for(&headers)?)).into_response(),
        );
    };
    let mut body = String::from("<dl>");
    for (title, keys) in [
        ("First name", vec!["givenname", "given_name"]),
        ("Last name", vec!["surname", "family_name"]),
        ("Personal code", vec!["sub"]),
        ("Phone number", vec!["phone_number"]),
        ("Date of birth", vec!["date_of_birth", "birthdate"]),
    ] {
        let value = keys
            .iter()
            .find_map(|k| s.userinfo[*k].as_str().or_else(|| s.claims[*k].as_str()))
            .unwrap_or("—");
        body.push_str(&format!(
            "<dt>{}</dt><dd>{}</dd>",
            escape(title),
            escape(value)
        ));
    }
    body.push_str(&format!("</dl><h2>Verified claims</h2><pre>{}</pre><form method=\"post\" action=\"{}/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Logout</button></form>",escape(&serde_json::to_string_pretty(&s.claims).map_err(anyhow::Error::from)?),escape(&s.base),escape(&s.csrf)));
    Ok(Html(page("User Info", &body)).into_response())
}
async fn logout_page(State(app): State<App>, headers: HeaderMap) -> Api<Response> {
    if let Some(s) = session(&app, &headers).await {
        Ok(Html(page("Logout",&format!("<form method=\"post\" action=\"{}/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Confirm logout</button></form>",escape(&s.base),escape(&s.csrf)))).into_response())
    } else {
        Ok(Redirect::to(&format!("{}/", app.config.base_for(&headers)?)).into_response())
    }
}
#[derive(Deserialize)]
struct Logout {
    csrf: String,
}
async fn logout(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Logout>,
) -> Api<Response> {
    let s = session(&app, &headers)
        .await
        .ok_or(Error(StatusCode::UNAUTHORIZED))?;
    if !constant_eq(&s.csrf, &form.csrf) {
        return Err(Error(StatusCode::FORBIDDEN));
    }
    if let Some(id) = cookie_value(&headers, "OIDC_SESSION") {
        app.sessions.lock().await.users.remove(&id);
    }
    let mut res = Redirect::to(&format!("{}/", s.base)).into_response();
    set_cookie(&mut res, "OIDC_SESSION", "", &s.base, 0)?;
    set_cookie(&mut res, "OIDC_LOGIN", "", &s.base, 0)?;
    Ok(res)
}
fn http_client() -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none());
    if let Ok(path) = std::env::var("OIDC_CA_PEM_PATH") {
        for cert in openssl::x509::X509::stack_from_pem(&std::fs::read(path)?)? {
            builder =
                builder.add_root_certificate(reqwest::Certificate::from_der(&cert.to_der()?)?);
        }
    }
    if let Ok(path) = std::env::var("TRUST_STORE_PATH") {
        let parsed = openssl::pkcs12::Pkcs12::from_der(&std::fs::read(path)?)?
            .parse2(&env("TRUST_STORE_PASSWORD", "changeit"))?;
        if let Some(cert) = parsed.cert {
            builder = builder.add_root_certificate(reqwest::Certificate::from_der(&cert.to_der()?)?)
        }
        if let Some(chain) = parsed.ca {
            for cert in chain {
                builder =
                    builder.add_root_certificate(reqwest::Certificate::from_der(&cert.to_der()?)?)
            }
        }
    }
    Ok(builder.build()?)
}
fn router(app: App) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/login", get(login))
        .route("/oauth2/authorization/demo", get(login))
        .route("/login/oauth2/code/demo", get(callback))
        .route("/userinfo", get(userinfo))
        .route("/logout", get(logout_page).post(logout))
        .route(
            "/actuator/health",
            get(|| async { Json(json!({"status":"UP"})) }),
        )
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}
#[tokio::main]
async fn main() -> Result<()> {
    if env("SSL_ENABLED", "false").eq_ignore_ascii_case("true") {
        bail!(
            "SSL_ENABLED=true is unsupported; terminate TLS at the reverse proxy and set SSL_ENABLED=false"
        )
    }
    let app = App {
        config: Arc::new(Config::from_env()?),
        client: http_client()?,
        sessions: Arc::new(Mutex::new(Sessions::default())),
    };
    let listener =
        tokio::net::TcpListener::bind(format!("0.0.0.0:{}", env("SERVER_PORT", "8082"))).await?;
    axum::serve(listener, router(app))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn state_is_browser_bound_expiring_and_single_use() {
        let mut sessions = Sessions::default();
        let p = Pending {
            expires: now() + 100,
            browser: "browser".into(),
            nonce: "nonce".into(),
            verifier: "verifier".into(),
            redirect: "redirect".into(),
            base: "base".into(),
        };
        sessions.pending.insert("state".into(), p.clone());
        assert!(sessions.consume("state", "other").is_none());
        assert!(sessions.consume("state", "browser").is_some());
        assert!(sessions.consume("state", "browser").is_none());
        let mut expired = p;
        expired.expires = now();
        sessions.pending.insert("expired".into(), expired);
        assert!(sessions.consume("expired", "browser").is_none());
    }
    #[test]
    fn blocks_html_and_forwarded_prefix_injection() {
        assert_eq!(escape("<script>\"&"), "&lt;script&gt;&quot;&amp;");
        assert!(safe_prefix("/oidc-test"));
        for bad in [
            "//evil.test",
            "/../other",
            "/test?x=1",
            "/test;Path=/",
            "/\r\n",
        ] {
            assert!(!safe_prefix(bad));
        }
    }
    #[test]
    fn cookies_are_scoped_and_hardened() {
        let mut res = StatusCode::OK.into_response();
        set_cookie(
            &mut res,
            "OIDC_SESSION",
            "abc",
            "https://example.test/oidc-test",
            300,
        )
        .unwrap();
        let value = res.headers()[header::SET_COOKIE].to_str().unwrap();
        for expected in [
            "HttpOnly",
            "SameSite=Lax",
            "Secure",
            "Path=/oidc-test",
            "Max-Age=300",
        ] {
            assert!(value.contains(expected));
        }
    }
}

#[cfg(test)]
mod integration;
