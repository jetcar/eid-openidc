use crate::{config::State, model::*};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, RawQuery, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Error(pub StatusCode, pub &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut r = (self.0, Json(json!({"error":self.1}))).into_response();
        r.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        r.headers_mut()
            .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
        if self.1 == "invalid_client" {
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"token\""),
            );
        }
        r
    }
}
impl From<anyhow::Error> for Error {
    fn from(_: anyhow::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    }
}
impl From<&'static str> for Error {
    fn from(s: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, s)
    }
}
type Result<T> = std::result::Result<T, Error>;
fn parameters(raw: Option<String>) -> Result<Params> {
    let mut p = Params::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_deref().unwrap_or("").as_bytes()) {
        if p.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err("invalid_request".into());
        }
    }
    Ok(p)
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))
}
fn no_store(v: Value) -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(v),
    )
        .into_response()
}
fn client_auth<'a>(headers: &HeaderMap, p: &Params, clients: &'a [Client]) -> Option<&'a Client> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, value) = auth.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let raw = String::from_utf8(STANDARD.decode(value).ok()?).ok()?;
    let (id, secret) = raw.split_once(':')?;
    // OAuth encodes each Basic component using application/x-www-form-urlencoded.
    let decode = |s: &str| {
        percent_encoding::percent_decode_str(&s.replace('+', " "))
            .decode_utf8()
            .ok()
            .map(|v| v.into_owned())
    };
    let id = decode(id)?;
    let secret = decode(secret)?;
    let client = clients
        .iter()
        .find(|c| c.client_id == id && !c.client_secret.is_empty())?;
    if p.get("client_id").is_some_and(|v| v != &id)
        || !secure_eq(secret.as_bytes(), client.client_secret.as_bytes())
    {
        return None;
    }
    Some(client)
}
fn valid_grant(g: &Grant, c: &Client, redirect: &str, verifier: Option<&String>) -> bool {
    g.context.client_id == c.client_id
        && g.context.redirect_uri == redirect
        && c.allows_redirect(redirect)
        && g.user["sub"].as_str().is_some_and(|s| !s.is_empty())
        && g.pkce
            .as_ref()
            .is_none_or(|pkce| verifier.is_some_and(|v| pkce.verify(v)))
}
pub fn router(state: Arc<State>) -> Router {
    let static_dir = state.static_dir.clone();
    Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/mobileid/start", post(mobile_start))
        .route("/mobileid/check", get(mobile_check))
        .route("/smartid/start", post(smart_start))
        .route("/smartid/check", get(smart_check))
        .route("/idlogin/challenge", get(challenge))
        .route("/idlogin/login", post(id_login))
        .route("/actuator/health", get(health))
        .fallback_service(
            tower_http::services::ServeDir::new(static_dir).append_index_html_on_directories(true),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}
async fn health(AppState(s): AppState<Arc<State>>) -> Response {
    if s.store.ping().await {
        (StatusCode::OK, Json(json!({"status":"UP"}))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"DOWN"})),
        )
            .into_response()
    }
}
async fn discovery(AppState(s): AppState<Arc<State>>) -> Json<Value> {
    Json(
        json!({"issuer":s.issuer,"authorization_endpoint":format!("{}/authorize",s.issuer),"token_endpoint":format!("{}/token",s.issuer),"userinfo_endpoint":format!("{}/userinfo",s.issuer),"jwks_uri":format!("{}/.well-known/jwks.json",s.issuer),"response_types_supported":["code"],"grant_types_supported":["authorization_code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["client_secret_basic"],"code_challenge_methods_supported":["plain","S256"],"scopes_supported":["openid","profile","email"],"claims_supported":["sub","name","surname","country","phone_number","nonce"]}),
    )
}
async fn jwks(AppState(s): AppState<Arc<State>>) -> Json<Value> {
    Json(s.keys.jwks.clone())
}
async fn authorize(AppState(s): AppState<Arc<State>>, RawQuery(raw): RawQuery) -> Result<Redirect> {
    let p = parameters(raw)?;
    Context::validate(&p, &s.clients)?;
    Pkce::parse(&p)?;
    // A caller-supplied return URI must be one of this client's registered callbacks.
    if let Some(ret) = p.get("returnUri")
        && !s
            .clients
            .iter()
            .any(|c| Some(&c.client_id) == p.get("client_id") && c.allows_redirect(ret))
    {
        return Err("invalid_request".into());
    }
    Ok(Redirect::to(&append_query(
        &format!("{}/index.html", s.public_path),
        p,
    )?))
}
async fn index(AppState(s): AppState<Arc<State>>, RawQuery(raw): RawQuery) -> Result<Response> {
    let p = parameters(raw)?;
    Context::validate(&p, &s.clients)?;
    Pkce::parse(&p)?;
    let html = tokio::fs::read(std::path::Path::new(&s.static_dir).join("index.html"))
        .await
        .map_err(anyhow::Error::from)?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        html,
    )
        .into_response())
}
fn signature_family(method: &str, algorithm: &str) -> Option<openssl::pkey::Id> {
    // MID uses capitalized wire names; lowercase forms preserve the existing mock contract.
    match (method, algorithm) {
        ("mobile", "SHA256WithRSAEncryption" | "sha256WithRSAEncryption")
        | ("smart", "sha512WithRSAEncryption") => Some(openssl::pkey::Id::RSA),
        ("mobile", "SHA256WithECEncryption" | "sha256WithECDSA") | ("smart", "sha512WithECDSA") => {
            Some(openssl::pkey::Id::EC)
        }
        _ => None,
    }
}
async fn token(
    AppState(s): AppState<Arc<State>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response> {
    let p = parameters(Some(body))?;
    let c = client_auth(&headers, &p, &s.clients)
        .ok_or(Error(StatusCode::UNAUTHORIZED, "invalid_client"))?;
    let grant_type = required(&p, "grant_type")?;
    let code = required(&p, "code")?;
    let redirect = required(&p, "redirect_uri")?;
    if grant_type != "authorization_code" {
        return Err("unsupported_grant_type".into());
    }
    let grant: Grant = s.store.get("grant", code).await?.ok_or("invalid_grant")?;
    if !valid_grant(&grant, c, redirect, p.get("code_verifier")) {
        return Err("invalid_grant".into());
    }
    let grant: Grant = s
        .store
        .consume("grant", code)
        .await?
        .ok_or("invalid_grant")?;
    if !valid_grant(&grant, c, redirect, p.get("code_verifier")) {
        return Err("invalid_grant".into());
    }
    let t = now()?;
    let common =
        json!({"iss":s.issuer,"sub":grant.user["sub"],"aud":c.client_id,"iat":t,"exp":t+3600});
    let mut access = common.clone();
    access["scope"] = json!(grant.context.scope);
    access["jti"] = json!(random_token()?);
    let access = s.keys.sign(&access)?;
    let mut id = common;
    for (dst, src) in [
        ("name", "givenname"),
        ("given_name", "givenname"),
        ("surname", "surname"),
        ("family_name", "surname"),
        ("country", "country"),
        ("phone_number", "phone_number"),
    ] {
        if !grant.user[src].is_null() {
            id[dst] = grant.user[src].clone();
        }
    }
    if let Some(n) = grant.context.nonce {
        id["nonce"] = json!(n);
    }
    let id = s.keys.sign(&id)?;
    s.store.put("token", &access, &grant.user, 3600).await?;
    Ok(no_store(
        json!({"access_token":access,"id_token":id,"token_type":"Bearer","expires_in":3600,"scope":grant.context.scope}),
    ))
}
async fn userinfo(
    AppState(s): AppState<Arc<State>>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    let p = parameters(raw)?;
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, token)| token);
    let token = bearer
        .or_else(|| p.get("access_token").map(String::as_str))
        .filter(|t| !t.is_empty())
        .ok_or(Error(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    let user: Value = s
        .store
        .get("token", token)
        .await?
        .ok_or(Error(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    Ok(no_store(user))
}
async fn json_response(request: reqwest::RequestBuilder) -> Result<Value> {
    let mut response = request
        .send()
        .await
        .map_err(|_| Error(StatusCode::BAD_GATEWAY, "identity_service_unavailable"))?;
    if !response.status().is_success() {
        return Err(Error(
            StatusCode::BAD_GATEWAY,
            "identity_service_rejected_request",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Error(StatusCode::BAD_GATEWAY, "invalid_identity_response"))?
    {
        if bytes.len() + chunk.len() > 128 * 1024 {
            return Err(Error(StatusCode::BAD_GATEWAY, "invalid_identity_response"));
        }
        bytes.extend(chunk);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| Error(StatusCode::BAD_GATEWAY, "invalid_identity_response"))
}
fn country(input: &str) -> Option<&'static str> {
    match input.to_ascii_lowercase().as_str() {
        "ee" | "estonia" | "+372" => Some("EE"),
        "lv" | "latvia" | "+371" => Some("LV"),
        "lt" | "lithuania" | "+370" => Some("LT"),
        _ => None,
    }
}
fn verification_code(method: &str, hash: &[u8]) -> String {
    let n = if method == "mobile" {
        ((hash[0] as u16 & 0xfc) << 5) | (hash[hash.len() - 1] as u16 & 0x7f)
    } else {
        let d = openssl::sha::sha256(hash);
        u16::from_be_bytes([d[30], d[31]]) % 10000
    };
    format!("{n:04}")
}
async fn mobile_start(
    AppState(s): AppState<Arc<State>>,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    start(s, parameters(raw)?, "mobile").await
}
async fn smart_start(
    AppState(s): AppState<Arc<State>>,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    start(s, parameters(raw)?, "smart").await
}
async fn start(s: Arc<State>, p: Params, method: &str) -> Result<Response> {
    let context = Context::validate(&p, &s.clients)?;
    let pkce = Pkce::parse(&p)?;
    let personal = required(&p, "personalCode")?;
    if !(6..=20).contains(&personal.len())
        || !personal.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err("invalid_personal_code".into());
    }
    let country = country(required(
        &p,
        if method == "mobile" {
            "countryCode"
        } else {
            "country"
        },
    )?)
    .ok_or("invalid_country")?;
    let mut hash = vec![0; if method == "mobile" { 32 } else { 64 }];
    openssl::rand::rand_bytes(&mut hash).map_err(anyhow::Error::from)?;
    let code = verification_code(method, &hash);
    let encoded = STANDARD.encode(&hash);
    let up = if method == "mobile" { &s.mid } else { &s.smart };
    let phone = if method == "mobile" {
        let input = required(&p, "phoneNumber")?.trim();
        if input.len() > 20 || !input.bytes().all(|b| b.is_ascii_digit() || b == b'+') {
            return Err("invalid_phone".into());
        }
        let national = ["+372", "+371", "+370"]
            .iter()
            .find_map(|prefix| input.strip_prefix(prefix))
            .unwrap_or(input)
            .trim_start_matches('+');
        if national.is_empty() {
            return Err("invalid_phone".into());
        }
        Some(format!("{}{national}", required(&p, "countryCode")?))
    } else {
        None
    };
    let (url, body) = if method == "mobile" {
        (
            format!("{}/authentication", up.url),
            json!({"relyingPartyUUID":up.uuid,"relyingPartyName":up.name,"phoneNumber":phone,"nationalIdentityNumber":personal,"hash":encoded,"hashType":"SHA256","language":"ENG","displayText":"Log in to self-service?","displayTextFormat":"GSM-7"}),
        )
    } else {
        (
            format!("{}/authentication/etsi/PNO{country}-{personal}", up.url),
            json!({"relyingPartyUUID":up.uuid,"relyingPartyName":up.name,"hash":encoded,"hashType":"SHA512","certificateLevel":up.level,"allowedInteractionsOrder":[{"type":"displayTextAndPIN","displayText60":crate::config::setting("SMARTID_INTERACTION_TEXT","Log in to self-service?")}]}),
        )
    };
    let response = json_response(up.http.post(url).json(&body)).await?;
    let upstream = response["sessionID"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() < 256)
        .ok_or(Error(StatusCode::BAD_GATEWAY, "invalid_identity_response"))?;
    let id = random_token()?;
    let session = Session {
        context,
        pkce,
        method: method.into(),
        hash: encoded,
        upstream_id: Some(upstream.into()),
        personal_code: Some(personal.into()),
        country: Some(country.into()),
        phone,
    };
    s.store.put("session", &id, &session, 300).await?;
    Ok(no_store(
        json!({"sessionId":id,"code":code,"country":country}),
    ))
}
async fn mobile_check(
    AppState(s): AppState<Arc<State>>,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    check(s, parameters(raw)?, "mobile").await
}
async fn smart_check(
    AppState(s): AppState<Arc<State>>,
    RawQuery(raw): RawQuery,
) -> Result<Response> {
    check(s, parameters(raw)?, "smart").await
}
async fn check(s: Arc<State>, p: Params, method: &str) -> Result<Response> {
    let id = required(&p, "sessionId")?;
    let session: Session = s
        .store
        .get("session", id)
        .await?
        .ok_or("invalid_or_expired_session")?;
    if session.method != method || !session.context.matches(&p) {
        return Err("invalid_authorization_context".into());
    }
    Context::validate(&p, &s.clients)?;
    let up = if method == "mobile" { &s.mid } else { &s.smart };
    let upstream = session.upstream_id.as_deref().ok_or("invalid_session")?;
    let mut url = url::Url::parse(&format!(
        "{}/{}",
        up.url,
        if method == "mobile" {
            "authentication/session/"
        } else {
            "session/"
        }
    ))
    .map_err(anyhow::Error::from)?;
    url.path_segments_mut()
        .map_err(|_| "invalid_session")?
        .pop_if_empty()
        .push(upstream);
    let response = json_response(up.http.get(url).query(&[("timeoutMs", "0")])).await?;
    if response["state"] == "RUNNING" {
        return Ok(no_store(
            json!({"sessionId":id,"complete":false,"authorized":false,"validClient":true}),
        ));
    }
    let success = if method == "mobile" {
        response["result"] == "OK"
    } else {
        response["result"]["endResult"] == "OK"
    };
    if response["state"] != "COMPLETE" || !success {
        return Err("authentication_failed".into());
    }
    let level = response["cert"]["certificateLevel"].as_str().unwrap_or("");
    if method == "smart" && !(level == up.level || up.level == "ADVANCED" && level == "QUALIFIED") {
        return Err("invalid_certificate_level".into());
    }
    let cert = if method == "mobile" {
        response["cert"].as_str()
    } else {
        response["cert"]["value"].as_str()
    }
    .ok_or("invalid_certificate")?;
    let signature = response["signature"]["value"]
        .as_str()
        .ok_or("invalid_signature")?;
    let algorithm = response["signature"]["algorithm"].as_str().unwrap_or("");
    let expected = if method == "mobile" {
        "SHA256"
    } else {
        "SHA512"
    };
    let family = signature_family(method, algorithm).ok_or("invalid_signature_algorithm")?;
    let cert = STANDARD.decode(cert).map_err(|_| "invalid_certificate")?;
    let certificate = openssl::x509::X509::from_der(&cert).map_err(|_| "invalid_certificate")?;
    if certificate
        .public_key()
        .map_err(|_| "invalid_certificate")?
        .id()
        != family
    {
        return Err("invalid_signature_algorithm".into());
    }
    let signature = STANDARD
        .decode(signature)
        .map_err(|_| "invalid_signature")?;
    let hash = STANDARD
        .decode(&session.hash)
        .map_err(|_| "invalid_session")?;
    let state = s.clone();
    let meth = method.to_owned();
    let identity = tokio::task::spawn_blocking(move || {
        let trust = if meth == "mobile" {
            &state.mid.trust
        } else {
            &state.smart.trust
        };
        trust.validate_prehashed(&cert, &[], expected, &hash, &signature)
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(|_| "identity_validation_failed")?;
    if session.personal_code.as_deref() != Some(identity.sub.as_str())
        || session.country.as_deref() != Some(identity.country.as_str())
    {
        return Err("identity_mismatch".into());
    }
    finish(s, id, &session, identity).await
}
async fn challenge(AppState(s): AppState<Arc<State>>, RawQuery(raw): RawQuery) -> Result<Response> {
    let p = parameters(raw)?;
    let context = Context::validate(&p, &s.clients)?;
    let pkce = Pkce::parse(&p)?;
    let mut nonce = [0; 32];
    openssl::rand::rand_bytes(&mut nonce).map_err(anyhow::Error::from)?;
    let nonce = STANDARD.encode(nonce);
    let id = random_token()?;
    let session = Session {
        context,
        pkce,
        method: "idcard".into(),
        hash: nonce.clone(),
        upstream_id: None,
        personal_code: None,
        country: None,
        phone: None,
    };
    s.store.put("session", &id, &session, 300).await?;
    Ok(no_store(json!({"sessionId":id,"nonce":nonce})))
}
async fn id_login(
    AppState(s): AppState<Arc<State>>,
    RawQuery(raw): RawQuery,
    Json(body): Json<Value>,
) -> Result<Response> {
    let p = parameters(raw)?;
    let id = required(&p, "sessionId")?;
    let session: Session = s
        .store
        .get("session", id)
        .await?
        .ok_or("invalid_or_expired_session")?;
    if session.method != "idcard" || !session.context.matches(&p) {
        return Err("invalid_authorization_context".into());
    }
    Context::validate(&p, &s.clients)?;
    if !body["authToken"].is_object() {
        return Err("invalid_auth_token".into());
    }
    let token = body["authToken"].to_string();
    let nonce = session.hash.clone();
    let state = s.clone();
    let identity = tokio::task::spawn_blocking(move || {
        state
            .web_trust
            .validate_webeid(&token, &state.origin, &nonce)
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(|_| "identity_validation_failed")?;
    finish(s, id, &session, identity).await
}
async fn finish(
    s: Arc<State>,
    id: &str,
    session: &Session,
    identity: eid_crypto::Identity,
) -> Result<Response> {
    let claimed: Session = s
        .store
        .consume("session", id)
        .await?
        .ok_or("session_already_completed")?;
    if &claimed != session {
        return Err("invalid_authorization_context".into());
    }
    let user = json!({"sub":identity.sub,"givenname":identity.given_name,"given_name":identity.given_name,"surname":identity.surname,"family_name":identity.surname,"country":identity.country,"date_of_birth":identity.date_of_birth,"phone_number":session.phone,"cert":identity.cert});
    let grant = Grant {
        context: claimed.context,
        pkce: claimed.pkce,
        user,
    };
    let code = random_token()?;
    let mut pairs = vec![("code".into(), code.clone())];
    if let Some(state) = &grant.context.state {
        pairs.push(("state".into(), state.clone()));
    }
    let redirect = append_query(&grant.context.redirect_uri, pairs)?;
    s.store.put("grant", &code, &grant, 300).await?;
    Ok(no_store(
        json!({"sessionId":id,"complete":true,"authorized":true,"validClient":true,"redirectUrl":redirect}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn documented_mid_algorithms_and_family_binding() {
        assert_eq!(
            signature_family("mobile", "SHA256WithRSAEncryption"),
            Some(openssl::pkey::Id::RSA)
        );
        assert_eq!(
            signature_family("mobile", "SHA256WithECEncryption"),
            Some(openssl::pkey::Id::EC)
        );
        assert_eq!(
            signature_family("smart", "sha512WithRSAEncryption"),
            Some(openssl::pkey::Id::RSA)
        );
        assert_eq!(signature_family("mobile", "sha512WithRSAEncryption"), None);
        assert_eq!(signature_family("smart", "none"), None);
    }
    #[test]
    fn duplicate_parameters_rejected() {
        assert!(parameters(Some("client_id=a&client_id=b".into())).is_err());
        assert!(parameters(Some("client_id=a&client%5fid=b".into())).is_err());
    }
    #[test]
    fn basic_auth_decodes_components() {
        let c = Client {
            client_id: "a+b".into(),
            client_secret: "x:y z".into(),
            redirect_uri: json!([]),
            scope: "openid".into(),
        };
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode("a%2Bb:x%3Ay+z"))
                .parse()
                .unwrap(),
        );
        assert!(client_auth(&h, &Params::new(), std::slice::from_ref(&c)).is_some());
        let mut p = Params::new();
        p.insert("client_id".into(), "other".into());
        assert!(client_auth(&h, &p, &[c]).is_none());
    }
    #[test]
    fn mobile_verification_published_vector() {
        assert_eq!(
            verification_code(
                "mobile",
                &[
                    0x2f, 0x66, 0x5f, 0x6a, 0x69, 0x99, 0xe0, 0xef, 0x07, 0x52, 0xe0, 0x0e, 0xc9,
                    0xf4, 0x53, 0xad, 0xf5, 0x9d, 0x8c, 0xb6
                ]
            ),
            "1462"
        );
    }
    #[test]
    fn grant_cannot_be_rebound() {
        let c = Client {
            client_id: "c".into(),
            client_secret: "s".into(),
            redirect_uri: json!(["https://client/cb", "https://client/other"]),
            scope: "openid".into(),
        };
        let mut g = Grant {
            context: Context {
                client_id: "c".into(),
                redirect_uri: "https://client/cb".into(),
                state: None,
                nonce: None,
                scope: "openid".into(),
            },
            pkce: None,
            user: json!({"sub":"123"}),
        };
        assert!(valid_grant(&g, &c, "https://client/cb", None));
        assert!(!valid_grant(&g, &c, "https://client/other", None));
        g.pkce = Some(Pkce {
            challenge: "a".repeat(43),
            method: "plain".into(),
        });
        assert!(!valid_grant(&g, &c, "https://client/cb", None));
        assert!(valid_grant(
            &g,
            &c,
            "https://client/cb",
            Some(&"a".repeat(43))
        ));
        g.context.client_id = "attacker".into();
        assert!(!valid_grant(
            &g,
            &c,
            "https://client/cb",
            Some(&"a".repeat(43))
        ));
    }
}
