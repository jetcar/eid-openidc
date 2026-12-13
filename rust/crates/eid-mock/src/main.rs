mod crypto;
use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use crypto::Authority;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn random_id() -> Result<String> {
    let mut bytes = [0; 32];
    openssl::rand::rand_bytes(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
#[derive(Clone)]
struct App {
    db: redis::aio::ConnectionManager,
    ca: Arc<Authority>,
}
#[derive(Debug)]
struct Error(StatusCode);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({"error":self.0.canonical_reason().unwrap_or("Error")})),
        )
            .into_response()
    }
}
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        eprintln!("mock request failed: {e:#}");
        Self(StatusCode::INTERNAL_SERVER_ERROR)
    }
}
type Api<T> = std::result::Result<T, Error>;
fn bad() -> Error {
    Error(StatusCode::BAD_REQUEST)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Configuration {
    personal_code: String,
    #[serde(default = "default_result")]
    end_result: String,
    #[serde(default)]
    delay_seconds: Option<u64>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    surname: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default = "default_level")]
    certificate_level: String,
    #[serde(default = "default_days")]
    certificate_valid_days: i32,
}
fn default_result() -> String {
    "OK".into()
}
fn default_level() -> String {
    "QUALIFIED".into()
}
fn default_days() -> i32 {
    365
}
fn valid_code(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}
fn valid_country(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|c| c.is_ascii_uppercase())
}
impl Configuration {
    fn validate(&self) -> bool {
        valid_code(&self.personal_code)
            && [
                "OK",
                "USER_REFUSED",
                "USER_REFUSED_INTERACTION",
                "WRONG_VC",
                "TIMEOUT",
            ]
            .contains(&self.end_result.as_str())
            && self.delay_seconds.is_none_or(|d| d <= 299)
            && self.country.as_deref().is_none_or(valid_country)
            && [&self.given_name, &self.surname].into_iter().all(|v| {
                v.as_ref().is_none_or(|s| {
                    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
                })
            })
            && ["QUALIFIED", "ADVANCED"].contains(&self.certificate_level.as_str())
            && (-3650..=3650).contains(&self.certificate_valid_days)
    }
}
impl App {
    async fn get<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let mut con = self.db.clone();
        let val: Option<String> = con.get(key).await?;
        val.map(|s| serde_json::from_str(&s).map_err(Into::into))
            .transpose()
    }
    async fn set<T: Serialize>(&self, key: &str, value: &T, ttl: u64) -> Result<()> {
        let mut con = self.db.clone();
        let _: () = con.set_ex(key, serde_json::to_string(value)?, ttl).await?;
        Ok(())
    }
    async fn config_keys(&self) -> Result<Vec<String>> {
        let mut con = self.db.clone();
        let mut cursor = 0u64;
        let mut keys = vec![];
        loop {
            let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg("rust:mock:config:*")
                .arg("COUNT")
                .arg(100)
                .query_async(&mut con)
                .await?;
            keys.extend(batch);
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        Ok(keys)
    }
}
#[derive(Serialize, Deserialize)]
struct Session {
    ready_at: u64,
    mid: bool,
    response: Value,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthRequest {
    hash: String,
    hash_type: Option<String>,
    national_identity_number: Option<String>,
    phone_number: Option<String>,
}
async fn start(
    app: App,
    code: String,
    country: String,
    req: AuthRequest,
    mid: bool,
) -> Api<Json<Value>> {
    if !valid_code(&code) || !valid_country(&country) {
        return Err(bad());
    }
    let conf: Configuration = app
        .get(&format!("rust:mock:config:{code}"))
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND))?;
    let hash_type = req
        .hash_type
        .unwrap_or(if mid { "SHA256" } else { "SHA512" }.into())
        .to_uppercase();
    let hash = STANDARD.decode(&req.hash).map_err(|_| bad())?;
    let length = match hash_type.as_str() {
        "SHA256" => 32,
        "SHA384" => 48,
        "SHA512" => 64,
        _ => return Err(bad()),
    };
    if hash.len() != length {
        return Err(bad());
    }
    let country = conf.country.clone().unwrap_or(country);
    let id = random_id()?;
    let delay = conf
        .delay_seconds
        .unwrap_or(5 + u64::from(openssl::sha::sha256(id.as_bytes())[0]) % 30);
    let response = if conf.end_result == "OK" {
        let ca = app.ca.clone();
        let hash = req.hash;
        let code2 = code.clone();
        let country2 = country.clone();
        let conf2 = conf.clone();
        let (cert, signature) = tokio::task::spawn_blocking(move || -> Result<(String, String)> {
            let surname = conf2.surname.unwrap_or_else(|| {
                format!(
                    "USER-{}",
                    code2
                        .chars()
                        .rev()
                        .take(4)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect::<String>()
                )
            });
            let given = conf2
                .given_name
                .unwrap_or(if mid { "MOBILE" } else { "MOCK" }.into());
            let (cert, key) = ca.issue(
                &code2,
                &country2,
                &given,
                &surname,
                conf2.certificate_valid_days,
            )?;
            Ok((
                STANDARD.encode(cert.to_der()?),
                crypto::sign_hash(&hash, &hash_type, &key)?,
            ))
        })
        .await
        .context("certificate worker failed")??;
        let algorithm = match length {
            32 => "sha256WithRSAEncryption",
            48 => "sha384WithRSAEncryption",
            _ => "sha512WithRSAEncryption",
        };
        if mid {
            json!({"state":"COMPLETE","result":"OK","signature":{"value":signature,"algorithm":algorithm},"cert":cert})
        } else {
            json!({"state":"COMPLETE","interactionFlowUsed":"displayTextAndPIN","result":{"endResult":"OK","documentNumber":format!("PNO{country}-{code}")},"signature":{"value":signature,"algorithm":algorithm},"cert":{"value":cert,"certificateLevel":conf.certificate_level}})
        }
    } else if mid {
        json!({"state":"COMPLETE","result":conf.end_result})
    } else {
        json!({"state":"COMPLETE","interactionFlowUsed":"displayTextAndPIN","result":{"endResult":conf.end_result,"documentNumber":format!("PNO{country}-{code}")}})
    };
    app.set(
        &format!("rust:mock:session:{id}"),
        &Session {
            ready_at: now() + delay,
            mid,
            response,
        },
        300,
    )
    .await?;
    Ok(Json(json!({"sessionID":id})))
}
fn country_from_phone(phone: Option<&str>) -> &'static str {
    match phone.unwrap_or_default().trim() {
        p if p.starts_with("+371") => "LV",
        p if p.starts_with("+370") => "LT",
        _ => "EE",
    }
}
async fn start_mid(State(app): State<App>, Json(req): Json<AuthRequest>) -> Api<Json<Value>> {
    let code = req.national_identity_number.clone().ok_or_else(bad)?;
    let country = country_from_phone(req.phone_number.as_deref());
    start(app, code, country.into(), req, true).await
}
async fn start_sid(
    State(app): State<App>,
    Path(identity): Path<String>,
    Json(req): Json<AuthRequest>,
) -> Api<Json<Value>> {
    let (prefix, code) = identity.split_once('-').ok_or_else(bad)?;
    let country = prefix
        .strip_prefix("PNO")
        .filter(|c| valid_country(c))
        .ok_or_else(bad)?;
    start(app, code.into(), country.into(), req, false).await
}
async fn poll(app: App, id: String, query: HashMap<String, String>, mid: bool) -> Api<Json<Value>> {
    if !valid_id(&id) {
        return Err(Error(StatusCode::NOT_FOUND));
    }
    if let Some(timeout) = query.get("timeoutMs") {
        let ms = timeout.parse::<u64>().map_err(|_| bad())?.min(3000);
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    let session: Session = app
        .get(&format!("rust:mock:session:{id}"))
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND))?;
    if session.mid != mid {
        return Err(Error(StatusCode::NOT_FOUND));
    }
    Ok(Json(if now() < session.ready_at {
        json!({"state":"RUNNING"})
    } else {
        session.response
    }))
}
fn valid_id(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
async fn poll_mid(
    State(app): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Api<Json<Value>> {
    poll(app, id, q, true).await
}
async fn poll_sid(
    State(app): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Api<Json<Value>> {
    poll(app, id, q, false).await
}
async fn get_config(State(app): State<App>, Path(code): Path<String>) -> Api<Json<Configuration>> {
    if !valid_code(&code) {
        return Err(bad());
    }
    Ok(Json(
        app.get(&format!("rust:mock:config:{code}"))
            .await?
            .ok_or(Error(StatusCode::NOT_FOUND))?,
    ))
}
async fn put_config(
    State(app): State<App>,
    Path(code): Path<String>,
    Json(mut config): Json<Configuration>,
) -> Api<Json<Configuration>> {
    config.personal_code = code;
    if !config.validate() {
        return Err(bad());
    }
    app.set(
        &format!("rust:mock:config:{}", config.personal_code),
        &config,
        86400,
    )
    .await?;
    Ok(Json(config))
}
async fn configure(
    State(app): State<App>,
    Path((code, result)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Api<Json<Configuration>> {
    let config = Configuration {
        personal_code: code,
        end_result: result,
        delay_seconds: q
            .get("delaySeconds")
            .map(|d| d.parse::<u64>())
            .transpose()
            .map_err(|_| bad())?,
        given_name: None,
        surname: None,
        country: None,
        certificate_level: default_level(),
        certificate_valid_days: default_days(),
    };
    if !config.validate() {
        return Err(bad());
    }
    app.set(
        &format!("rust:mock:config:{}", config.personal_code),
        &config,
        86400,
    )
    .await?;
    Ok(Json(config))
}
async fn list_config(State(app): State<App>) -> Api<Json<Vec<Configuration>>> {
    let mut out = vec![];
    for key in app.config_keys().await? {
        if let Some(value) = app.get(&key).await? {
            out.push(value)
        }
    }
    Ok(Json(out))
}
async fn delete_config(State(app): State<App>, Path(code): Path<String>) -> Api<StatusCode> {
    if !valid_code(&code) {
        return Err(bad());
    }
    let mut con = app.db.clone();
    let _: usize = con
        .del(format!("rust:mock:config:{code}"))
        .await
        .map_err(anyhow::Error::from)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn clear_configs(State(app): State<App>) -> Api<StatusCode> {
    let keys = app.config_keys().await?;
    if !keys.is_empty() {
        let mut con = app.db.clone();
        let _: usize = con.del(keys).await.map_err(anyhow::Error::from)?;
    }
    Ok(StatusCode::NO_CONTENT)
}
async fn certificate_choice(
    State(app): State<App>,
    Path((country, code)): Path<(String, String)>,
) -> Api<StatusCode> {
    if !valid_country(&country) || !valid_code(&code) {
        return Err(bad());
    }
    let _: Configuration = app
        .get(&format!("rust:mock:config:{code}"))
        .await?
        .ok_or(Error(StatusCode::NOT_FOUND))?;
    Ok(StatusCode::OK)
}
async fn health(State(app): State<App>) -> Api<Json<Value>> {
    let mut con = app.db.clone();
    let _: String = redis::cmd("PING")
        .query_async(&mut con)
        .await
        .map_err(anyhow::Error::from)?;
    Ok(Json(json!({"status":"UP"})))
}
fn router(app: App) -> Router {
    Router::new()
        .route("/mid-api/authentication", post(start_mid))
        .route("/mid-api/authentication/session/{id}", get(poll_mid))
        .route("/authentication/etsi/{identity}", post(start_sid))
        .route("/session/{id}", get(poll_sid))
        .route(
            "/certificatechoice/pno/{country}/{code}",
            get(certificate_choice),
        )
        .route("/mock-config", get(list_config).delete(clear_configs))
        .route(
            "/mock-config/{code}",
            get(get_config).put(put_config).delete(delete_config),
        )
        .route("/mock-config/{code}/{result}", post(configure))
        .route("/actuator/health", get(health))
        .with_state(app)
}
fn redis_client() -> Result<redis::Client> {
    if let Ok(value) = std::env::var("REDIS_URL") {
        return Ok(redis::Client::open(value)?);
    }
    let mut url = url::Url::parse(&format!(
        "redis://{}:{}/",
        std::env::var("REDIS_HOST").unwrap_or("localhost".into()),
        std::env::var("REDIS_PORT").unwrap_or("6379".into())
    ))?;
    if let Ok(password) = std::env::var("REDIS_PASSWORD")
        && !password.is_empty()
    {
        url.set_password(Some(&password))
            .map_err(|_| anyhow::anyhow!("bad Redis URL"))?
    }
    Ok(redis::Client::open(url.as_str())?)
}
#[tokio::main]
async fn main() -> Result<()> {
    if std::env::var("SSL_ENABLED").is_ok_and(|v| v.eq_ignore_ascii_case("true")) {
        bail!(
            "SSL_ENABLED=true is unsupported; terminate TLS at the reverse proxy and set SSL_ENABLED=false"
        )
    }
    let app = App {
        db: redis::aio::ConnectionManager::new(redis_client()?).await?,
        ca: Arc::new(Authority::from_env()?),
    };
    let port = std::env::var("SERVER_PORT").unwrap_or("8083".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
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
    fn rejects_unbounded_or_malformed_configuration() {
        let mut config: Configuration =
            serde_json::from_value(json!({"personalCode":"12345","delaySeconds":0})).unwrap();
        assert!(config.validate());
        config.delay_seconds = Some(300);
        assert!(!config.validate());
        config.delay_seconds = None;
        config.country = Some("E<".into());
        assert!(!config.validate());
        assert!(!valid_code("*"));
        assert!(!valid_id("*"));
    }
}

#[cfg(test)]
fn test_authority() -> Authority {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{
            X509, X509NameBuilder,
            extension::{BasicConstraints, KeyUsage},
        },
    };
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Disposable test CA")
        .unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(
        BigNum::from_u32(1)
            .unwrap()
            .to_asn1_integer()
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    b.set_not_after(Asn1Time::days_from_now(1).unwrap().as_ref())
        .unwrap();
    b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    b.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .unwrap(),
    )
    .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    Authority {
        cert: b.build(),
        key,
    }
}
#[cfg(test)]
mod integration {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    async fn request(app: &Router, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    #[tokio::test]
    #[ignore = "requires REDIS_TEST_URL pointing at disposable Redis"]
    async fn mock_protocol_round_trip_and_ttl() {
        let db = redis::aio::ConnectionManager::new(
            redis::Client::open(std::env::var("REDIS_TEST_URL").expect("REDIS_TEST_URL")).unwrap(),
        )
        .await
        .unwrap();
        let authority = test_authority();
        let ca_cert = authority.cert.clone();
        let app = router(App {
            db: db.clone(),
            ca: Arc::new(authority),
        });
        let code = format!("TEST{}", now());
        let (status, _) = request(
            &app,
            "POST",
            &format!("/mock-config/{code}/OK?delaySeconds=0"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for (mid, hash_type, md) in [
            (true, "SHA256", openssl::hash::MessageDigest::sha256()),
            (false, "SHA512", openssl::hash::MessageDigest::sha512()),
        ] {
            let path = if mid {
                "/mid-api/authentication".into()
            } else {
                format!("/authentication/etsi/PNOEE-{code}")
            };
            let digest = openssl::hash::hash(md, b"round trip challenge").unwrap();
            let(status,start)=request(&app,"POST",&path,json!({"hash":STANDARD.encode(digest),"hashType":hash_type,"nationalIdentityNumber":code})).await;
            assert_eq!(status, StatusCode::OK);
            let id = start["sessionID"].as_str().unwrap();
            let path = if mid {
                format!("/mid-api/authentication/session/{id}")
            } else {
                format!("/session/{id}")
            };
            let (status, response) = request(&app, "GET", &path, Value::Null).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(response["state"], "COMPLETE");
            let cert = if mid {
                response["cert"].as_str().unwrap()
            } else {
                response["cert"]["value"].as_str().unwrap()
            };
            let cert = openssl::x509::X509::from_der(&STANDARD.decode(cert).unwrap()).unwrap();
            assert!(cert.verify(&ca_cert.public_key().unwrap()).unwrap());
            let key = cert.public_key().unwrap();
            let mut verify = openssl::sign::Verifier::new(md, &key).unwrap();
            verify.update(b"round trip challenge").unwrap();
            assert!(
                verify
                    .verify(
                        &STANDARD
                            .decode(response["signature"]["value"].as_str().unwrap())
                            .unwrap()
                    )
                    .unwrap()
            );
            let mut con = db.clone();
            let ttl: i64 = con.ttl(format!("rust:mock:session:{id}")).await.unwrap();
            assert!((1..=300).contains(&ttl));
            let cross = if mid {
                format!("/session/{id}")
            } else {
                format!("/mid-api/authentication/session/{id}")
            };
            assert_eq!(
                request(&app, "GET", &cross, Value::Null).await.0,
                StatusCode::NOT_FOUND
            );
        }
        request(
            &app,
            "POST",
            &format!("/mock-config/{code}/USER_REFUSED?delaySeconds=0"),
            json!({}),
        )
        .await;
        let (_, start) = request(
            &app,
            "POST",
            "/mid-api/authentication",
            json!({"hash":STANDARD.encode([0;32]),"nationalIdentityNumber":code}),
        )
        .await;
        let (_, response) = request(
            &app,
            "GET",
            &format!(
                "/mid-api/authentication/session/{}",
                start["sessionID"].as_str().unwrap()
            ),
            Value::Null,
        )
        .await;
        assert_eq!(response["result"], "USER_REFUSED");
        assert!(response.get("signature").is_none());
        request(
            &app,
            "POST",
            &format!("/mock-config/{code}/TIMEOUT?delaySeconds=20"),
            json!({}),
        )
        .await;
        let (_, start) = request(
            &app,
            "POST",
            "/mid-api/authentication",
            json!({"hash":STANDARD.encode([0;32]),"nationalIdentityNumber":code}),
        )
        .await;
        let (_, response) = request(
            &app,
            "GET",
            &format!(
                "/mid-api/authentication/session/{}",
                start["sessionID"].as_str().unwrap()
            ),
            Value::Null,
        )
        .await;
        assert_eq!(response["state"], "RUNNING");
        assert_eq!(
            request(
                &app,
                "POST",
                "/mid-api/authentication",
                json!({"hash":STANDARD.encode([0;31]),"nationalIdentityNumber":code})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
}
