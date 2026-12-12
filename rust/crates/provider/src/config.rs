use crate::{keys::Keys, model::Client, store::Store};
use anyhow::{Context, Result};
use eid_crypto::Trust;
use std::{env, fs, sync::Arc, time::Duration};

pub struct State {
    pub clients: Vec<Client>,
    pub issuer: String,
    pub origin: String,
    pub public_path: String,
    pub store: Store,
    pub keys: Keys,
    pub mid: Upstream,
    pub smart: Upstream,
    pub web_trust: Trust,
    pub static_dir: String,
}
pub struct Upstream {
    pub url: String,
    pub uuid: String,
    pub name: String,
    pub http: reqwest::Client,
    pub trust: Trust,
    pub level: String,
}
pub fn setting(name: &str, fallback: &str) -> String {
    env::var(name).unwrap_or_else(|_| fallback.into())
}
pub fn bytes(path: &str) -> Result<Vec<u8>> {
    fs::read(path.strip_prefix("file:").unwrap_or(path))
        .with_context(|| format!("Cannot read configured file {path}"))
}
fn upstream(prefix: &str, default_url: &str) -> Result<Upstream> {
    let path = setting(
        &format!("{prefix}_TRUST_STORE_PATH"),
        "../eid-oidc-provider/config/smartid_mock.p12",
    );
    let password = setting(&format!("{prefix}_TRUST_STORE_PASSWORD"), "changeit");
    let trust = Trust::from_pkcs12(&bytes(&path)?, &password, false)?;
    let api_path = setting(&format!("{prefix}_API_TRUST_STORE_PATH"), &path);
    let api_password = setting(&format!("{prefix}_API_TRUST_STORE_PASSWORD"), &password);
    let pkcs = openssl::pkcs12::Pkcs12::from_der(&bytes(&api_path)?)?.parse2(&api_password)?;
    let mut http = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(cert) = pkcs.cert {
        http = http.add_root_certificate(reqwest::Certificate::from_der(&cert.to_der()?)?);
    }
    if let Some(certs) = pkcs.ca {
        for cert in certs {
            http = http.add_root_certificate(reqwest::Certificate::from_der(&cert.to_der()?)?);
        }
    }
    Ok(Upstream {
        url: setting(&format!("{prefix}_HOST_URL"), default_url)
            .trim_end_matches('/')
            .into(),
        uuid: setting(
            &format!("{prefix}_RELYING_PARTY_UUID"),
            "00000000-0000-0000-0000-000000000000",
        ),
        name: setting(&format!("{prefix}_RELYING_PARTY_NAME"), "DEMO"),
        http: http.build()?,
        trust,
        level: setting("SMARTID_CERTIFICATE_LEVEL", "QUALIFIED"),
    })
}
impl State {
    pub async fn load() -> Result<Arc<Self>> {
        anyhow::ensure!(
            setting("SSL_ENABLED", "false") == "false",
            "Rust services use HTTP behind the TLS reverse proxy; set SSL_ENABLED=false and keep ports private"
        );
        let issuer = setting("OIDC_ISSUER", "https://localhost/eid-oidc-provider")
            .trim_end_matches('/')
            .to_owned();
        let u = url::Url::parse(&issuer)?;
        anyhow::ensure!(
            matches!(u.scheme(), "https" | "http")
                && u.query().is_none()
                && u.fragment().is_none()
                && u.username().is_empty()
                && u.password().is_none(),
            "Invalid OIDC_ISSUER"
        );
        let origin = u.origin().ascii_serialization();
        let public_path = u.path().trim_end_matches('/').to_owned();
        let data: serde_json::Value = serde_json::from_slice(&bytes(&setting(
            "OIDC_CLIENTS_CONFIG",
            "../eid-oidc-provider/config/oidc-clients.json",
        ))?)?;
        let clients: Vec<Client> = serde_json::from_value(data["clients"].clone())?;
        anyhow::ensure!(!clients.is_empty(), "No OIDC clients configured");
        let mut ids = std::collections::HashSet::new();
        for c in &clients {
            anyhow::ensure!(
                !c.client_id.is_empty()
                    && !c.client_secret.is_empty()
                    && ids.insert(c.client_id.clone()),
                "Empty or duplicate client credentials"
            );
        }
        let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| {
            format!(
                "redis://{}:{}/",
                setting("REDIS_HOST", "127.0.0.1"),
                setting("REDIS_PORT", "6379")
            )
        });
        let mut redis_url = url::Url::parse(&redis_url)?;
        if let Ok(p) = env::var("REDIS_PASSWORD")
            && !p.is_empty()
        {
            redis_url
                .set_password(Some(&p))
                .map_err(|_| anyhow::anyhow!("Invalid Redis URL"))?;
        }
        let keys = Keys::from_pkcs12(
            &bytes(&setting(
                "SSL_KEYSTORE_PATH",
                "../eid-oidc-provider/config/keystore.p12",
            ))?,
            &setting("KEY_STORE_PASSWORD", "changeit"),
        )?;
        let mut web_trust = Trust::from_pkcs12(
            &bytes(&setting(
                "WEBEID_CA_KEYSTORE_PATH",
                "../eid-oidc-provider/config/smartid_mock.p12",
            ))?,
            &setting("WEBEID_CA_KEYSTORE_PASSWORD", "changeit"),
            false,
        )?;
        if setting("WEBEID_OCSP_ENABLED", "false") == "true" {
            let responder = setting("WEBEID_OCSP_URL", "");
            web_trust = web_trust.with_ocsp(eid_crypto::OcspOptions {
                responder_url: if responder.is_empty() {
                    None
                } else {
                    Some(responder)
                },
                timeout: Duration::from_secs(setting("WEBEID_OCSP_TIMEOUT", "5").parse()?),
                ..Default::default()
            })?;
        }
        Ok(Arc::new(Self {
            clients,
            issuer,
            origin,
            public_path,
            keys,
            store: Store::connect(redis_url.as_str()).await?,
            mid: upstream("MID", "http://eid-mock:8083/mid-api")?,
            smart: upstream("SMARTID", "http://eid-mock:8083")?,
            web_trust,
            static_dir: setting("STATIC_DIR", "ui/dist"),
        }))
    }
}
