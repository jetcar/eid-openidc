use serde::Deserialize;

pub fn append_query(path: &str, query: &str) -> String {
    let query = query.trim_start_matches('?');
    if query.is_empty() {
        return path.to_owned();
    }
    format!(
        "{}{}{}",
        path,
        if path.contains('?') { '&' } else { '?' },
        query
    )
}

pub fn request_url(path: &str, operation_params: &str, oidc_query: &str) -> String {
    append_query(&append_query(path, operation_params), oidc_query)
}

pub fn return_uri(query: &str) -> Option<String> {
    let params: Vec<(String, String)> =
        form_urlencoded::parse(query.trim_start_matches('?').as_bytes())
            .into_owned()
            .collect();
    params
        .iter()
        .rev()
        .find(|(k, v)| k == "redirect_uri" && !v.is_empty())
        .map(|(_, v)| v.clone())
        .filter(|uri| safe_redirect(uri))
}

pub fn safe_redirect(uri: &str) -> bool {
    let uri = uri.trim();
    if uri.is_empty() || uri.chars().any(|c| c.is_control() || c == '\\') || uri.starts_with("//") {
        return false;
    }
    if uri.starts_with('/') || uri.starts_with('#') || uri.starts_with('?') {
        return true;
    }
    matches!(url::Url::parse(uri), Ok(parsed) if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() && parsed.username().is_empty() && parsed.password().is_none())
}

pub fn valid_personal_code(value: &str) -> bool {
    !value.trim().is_empty()
}
pub fn valid_phone(value: &str) -> bool {
    !value.trim().is_empty()
}

#[derive(Default)]
pub struct Generation(u64);
impl Generation {
    pub fn advance(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
    pub fn is_current(&self, id: u64) -> bool {
        self.0 == id
    }
}

pub fn country_from_dial(value: &str) -> &'static str {
    match value {
        "+371" => "Latvia",
        "+370" => "Lithuania",
        _ => "Estonia",
    }
}
pub fn dial_from_country(value: &str) -> &'static str {
    match value {
        "Latvia" => "+371",
        "Lithuania" => "+370",
        _ => "+372",
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthReply {
    pub session_id: Option<String>,
    pub nonce: Option<String>,
    pub code: Option<String>,
    pub complete: Option<bool>,
    pub redirect_url: Option<String>,
    pub error: Option<String>,
}

#[cfg(target_arch = "wasm32")]
mod app;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn run() {
    yew::Renderer::<app::App>::new().render();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn query_forwarding() {
        assert_eq!(
            append_query("smartid/start?a=1", "?client_id=x&state=y"),
            "smartid/start?a=1&client_id=x&state=y"
        );
    }
    #[test]
    fn all_auth_requests_keep_operation_and_oidc_parameters_separate() {
        assert_eq!(
            request_url(
                "smartid/start",
                "country=Estonia&personalCode=123",
                "?client_id=x&state=y"
            ),
            "smartid/start?country=Estonia&personalCode=123&client_id=x&state=y"
        );
        assert_eq!(
            request_url("mobileid/check", "sessionId=abc", "?client_id=x"),
            "mobileid/check?sessionId=abc&client_id=x"
        );
        assert_eq!(
            request_url("idlogin/login", "sessionId=abc", "?client_id=x"),
            "idlogin/login?sessionId=abc&client_id=x"
        );
    }
    #[test]
    fn registered_return_parameter_and_safety() {
        assert_eq!(
            return_uri("redirectUrl=%2Ffour&return_uri=%2Fone&redirect_uri=%2Fregistered"),
            Some("/registered".into())
        );
        assert_eq!(return_uri("return_uri=%2Fspoofed"), None);
        assert_eq!(return_uri("redirect_uri=javascript%3Aalert%281%29"), None);
        assert!(!safe_redirect("//evil.example"));
        assert!(safe_redirect("https://service.example/finish"));
    }
    #[test]
    fn countries_and_validation() {
        assert_eq!(country_from_dial("+371"), "Latvia");
        assert_eq!(dial_from_country("Lithuania"), "+370");
        assert!(!valid_personal_code(" \t"));
        assert!(!valid_phone(" "));
    }
    #[test]
    fn cancellation_invalidates_in_flight_response() {
        let mut generation = Generation::default();
        let started = generation.advance();
        assert!(generation.is_current(started));
        generation.advance();
        assert!(!generation.is_current(started));
    }
}
