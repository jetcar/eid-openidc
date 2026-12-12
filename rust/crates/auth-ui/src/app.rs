use crate::{
    AuthReply, Generation, append_query, country_from_dial, dial_from_country, request_url,
    return_uri, safe_redirect, valid_personal_code, valid_phone,
};
use gloo_net::http::Request;
use gloo_timers::future::TimeoutFuture;
use js_sys::{Function, JSON, Promise, Reflect};
use std::{cell::RefCell, rc::Rc};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    FormData, HtmlElement, HtmlFormElement, HtmlInputElement, HtmlSelectElement, KeyboardEvent,
    SubmitEvent,
};
use yew::prelude::*;

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Card,
    Mobile,
    Smart,
}
impl Method {
    fn id(self) -> &'static str {
        match self {
            Self::Card => "IdCard",
            Self::Mobile => "MobileId",
            Self::Smart => "SmartId",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Card => "ID-card",
            Self::Mobile => "Mobile-ID",
            Self::Smart => "Smart-ID",
        }
    }
    fn detail(self) -> &'static str {
        match self {
            Self::Card => "Card reader",
            Self::Mobile => "SIM-based",
            Self::Smart => "Mobile app",
        }
    }
    fn index(self) -> usize {
        match self {
            Self::Card => 0,
            Self::Mobile => 1,
            Self::Smart => 2,
        }
    }
    fn from_id(id: &str) -> Self {
        match id {
            "MobileId" => Self::Mobile,
            "SmartId" => Self::Smart,
            _ => Self::Card,
        }
    }
}
const METHODS: [Method; 3] = [Method::Card, Method::Mobile, Method::Smart];

fn method_icon(method: Method) -> Html {
    match method {
        Method::Card => {
            html! { <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="3"/><circle cx="8" cy="10" r="1.5"/><path d="M6 15h4m4-5h4m-4 4h4"/></svg> }
        }
        Method::Mobile => {
            html! { <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="2" width="12" height="20" rx="3"/><path d="M10 18h4M10 6h4m-4 4h4"/></svg> }
        }
        Method::Smart => {
            html! { <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="2" width="12" height="20" rx="3"/><path d="M10 18h4m-5-8 2 2 4-4"/></svg> }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Idle,
    Starting,
    Waiting,
    Complete,
    Error,
}
#[derive(Clone, PartialEq)]
struct Model {
    method: Method,
    phase: Phase,
    country: String,
    personal: String,
    phone: String,
    code: String,
    status: String,
}
impl Default for Model {
    fn default() -> Self {
        let method = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("activeTab").ok().flatten())
            .map(|s| Method::from_id(&s))
            .unwrap_or(Method::Card);
        Self {
            method,
            phase: Phase::Idle,
            country: "Estonia".into(),
            personal: String::new(),
            phone: String::new(),
            code: String::new(),
            status: String::new(),
        }
    }
}
struct Mutation(Box<dyn FnOnce(&mut Model)>);
impl Reducible for Model {
    type Action = Mutation;
    fn reduce(self: Rc<Self>, action: Self::Action) -> Rc<Self> {
        let mut next = (*self).clone();
        (action.0)(&mut next);
        Rc::new(next)
    }
}

fn window_query() -> String {
    web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default()
}
fn nav(url: &str) {
    if safe_redirect(url)
        && let Some(w) = web_sys::window()
    {
        let _ = w.location().set_href(url);
    }
}
fn update(model: &UseReducerHandle<Model>, f: impl FnOnce(&mut Model) + 'static) {
    model.dispatch(Mutation(Box::new(f)));
}
fn current(generation: &Rc<RefCell<Generation>>, id: u64) -> bool {
    generation.borrow().is_current(id)
}
fn api_url(path: &str, query: &str) -> String {
    append_query(path, query)
}
enum ApiError {
    Terminal(String),
    Transient(String),
}
impl ApiError {
    fn message(self) -> String {
        match self {
            Self::Terminal(s) | Self::Transient(s) => s,
        }
    }
}
async fn parse_reply(response: gloo_net::http::Response) -> Result<AuthReply, ApiError> {
    let status = response.status();
    let data: Result<AuthReply, _> = response.json().await;
    if status >= 400 {
        let message = data
            .as_ref()
            .ok()
            .and_then(|d| d.error.clone())
            .unwrap_or_else(|| format!("Server error: {status}"));
        return Err(if status < 500 {
            ApiError::Terminal(message)
        } else {
            ApiError::Transient(message)
        });
    }
    data.map_err(|_| ApiError::Terminal("Invalid server response".into()))
}
async fn get(path: &str, query: &str) -> Result<AuthReply, ApiError> {
    let response = Request::get(&api_url(path, query))
        .send()
        .await
        .map_err(|_| ApiError::Transient("Error contacting backend".into()))?;
    parse_reply(response).await
}
async fn post(path: &str, query: &str, body: Option<&str>) -> Result<AuthReply, ApiError> {
    let url = api_url(path, query);
    let response = if let Some(body) = body {
        Request::post(&url)
            .header("Content-Type", "application/json")
            .body(body)
            .map_err(|_| ApiError::Terminal("Invalid request".into()))?
            .send()
            .await
    } else {
        Request::post(&url).send().await
    }
    .map_err(|_| ApiError::Transient("Error contacting backend".into()))?;
    parse_reply(response).await
}
fn field(form: &FormData, key: &str) -> String {
    form.get(key)
        .as_string()
        .unwrap_or_default()
        .trim()
        .to_owned()
}
fn set_error(model: &UseReducerHandle<Model>, message: String) {
    update(model, move |m| {
        m.phase = Phase::Error;
        m.status = message;
    });
}

async fn poll(
    method: Method,
    session: String,
    query: String,
    generation: Rc<RefCell<Generation>>,
    id: u64,
    model: UseReducerHandle<Model>,
) {
    let path = if method == Method::Mobile {
        "mobileid/check"
    } else {
        "smartid/check"
    };
    let deadline = js_sys::Date::now() + 300_000.0;
    let mut transient_errors = 0;
    loop {
        if !current(&generation, id) {
            return;
        }
        if js_sys::Date::now() >= deadline {
            set_error(&model, "Authentication timed out. Please try again.".into());
            return;
        }
        let url_query = form_urlencoded::Serializer::new(String::new())
            .append_pair("sessionId", &session)
            .finish();
        let result = get(&request_url(path, &url_query, &query), "").await;
        if !current(&generation, id) {
            return;
        }
        match result {
            Ok(data) if data.error.is_some() => {
                set_error(&model, format!("Error: {}", data.error.unwrap()));
                return;
            }
            Ok(data) if data.complete == Some(true) => {
                update(&model, |m| {
                    m.phase = Phase::Complete;
                    m.status = "Authentication complete!".into();
                });
                if let Some(url) = data.redirect_url {
                    nav(&url);
                }
                return;
            }
            Ok(_) => {
                transient_errors = 0;
                update(&model, |m| {
                    m.status = "Waiting for authentication...".into()
                });
            }
            Err(ApiError::Terminal(message)) => {
                set_error(&model, message);
                return;
            }
            Err(ApiError::Transient(message)) => {
                transient_errors += 1;
                if transient_errors >= 5 {
                    set_error(&model, message);
                    return;
                }
                update(&model, |m| {
                    m.status = "Error checking status. Retrying…".into()
                });
            }
        }
        TimeoutFuture::new(4_000).await;
    }
}

struct PhoneSubmission {
    method: Method,
    country: String,
    personal: String,
    phone: String,
}
async fn start_phone(
    submission: PhoneSubmission,
    query: String,
    generation: Rc<RefCell<Generation>>,
    id: u64,
    model: UseReducerHandle<Model>,
) {
    let PhoneSubmission {
        method,
        country,
        personal,
        phone,
    } = submission;
    let params = if method == Method::Mobile {
        form_urlencoded::Serializer::new(String::new())
            .append_pair("personalCode", &personal)
            .append_pair("phoneNumber", &phone)
            .append_pair("countryCode", dial_from_country(&country))
            .finish()
    } else {
        form_urlencoded::Serializer::new(String::new())
            .append_pair("country", &country)
            .append_pair("personalCode", &personal)
            .finish()
    };
    let path = if method == Method::Mobile {
        "mobileid/start"
    } else {
        "smartid/start"
    };
    let result = post(&request_url(path, &params, &query), "", None).await;
    if !current(&generation, id) {
        return;
    }
    match result {
        Ok(data) if data.error.is_some() => {
            set_error(&model, format!("Error: {}", data.error.unwrap()))
        }
        Ok(data) if data.session_id.is_some() => {
            let session = data.session_id.unwrap();
            update(&model, move |m| {
                m.phase = Phase::Waiting;
                m.code = data.code.unwrap_or_default();
                m.status.clear();
            });
            poll(method, session, query, generation, id, model).await;
        }
        Ok(_) => set_error(
            &model,
            format!("Failed to start {} authentication.", method.label()),
        ),
        Err(error) => set_error(&model, error.message()),
    }
}

async fn authenticate_web_eid(nonce: &str) -> Result<JsValue, String> {
    let window = web_sys::window().ok_or("Browser unavailable")?;
    let bridge = Reflect::get(window.as_ref(), &JsValue::from_str("eidAuthenticate"))
        .map_err(|_| "Web eID is unavailable")?
        .dyn_into::<Function>()
        .map_err(|_| "Web eID is unavailable")?;
    let lang = window.navigator().language().unwrap_or_else(|| "en".into());
    let result = bridge
        .call2(
            &JsValue::NULL,
            &JsValue::from_str(nonce),
            &JsValue::from_str(&lang.chars().take(2).collect::<String>()),
        )
        .map_err(|e| js_error(e, "Web eID authentication failed"))?;
    let promise = result
        .dyn_into::<Promise>()
        .map_err(|_| "Invalid Web eID response")?;
    JsFuture::from(promise)
        .await
        .map_err(|e| js_error(e, "Web eID authentication failed"))
}
fn js_error(error: JsValue, fallback: &str) -> String {
    Reflect::get(&error, &JsValue::from_str("message"))
        .ok()
        .and_then(|x| x.as_string())
        .unwrap_or_else(|| fallback.into())
}
async fn start_card(
    query: String,
    generation: Rc<RefCell<Generation>>,
    id: u64,
    model: UseReducerHandle<Model>,
) {
    let challenge = get("idlogin/challenge", &query).await;
    if !current(&generation, id) {
        return;
    }
    let challenge = match challenge {
        Ok(value) => value,
        Err(error) => {
            set_error(&model, error.message());
            return;
        }
    };
    let Some(nonce) = challenge.nonce else {
        set_error(&model, "Invalid challenge response".into());
        return;
    };
    update(&model, |m| m.phase = Phase::Waiting);
    let token = authenticate_web_eid(&nonce).await;
    if !current(&generation, id) {
        return;
    }
    let token = match token {
        Ok(value) => value,
        Err(error) => {
            set_error(&model, error);
            return;
        }
    };
    let Some(token_json) = JSON::stringify(&token).ok().and_then(|x| x.as_string()) else {
        set_error(&model, "Invalid Web eID token".into());
        return;
    };
    let body = format!("{{\"authToken\":{token_json}}}");
    let session_query = challenge
        .session_id
        .map(|session| {
            form_urlencoded::Serializer::new(String::new())
                .append_pair("sessionId", &session)
                .finish()
        })
        .unwrap_or_default();
    let result = post(
        &request_url("idlogin/login", &session_query, &query),
        "",
        Some(&body),
    )
    .await;
    if !current(&generation, id) {
        return;
    }
    match result {
        Ok(data) if data.redirect_url.is_some() => {
            update(&model, |m| m.phase = Phase::Complete);
            nav(&data.redirect_url.unwrap());
        }
        Ok(data) => set_error(
            &model,
            data.error.unwrap_or_else(|| "Web eID login failed".into()),
        ),
        Err(error) => set_error(&model, error.message()),
    }
}

#[function_component(App)]
pub fn app() -> Html {
    let model = use_reducer(Model::default);
    let generation = use_mut_ref(Generation::default);
    let tab_refs = use_memo((), |_| {
        [NodeRef::default(), NodeRef::default(), NodeRef::default()]
    });
    let query = window_query();
    let return_to = return_uri(&query);
    let change_tab = {
        let model = model.clone();
        let generation = generation.clone();
        Callback::from(move |method: Method| {
            generation.borrow_mut().advance();
            update(&model, move |m| {
                m.method = method;
                m.phase = Phase::Idle;
                m.code.clear();
                m.status.clear();
            });
            if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten())
            {
                let _ = storage.set_item("activeTab", method.id());
            }
        })
    };
    let onsubmit = {
        let model = model.clone();
        let generation = generation.clone();
        let query = query.clone();
        Callback::from(move |event: SubmitEvent| {
            event.prevent_default();
            if matches!(
                model.phase,
                Phase::Starting | Phase::Waiting | Phase::Complete
            ) {
                return;
            }
            let Some(form) = event
                .target()
                .and_then(|target| target.dyn_into::<HtmlFormElement>().ok())
            else {
                return;
            };
            let Ok(values) = FormData::new_with_form(&form) else {
                return;
            };
            let personal = field(&values, "personalCode");
            let phone = field(&values, "phoneNumber");
            let country = if model.method == Method::Mobile {
                country_from_dial(&field(&values, "countryCode")).to_owned()
            } else {
                field(&values, "country")
            };
            if !valid_personal_code(&personal)
                || (model.method == Method::Mobile && !valid_phone(&phone))
            {
                set_error(&model, "Please complete the required fields.".into());
                return;
            }
            let id = generation.borrow_mut().advance();
            let method = model.method;
            let (country_for_state, personal_for_state, phone_for_state) =
                (country.clone(), personal.clone(), phone.clone());
            update(&model, move |m| {
                m.country = country_for_state;
                m.personal = personal_for_state;
                m.phone = phone_for_state;
                m.phase = Phase::Starting;
                m.status.clear();
                m.code.clear();
            });
            spawn_local(start_phone(
                PhoneSubmission {
                    method,
                    country,
                    personal,
                    phone,
                },
                query.clone(),
                generation.clone(),
                id,
                model.clone(),
            ));
        })
    };
    let on_card = {
        let model = model.clone();
        let generation = generation.clone();
        let query = query.clone();
        Callback::from(move |_| {
            if matches!(
                model.phase,
                Phase::Starting | Phase::Waiting | Phase::Complete
            ) {
                return;
            }
            let id = generation.borrow_mut().advance();
            update(&model, |m| {
                m.phase = Phase::Starting;
                m.status.clear();
            });
            spawn_local(start_card(
                query.clone(),
                generation.clone(),
                id,
                model.clone(),
            ));
        })
    };
    let cancel = {
        let model = model.clone();
        let generation = generation.clone();
        Callback::from(move |event: MouseEvent| {
            event.prevent_default();
            generation.borrow_mut().advance();
            update(&model, |m| {
                m.phase = Phase::Idle;
                m.code.clear();
                m.status = "Authentication cancelled".into();
            });
        })
    };
    let on_return = {
        let generation = generation.clone();
        let return_to = return_to.clone();
        Callback::from(move |_| {
            generation.borrow_mut().advance();
            if let Some(uri) = &return_to {
                nav(uri);
            }
        })
    };
    let on_country = {
        let model = model.clone();
        Callback::from(move |e: Event| {
            let input: HtmlSelectElement = e.target_unchecked_into();
            let value = input.value();
            update(&model, move |m| {
                m.country = if value.starts_with('+') {
                    country_from_dial(&value).into()
                } else {
                    value
                }
            });
        })
    };
    let on_personal = {
        let model = model.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            let value = input.value();
            update(&model, move |m| m.personal = value);
        })
    };
    let on_phone = {
        let model = model.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            let value = input.value();
            update(&model, move |m| m.phone = value);
        })
    };
    let busy = matches!(
        model.phase,
        Phase::Starting | Phase::Waiting | Phase::Complete
    );
    let waiting = matches!(model.phase, Phase::Starting | Phase::Waiting);
    html! {
      <div class="auth-page">
        <header class="site-header"><div class="brand" aria-label="eID Identity"><span class="brand-mark" aria-hidden="true">{"e"}</span><span>{"eID"}<span class="brand-separator">{" / "}</span><span class="brand-caption">{"Identity"}</span></span></div><span class="header-caption">{"Electronic identification"}</span></header>
        <main class="auth-layout">
          <section class="welcome" aria-labelledby="welcome-title"><p class="eyebrow"><span></span>{" YOUR DIGITAL IDENTITY"}</p><h1 id="welcome-title">{"You are the key."}</h1><p class="welcome-description">{"Sign in with your electronic identity."}<br/>{" A familiar method. A simple next step."}</p><div class="identity-art" aria-hidden="true"><div class="orbit orbit-one"></div><div class="orbit orbit-two"></div><div class="identity-card"><div class="art-card-top"><span>{"eID"}</span><span class="chip">{"▦"}</span></div><div class="art-person"><span class="person-head"></span><span class="person-body"></span></div><div class="art-lines"><span></span><span></span></div><div class="art-card-bottom">{"DIGITAL IDENTITY"}<span>{"•••• ••••"}</span></div></div><div class="art-check">{"✓"}</div><span class="orbit-dot"></span></div><p class="welcome-note">{"Your identity. Your confirmation."}</p></section>
          <section class="login-card" aria-labelledby="login-title"><div class="card-heading"><p class="eyebrow">{"WELCOME"}</p><h2 id="login-title">{"Let’s sign you in"}</h2><p>{"Choose how you’d like to identify yourself."}</p></div>
            <div class="method-tabs" role="tablist" aria-label="Sign-in method">{for METHODS.iter().copied().map(|method| {
                let selected = model.method == method; let change_tab = change_tab.clone(); let key_change = change_tab.clone(); let refs = tab_refs.clone();
                let onkeydown = Callback::from(move |e: KeyboardEvent| { let next = match e.key().as_str() { "ArrowRight" => Some((method.index()+1)%3), "ArrowLeft" => Some((method.index()+2)%3), "Home" => Some(0), "End" => Some(2), _ => None }; if let Some(index) = next { e.prevent_default(); key_change.emit(METHODS[index]); if let Some(button) = refs[index].cast::<HtmlElement>() { let _ = button.focus(); } } });
                html! { <button key={method.id()} ref={tab_refs[method.index()].clone()} id={format!("tab-{}",method.id())} type="button" role="tab" aria-selected={selected.to_string()} aria-controls={format!("panel-{}",method.id())} tabindex={if selected { "0" } else { "-1" }} onclick={Callback::from(move |_| change_tab.emit(method))} onkeydown={onkeydown}>{method_icon(method)}<span class="method-label">{method.label()}</span><span class="method-detail">{method.detail()}</span></button> }
            })}</div>
            <div class="method-panel" id={format!("panel-{}",model.method.id())} role="tabpanel" aria-labelledby={format!("tab-{}",model.method.id())} tabindex="0">
              <h3>{format!("Sign in with {}", model.method.label())}</h3>
              <p class="method-description">{match model.method { Method::Card => "Keep your ID-card and PIN1 ready.", Method::Mobile => "Use the phone number linked to your Mobile-ID.", Method::Smart => "Use your personal code and confirm in the Smart-ID app." }}</p>
              {if model.method == Method::Card { html! { <ol class="setup-steps"><li><span class="step-number">{"1"}</span><div><strong>{"Connect your card"}</strong><small>{"Insert your ID-card into the card reader."}</small></div></li><li><span class="step-number">{"2"}</span><div><strong>{"Confirm it’s you"}</strong><small>{"Continue, then enter PIN1 in the Web eID window."}</small></div></li></ol> } } else { Html::default() }}
              {if model.phase == Phase::Waiting && !model.code.is_empty() { html! { <div class="verification" role="status"><span class="verification-label">{"VERIFICATION CODE"}</span><strong class="verification-code">{&model.code}</strong><p>{"Check that this code matches the one on your phone before entering your PIN1."}</p></div> } } else { Html::default() }}
              {if !model.status.is_empty() { html! { <p class={classes!("auth-status", if model.phase == Phase::Error { "error" } else { "" })} role={if model.phase == Phase::Error { "alert" } else { "status" }}>{&model.status}</p> } } else { Html::default() }}
              {if model.phase == Phase::Starting { html! { <p class="auth-status" role="status">{"Starting authentication…"}</p> } } else { Html::default() }}
              {if model.method == Method::Card { html! { <div class="actions"><button class="primary-button" type="button" onclick={on_card} disabled={busy}>{if model.phase == Phase::Waiting { "Waiting for ID-card…" } else if model.phase == Phase::Complete { "Signed in" } else { "Continue →" }}</button>{if return_to.is_some() { html! { <button class="return-button" type="button" onclick={on_return.clone()}>{"← Return to service"}</button> } } else { Html::default() }}</div> } } else { html! {
                <form class="auth-form" onsubmit={onsubmit}>
                  {if model.method == Method::Smart { html! { <div class="field"><label for="smart-country">{"Country"}</label><select id="smart-country" name="country" value={model.country.clone()} onchange={on_country.clone()} disabled={busy}><option value="Estonia" selected={model.country == "Estonia"}>{"Estonia"}</option><option value="Latvia" selected={model.country == "Latvia"}>{"Latvia"}</option><option value="Lithuania" selected={model.country == "Lithuania"}>{"Lithuania"}</option></select></div> } } else { Html::default() }}
                  <div class="field"><label for="personal-code">{"Personal code"}</label><input id="personal-code" name="personalCode" type="text" inputmode="numeric" autocomplete="off" placeholder="Enter your personal code" value={model.personal.clone()} oninput={on_personal} required=true pattern={r".*\S.*"} disabled={busy} aria-describedby="code-hint"/><span id="code-hint" class="field-hint">{"Your national identification number."}</span></div>
                  {if model.method == Method::Mobile { html! { <div class="field"><label for="mobile-phone">{"Phone number"}</label><div class="phone-inputs"><select name="countryCode" aria-label="Phone country code" value={dial_from_country(&model.country)} onchange={on_country} disabled={busy} autocomplete="tel-country-code"><option value="+372" selected={model.country == "Estonia"}>{"+372 EE"}</option><option value="+371" selected={model.country == "Latvia"}>{"+371 LV"}</option><option value="+370" selected={model.country == "Lithuania"}>{"+370 LT"}</option></select><input id="mobile-phone" name="phoneNumber" type="tel" autocomplete="tel-national" placeholder="Phone number" value={model.phone.clone()} oninput={on_phone} required=true pattern={r".*\S.*"} disabled={busy}/></div></div> } } else { Html::default() }}
                  <div class="actions">{if waiting { html! { <button key="cancel" class="secondary-button" type="button" onclick={cancel}>{"Cancel authentication"}</button> } } else { html! { <button key="submit" class="primary-button" type="submit" disabled={busy}>{if model.phase == Phase::Complete { "Signed in" } else { "Continue →" }}</button> } }}{if return_to.is_some() { html! { <button class="return-button" type="button" onclick={on_return}>{"← Return to service"}</button> } } else { Html::default() }}</div>
                </form> }}}
            </div>
            <div class="card-footnote"><span aria-hidden="true">{"♧"}</span>{"Confirm only the sign-in you started."}</div>
          </section>
        </main><footer class="site-footer"><span>{"eID · Electronic identity"}</span><span>{"ID-card / Mobile-ID / Smart-ID"}</span></footer>
      </div>
    }
}
