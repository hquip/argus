//! Single sign-on through OpenID Connect, SAML 2.0 and LDAP, configured per tenant.

mod ldap;
mod oidc;
mod saml;

use crate::auth::{random_hex, Actor, AuditDetail, Role};
use crate::db::{Kind, DEFAULT_TENANT};
use crate::store::now;
use crate::tenant::Tenant;
use crate::{bad, ApiError, ApiResult, Shared};
use axum::extract::{Extension, Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

/// Ties a redirect flow to the browser that started it.
const COOKIE: &str = "argus_sso";
const FLOW_SECONDS: u64 = 600;
const MAX_FLOWS: usize = 10_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Mapping {
    value: String,
    role: Role,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Oidc {
    enabled: bool,
    issuer: String,
    client_id: String,
    client_secret: String,
    scopes: String,
    role_claim: String,
    mapping: Vec<Mapping>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Saml {
    enabled: bool,
    idp_entity_id: String,
    idp_sso_url: String,
    idp_certificate: String,
    role_attribute: String,
    mapping: Vec<Mapping>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ldap {
    enabled: bool,
    url: String,
    start_tls: bool,
    bind_dn: String,
    bind_password: String,
    base_dn: String,
    user_filter: String,
    group_attribute: String,
    mapping: Vec<Mapping>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Where users reach this server; redirect and assertion URLs derive from it.
    public_url: String,
    /// For identities that match no mapping; none refuses them.
    default_role: Option<Role>,
    oidc: Oidc,
    saml: Saml,
    ldap: Ldap,
}

impl Settings {
    fn url(&self, path: &str) -> String {
        format!("{}/api/auth/sso/{path}", self.public_url)
    }

    fn role(&self, mapping: &[Mapping], matches: impl Fn(&str) -> bool) -> Option<Role> {
        mapping
            .iter()
            .filter(|m| matches(&m.value))
            .map(|m| m.role)
            .max()
            .or(self.default_role)
    }

    fn crypt(
        &mut self,
        tenant: &str,
        apply: impl Fn(&str, &str) -> io::Result<String>,
    ) -> io::Result<()> {
        let secret = &mut self.oidc.client_secret;
        *secret = apply(&format!("{tenant}/sso.client_secret"), secret)?;
        let password = &mut self.ldap.bind_password;
        *password = apply(&format!("{tenant}/sso.bind_password"), password)?;
        Ok(())
    }

    fn check(&self) -> Result<(), &'static str> {
        let web = |u: &str| u.starts_with("https://") || (u.starts_with("http://") && loopback(u));
        if !self.public_url.is_empty()
            && !(self.public_url.starts_with("http://") || self.public_url.starts_with("https://"))
        {
            return Err("访问地址需以 http:// 或 https:// 开头");
        }
        if (self.oidc.enabled || self.saml.enabled) && self.public_url.is_empty() {
            return Err("启用 OIDC 或 SAML 前请填写访问地址");
        }
        let o = &self.oidc;
        if o.enabled && (!web(&o.issuer) || o.client_id.is_empty()) {
            return Err("OIDC 需要 https 的 Issuer（本机可用 http）和 Client ID");
        }
        let s = &self.saml;
        if s.enabled {
            if s.idp_entity_id.is_empty() || !web(&s.idp_sso_url) {
                return Err("SAML 需要 IdP Entity ID 和 https 的登录地址");
            }
            if !saml::certificate_ok(&s.idp_certificate) {
                return Err("无法解析 IdP 证书（需要 PEM 格式）");
            }
        }
        let l = &self.ldap;
        if l.enabled {
            if !(l.url.starts_with("ldap://") || l.url.starts_with("ldaps://")) {
                return Err("LDAP 地址需以 ldap:// 或 ldaps:// 开头");
            }
            if l.url.starts_with("ldap://") && !l.start_tls && !loopback(&l.url) {
                return Err("远程 LDAP 需使用 ldaps:// 或启用 StartTLS");
            }
            if l.base_dn.is_empty()
                || !(l.user_filter.is_empty() || l.user_filter.contains("{username}"))
            {
                return Err("LDAP 需要 Base DN，用户过滤器须包含 {username}");
            }
        }
        Ok(())
    }
}

fn loopback(url: &str) -> bool {
    url::Url::parse(url)
        .is_ok_and(|u| matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
}

/// Scheme, host and port: a stored secret is only ever sent to the same ones.
fn origin(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| {
            format!(
                "{}://{}:{}",
                u.scheme(),
                u.host_str().unwrap_or_default(),
                u.port_or_known_default().unwrap_or_default()
            )
        })
        .unwrap_or_default()
}

fn load(t: &Tenant) -> io::Result<Settings> {
    let mut settings: Settings = t.db.load(Kind::Sso, "sso")?.unwrap_or_default();
    settings.crypt(&t.id, |context, value| t.vault.open(context, value))?;
    Ok(settings)
}

fn save(t: &Tenant, settings: &Settings) -> io::Result<()> {
    let mut sealed = settings.clone();
    sealed.crypt(&t.id, |context, value| t.vault.seal(context, value))?;
    t.db.save(Kind::Sso, "sso", &sealed)
}

/// Encrypts what was stored before a master key was configured.
pub fn reseal(t: &Tenant) -> io::Result<()> {
    if t.db.get(Kind::Sso, "sso")?.is_none() {
        return Ok(());
    }
    let settings = load(t)?;
    if t.vault.enabled() {
        save(t, &settings)?;
    }
    Ok(())
}

struct Flow {
    tenant: String,
    expires: u64,
    step: Step,
}

enum Step {
    Oidc {
        nonce: String,
        verifier: String,
    },
    Saml {
        request: String,
    },
    /// A verified assertion waiting for the browser to collect its session.
    SamlDone(Identity),
}

/// Who a provider says is signing in.
struct Identity {
    subject: String,
    display: String,
    role: Role,
}

#[derive(Default)]
pub struct Flows(Mutex<HashMap<String, Flow>>);

impl Flows {
    fn put(&self, key: String, tenant: &str, step: Step) -> ApiResult<()> {
        let mut flows = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let at = now();
        flows.retain(|_, f| f.expires > at);
        if flows.len() >= MAX_FLOWS {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "进行中的登录过多，请稍后再试".into(),
            ));
        }
        let flow = Flow {
            tenant: tenant.into(),
            expires: at + FLOW_SECONDS,
            step,
        };
        flows.insert(key, flow);
        Ok(())
    }

    /// Each flow can be used once.
    fn take(&self, key: &str) -> Option<Flow> {
        let mut flows = self.0.lock().unwrap_or_else(|e| e.into_inner());
        flows.remove(key).filter(|f| f.expires > now())
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/settings/sso", get(read).put(write))
        .route("/api/auth/sso/providers", get(providers))
        .route("/api/auth/sso/oidc/login", get(oidc_login))
        .route("/api/auth/sso/oidc/callback", get(oidc_callback))
        .route("/api/auth/sso/saml/metadata", get(saml_metadata))
        .route("/api/auth/sso/saml/login", get(saml_login))
        .route("/api/auth/sso/saml/acs", post(saml_acs))
        .route("/api/auth/sso/saml/finish", get(saml_finish))
        .route("/api/auth/sso/ldap/login", post(ldap_login))
}

fn public(t: &Tenant, s: &Settings) -> Value {
    let mut value = json!(s);
    for (section, secret) in [("oidc", "client_secret"), ("ldap", "bind_password")] {
        let fields = value[section].as_object_mut().expect("a settings section");
        let set = fields.remove(secret).is_some_and(|v| v != "");
        fields.insert(format!("{secret}_set"), set.into());
    }
    let query = if t.id == DEFAULT_TENANT {
        String::new()
    } else {
        format!("?tenant={}", t.id)
    };
    if !s.public_url.is_empty() {
        value["endpoints"] = json!({
            "oidc_redirect_uri": s.url("oidc/callback"),
            "saml_acs": s.url("saml/acs"),
            "saml_metadata": format!("{}{query}", s.url("saml/metadata")),
            "login_page": format!("{}/{query}", s.public_url),
        });
    }
    value
}

/// The default tenant's providers can create platform administrators.
fn may_configure(actor: &Actor, t: &Tenant) -> ApiResult<()> {
    if t.id == DEFAULT_TENANT && !actor.platform {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "默认租户的单点登录只能由平台管理员配置".into(),
        ));
    }
    Ok(())
}

async fn read(
    Extension(actor): Extension<Actor>,
    Extension(t): Extension<Arc<Tenant>>,
) -> ApiResult<Json<Value>> {
    may_configure(&actor, &t)?;
    Ok(Json(public(&t, &load(&t)?)))
}

/// An omitted secret keeps the stored one; `""` removes it.
async fn write(
    Extension(actor): Extension<Actor>,
    Extension(t): Extension<Arc<Tenant>>,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    may_configure(&actor, &t)?;
    let keep_secret = body["oidc"].get("client_secret").is_none();
    let keep_password = body["ldap"].get("bind_password").is_none();
    let mut next: Settings = serde_json::from_value(body).map_err(|_| bad("无效的单点登录配置"))?;
    next.public_url = next.public_url.trim().trim_end_matches('/').to_string();
    let old = load(&t)?;
    if keep_secret && origin(&old.oidc.issuer) == origin(&next.oidc.issuer) {
        next.oidc.client_secret = old.oidc.client_secret;
    }
    if keep_password && origin(&old.ldap.url) == origin(&next.ldap.url) {
        next.ldap.bind_password = old.ldap.bind_password;
    }
    next.check().map_err(bad)?;
    save(&t, &next)?;
    let detail = AuditDetail(format!(
        "oidc={} saml={} ldap={}",
        next.oidc.enabled, next.saml.enabled, next.ldap.enabled
    ));
    Ok((Extension(detail), Json(public(&t, &next))).into_response())
}

#[derive(Deserialize)]
struct Which {
    tenant: Option<String>,
}

/// The tenant a sign-in belongs to, with its settings.
fn settings_of(app: &Shared, tenant: Option<&str>) -> ApiResult<(Arc<Tenant>, Settings)> {
    if !app.auth.enabled {
        return Err(bad("未启用账号认证"));
    }
    let t = app
        .tenants
        .get(tenant.unwrap_or(DEFAULT_TENANT))?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "租户不存在".into()))?;
    let settings = load(&t)?;
    Ok((t, settings))
}

fn disabled() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "未启用该登录方式".into())
}

/// What the login page offers; it reveals nothing but which buttons to show.
async fn providers(State(app): State<Shared>, Query(which): Query<Which>) -> Json<Value> {
    let found = settings_of(&app, which.tenant.as_deref()).ok();
    let on = |pick: fn(&Settings) -> bool| found.as_ref().is_some_and(|(_, s)| pick(s));
    Json(json!({
        "oidc": on(|s| s.oidc.enabled),
        "saml": on(|s| s.saml.enabled),
        "ldap": on(|s| s.ldap.enabled),
    }))
}

fn flow_cookie(value: &str, age: u64) -> String {
    format!("{COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/api/auth/sso; Max-Age={age}")
}

/// Whether the browser carries the cookie of this flow.
fn same_browser(headers: &HeaderMap, key: &str) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .any(|pair| {
            pair.trim()
                .strip_prefix(COOKIE)
                .and_then(|v| v.strip_prefix('='))
                == Some(key)
        })
}

fn redirect(to: &str, cookies: &[String]) -> Response {
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response();
    for cookie in cookies {
        if let Ok(value) = cookie.parse() {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Browser flows have no script to show an error: send them to the login page.
fn failed(t: Option<&Tenant>, provider: &str, reason: &str) -> Response {
    if let Some(t) = t {
        if let Err(e) =
            t.db.audit_append(provider, "login.failed", provider, reason)
        {
            eprintln!("error: audit log: {e}");
        }
    }
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("sso_error", reason)
        .finish();
    redirect(&format!("/?{query}"), &[flow_cookie("", 0)])
}

fn signed_in(app: &Shared, t: &Tenant, provider: &str, who: Identity) -> io::Result<String> {
    app.auth
        .sign_in_external(app, &t.id, provider, &who.subject, &who.display, who.role)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err("登录处理异常".into()))
}

async fn oidc_login(State(app): State<Shared>, Query(which): Query<Which>) -> ApiResult<Response> {
    let (t, settings) = settings_of(&app, which.tenant.as_deref())?;
    if !settings.oidc.enabled {
        return Err(disabled());
    }
    let (state, nonce, verifier) = (random_hex(16), random_hex(16), random_hex(32));
    let request = (state.clone(), nonce.clone(), verifier.clone());
    let url =
        blocking(move || oidc::authorize(&settings, &request.0, &request.1, &request.2)).await;
    let url = match url {
        Ok(url) => url,
        Err(reason) => return Ok(failed(Some(&t), "oidc", &reason)),
    };
    app.flows
        .put(state.clone(), &t.id, Step::Oidc { nonce, verifier })?;
    Ok(redirect(&url, &[flow_cookie(&state, FLOW_SECONDS)]))
}

#[derive(Deserialize)]
struct Callback {
    #[serde(default)]
    state: String,
    code: Option<String>,
    error: Option<String>,
}

async fn oidc_callback(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(back): Query<Callback>,
) -> ApiResult<Response> {
    let flow = same_browser(&headers, &back.state)
        .then(|| app.flows.take(&back.state))
        .flatten();
    let Some(Flow {
        tenant,
        step: Step::Oidc { nonce, verifier },
        ..
    }) = flow
    else {
        return Ok(failed(None, "oidc", "登录请求无效或已过期，请重试"));
    };
    let (t, settings) = settings_of(&app, Some(&tenant))?;
    if !settings.oidc.enabled {
        return Err(disabled());
    }
    let Some(code) = back.code.filter(|_| back.error.is_none()) else {
        return Ok(failed(Some(&t), "oidc", "身份提供方拒绝了登录"));
    };
    let who = blocking(move || oidc::identity(&settings, &code, &nonce, &verifier)).await;
    Ok(match who {
        Ok(who) => {
            let session = signed_in(&app, &t, "oidc", who)?;
            redirect("/", &[session, flow_cookie("", 0)])
        }
        Err(reason) => failed(Some(&t), "oidc", &reason),
    })
}

async fn saml_metadata(
    State(app): State<Shared>,
    Query(which): Query<Which>,
) -> ApiResult<Response> {
    let (_, settings) = settings_of(&app, which.tenant.as_deref())?;
    if settings.public_url.is_empty() {
        return Err(disabled());
    }
    let kind = [(header::CONTENT_TYPE, "application/samlmetadata+xml")];
    Ok((kind, saml::metadata(&settings)).into_response())
}

async fn saml_login(State(app): State<Shared>, Query(which): Query<Which>) -> ApiResult<Response> {
    let (t, settings) = settings_of(&app, which.tenant.as_deref())?;
    if !settings.saml.enabled {
        return Err(disabled());
    }
    let (state, request) = (random_hex(16), format!("_{}", random_hex(16)));
    let url = saml::authn_request(&settings, &request, &state)?;
    app.flows
        .put(state.clone(), &t.id, Step::Saml { request })?;
    Ok(redirect(&url, &[flow_cookie(&state, FLOW_SECONDS)]))
}

#[derive(Deserialize)]
struct Acs {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState", default)]
    relay: String,
}

/// The provider posts here from its own site, so no cookie arrives; the
/// browser is checked when it follows the redirect to `saml/finish`.
async fn saml_acs(State(app): State<Shared>, Form(body): Form<Acs>) -> ApiResult<Response> {
    let Some(Flow {
        tenant,
        step: Step::Saml { request },
        ..
    }) = app.flows.take(&body.relay)
    else {
        return Ok(failed(None, "saml", "登录请求无效或已过期，请从登录页发起"));
    };
    let (t, settings) = settings_of(&app, Some(&tenant))?;
    if !settings.saml.enabled {
        return Err(disabled());
    }
    let response = body.response;
    let who = blocking(move || saml::identity(&settings, &response, &request, now())).await;
    Ok(match who {
        Ok(who) => {
            app.flows
                .put(body.relay.clone(), &t.id, Step::SamlDone(who))?;
            redirect(
                &format!("/api/auth/sso/saml/finish?state={}", body.relay),
                &[],
            )
        }
        Err(reason) => failed(Some(&t), "saml", &reason),
    })
}

async fn saml_finish(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(back): Query<Callback>,
) -> ApiResult<Response> {
    let flow = same_browser(&headers, &back.state)
        .then(|| app.flows.take(&back.state))
        .flatten();
    let Some(Flow {
        tenant,
        step: Step::SamlDone(who),
        ..
    }) = flow
    else {
        return Ok(failed(None, "saml", "登录请求无效或已过期，请重试"));
    };
    let (t, _) = settings_of(&app, Some(&tenant))?;
    let session = signed_in(&app, &t, "saml", who)?;
    Ok(redirect("/", &[session, flow_cookie("", 0)]))
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
    tenant: Option<String>,
}

async fn ldap_login(
    State(app): State<Shared>,
    Json(body): Json<Credentials>,
) -> ApiResult<Response> {
    let (t, settings) = settings_of(&app, body.tenant.as_deref())?;
    if !settings.ldap.enabled {
        return Err(disabled());
    }
    let name = body.username.trim().to_string();
    let key = format!("ldap:{}:{}", t.id, name.to_lowercase());
    if app.auth.locked_out(&key) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "失败次数过多，请 5 分钟后再试".into(),
        ));
    }
    let password = body.password;
    let who = blocking(move || ldap::identity(&settings, &name, &password)).await;
    match who {
        Ok(who) => {
            let session = signed_in(&app, &t, "ldap", who)?;
            Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, session)]).into_response())
        }
        Err(reason) => {
            app.auth.record_failure(&key);
            t.db.audit_append("ldap", "login.failed", "ldap", &reason)?;
            Err(ApiError(StatusCode::UNAUTHORIZED, reason))
        }
    }
}
