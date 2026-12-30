//! Per-tenant links to code hosts and issue trackers, and their settings.

pub(crate) mod review;
mod tickets;

use crate::auth::AuditDetail;
use crate::db::Kind;
use crate::tenant::Tenant;
use crate::{bad, ApiResult, Shared};
use argus_engine::Severity;
use axum::extract::Extension;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;
use std::sync::Arc;
use std::time::Duration;

pub(crate) use tickets::linked;

const GITHUB: &str = "https://api.github.com";
const GITLAB: &str = "https://gitlab.com";

/// Secrets are `None` when a request leaves them unchanged, and are never returned.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Forge {
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Review {
    pub enabled: bool,
    pub min_severity: Severity,
    pub github: Forge,
    pub gitlab: Forge,
}

impl Default for Review {
    fn default() -> Review {
        Review {
            enabled: false,
            min_severity: Severity::High,
            github: Forge {
                api_url: GITHUB.into(),
                token: None,
            },
            gitlab: Forge {
                api_url: GITLAB.into(),
                token: None,
            },
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Jira {
    pub enabled: bool,
    pub base_url: String,
    pub project_key: String,
    pub issue_type: String,
    /// REST version: `3` on Cloud, `2` on Server and Data Center.
    pub api_version: u8,
    /// Account e-mail or name; empty sends the token as a bearer token.
    pub user: String,
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Zentao {
    pub enabled: bool,
    pub base_url: String,
    pub product_id: u64,
    /// Empty uses the password as an API token.
    pub account: String,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Settings {
    pub pr: Review,
    pub jira: Jira,
    pub zentao: Zentao,
}

impl Settings {
    /// Each secret with the address it is sent to and its sealing context.
    fn secrets(&mut self) -> [(&str, &mut Option<String>, &'static str); 4] {
        [
            (&self.pr.github.api_url, &mut self.pr.github.token, "github"),
            (&self.pr.gitlab.api_url, &mut self.pr.gitlab.token, "gitlab"),
            (&self.jira.base_url, &mut self.jira.token, "jira"),
            (&self.zentao.base_url, &mut self.zentao.password, "zentao"),
        ]
    }

    fn crypt(
        &mut self,
        tenant: &str,
        apply: impl Fn(&str, &str) -> io::Result<String>,
    ) -> io::Result<()> {
        for (_, secret, name) in self.secrets() {
            if let Some(value) = secret {
                *value = apply(&format!("{tenant}/integrations.{name}"), value)?;
            }
        }
        Ok(())
    }
}

pub(crate) fn load(t: &Tenant) -> io::Result<Settings> {
    let mut settings: Settings =
        t.db.load(Kind::Integrations, "settings")?
            .unwrap_or_default();
    settings.crypt(&t.id, |context, value| t.vault.open(context, value))?;
    Ok(settings)
}

fn save(t: &Tenant, settings: &Settings) -> io::Result<()> {
    let mut sealed = settings.clone();
    sealed.crypt(&t.id, |context, value| t.vault.seal(context, value))?;
    t.db.save(Kind::Integrations, "settings", &sealed)
}

/// Encrypts what was stored before a master key was configured.
pub(crate) fn reseal(t: &Tenant) -> io::Result<()> {
    if t.db.get(Kind::Integrations, "settings")?.is_none() {
        return Ok(());
    }
    let settings = load(t)?;
    if t.vault.enabled() {
        save(t, &settings)?;
    }
    Ok(())
}

/// Calls a REST API. Redirects are refused so that credentials stay put.
pub(crate) fn request(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: Option<&Value>,
) -> Result<Value, String> {
    argus_engine::airgap::check_url(url).map_err(|e| e.to_string())?;
    let agent = argus_engine::airgap::agent()
        .timeout(Duration::from_secs(20))
        .redirects(0)
        .build();
    let mut request = agent
        .request(method, url)
        .set("user-agent", "argus")
        .set("accept", "application/json");
    for (name, value) in headers {
        request = request.set(name, value);
    }
    let sent = match body {
        Some(body) => request.send_json(body),
        None => request.call(),
    };
    match sent {
        Ok(r) if r.status() < 300 => {
            let text = r.into_string().map_err(|e| e.to_string())?;
            if text.trim().is_empty() {
                return Ok(Value::Null);
            }
            serde_json::from_str(&text).map_err(|_| "返回内容不是 JSON".into())
        }
        Ok(r) => Err(format!("HTTP {}：不跟随重定向，请检查地址", r.status())),
        Err(ureq::Error::Status(code, r)) => {
            let detail: String = r
                .into_string()
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            Err(format!("HTTP {code} {detail}"))
        }
        Err(ureq::Error::Transport(e)) => Err(format!("无法连接：{}", e.kind())),
    }
}

fn public(settings: &Settings) -> Value {
    let mut settings = settings.clone();
    let set: Vec<bool> = settings
        .secrets()
        .into_iter()
        .map(|(_, secret, _)| secret.take().is_some_and(|s| !s.is_empty()))
        .collect();
    let mut value = json!(settings);
    value["pr"]["github"]["token_set"] = json!(set[0]);
    value["pr"]["gitlab"]["token_set"] = json!(set[1]);
    value["jira"]["token_set"] = json!(set[2]);
    value["zentao"]["password_set"] = json!(set[3]);
    value
}

fn valid_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && url.len() <= 300
        && !url.contains(['?', '#', '@'])
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn check(s: &mut Settings) -> Result<(), &'static str> {
    for (url, fallback) in [
        (&mut s.pr.github.api_url, GITHUB),
        (&mut s.pr.gitlab.api_url, GITLAB),
        (&mut s.jira.base_url, ""),
        (&mut s.zentao.base_url, ""),
    ] {
        *url = url.trim().trim_end_matches('/').to_string();
        if url.is_empty() {
            *url = fallback.into();
        }
        if !url.is_empty() && !valid_url(url) {
            return Err("地址需为不含账号和参数的 http(s) 链接");
        }
    }
    let gitlab = &mut s.pr.gitlab.api_url;
    if let Some(base) = gitlab.strip_suffix("/api/v4") {
        *gitlab = base.into();
    }
    if s.jira.api_version != 2 {
        s.jira.api_version = 3;
    }
    if s.jira.issue_type.trim().is_empty() {
        s.jira.issue_type = "Bug".into();
    }
    let key = &s.jira.project_key;
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("Jira 项目键只能包含字母、数字和下划线");
    }
    if s.jira.enabled && (s.jira.base_url.is_empty() || key.is_empty()) {
        return Err("启用 Jira 前请填写地址和项目键");
    }
    if s.zentao.enabled && (s.zentao.base_url.is_empty() || s.zentao.product_id == 0) {
        return Err("启用禅道前请填写地址和产品 ID");
    }
    Ok(())
}

async fn read(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Value>> {
    Ok(Json(public(&load(&t)?)))
}

async fn write(
    Extension(t): Extension<Arc<Tenant>>,
    Json(mut body): Json<Settings>,
) -> ApiResult<Response> {
    check(&mut body).map_err(bad)?;
    let mut old = load(&t)?;
    for ((url, secret, _), (old_url, old_secret, name)) in
        body.secrets().into_iter().zip(old.secrets())
    {
        match secret {
            Some(value) if value.is_empty() => *secret = None,
            Some(_) => {}
            // a stored credential is never sent to an address it was not entered for
            None if old_secret.is_some() && url != old_url => {
                return Err(bad(&format!("修改 {name} 地址后请重新填写凭据")));
            }
            None => *secret = old_secret.take(),
        }
    }
    save(&t, &body)?;
    let detail = format!(
        "pr={} jira={} zentao={}",
        body.pr.enabled, body.jira.enabled, body.zentao.enabled
    );
    Ok((Extension(AuditDetail(detail)), Json(public(&body))).into_response())
}

/// What anyone may know: which actions to offer.
async fn available(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Value>> {
    let s = load(&t)?;
    let trackers: Vec<&str> = [(s.jira.enabled, "jira"), (s.zentao.enabled, "zentao")]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
    Ok(Json(
        json!({ "pr_review": s.pr.enabled, "trackers": trackers }),
    ))
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/settings/integrations", get(read).put(write))
        .route("/api/integrations", get(available))
        .route("/api/scans/{id}/pr-review", post(review::trigger))
        .route("/api/scans/{id}/tickets", post(tickets::create_batch))
        .route(
            "/api/scans/{id}/findings/{fp}/tickets",
            post(tickets::create),
        )
}
