//! The quality gate, the inbound Git webhook and outbound notifications.

use crate::auth::AuditDetail;
use crate::db::{Kind, DEFAULT_TENANT};
use crate::pipeline::Input;
use crate::store::{Brief, PrRef, Provider, Scan, ScanState, Status};
use crate::tenant::Tenant;
use crate::waivers;
use crate::{bad, projects, submit, ApiError, ApiResult, Shared};
use argus_engine::Severity;
use axum::body::Bytes;
use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

const MAX_TARGETS: usize = 10;

/// Limits on findings that are still open; `None` means unlimited.
#[derive(Clone, Serialize, Deserialize)]
pub struct Gate {
    /// Count only findings that are not in the project baseline.
    pub new_only: bool,
    pub max_critical: Option<u32>,
    pub max_high: Option<u32>,
    pub max_medium: Option<u32>,
}

impl Default for Gate {
    fn default() -> Gate {
        Gate {
            new_only: true,
            max_critical: Some(0),
            max_high: Some(0),
            max_medium: None,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Generic,
    Feishu,
    Dingtalk,
    Slack,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Target {
    url: String,
    format: Format,
    enabled: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Webhooks {
    outbound: Vec<Target>,
    secret: String,
}

fn gate(t: &Tenant) -> io::Result<Gate> {
    Ok(t.db.load(Kind::Webhooks, "gate")?.unwrap_or_default())
}

/// Webhook addresses carry tokens, so they are sealed along with the secret.
fn crypt(
    t: &Tenant,
    saved: &mut Webhooks,
    apply: impl Fn(&str, &str) -> io::Result<String>,
) -> io::Result<()> {
    saved.secret = apply(&format!("{}/webhooks.secret", t.id), &saved.secret)?;
    for target in &mut saved.outbound {
        target.url = apply(&format!("{}/webhooks.url", t.id), &target.url)?;
    }
    Ok(())
}

fn webhooks(t: &Tenant) -> io::Result<Webhooks> {
    let mut saved: Webhooks = t.db.load(Kind::Webhooks, "webhooks")?.unwrap_or_default();
    crypt(t, &mut saved, |context, value| t.vault.open(context, value))?;
    Ok(saved)
}

fn store_webhooks(t: &Tenant, saved: &Webhooks) -> io::Result<()> {
    let mut sealed = saved.clone();
    crypt(t, &mut sealed, |context, value| {
        t.vault.seal(context, value)
    })?;
    t.db.save(Kind::Webhooks, "webhooks", &sealed)
}

/// Encrypts what was stored before a master key was configured.
pub fn reseal(t: &Tenant) -> io::Result<()> {
    if t.db.get(Kind::Webhooks, "webhooks")?.is_none() {
        return Ok(());
    }
    let saved = webhooks(t)?;
    if t.vault.enabled() {
        store_webhooks(t, &saved)?;
    }
    Ok(())
}

/// Whether a finished scan passes the gate, and the counts behind the answer.
pub fn evaluate(t: &Tenant, scan: &Scan) -> io::Result<Option<Value>> {
    if scan.state != ScanState::Done {
        return Ok(None);
    }
    let gate = gate(t)?;
    let diff = projects::diff(t, scan)?;
    let known: HashSet<&str> = diff
        .iter()
        .flat_map(|d| d.existing.iter().map(String::as_str))
        .collect();
    let triage = t.store.triage(&scan.project);
    let exemptions = waivers::active(t)?;
    let exempt = |b: &Brief| waivers::waived(&exemptions, &scan.project, b);
    let waived = scan.briefs.iter().filter(|b| exempt(b)).count();
    let count = |severity: Severity| {
        scan.briefs
            .iter()
            .filter(|b| b.severity == severity)
            .filter(|b| !(gate.new_only && known.contains(b.fingerprint.as_str())))
            .filter(|b| {
                let status = triage
                    .get(&b.fingerprint)
                    .map(|t| t.status)
                    .unwrap_or_default();
                matches!(status, Status::Open | Status::Confirmed)
            })
            .filter(|b| !exempt(b))
            .count() as u32
    };
    let scope = if gate.new_only && diff.is_some() {
        "新增"
    } else {
        "未关闭"
    };
    let mut reasons = Vec::new();
    for (severity, label, limit) in [
        (Severity::Critical, "严重", gate.max_critical),
        (Severity::High, "高危", gate.max_high),
        (Severity::Medium, "中危", gate.max_medium),
    ] {
        let found = count(severity);
        if let Some(limit) = limit.filter(|&l| found > l) {
            reasons.push(format!("{scope}{label} {found} 项，上限 {limit}"));
        }
    }
    Ok(Some(
        json!({ "passed": reasons.is_empty(), "reasons": reasons, "waived": waived }),
    ))
}

fn message(format: Format, text: &str, event: &Value) -> Value {
    match format {
        Format::Generic => event.clone(),
        Format::Feishu => json!({ "msg_type": "text", "content": { "text": text } }),
        Format::Dingtalk => json!({ "msgtype": "text", "text": { "content": text } }),
        Format::Slack => json!({ "text": text }),
    }
}

/// Tells every enabled target that a scan has ended. Blocks; delivery is audited.
pub fn notify(t: &Tenant, id: &str) {
    if let Err(e) = try_notify(t, id) {
        eprintln!("error: cannot send notifications for {id}: {e}");
    }
}

fn try_notify(t: &Tenant, id: &str) -> io::Result<()> {
    let Some(scan) = t.store.get(id) else {
        return Ok(());
    };
    let gate = evaluate(t, &scan)?;
    let diff = projects::diff(t, &scan)?;
    let count = |s: Severity| scan.briefs.iter().filter(|b| b.severity == s).count();
    let new = diff.as_ref().map(|d| d.new.len());
    let fixed = diff.as_ref().map(|d| d.fixed.len());
    let event = json!({
        "event": "scan.completed",
        "scan_id": scan.id,
        "project": scan.project,
        "state": scan.state,
        "error": scan.error,
        "severity": {
            "critical": count(Severity::Critical), "high": count(Severity::High),
            "medium": count(Severity::Medium), "low": count(Severity::Low),
        },
        "new": new,
        "fixed": fixed,
        "gate": gate,
    });
    let verdict = match &gate {
        Some(g) if g["passed"] == true => "门禁通过".to_string(),
        Some(g) => format!("门禁未通过：{}", g["reasons"]),
        None => format!("扫描失败：{}", scan.error.as_deref().unwrap_or_default()),
    };
    let text = format!(
        "Argus 扫描完成 · {}\n严重 {} / 高危 {} / 中危 {} / 低危 {}\n{verdict}",
        scan.project,
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
    );
    for target in webhooks(t)?.outbound.iter().filter(|t| t.enabled) {
        if let Err(e) = argus_engine::airgap::check_url(&target.url) {
            t.db.audit_append(
                "system",
                "webhook.notify",
                host_of(&target.url),
                &format!("失败 {e}"),
            )?;
            continue;
        }
        let sent = argus_engine::airgap::agent()
            .timeout(Duration::from_secs(10))
            .redirects(0)
            .build()
            .post(&target.url)
            .send_json(message(target.format, &text, &event));
        let outcome = match sent {
            Ok(r) => format!("HTTP {}", r.status()),
            Err(ureq::Error::Status(code, _)) => format!("失败 HTTP {code}"),
            // the error text would repeat the URL, which may hold a token
            Err(ureq::Error::Transport(t)) => format!("失败 {}", t.kind()),
        };
        t.db.audit_append("system", "webhook.notify", host_of(&target.url), &outcome)?;
    }
    Ok(())
}

/// Scheme and host only: paths of chat webhooks are credentials.
fn host_of(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    url[start..].find('/').map_or(url, |i| &url[..start + i])
}

async fn read_gate(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Gate>> {
    Ok(Json(gate(&t)?))
}

async fn write_gate(
    Extension(t): Extension<Arc<Tenant>>,
    Json(body): Json<Gate>,
) -> ApiResult<Response> {
    t.db.save(Kind::Webhooks, "gate", &body)?;
    let text = format!(
        "new_only={} critical={:?} high={:?} medium={:?}",
        body.new_only, body.max_critical, body.max_high, body.max_medium
    );
    Ok((Extension(AuditDetail(text)), Json(body)).into_response())
}

/// The environment's secret belongs to the default tenant only.
fn secret(t: &Tenant, saved: &Webhooks) -> Option<String> {
    Some(saved.secret.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (t.id == DEFAULT_TENANT)
                .then(|| std::env::var("ARGUS_WEBHOOK_SECRET").ok())
                .flatten()
        })
        .filter(|s| !s.is_empty())
}

fn public(t: &Tenant, saved: &Webhooks) -> Value {
    let inbound = if t.id == DEFAULT_TENANT {
        "/api/webhooks/git".to_string()
    } else {
        format!("/api/webhooks/git/{}", t.id)
    };
    json!({
        "outbound": saved.outbound,
        "secret_set": secret(t, saved).is_some(),
        "inbound": inbound,
    })
}

async fn read_webhooks(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Value>> {
    Ok(Json(public(&t, &webhooks(&t)?)))
}

#[derive(Deserialize)]
struct WebhooksBody {
    outbound: Vec<Target>,
    /// Kept as is when absent, cleared when empty.
    secret: Option<String>,
}

async fn write_webhooks(
    Extension(t): Extension<Arc<Tenant>>,
    Json(body): Json<WebhooksBody>,
) -> ApiResult<Json<Value>> {
    let valid = |u: &str| {
        (u.starts_with("https://") || u.starts_with("http://"))
            && u.len() <= 500
            && !u.chars().any(|c| c.is_whitespace() || c.is_control())
    };
    if body.outbound.len() > MAX_TARGETS || !body.outbound.iter().all(|t| valid(&t.url)) {
        return Err(bad("通知地址需为 http(s) 链接，最多 10 个"));
    }
    let mut saved = webhooks(&t)?;
    saved.outbound = body.outbound;
    if let Some(secret) = body.secret {
        if !secret.is_empty() && secret.len() < 16 {
            return Err(bad("Webhook 密钥至少 16 个字符"));
        }
        saved.secret = secret;
    }
    store_webhooks(&t, &saved)?;
    Ok(Json(public(&t, &saved)))
}

/// GitHub signs the body; GitLab sends the shared secret itself as a token.
fn authentic(secret: &str, headers: &HeaderMap, body: &[u8]) -> bool {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(signature) = header("x-hub-signature-256") {
        let Some(expected) = signature.strip_prefix("sha256=").and_then(unhex) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
            return false;
        };
        mac.update(body);
        return mac.verify_slice(&expected).is_ok();
    }
    // comparing digests keeps the comparison independent of the secret
    header("x-gitlab-token").is_some_and(|t| Sha256::digest(t) == Sha256::digest(secret))
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// The pull or merge request an event is about.
fn pull_request(payload: &Value) -> Option<PrRef> {
    let (provider, repo, number) = match payload["pull_request"]["number"].as_u64() {
        Some(number) => (
            Provider::Github,
            payload["repository"]["full_name"].as_str()?.to_string(),
            number,
        ),
        None if payload["object_kind"] == "merge_request" => (
            Provider::Gitlab,
            payload["project"]["id"].as_u64()?.to_string(),
            payload["object_attributes"]["iid"].as_u64()?,
        ),
        None => return None,
    };
    Some(PrRef {
        provider,
        repo,
        number,
        review: None,
    })
    .filter(PrRef::valid)
}

/// The repository to scan and the commit or ref to check out, if the event calls for one.
pub fn target(payload: &Value) -> Option<(String, Option<String>)> {
    let text = |v: &Value| v.as_str().map(str::to_string);
    let url = text(&payload["repository"]["clone_url"])
        .or_else(|| text(&payload["project"]["git_http_url"]))?;
    // GitHub pull request
    if let Some(number) = payload["pull_request"]["number"].as_u64() {
        return matches!(
            payload["action"].as_str(),
            Some("opened" | "reopened" | "synchronize")
        )
        .then(|| (url, Some(format!("refs/pull/{number}/head"))));
    }
    // GitLab merge request
    if payload["object_kind"] == "merge_request" {
        let request = &payload["object_attributes"];
        let number = request["iid"].as_u64()?;
        let changed = matches!(request["action"].as_str(), Some("open" | "reopen"))
            || (request["action"] == "update" && request["oldrev"].is_string());
        return changed.then(|| (url, Some(format!("refs/merge-requests/{number}/head"))));
    }
    // push, unless the branch was deleted
    let after = payload["after"].as_str()?;
    let real = after.len() >= 40
        && after.bytes().all(|b| b.is_ascii_hexdigit())
        && after.bytes().any(|b| b != b'0');
    real.then(|| (url, Some(after.to_string())))
}

async fn receive(
    State(app): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    accept(&app, DEFAULT_TENANT, &headers, &body)
}

async fn receive_for(
    State(app): State<Shared>,
    UrlPath(tenant): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    accept(&app, &tenant, &headers, &body)
}

fn accept(app: &Shared, tenant: &str, headers: &HeaderMap, body: &[u8]) -> ApiResult<Response> {
    let unconfigured = || {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "尚未配置 Webhook 密钥".into(),
        )
    };
    let t = app.tenants.get(tenant)?.ok_or_else(unconfigured)?;
    let secret = secret(&t, &webhooks(&t)?).ok_or_else(unconfigured)?;
    if !authentic(&secret, headers, body) {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "签名校验失败".into()));
    }
    let payload: Value = serde_json::from_slice(body).map_err(|_| bad("请求体不是 JSON"))?;
    let Some((url, reference)) = target(&payload) else {
        return Ok(Json(json!({ "ignored": true })).into_response());
    };
    crate::intake::check_git_url(&url)?;
    let project = crate::intake::redact_url(&url);
    let detail = reference.clone().unwrap_or_default();
    t.db.audit_append("webhook", "scan.create", &project, &detail)?;
    let input = Input::Git(url, reference);
    let range = crate::Range {
        pr: pull_request(&payload),
        ..Default::default()
    };
    submit(app, &t, project, "git", input, range)
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/settings/gate", get(read_gate).put(write_gate))
        .route(
            "/api/settings/webhooks",
            get(read_webhooks).put(write_webhooks),
        )
        .route("/api/webhooks/git", post(receive))
        .route("/api/webhooks/git/{tenant}", post(receive_for))
}
