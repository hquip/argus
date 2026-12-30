//! The quality gate, the inbound Git webhook and outbound notifications.

use crate::auth::AuditDetail;
use crate::db::Kind;
use crate::pipeline::Input;
use crate::store::{Scan, ScanState, Status};
use crate::{bad, projects, submit, ApiError, ApiResult, App, Shared};
use argus_engine::Severity;
use axum::body::Bytes;
use axum::extract::{Extension, State};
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

fn gate(app: &App) -> io::Result<Gate> {
    Ok(app.db.load(Kind::Webhooks, "gate")?.unwrap_or_default())
}

fn webhooks(app: &App) -> io::Result<Webhooks> {
    Ok(app.db.load(Kind::Webhooks, "webhooks")?.unwrap_or_default())
}

/// Whether a finished scan passes the gate, and the counts behind the answer.
pub fn evaluate(app: &App, scan: &Scan) -> io::Result<Option<Value>> {
    if scan.state != ScanState::Done {
        return Ok(None);
    }
    let gate = gate(app)?;
    let diff = projects::diff(app, scan)?;
    let known: HashSet<&str> = diff
        .iter()
        .flat_map(|d| d.existing.iter().map(String::as_str))
        .collect();
    let triage = app.store.triage(&scan.project);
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
        json!({ "passed": reasons.is_empty(), "reasons": reasons }),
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
pub fn notify(app: &App, id: &str) {
    if let Err(e) = try_notify(app, id) {
        eprintln!("error: cannot send notifications for {id}: {e}");
    }
}

fn try_notify(app: &App, id: &str) -> io::Result<()> {
    let Some(scan) = app.store.get(id) else {
        return Ok(());
    };
    let gate = evaluate(app, &scan)?;
    let diff = projects::diff(app, &scan)?;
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
    for target in webhooks(app)?.outbound.iter().filter(|t| t.enabled) {
        let sent = ureq::AgentBuilder::new()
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
        app.db
            .audit_append("system", "webhook.notify", host_of(&target.url), &outcome)?;
    }
    Ok(())
}

/// Scheme and host only: paths of chat webhooks are credentials.
fn host_of(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    url[start..].find('/').map_or(url, |i| &url[..start + i])
}

async fn read_gate(State(app): State<Shared>) -> ApiResult<Json<Gate>> {
    Ok(Json(gate(&app)?))
}

async fn write_gate(State(app): State<Shared>, Json(body): Json<Gate>) -> ApiResult<Response> {
    app.db.save(Kind::Webhooks, "gate", &body)?;
    let text = format!(
        "new_only={} critical={:?} high={:?} medium={:?}",
        body.new_only, body.max_critical, body.max_high, body.max_medium
    );
    Ok((Extension(AuditDetail(text)), Json(body)).into_response())
}

fn secret(saved: &Webhooks) -> Option<String> {
    Some(saved.secret.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ARGUS_WEBHOOK_SECRET").ok())
        .filter(|s| !s.is_empty())
}

fn public(saved: &Webhooks) -> Value {
    json!({ "outbound": saved.outbound, "secret_set": secret(saved).is_some() })
}

async fn read_webhooks(State(app): State<Shared>) -> ApiResult<Json<Value>> {
    Ok(Json(public(&webhooks(&app)?)))
}

#[derive(Deserialize)]
struct WebhooksBody {
    outbound: Vec<Target>,
    /// Kept as is when absent, cleared when empty.
    secret: Option<String>,
}

async fn write_webhooks(
    State(app): State<Shared>,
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
    let mut saved = webhooks(&app)?;
    saved.outbound = body.outbound;
    if let Some(secret) = body.secret {
        if !secret.is_empty() && secret.len() < 16 {
            return Err(bad("Webhook 密钥至少 16 个字符"));
        }
        saved.secret = secret;
    }
    app.db.save(Kind::Webhooks, "webhooks", &saved)?;
    Ok(Json(public(&saved)))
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
    let secret = secret(&webhooks(&app)?).ok_or_else(|| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "尚未配置 Webhook 密钥".into(),
        )
    })?;
    if !authentic(&secret, &headers, &body) {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "签名校验失败".into()));
    }
    let payload: Value = serde_json::from_slice(&body).map_err(|_| bad("请求体不是 JSON"))?;
    let Some((url, reference)) = target(&payload) else {
        return Ok(Json(json!({ "ignored": true })).into_response());
    };
    crate::intake::check_git_url(&url)?;
    let project = crate::intake::redact_url(&url);
    let detail = reference.clone().unwrap_or_default();
    app.db
        .audit_append("webhook", "scan.create", &project, &detail)?;
    let input = Input::Git(url, reference);
    submit(&app, project, "git", input, Default::default())
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/settings/gate", get(read_gate).put(write_gate))
        .route(
            "/api/settings/webhooks",
            get(read_webhooks).put(write_webhooks),
        )
        .route("/api/webhooks/git", post(receive))
}
