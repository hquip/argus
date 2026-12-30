//! Jira issues and ZenTao bugs raised from findings.

use super::{load, request, Settings};
use crate::auth::Actor;
use crate::db::Kind;
use crate::store::{now, Scan, ScanState, Status};
use crate::tenant::Tenant;
use crate::{bad, find, projects, ApiError, ApiResult};
use argus_engine::{Finding, Severity};
use axum::extract::{Extension, Path as UrlPath};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

const MAX_BATCH: usize = 50;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Tracker {
    Jira,
    Zentao,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ticket {
    pub provider: Tracker,
    pub key: String,
    pub url: String,
    pub created_at: u64,
    pub created_by: String,
}

/// Tickets by fingerprint; they belong to the project, so rescans keep them.
type Linked = HashMap<String, Vec<Ticket>>;

pub(crate) fn linked(t: &Tenant, project: &str) -> io::Result<Linked> {
    Ok(t.db
        .load(Kind::Tickets, &projects::id_of(project))?
        .unwrap_or_default())
}

fn title(f: &Finding) -> String {
    format!("[Argus] {} · {}:{}", f.title, f.file, f.line)
        .replace(['\r', '\n'], " ")
        .chars()
        .take(250)
        .collect()
}

fn paragraphs(scan: &Scan, f: &Finding) -> Vec<String> {
    let mut out = vec![
        format!("严重程度：{:?} · {} · {}", f.severity, f.cwe, f.owasp),
        format!("位置：{}:{}（项目 {}）", f.file, f.line, scan.project),
        f.message.clone(),
        format!("修复建议：{}", f.remediation),
    ];
    if !f.trace.is_empty() {
        let steps: Vec<String> = f
            .trace
            .iter()
            .map(|s| format!("{}:{} {}", s.file, s.line, s.note))
            .collect();
        out.push(format!("污点流：{}", steps.join(" → ")));
    }
    out.push(format!("Argus 扫描 {} · 指纹 {}", scan.id, f.fingerprint));
    out.retain(|p| !p.is_empty());
    out
}

fn jira(settings: &Settings, scan: &Scan, f: &Finding) -> Result<(String, String), String> {
    let jira = &settings.jira;
    let token = jira.token.as_deref().ok_or("未配置 Jira 令牌")?;
    let auth = if jira.user.is_empty() {
        format!("Bearer {token}")
    } else {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{token}", jira.user))
        )
    };
    let paragraphs = paragraphs(scan, f);
    // version 3 takes rich text documents, version 2 plain strings
    let description = if jira.api_version == 2 {
        json!(paragraphs.join("\n\n"))
    } else {
        let content: Vec<Value> = paragraphs
            .iter()
            .map(|p| json!({ "type": "paragraph", "content": [{ "type": "text", "text": p }] }))
            .collect();
        json!({ "type": "doc", "version": 1, "content": content })
    };
    let issue = json!({ "fields": {
        "project": { "key": jira.project_key },
        "issuetype": { "name": jira.issue_type },
        "summary": title(f),
        "description": description,
        "labels": ["argus"],
    }});
    let url = format!("{}/rest/api/{}/issue", jira.base_url, jira.api_version);
    let created = request("POST", &url, &[("authorization", auth)], Some(&issue))?;
    let key = created["key"].as_str().ok_or("Jira 未返回工单编号")?;
    Ok((key.into(), format!("{}/browse/{key}", jira.base_url)))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn zentao(settings: &Settings, scan: &Scan, f: &Finding) -> Result<(String, String), String> {
    let zentao = &settings.zentao;
    let password = zentao.password.as_deref().ok_or("未配置禅道口令或令牌")?;
    let api = format!("{}/api.php/v1", zentao.base_url);
    let token = if zentao.account.is_empty() {
        password.to_string()
    } else {
        let login = json!({ "account": zentao.account, "password": password });
        let reply = request("POST", &format!("{api}/tokens"), &[], Some(&login))?;
        reply["token"].as_str().ok_or("禅道登录失败")?.to_string()
    };
    let level = match f.severity {
        Severity::Critical => 1,
        Severity::High => 2,
        Severity::Medium => 3,
        Severity::Low => 4,
    };
    let steps: String = paragraphs(scan, f)
        .iter()
        .map(|p| format!("<p>{}</p>", escape(p)))
        .collect();
    let bug = json!({
        "title": title(f), "severity": level, "pri": level, "type": "security",
        "steps": steps, "openedBuild": ["trunk"],
    });
    let url = format!("{api}/products/{}/bugs", zentao.product_id);
    let created = request("POST", &url, &[("token", token)], Some(&bug))?;
    let id = created["id"]
        .as_u64()
        .or_else(|| created["id"].as_str()?.parse().ok())
        .ok_or("禅道未返回 Bug 编号")?;
    Ok((
        id.to_string(),
        format!("{}/bug-view-{id}.html", zentao.base_url),
    ))
}

enum Refused {
    Exists(Ticket),
    Failed(String),
}

/// Creates one ticket unless the finding already has one there. The caller
/// holds the lock that keeps two requests from both seeing none.
fn raise(
    t: &Tenant,
    settings: &Settings,
    scan: &Scan,
    f: &Finding,
    provider: Tracker,
    actor: &str,
) -> io::Result<Result<Ticket, Refused>> {
    let mut all = linked(t, &scan.project)?;
    let existing = all.get(&f.fingerprint);
    if let Some(ticket) = existing.and_then(|l| l.iter().find(|x| x.provider == provider)) {
        return Ok(Err(Refused::Exists(ticket.clone())));
    }
    let created = match provider {
        Tracker::Jira => jira(settings, scan, f),
        Tracker::Zentao => zentao(settings, scan, f),
    };
    let (key, url) = match created {
        Ok(created) => created,
        Err(e) => return Ok(Err(Refused::Failed(e))),
    };
    let ticket = Ticket {
        provider,
        key,
        url,
        created_at: now(),
        created_by: actor.into(),
    };
    all.entry(f.fingerprint.clone())
        .or_default()
        .push(ticket.clone());
    t.db.save(Kind::Tickets, &projects::id_of(&scan.project), &all)?;
    let detail = format!("{} {} {}", ticket.key, ticket.url, f.fingerprint);
    t.db.audit_append(actor, "ticket.create", &scan.id, &detail)?;
    Ok(Ok(ticket))
}

#[derive(Deserialize)]
pub(crate) struct Request {
    provider: Tracker,
}

fn prepare(t: &Tenant, id: &str, provider: Tracker) -> ApiResult<(Settings, Scan, Vec<Finding>)> {
    let scan = find(t, id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let settings = load(t)?;
    let enabled = match provider {
        Tracker::Jira => settings.jira.enabled,
        Tracker::Zentao => settings.zentao.enabled,
    };
    if !enabled {
        return Err(bad("该工单系统未启用（设置 → 集成联动）"));
    }
    let findings = t.store.result(id)?.findings;
    Ok((settings, scan, findings))
}

pub(crate) async fn create(
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath((id, fingerprint)): UrlPath<(String, String)>,
    Json(body): Json<Request>,
) -> ApiResult<Response> {
    let (settings, scan, findings) = prepare(&t, &id, body.provider)?;
    let finding = findings
        .into_iter()
        .find(|f| f.fingerprint == fingerprint)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "发现项不存在".into()))?;
    let outcome = tokio::task::spawn_blocking(move || {
        let _guard = t.posting.lock().unwrap_or_else(|e| e.into_inner());
        raise(&t, &settings, &scan, &finding, body.provider, &actor.name)
    })
    .await
    .map_err(io::Error::other)??;
    match outcome {
        Ok(ticket) => Ok((StatusCode::CREATED, Json(ticket)).into_response()),
        Err(Refused::Exists(ticket)) => Err(ApiError(
            StatusCode::CONFLICT,
            format!("该问题已有工单 {}", ticket.key),
        )),
        Err(Refused::Failed(e)) => Err(ApiError(StatusCode::BAD_GATEWAY, e)),
    }
}

/// Raises tickets for every confirmed finding that has none yet.
pub(crate) async fn create_batch(
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<Request>,
) -> ApiResult<Json<Value>> {
    let (settings, scan, findings) = prepare(&t, &id, body.provider)?;
    let report = tokio::task::spawn_blocking(move || -> io::Result<Value> {
        let _guard = t.posting.lock().unwrap_or_else(|e| e.into_inner());
        let triage = t.store.triage(&scan.project);
        let confirmed = findings.iter().filter(|f| {
            triage
                .get(&f.fingerprint)
                .is_some_and(|x| x.status == Status::Confirmed)
        });
        let (mut created, mut failed) = (Vec::new(), Vec::new());
        let (mut existing, mut remaining) = (0, 0);
        let have = linked(&t, &scan.project)?;
        for f in confirmed {
            if have
                .get(&f.fingerprint)
                .is_some_and(|l| l.iter().any(|x| x.provider == body.provider))
            {
                existing += 1;
                continue;
            }
            // a tracker that keeps failing is not asked about every finding
            if created.len() + failed.len() >= MAX_BATCH || failed.len() >= 3 {
                remaining += 1;
                continue;
            }
            match raise(&t, &settings, &scan, f, body.provider, &actor.name)? {
                Ok(ticket) => created.push(ticket),
                Err(Refused::Exists(_)) => existing += 1,
                Err(Refused::Failed(e)) => {
                    failed.push(json!({ "fingerprint": f.fingerprint, "error": e }))
                }
            }
        }
        Ok(json!({
            "created": created, "existing": existing,
            "failed": failed, "remaining": remaining,
        }))
    })
    .await
    .map_err(io::Error::other)??;
    Ok(Json(report))
}
