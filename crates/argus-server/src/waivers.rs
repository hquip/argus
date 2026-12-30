//! Time-limited exemptions from the quality gate, requested and then approved.

use crate::auth::Actor;
use crate::db::Kind;
use crate::store::{now, Brief};
use crate::tenant::Tenant;
use crate::time::{format_utc, parse_utc};
use crate::{bad, find, ApiError, ApiResult, Shared};
use axum::extract::{Extension, Path as UrlPath};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// This finding of the project.
    Finding,
    /// Every finding of the same rule in the project.
    Rule,
    /// Every finding of the project.
    Project,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending,
    Approved,
    Rejected,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Waiver {
    pub id: String,
    pub project: String,
    pub scan: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub title: String,
    pub scope: Scope,
    pub reason: String,
    pub expires_at: u64,
    pub status: State,
    pub requested_by: String,
    pub requested_at: u64,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided_at: Option<u64>,
    #[serde(default)]
    pub comment: String,
}

impl Waiver {
    pub fn covers(&self, project: &str, fingerprint: &str, rule_id: &str) -> bool {
        self.project == project
            && match self.scope {
                Scope::Finding => self.fingerprint == fingerprint,
                Scope::Rule => self.rule_id == rule_id,
                Scope::Project => true,
            }
    }

    fn describe(&self) -> String {
        format!(
            "{} {:?} {} 到期 {}",
            self.project,
            self.scope,
            self.rule_id,
            format_utc(self.expires_at)
        )
    }
}

/// Every waiver, after marking those whose time has passed.
pub fn all(t: &Tenant) -> io::Result<Vec<Waiver>> {
    // one at a time, so that each change is recorded once
    let _guard = t.waivers.lock().unwrap_or_else(|e| e.into_inner());
    let mut waivers: Vec<Waiver> = t.db.list(Kind::Waivers)?;
    let at = now();
    for waiver in &mut waivers {
        let open = matches!(waiver.status, State::Pending | State::Approved);
        if open && waiver.expires_at <= at {
            waiver.status = State::Expired;
            t.db.save(Kind::Waivers, &waiver.id, waiver)?;
            t.db.audit_append("system", "waiver.expired", &waiver.id, &waiver.describe())?;
        }
    }
    waivers.sort_by(|a, b| (b.requested_at, &b.id).cmp(&(a.requested_at, &a.id)));
    Ok(waivers)
}

/// The waivers in force.
pub fn active(t: &Tenant) -> io::Result<Vec<Waiver>> {
    let mut waivers = all(t)?;
    waivers.retain(|w| w.status == State::Approved);
    Ok(waivers)
}

pub fn waived(waivers: &[Waiver], project: &str, brief: &Brief) -> bool {
    waivers
        .iter()
        .any(|w| w.covers(project, &brief.fingerprint, &brief.rule_id))
}

/// What a finding shows: the waiver in force, or else one awaiting a decision.
pub fn label(waivers: &[Waiver], project: &str, fingerprint: &str, rule_id: &str) -> Value {
    let pick = |status| {
        waivers
            .iter()
            .find(|w| w.status == status && w.covers(project, fingerprint, rule_id))
    };
    match pick(State::Approved).or_else(|| pick(State::Pending)) {
        Some(w) => json!({
            "id": w.id, "status": w.status, "scope": w.scope, "expires_at": w.expires_at,
        }),
        None => Value::Null,
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/waivers", get(list))
        .route("/api/scans/{id}/waivers", post(request))
        .route("/api/waivers/{id}/decision", post(decide))
}

async fn list(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "waivers": all(&t)? })))
}

#[derive(Deserialize)]
struct Request {
    fingerprint: String,
    scope: Scope,
    reason: String,
    /// `YYYY-MM-DD`; the waiver lasts through the end of that day, UTC.
    expires_at: String,
}

fn text(value: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.chars().count() > 500 {
        return Err(bad("内容不能超过 500 个字符"));
    }
    Ok(value.into())
}

async fn request(
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<Request>,
) -> ApiResult<Response> {
    let scan = find(&t, &id)?;
    let result = t.store.result(&id).ok();
    let finding = result
        .iter()
        .flat_map(|r| &r.findings)
        .find(|f| f.fingerprint == body.fingerprint)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "问题不存在".into()))?;
    let reason = text(&body.reason)?;
    if reason.is_empty() {
        return Err(bad("请填写豁免理由"));
    }
    let expires_at = parse_utc(&format!("{}T23:59:59Z", body.expires_at))
        .filter(|&at| at > now())
        .ok_or_else(|| bad("到期日需为今天或以后的日期（YYYY-MM-DD）"))?;
    let duplicate = all(&t)?.into_iter().any(|w| {
        matches!(w.status, State::Pending | State::Approved)
            && w.scope == body.scope
            && w.covers(&scan.project, &finding.fingerprint, &finding.rule_id)
    });
    if duplicate {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "已有待审批或生效中的豁免".into(),
        ));
    }
    let requested_at = now();
    let digest = Sha256::digest(format!(
        "{}\n{id}\n{}\n{:?}",
        crate::auth::random_hex(8),
        finding.fingerprint,
        body.scope
    ));
    let waiver = Waiver {
        id: crate::db::hex(&digest[..8]),
        project: scan.project.clone(),
        scan: scan.id.clone(),
        fingerprint: finding.fingerprint.clone(),
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        scope: body.scope,
        reason,
        expires_at,
        status: State::Pending,
        requested_by: actor.name.clone(),
        requested_at,
        decided_by: None,
        decided_at: None,
        comment: String::new(),
    };
    t.db.save(Kind::Waivers, &waiver.id, &waiver)?;
    let detail = format!("{}：{}", waiver.describe(), waiver.reason);
    t.db.audit_append(&actor.name, "waiver.requested", &waiver.id, &detail)?;
    Ok((StatusCode::CREATED, Json(waiver)).into_response())
}

#[derive(Deserialize)]
struct Decision {
    approve: bool,
    #[serde(default)]
    comment: String,
}

async fn decide(
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<Decision>,
) -> ApiResult<Json<Waiver>> {
    let comment = text(&body.comment)?;
    let mut waiver = all(&t)?
        .into_iter()
        .find(|w| w.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "豁免不存在".into()))?;
    let _guard = t.waivers.lock().unwrap_or_else(|e| e.into_inner());
    // an approved waiver may still be withdrawn
    let allowed = match waiver.status {
        State::Pending => true,
        State::Approved => !body.approve,
        State::Rejected | State::Expired => false,
    };
    if !allowed {
        return Err(ApiError(StatusCode::CONFLICT, "该豁免已处理".into()));
    }
    waiver.status = if body.approve {
        State::Approved
    } else {
        State::Rejected
    };
    waiver.decided_by = Some(actor.name.clone());
    waiver.decided_at = Some(now());
    waiver.comment = comment;
    t.db.save(Kind::Waivers, &waiver.id, &waiver)?;
    let action = if body.approve {
        "waiver.approved"
    } else {
        "waiver.rejected"
    };
    let detail = format!("{}：{}", waiver.describe(), waiver.comment);
    t.db.audit_append(&actor.name, action, &waiver.id, &detail)?;
    Ok(Json(waiver))
}
