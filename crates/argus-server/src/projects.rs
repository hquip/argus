//! Scans grouped by project, and what changed since each project's baseline.

use crate::auth::AuditDetail;
use crate::db::{hex, Kind};
use crate::store::{Brief, Scan, ScanState, Status};
use crate::tenant::Tenant;
use crate::{bad, find, ApiError, ApiResult, Shared};
use argus_engine::Category;
use axum::extract::{Extension, Path as UrlPath};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::Arc;

#[derive(Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub baseline: Option<String>,
}

pub fn id_of(name: &str) -> String {
    hex(&Sha256::digest(name)[..8])
}

fn load(t: &Tenant, name: &str) -> io::Result<Project> {
    let id = id_of(name);
    Ok(t.db.load(Kind::Projects, &id)?.unwrap_or(Project {
        id,
        name: name.into(),
        baseline: None,
    }))
}

/// The finished scan that `scan` is compared with, if its project has a baseline.
fn baseline(t: &Tenant, scan: &Scan) -> io::Result<Option<Scan>> {
    Ok(load(t, &scan.project)?
        .baseline
        .and_then(|id| t.store.get(&id))
        .filter(|b| b.state == ScanState::Done))
}

#[derive(Serialize)]
pub struct Diff {
    pub baseline: String,
    pub new: Vec<String>,
    pub existing: Vec<String>,
    /// In the baseline but no longer found.
    pub fixed: Vec<Brief>,
}

pub fn compare(base: &[Brief], current: &[Brief], baseline: String) -> Diff {
    let before: HashSet<&str> = base.iter().map(|b| b.fingerprint.as_str()).collect();
    let after: HashSet<&str> = current.iter().map(|b| b.fingerprint.as_str()).collect();
    let (existing, new) = current
        .iter()
        .map(|b| b.fingerprint.clone())
        .partition(|f| before.contains(f.as_str()));
    Diff {
        baseline,
        new,
        existing,
        fixed: base
            .iter()
            // a later scan cannot tell whether what an auditor found was fixed
            .filter(|b| b.category != Category::Manual && !after.contains(b.fingerprint.as_str()))
            .cloned()
            .collect(),
    }
}

pub fn diff(t: &Tenant, scan: &Scan) -> io::Result<Option<Diff>> {
    if scan.state != ScanState::Done {
        return Ok(None);
    }
    Ok(baseline(t, scan)?.map(|b| {
        let mut diff = compare(&b.briefs, &scan.briefs, b.id.clone());
        // what an incremental scan did not look at is not thereby fixed
        if let Some(scope) = &scan.incremental {
            diff.fixed
                .retain(|f| !scope.diff_only && scope.covers(&f.file));
        }
        diff
    }))
}

/// Forgets a baseline that is being deleted.
pub fn forget(t: &Tenant, scan: &Scan) -> io::Result<()> {
    let mut project = load(t, &scan.project)?;
    if project.baseline.as_deref() == Some(&scan.id) {
        project.baseline = None;
        t.db.save(Kind::Projects, &project.id, &project)?;
    }
    Ok(())
}

fn describe(t: &Tenant, name: &str, scans: &[Scan]) -> io::Result<Value> {
    let project = load(t, name)?;
    let latest = scans
        .iter()
        .find(|s| s.state == ScanState::Done && s.incremental.is_none());
    let triage = t.store.triage(name);
    let (mut open, mut change) = (0, Value::Null);
    if let Some(latest) = latest {
        open = latest
            .briefs
            .iter()
            .filter(|b| {
                let status = triage
                    .get(&b.fingerprint)
                    .map(|t| t.status)
                    .unwrap_or_default();
                matches!(status, Status::Open | Status::Confirmed)
            })
            .count();
        if let Some(d) = diff(t, latest)? {
            change =
                json!({ "new": d.new.len(), "existing": d.existing.len(), "fixed": d.fixed.len() });
        }
    }
    Ok(json!({
        "id": project.id,
        "name": project.name,
        "baseline": project.baseline,
        "latest": latest.map(|s| &s.id),
        "open": open,
        "diff": change,
        "scans": scans
            .iter()
            .map(|s| json!({
                "id": s.id, "state": s.state, "created_at": s.created_at,
                "source": s.source, "total": s.briefs.len(),
            }))
            .collect::<Vec<_>>(),
    }))
}

/// Scans of each project, newest first.
fn grouped(t: &Tenant) -> BTreeMap<String, Vec<Scan>> {
    let mut groups: BTreeMap<String, Vec<Scan>> = BTreeMap::new();
    for scan in t.store.list() {
        groups.entry(scan.project.clone()).or_default().push(scan);
    }
    groups
}

async fn list(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Value>> {
    let projects = grouped(&t)
        .iter()
        .map(|(name, scans)| describe(&t, name, scans))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(Json(json!({ "projects": projects })))
}

async fn one(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Value>> {
    let groups = grouped(&t);
    let (name, scans) = groups
        .iter()
        .find(|(name, _)| id_of(name) == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "项目不存在".into()))?;
    Ok(Json(describe(&t, name, scans)?))
}

fn save_baseline(t: &Tenant, scan: &Scan, baseline: Option<String>) -> ApiResult<Response> {
    let mut project = load(t, &scan.project)?;
    project.baseline = baseline;
    t.db.save(Kind::Projects, &project.id, &project)?;
    Ok((
        StatusCode::NO_CONTENT,
        Extension(AuditDetail(format!("项目 {}", project.name))),
    )
        .into_response())
}

async fn set_baseline(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let scan = find(&t, &id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    if scan.incremental.is_some() {
        return Err(bad("增量扫描不能设为基线"));
    }
    save_baseline(&t, &scan, Some(id))
}

async fn clear_baseline(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let scan = find(&t, &id)?;
    if load(&t, &scan.project)?.baseline.as_deref() != Some(id.as_str()) {
        return Err(bad("该扫描不是基线"));
    }
    save_baseline(&t, &scan, None)
}

async fn scan_diff(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Value>> {
    let scan = find(&t, &id)?;
    let found = diff(&t, &scan)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "该项目还没有可对比的基线".into()))?;
    Ok(Json(json!(found)))
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/projects", get(list))
        .route("/api/projects/{id}", get(one))
        .route(
            "/api/scans/{id}/baseline",
            put(set_baseline).delete(clear_baseline),
        )
        .route("/api/scans/{id}/diff", get(scan_diff))
}
