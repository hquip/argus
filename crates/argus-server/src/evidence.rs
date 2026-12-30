//! Screenshots attached to findings as proof. Images live in object storage
//! (disk or S3) under the tenant; they are kept per project and fingerprint, so
//! they follow a finding across rescans.

use crate::auth::{random_hex, Actor};
use crate::store::{self, Evidence};
use crate::tenant::Tenant;
use crate::{bad, find, objects, ApiError, ApiResult, AuditDetail, Shared};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

pub(crate) const MAX_IMAGE: usize = 5 * 1024 * 1024;
pub(crate) const MAX_PER_FINDING: usize = 10;

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/scans/{id}/findings/{fp}/evidence",
            get(list)
                .post(upload)
                .layer(DefaultBodyLimit::max(MAX_IMAGE)),
        )
        .route(
            "/api/scans/{id}/findings/{fp}/evidence/{eid}",
            get(view).delete(remove),
        )
}

/// The image type its first bytes declare. SVG is left out: it can script.
pub(crate) fn kind_of(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.len() > 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn missing(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what}不存在"))
}

/// The project of the scan, which must have the finding.
fn project_of(t: &Tenant, id: &str, fingerprint: &str) -> ApiResult<String> {
    let scan = find(t, id)?;
    if !scan.briefs.iter().any(|b| b.fingerprint == fingerprint) {
        return Err(missing("发现项"));
    }
    Ok(scan.project)
}

fn key(t: &Tenant, project: &str, id: &str) -> String {
    objects::evidence_key(&t.id, &crate::projects::id_of(project), id)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

async fn list(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((id, fp)): UrlPath<(String, String)>,
) -> ApiResult<Json<Vec<Evidence>>> {
    let project = project_of(&t, &id, &fp)?;
    let mut all = t.store.evidence(&project)?;
    all.retain(|e| e.fingerprint == fp);
    Ok(Json(all))
}

#[derive(Deserialize)]
struct Upload {
    #[serde(default)]
    name: String,
}

async fn upload(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath((id, fp)): UrlPath<(String, String)>,
    Query(q): Query<Upload>,
    body: Bytes,
) -> ApiResult<Response> {
    let project = project_of(&t, &id, &fp)?;
    let mime = kind_of(&body).ok_or_else(|| bad("仅支持 PNG、JPEG、GIF、WebP 图片"))?;
    let name: String = q
        .name
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let item = Evidence {
        id: random_hex(12),
        fingerprint: fp.clone(),
        name: if name.trim().is_empty() {
            "截图".into()
        } else {
            name.trim().into()
        },
        mime: mime.into(),
        size: body.len(),
        author: actor.name,
        created_at: store::now(),
    };
    let blob = key(&t, &project, &item.id);
    let (server, at) = (app.clone(), blob.clone());
    blocking(move || server.objects.put(&at, &body)).await?;
    let saved = item.clone();
    let full = t.store.change_evidence(&project, move |all| {
        let full = all
            .iter()
            .filter(|e| e.fingerprint == saved.fingerprint)
            .count()
            >= MAX_PER_FINDING;
        if !full {
            all.push(saved);
        }
        full
    })?;
    if full {
        blocking(move || app.objects.delete(&blob)).await?;
        return Err(bad("每个发现项最多 10 张证据截图"));
    }
    let detail = AuditDetail(format!("{id} {fp} {} {}", item.id, item.name));
    Ok((StatusCode::CREATED, Extension(detail), Json(item)).into_response())
}

fn lookup(t: &Tenant, project: &str, fp: &str, eid: &str) -> ApiResult<Evidence> {
    t.store
        .evidence(project)?
        .into_iter()
        .find(|e| e.id == eid && e.fingerprint == fp)
        .ok_or_else(|| missing("证据"))
}

async fn view(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((id, fp, eid)): UrlPath<(String, String, String)>,
) -> ApiResult<Response> {
    let project = project_of(&t, &id, &fp)?;
    let item = lookup(&t, &project, &fp, &eid)?;
    let blob = key(&t, &project, &item.id);
    let data = blocking(move || app.objects.get(&blob)).await?;
    let data = data.ok_or_else(|| missing("证据文件"))?;
    Ok(([(header::CONTENT_TYPE, item.mime)], data).into_response())
}

async fn remove(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((id, fp, eid)): UrlPath<(String, String, String)>,
) -> ApiResult<Response> {
    let project = project_of(&t, &id, &fp)?;
    let item = lookup(&t, &project, &fp, &eid)?;
    t.store
        .change_evidence(&project, |all| all.retain(|e| e.id != eid))?;
    let blob = key(&t, &project, &item.id);
    blocking(move || app.objects.delete(&blob)).await?;
    let detail = AuditDetail(format!("{id} {fp} {} {}", item.id, item.name));
    Ok((Extension(detail), Json(json!({ "ok": true }))).into_response())
}

/// Drops everything attached to a finding that no longer exists.
pub(crate) async fn discard(
    app: Shared,
    t: Arc<Tenant>,
    project: String,
    fingerprint: String,
) -> io::Result<()> {
    let gone = t.store.change_evidence(&project, |all| {
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(all)
            .into_iter()
            .partition(|e| e.fingerprint == fingerprint);
        *all = kept;
        gone
    })?;
    blocking(move || {
        gone.iter()
            .try_for_each(|e| app.objects.delete(&key(&t, &project, &e.id)))
    })
    .await
}

/// Every screenshot of the project as a data URI, for reports read offline.
pub(crate) async fn embedded(
    app: Shared,
    t: Arc<Tenant>,
    project: String,
) -> io::Result<HashMap<String, Vec<(String, String)>>> {
    blocking(move || {
        let mut out: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for e in t.store.evidence(&project)? {
            let Some(data) = app.objects.get(&key(&t, &project, &e.id))? else {
                continue;
            };
            let uri = format!("data:{};base64,{}", e.mime, STANDARD.encode(data));
            out.entry(e.fingerprint).or_default().push((e.name, uri));
        }
        Ok(out)
    })
    .await
}
