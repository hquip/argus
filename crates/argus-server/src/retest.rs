//! Retest closure: whether the fix of a finding was submitted and verified.

use crate::auth::{Actor, AuditDetail};
use crate::store::{self, Retest, RetestState};
use crate::tenant::Tenant;
use crate::{bad, find, ApiError, ApiResult, Shared};
use axum::extract::{Extension, Path as UrlPath};
use axum::http::StatusCode;
use axum::routing::put;
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::Arc;

pub(crate) const MAX_NOTE: usize = 2000;

pub(crate) fn routes() -> Router<Shared> {
    Router::new().route("/api/scans/{id}/findings/{fp}/retest", put(update))
}

#[derive(Deserialize)]
struct Change {
    status: RetestState,
    #[serde(default)]
    note: String,
}

async fn update(
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath((id, fp)): UrlPath<(String, String)>,
    Json(body): Json<Change>,
) -> ApiResult<(Extension<AuditDetail>, Json<Retest>)> {
    let scan = find(&t, &id)?;
    if !scan.briefs.iter().any(|b| b.fingerprint == fp) {
        return Err(ApiError(StatusCode::NOT_FOUND, "发现项不存在".into()));
    }
    if body.note.len() > MAX_NOTE {
        return Err(bad("复测说明过长"));
    }
    let retest = Retest {
        status: body.status,
        note: body.note,
        verifier: actor.name,
        at: store::now(),
    };
    let saved = retest.clone();
    let detail = format!("{id} {fp} {}", retest.status.label());
    t.store
        .change_retests(&scan.project, move |all| all.insert(fp, saved))?;
    Ok((Extension(AuditDetail(detail)), Json(retest)))
}
