//! The manual audit workbench: browsing, searching and navigating the scanned
//! sources, pinning lines and recording findings by hand. Nothing here leaves
//! the machine or runs the code.

use crate::auth::Actor;
use crate::debugger::sources;
use crate::store::{self, Bookmark, ScanState};
use crate::tenant::Tenant;
use crate::{bad, find, ApiError, ApiResult, AuditDetail, Shared};
use argus_engine::nav;
use argus_engine::{Category, Finding, Severity, TraceStep};
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::Arc;

const MAX_BOOKMARKS: usize = 2000;
const MAX_TEXT: usize = 4000;

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/files", get(files))
        .route("/api/scans/{id}/file", get(file))
        .route("/api/scans/{id}/search", get(search))
        .route("/api/scans/{id}/symbols", get(symbols))
        .route("/api/scans/{id}/navigate", get(navigate))
        .route(
            "/api/scans/{id}/bookmarks",
            get(bookmarks).post(add_bookmark).delete(delete_bookmark),
        )
        .route("/api/scans/{id}/findings/manual", post(add_finding))
}

/// Reads the scan's sources off the async threads and hands them to `use_them`.
async fn with_sources<T: Send + 'static>(
    app: Shared,
    t: Arc<Tenant>,
    id: String,
    use_them: impl FnOnce(Vec<(String, String)>) -> io::Result<T> + Send + 'static,
) -> ApiResult<T> {
    if find(&t, &id)?.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let out = tokio::task::spawn_blocking(move || use_them(sources(&app, &t, &id)?))
        .await
        .map_err(|e| io::Error::other(e.to_string()))??;
    Ok(out)
}

fn missing(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what}不存在"))
}

async fn files(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Vec<String>>> {
    let names = with_sources(app, t, id, |files| {
        Ok(files.into_iter().map(|f| f.0).collect())
    });
    Ok(Json(names.await?))
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
}

async fn file(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<FileQuery>,
) -> ApiResult<Json<Value>> {
    let path = q.path.clone();
    let found = with_sources(app, t, id, move |files| {
        Ok(files.into_iter().find(|f| f.0 == path))
    });
    let (path, content) = found.await?.ok_or_else(|| missing("文件"))?;
    Ok(Json(json!({ "path": path, "content": content })))
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
    #[serde(default)]
    regex: bool,
    #[serde(default)]
    case_sensitive: bool,
    #[serde(default)]
    path_glob: String,
}

async fn search(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<SearchQuery>,
) -> ApiResult<Json<nav::Found>> {
    let found = with_sources(app, t, id, move |files| {
        nav::search(
            &files,
            &nav::Query {
                text: &q.q,
                regex: q.regex,
                case_sensitive: q.case_sensitive,
                path_glob: &q.path_glob,
            },
        )
    });
    Ok(Json(found.await?))
}

#[derive(Deserialize)]
struct SymbolsQuery {
    file: Option<String>,
}

async fn symbols(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<SymbolsQuery>,
) -> ApiResult<Json<Vec<nav::Symbol>>> {
    let found = with_sources(app, t, id, move |files| {
        Ok(nav::symbols(&files, q.file.as_deref()))
    });
    Ok(Json(found.await?))
}

#[derive(Deserialize)]
struct NavigateQuery {
    #[serde(default)]
    file: String,
    #[serde(default)]
    line: usize,
    symbol: String,
}

async fn navigate(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<NavigateQuery>,
) -> ApiResult<Json<nav::Navigation>> {
    if q.symbol.is_empty() || q.symbol.len() > 200 {
        return Err(bad("请指定要跳转的标识符"));
    }
    let found = with_sources(app, t, id, move |files| {
        Ok(nav::navigate(&files, &q.file, q.line, &q.symbol))
    });
    Ok(Json(found.await?))
}

async fn bookmarks(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Vec<Bookmark>>> {
    let scan = find(&t, &id)?;
    Ok(Json(t.store.bookmarks(&scan.project)?))
}

#[derive(Deserialize)]
struct NewBookmark {
    file: String,
    line: usize,
    #[serde(default)]
    label: String,
    #[serde(default)]
    note: String,
}

/// Pins a line; pinning it again replaces its label and note.
async fn add_bookmark(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<NewBookmark>,
) -> ApiResult<Response> {
    let project = find(&t, &id)?.project;
    if body.label.len() > 200 || body.note.len() > MAX_TEXT {
        return Err(bad("标签或笔记过长"));
    }
    let (path, line) = (body.file.clone(), body.line);
    let exists = with_sources(app, t.clone(), id, move |files| {
        Ok(files
            .iter()
            .any(|f| f.0 == path && (1..=f.1.lines().count()).contains(&line)))
    });
    if !exists.await? {
        return Err(bad("文件或行号不存在"));
    }
    let key = format!("{}\n{}", body.file, body.line);
    let bookmark = Bookmark {
        id: hex(&key),
        file: body.file,
        line: body.line,
        label: body.label.trim().into(),
        note: body.note.trim().into(),
        author: actor.name,
        created_at: store::now(),
    };
    let saved = bookmark.clone();
    let full = t.store.change_bookmarks(&project, move |all| {
        all.retain(|b| b.id != saved.id);
        let full = all.len() >= MAX_BOOKMARKS;
        if !full {
            all.push(saved);
        }
        full
    })?;
    if full {
        return Err(bad("该项目的书签已达上限"));
    }
    let detail = AuditDetail(format!("{}:{}", bookmark.file, bookmark.line));
    Ok((Extension(detail), Json(bookmark)).into_response())
}

#[derive(Deserialize)]
struct BookmarkId {
    bookmark: String,
}

async fn delete_bookmark(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<BookmarkId>,
) -> ApiResult<Response> {
    let project = find(&t, &id)?.project;
    let removed = t.store.change_bookmarks(&project, |all| {
        let at = all.iter().position(|b| b.id == q.bookmark);
        at.map(|i| all.remove(i))
    })?;
    let b = removed.ok_or_else(|| missing("书签"))?;
    let detail = AuditDetail(format!("{}:{}", b.file, b.line));
    Ok((Extension(detail), Json(json!({ "ok": true }))).into_response())
}

fn hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .take(12)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Deserialize)]
struct ManualFinding {
    file: String,
    line: usize,
    end_line: Option<usize>,
    title: String,
    severity: Severity,
    #[serde(default)]
    cwe: String,
    #[serde(default)]
    owasp: String,
    description: String,
    #[serde(default)]
    remediation: String,
    #[serde(default)]
    evidence: Vec<String>,
}

fn check(f: &ManualFinding) -> ApiResult<()> {
    let title = f.title.trim();
    if title.is_empty() || title.len() > 300 || f.description.trim().is_empty() {
        return Err(bad("请填写标题（300 字节以内）和问题描述"));
    }
    let number = f.cwe.strip_prefix("CWE-");
    if !f.cwe.is_empty()
        && !number
            .is_some_and(|n| (1..=6).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad("CWE 格式应为 CWE-89"));
    }
    let long = [&f.description, &f.remediation]
        .into_iter()
        .chain(&f.evidence)
        .any(|s| s.len() > MAX_TEXT);
    if long || f.owasp.len() > 100 || f.evidence.len() > 30 {
        return Err(bad("内容过长"));
    }
    Ok(())
}

async fn add_finding(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<ManualFinding>,
) -> ApiResult<Response> {
    check(&body)?;
    let path = body.file.clone();
    let found = with_sources(app, t.clone(), id.clone(), move |files| {
        Ok(files.into_iter().find(|f| f.0 == path))
    });
    let (file, source) = found.await?.ok_or_else(|| missing("文件"))?;
    let lines: Vec<&str> = source.lines().collect();
    let end = body.end_line.unwrap_or(body.line);
    if body.line == 0 || end < body.line || end > lines.len() || end - body.line >= 200 {
        return Err(bad("行号范围无效（最多 200 行）"));
    }
    let snippet = lines[body.line - 1..end].join("\n");
    let step = |note: &str| TraceStep {
        file: file.clone(),
        line: body.line,
        code: lines[body.line - 1].trim().into(),
        kind: "manual".into(),
        note: note.trim().into(),
        function: String::new(),
    };
    let finding = Finding {
        fingerprint: hex(&format!(
            "manual\n{file}\n{}\n{end}\n{}",
            body.line,
            body.title.trim()
        )),
        rule_id: "manual/audit".into(),
        category: Category::Manual,
        title: body.title.trim().into(),
        severity: body.severity,
        cwe: body.cwe.clone(),
        owasp: body.owasp.trim().into(),
        file: file.clone(),
        line: body.line,
        message: body.description.trim().into(),
        remediation: body.remediation.trim().into(),
        snippet,
        trace: body
            .evidence
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| step(s))
            .collect(),
        reachability: None,
        evidence: Vec::new(),
        call_chain: Vec::new(),
        incremental: false,
    };
    if !t.store.add_finding(&id, finding.clone(), &source)? {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "相同位置与标题的发现项已存在".into(),
        ));
    }
    let detail = AuditDetail(format!(
        "{id} {} {}:{} {}（记录人 {}）",
        finding.fingerprint, finding.file, finding.line, finding.title, actor.name
    ));
    Ok((StatusCode::CREATED, Extension(detail), Json(finding)).into_response())
}
