//! The manual audit workbench: browsing, searching and navigating the scanned
//! sources, pinning lines and recording findings by hand. Nothing here leaves
//! the machine or runs the code.

use crate::auth::Actor;
use crate::debugger::sources;
use crate::evidence;
use crate::objects;
use crate::store::{self, Bookmark, ScanState};
use crate::tenant::Tenant;
use crate::{bad, find, ApiError, ApiResult, AuditDetail, Shared};
use argus_engine::callgraph::{Chain, Graph};
use argus_engine::routes::Route;
use argus_engine::{nav, routes as entrypoints};
use argus_engine::{Category, Finding, Severity, TraceStep};
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, Mutex};

const MAX_BOOKMARKS: usize = 2000;
const MAX_TEXT: usize = 4000;
const CACHED_GRAPHS: usize = 4;

/// Recently built call graphs, by a digest of the sources.
static GRAPHS: Mutex<Vec<([u8; 32], Arc<Graph>)>> = Mutex::new(Vec::new());

pub(crate) fn call_graph(files: &[(String, String)]) -> Arc<Graph> {
    let mut hash = Sha256::new();
    for (path, text) in files {
        hash.update((path.len() as u64).to_le_bytes());
        hash.update(path);
        hash.update((text.len() as u64).to_le_bytes());
        hash.update(text);
    }
    let key: [u8; 32] = hash.finalize().into();
    let lock = || GRAPHS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(found) = lock().iter().find(|g| g.0 == key) {
        return found.1.clone();
    }
    let graph = Arc::new(Graph::new(files));
    let mut cached = lock();
    cached.insert(0, (key, graph.clone()));
    cached.truncate(CACHED_GRAPHS);
    graph
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/files", get(files))
        .route("/api/scans/{id}/file", get(file))
        .route("/api/scans/{id}/search", get(search))
        .route("/api/scans/{id}/symbols", get(symbols))
        .route("/api/scans/{id}/navigate", get(navigate))
        .route("/api/scans/{id}/gadgets/source", get(step_source))
        .route(
            "/api/scans/{id}/bookmarks",
            get(bookmarks).post(add_bookmark).delete(delete_bookmark),
        )
        .route("/api/scans/{id}/callgraph", get(callgraph))
        .route("/api/scans/{id}/routes", get(entry_routes))
        .route("/api/scans/{id}/findings/manual", post(add_finding))
        .route(
            "/api/scans/{id}/findings/manual/{fp}",
            put(update_finding).delete(delete_finding),
        )
}

/// Reads the scan's sources off the async threads and hands them to `use_them`.
pub(crate) async fn with_sources<T: Send + 'static>(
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
    if q.path.starts_with(argus_engine::VIRTUAL) {
        let content = decompiled(app, t, id, q.path.clone()).await?;
        return Ok(Json(json!({ "path": q.path, "content": content })));
    }
    let path = q.path.clone();
    let found = with_sources(app, t, id, move |files| {
        Ok(files.into_iter().find(|f| f.0 == path))
    });
    let (path, content) = found.await?.ok_or_else(|| missing("文件"))?;
    Ok(Json(json!({ "path": path, "content": content })))
}

/// Decompiles, on request, a class that a call chain goes through.
async fn decompiled(app: Shared, t: Arc<Tenant>, id: String, path: String) -> ApiResult<String> {
    if find(&t, &id)?.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let stem = path.strip_suffix(".java").unwrap_or(&path);
    let stored = format!("{stem}{}", argus_engine::BYTECODE);
    let source = tokio::task::spawn_blocking(move || {
        let Some(data) = app.objects.get(&objects::snapshot_key(&t.id, &id))? else {
            return Ok(None);
        };
        let hex = objects::read_packed(&data, &stored)?;
        Ok::<_, io::Error>(hex.and_then(|h| argus_engine::decompile_class(&h)))
    });
    let source = source
        .await
        .map_err(|e| io::Error::other(e.to_string()))??;
    let source = source.ok_or_else(|| missing("反编译源码"))?;
    Ok(argus_engine::redact(&source))
}

#[derive(Deserialize)]
struct StepQuery {
    origin: String,
    class: String,
    method: String,
    /// The method this one calls next, which tells overloads apart.
    #[serde(default)]
    call: String,
}

/// Where a bytecode step of a chain is in its decompiled source.
async fn step_source(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<StepQuery>,
) -> ApiResult<Json<Value>> {
    let path = argus_engine::class_path(&q.origin, &q.class);
    let content = decompiled(app, t, id, path.clone()).await?;
    let line = method_line(&content, &q.class, &q.method, &q.call);
    Ok(Json(json!({ "path": path, "line": line })))
}

/// The line declaring `method`, preferring the overload that makes `call`.
fn method_line(source: &str, class: &str, method: &str, call: &str) -> usize {
    let name = match method {
        "<init>" => class.rsplit(['.', '$']).next().unwrap_or(class),
        other => other,
    };
    let lines: Vec<&str> = source.lines().collect();
    let declares = |l: &str| {
        let Some((before, _)) = l.split_once(&format!("{name}(")) else {
            return false;
        };
        // a declaration has only modifiers and a type ahead of the name
        before.ends_with(' ') && !before.contains(['=', '(', '.'])
    };
    let mut found = lines.iter().enumerate().filter(|(_, l)| declares(l));
    let first = found.clone().next().map(|(i, _)| i);
    let calling = found.find(|(i, _)| {
        let mut body = lines[i + 1..]
            .iter()
            .take_while(|l| !l.starts_with("    }"));
        !call.is_empty() && body.any(|l| l.contains(&format!("{call}(")))
    });
    calling.map(|(i, _)| i).or(first).map_or(1, |i| i + 1)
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
        Ok(nav::navigate_with(
            &files,
            || call_graph(&files),
            &q.file,
            q.line,
            &q.symbol,
        ))
    });
    Ok(Json(found.await?))
}

#[derive(Deserialize)]
struct CallGraphQuery {
    file: String,
    #[serde(default)]
    line: usize,
    #[serde(default)]
    symbol: String,
    depth: Option<usize>,
}

async fn callgraph(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<CallGraphQuery>,
) -> ApiResult<Json<Chain>> {
    if q.symbol.len() > 200 {
        return Err(bad("标识符过长"));
    }
    let depth = q.depth.unwrap_or(3).clamp(1, 6);
    let found = with_sources(app, t, id, move |files| {
        Ok(call_graph(&files).chain(&q.file, q.line, &q.symbol, depth))
    });
    Ok(Json(found.await?))
}

#[derive(Serialize)]
struct Entry {
    #[serde(flatten)]
    route: Route,
    /// Findings located in the handler or whose trace passes through it.
    findings: usize,
}

async fn entry_routes(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Vec<Entry>>> {
    let found = with_sources(app, t.clone(), id.clone(), |files| {
        Ok(entrypoints::routes(&files))
    });
    let found = found.await?;
    let result = t.store.result(&id)?;
    let entries = found.into_iter().map(|route| {
        let inside = |file: &str, line: usize| {
            file == route.file && (route.line..=route.end_line).contains(&line)
        };
        let findings = result
            .findings
            .iter()
            .filter(|f| inside(&f.file, f.line) || f.trace.iter().any(|s| inside(&s.file, s.line)))
            .count();
        Entry { route, findings }
    });
    Ok(Json(entries.collect()))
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

/// The finding `body` describes, and the text of the file it is in.
async fn build(
    app: Shared,
    t: Arc<Tenant>,
    id: String,
    body: ManualFinding,
) -> ApiResult<(Finding, String)> {
    check(&body)?;
    let path = body.file.clone();
    let found = with_sources(app, t, id, move |files| {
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
        infeasible: None,
    };
    Ok((finding, source))
}

fn recorded(id: &str, finding: &Finding, actor: &Actor) -> AuditDetail {
    AuditDetail(format!(
        "{id} {} {}:{} {}（记录人 {}）",
        finding.fingerprint, finding.file, finding.line, finding.title, actor.name
    ))
}

async fn add_finding(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<ManualFinding>,
) -> ApiResult<Response> {
    let (finding, source) = build(app, t.clone(), id.clone(), body).await?;
    if !t.store.add_finding(&id, finding.clone(), &source)? {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "相同位置与标题的发现项已存在".into(),
        ));
    }
    let detail = recorded(&id, &finding, &actor);
    Ok((StatusCode::CREATED, Extension(detail), Json(finding)).into_response())
}

/// Replaces a manual finding. It keeps its fingerprint, so review decisions,
/// tickets and evidence stay attached.
async fn update_finding(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath((id, fp)): UrlPath<(String, String)>,
    Json(body): Json<ManualFinding>,
) -> ApiResult<Response> {
    let (mut finding, source) = build(app, t.clone(), id.clone(), body).await?;
    finding.fingerprint = fp.clone();
    if !t
        .store
        .change_manual_finding(&id, &fp, Some((finding.clone(), &source)))?
    {
        return Err(missing("手工发现项"));
    }
    let detail = recorded(&id, &finding, &actor);
    Ok((Extension(detail), Json(finding)).into_response())
}

async fn delete_finding(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath((id, fp)): UrlPath<(String, String)>,
) -> ApiResult<Response> {
    let project = find(&t, &id)?.project;
    let result = t.store.result(&id)?;
    let finding = result
        .findings
        .into_iter()
        .find(|f| f.fingerprint == fp && f.category == Category::Manual);
    let finding = finding.ok_or_else(|| missing("手工发现项"))?;
    if !t.store.change_manual_finding(&id, &fp, None)? {
        return Err(missing("手工发现项"));
    }
    if !t.store.seen_elsewhere(&project, &id, &fp) {
        evidence::discard(app, t, project, fp).await?;
    }
    let detail = recorded(&id, &finding, &actor);
    Ok((Extension(detail), Json(json!({ "ok": true }))).into_response())
}
