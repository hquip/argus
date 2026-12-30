//! Argus HTTP server: JSON API plus the embedded single-page console.

mod agent;
mod ai;
mod auth;
mod checklist;
mod compliance;
mod cpg;
pub mod dap;
mod dashboard;
mod db;
mod debugger;
mod doc;
mod docx;
mod evidence;
pub mod export;
mod hooks;
mod iast;
mod intake;
mod integrations;
mod jdwp;
pub mod objects;
mod osv;
mod pdf;
pub mod pgtls;
mod pipeline;
mod projects;
pub mod queue;
pub mod registry;
mod report;
mod resilience;
mod retest;
mod runtime;
pub mod secrets;
mod sso;
mod store;
mod tenant;
mod time;
mod waivers;
mod workbench;
pub mod worker;
pub mod workspace;

use argus_engine::{sarif, sbom};
use auth::{Actor, AuditDetail};
use axum::extract::{
    DefaultBodyLimit, Extension, Multipart, Path as UrlPath, Query, Request, State,
};
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use db::{Db, DEFAULT_TENANT};
use objects::Objects;
use pipeline::Input;
use queue::Queue;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use store::{Scan, ScanState, Status};
use tenant::{Tenant, Tenants};
use tokio::sync::Semaphore;

const MAX_UPLOAD: usize = 64 * 1024 * 1024;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; \
                   frame-ancestors 'none'";

#[derive(rust_embed::RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
struct Web;

#[derive(Clone, Debug)]
pub struct Config {
    pub addr: SocketAddr,
    pub data_dir: PathBuf,
    /// Local directories that may be scanned by path.
    pub allow_paths: Vec<PathBuf>,
    /// Extra `Host` header names accepted besides loopback.
    pub allow_hosts: Vec<String>,
    pub online: bool,
    /// PostgreSQL connection string; records are kept under `data_dir` without one.
    pub database_url: Option<String>,
    /// Require accounts; everyone is an administrator otherwise.
    pub auth: bool,
    pub cluster: Cluster,
}

/// External services; without any, everything runs in this process on local disk.
#[derive(Clone)]
pub struct Cluster {
    /// Hands scans to `argus-worker` processes when set.
    pub nats_url: Option<String>,
    /// Keeps the streams of several installations apart.
    pub nats_prefix: String,
    pub s3: Option<objects::S3Config>,
    /// Encrypts stored credentials; they are kept in plain text without it.
    pub master_key: Option<String>,
    /// Allows attaching to running programs for runtime verification.
    pub dap: bool,
    /// Offline OSV bundle; dependencies are then matched without network access.
    pub osv_db: Option<PathBuf>,
}

impl Default for Cluster {
    fn default() -> Self {
        Cluster {
            nats_url: None,
            nats_prefix: "argus".into(),
            s3: None,
            master_key: None,
            dap: false,
            osv_db: None,
        }
    }
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cluster")
            .field("nats", &self.nats_url.is_some())
            .field("s3", &self.s3)
            .finish_non_exhaustive()
    }
}

const LOCAL_CONCURRENCY: usize = 2;

struct App {
    config: Config,
    db: Arc<Db>,
    auth: auth::Auth,
    tenants: Tenants,
    flows: sso::Flows,
    ai_calls: Arc<Semaphore>,
    workers: Semaphore,
    objects: Objects,
    queue: Option<Queue>,
    debugs: debugger::Sessions,
    probes: Arc<Semaphore>,
}

type Shared = Arc<App>;

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<io::Error> for ApiError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::InvalidInput => ApiError(StatusCode::BAD_REQUEST, e.to_string()),
            _ => {
                eprintln!("error: {e}");
                ApiError(StatusCode::INTERNAL_SERVER_ERROR, "服务器内部错误".into())
            }
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn bad(msg: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

fn find(t: &Tenant, id: &str) -> ApiResult<Scan> {
    store::valid_id(id)
        .then(|| t.store.get(id))
        .flatten()
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "扫描不存在".into()))
}

/// A ref to compare with, and whether to report only what the diff affects.
#[derive(Clone, Default)]
struct Range {
    base: Option<String>,
    diff_only: bool,
    /// Set for scans of a pull or merge request.
    pr: Option<store::PrRef>,
}

fn execute(app: &App, t: &Tenant, id: &str, input: Input, range: Range) -> io::Result<()> {
    t.store.set_running(id)?;
    let task = pipeline::Task {
        data_dir: &app.config.data_dir,
        id,
        tenant: &t.id,
        rules: t.rules.rule_set(),
        online: app.config.online,
        osv_db: app.osv_db(),
        incremental: pipeline::Incremental {
            base: range.base,
            diff_only: range.diff_only,
            changes: None,
        },
    };
    let stage = |text: &str| {
        let _ = t.store.set_stage(id, text);
    };
    let (result, commit) = pipeline::run(task, input, &app.objects, &stage)?;
    t.store.finish(id, &result, commit)
}

/// Records how a scan ended and tells whoever asked to be told.
async fn conclude(t: Arc<Tenant>, id: String, error: Option<String>) {
    let detail = error.clone().unwrap_or_default();
    let action = match error {
        None => "scan.completed",
        Some(error) => {
            if let Err(e) = t.store.fail(&id, error) {
                eprintln!("error: cannot record failed scan {id}: {e}");
            }
            "scan.failed"
        }
    };
    if let Err(e) = t.db.audit_append("system", action, &id, &detail) {
        eprintln!("error: cannot audit scan {id}: {e}");
    }
    let _ = tokio::task::spawn_blocking(move || {
        integrations::review::automatic(&t, &id);
        hooks::notify(&t, &id);
    })
    .await;
}

async fn run_here(app: Shared, t: Arc<Tenant>, id: String, input: Input, range: Range) {
    let Ok(permit) = app.workers.acquire().await else {
        return;
    };
    let (worker, tenant, scan_id) = (app.clone(), t.clone(), id.clone());
    let outcome =
        tokio::task::spawn_blocking(move || execute(&worker, &tenant, &scan_id, input, range))
            .await;
    let error = match outcome {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("扫描引擎异常退出".into()),
    };
    drop(permit);
    conclude(t, id, error).await;
}

/// Puts what a worker cannot fetch itself into object storage.
fn prepare(app: &App, t: &Tenant, id: &str, input: Input, range: Range) -> io::Result<queue::Job> {
    let mut changes = None;
    let store = |name: String, data: &[u8]| {
        app.objects.put(&objects::input_key(&t.id, id), data)?;
        Ok::<_, io::Error>(queue::Source::Archive { name })
    };
    let source = match input {
        Input::Git(url, reference) => queue::Source::Git { url, reference },
        Input::Demo => queue::Source::Demo,
        Input::Archive(name, data) => store(name, &data)?,
        Input::Path(path) => {
            // the archive has no history, so the commit and the diff are read here
            t.store.set_commit(id, intake::head_commit(&path))?;
            if let Some(base) = &range.base {
                changes = Some(argus_engine::git_changes(&path, base, None)?);
            }
            let files = argus_engine::source_files(&path);
            store("source.tar.gz".into(), &objects::pack(&files)?)?
        }
    };
    let (custom_rules, disabled_rules) = t.rules.export();
    Ok(queue::Job {
        tenant: t.id.clone(),
        scan_id: id.into(),
        source,
        custom_rules,
        disabled_rules,
        online: app.config.online,
        base: range.base,
        diff_only: range.diff_only,
        changes,
    })
}

async fn dispatch(
    app: Shared,
    t: Arc<Tenant>,
    queue: Queue,
    id: String,
    input: Input,
    range: Range,
) {
    let (server, tenant, scan_id) = (app.clone(), t.clone(), id.clone());
    let prepared =
        tokio::task::spawn_blocking(move || prepare(&server, &tenant, &scan_id, input, range))
            .await;
    let sent = match prepared {
        Ok(Ok(job)) => queue.submit(&job).await,
        Ok(Err(e)) => Err(e),
        Err(e) => Err(io::Error::other(e)),
    };
    if let Err(e) = sent {
        conclude(t, id, Some(format!("任务投递失败：{e}"))).await;
    }
}

/// What the server itself does once a worker is through with a scan.
fn settle(app: &App, t: &Tenant, id: &str) -> io::Result<Option<Option<String>>> {
    app.objects.delete(&objects::input_key(&t.id, id))?;
    let Some(scan) = t.store.get(id) else {
        return Ok(None);
    };
    if scan.state == ScanState::Done {
        t.store
            .reopen(&scan.project, scan.briefs.iter().map(|b| &b.fingerprint))?;
    }
    Ok(Some(scan.error))
}

async fn follow(app: Shared, queue: Queue) {
    use futures_util::StreamExt;
    loop {
        let events = async { queue.event_consumer().await.ok()?.messages().await.ok() };
        let Some(mut events) = events.await else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        while let Some(Ok(message)) = events.next().await {
            let payload = String::from_utf8_lossy(&message.payload).into_owned();
            let (tenant, id) = payload
                .split_once('/')
                .unwrap_or((DEFAULT_TENANT, &payload));
            let id = id.to_string();
            let t = match app.tenants.get(tenant) {
                Ok(Some(t)) => t,
                // the tenant was disabled meanwhile: nobody to tell
                Ok(None) => {
                    let _ = message.ack().await;
                    continue;
                }
                Err(e) => {
                    eprintln!("error: cannot settle scan {id}: {e}");
                    continue;
                }
            };
            let (server, tenant, scan_id) = (app.clone(), t.clone(), id.clone());
            match tokio::task::spawn_blocking(move || settle(&server, &tenant, &scan_id)).await {
                Ok(Ok(ended)) => {
                    let _ = message.ack().await;
                    if let Some(error) = ended {
                        conclude(t, id, error).await;
                    }
                }
                Ok(Err(e)) => eprintln!("error: cannot settle scan {id}: {e}"),
                Err(e) => eprintln!("error: cannot settle scan {id}: {e}"),
            }
        }
    }
}

fn submit(
    app: &Shared,
    t: &Arc<Tenant>,
    project: String,
    source: &str,
    input: Input,
    range: Range,
) -> ApiResult<Response> {
    let mut scan = t.store.create(project, source)?;
    if let Some(pr) = &range.pr {
        t.store.set_pr(&scan.id, pr.clone())?;
        scan.pr = Some(pr.clone());
    }
    let (app, t, id) = (app.clone(), t.clone(), scan.id.clone());
    match app.queue.clone() {
        Some(queue) => tokio::spawn(dispatch(app, t, queue, id, input, range)),
        None => tokio::spawn(run_here(app, t, id, input, range)),
    };
    let detail = AuditDetail(format!("{} {}", scan.id, scan.project));
    Ok((StatusCode::ACCEPTED, axum::Extension(detail), Json(scan)).into_response())
}

#[derive(Deserialize)]
struct NewScan {
    source: String,
    #[serde(default)]
    value: String,
    /// Compare with this ref and scan incrementally.
    #[serde(default, alias = "base_commit")]
    base_ref: Option<String>,
    /// Git only: the ref to scan instead of the default branch.
    #[serde(default)]
    head_ref: Option<String>,
    #[serde(default)]
    diff_only: bool,
}

async fn create_scan(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Json(body): Json<NewScan>,
) -> ApiResult<Response> {
    let value = body.value.trim().to_string();
    let clean = |r: Option<String>| -> ApiResult<Option<String>> {
        let r = r.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
        if r.as_deref().is_some_and(|r| !argus_engine::valid_ref(r)) {
            return Err(bad("无效的 Git 引用"));
        }
        Ok(r)
    };
    let range = Range {
        base: clean(body.base_ref)?,
        diff_only: body.diff_only,
        pr: None,
    };
    let head = clean(body.head_ref)?;
    if range.diff_only && range.base.is_none() {
        return Err(bad("仅变更行需要指定对比基线"));
    }
    if head.is_some() && body.source != "git" {
        return Err(bad("只有 Git 仓库可以指定目标分支，本地路径比较工作区"));
    }
    match body.source.as_str() {
        "git" => {
            intake::check_git_url(&value)?;
            let project = intake::redact_url(&value);
            submit(&app, &t, project, "git", Input::Git(value, head), range)
        }
        "path" => {
            let path = intake::local_path(&value, &app.config.allow_paths)?;
            let project = path.display().to_string();
            submit(&app, &t, project, "path", Input::Path(path), range)
        }
        "demo" if range.base.is_none() => {
            let project = "argus-demo-app".into();
            submit(&app, &t, project, "demo", Input::Demo, range)
        }
        "demo" => Err(bad("示例项目不支持增量扫描")),
        _ => Err(bad("未知的接入方式")),
    }
}

/// Liveness, without anything worth protecting.
async fn health(State(app): State<Shared>) -> Response {
    let ok = app.queue.as_ref().is_none_or(Queue::connected);
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mode = if app.queue.is_some() {
        "distributed"
    } else {
        "local"
    };
    let mut body = json!({ "status": if ok { "ok" } else { "degraded" }, "mode": mode });
    if argus_engine::airgap::enabled() {
        body["airgap"] = json!(true);
    }
    (status, Json(body)).into_response()
}

async fn workers(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
) -> ApiResult<Json<Value>> {
    let storage = json!({
        "records": if app.db.is_postgres() { "postgres" } else { "file" },
        "objects": app.objects.kind(),
    });
    let Some(queue) = &app.queue else {
        let scans = t.store.list();
        let count = |state| scans.iter().filter(|s| s.state == state).count();
        return Ok(Json(json!({
            "mode": "local",
            "airgap": argus_engine::airgap::enabled(),
            "storage": storage,
            "concurrency": LOCAL_CONCURRENCY,
            "workers": [],
            "queue": { "pending": count(ScanState::Queued), "running": count(ScanState::Running) },
        })));
    };
    let mut workers = queue.workers().await?;
    // other tenants' scan ids are not for this one to see
    for worker in &mut workers {
        worker.active.retain(|id| t.store.get(id).is_some());
    }
    let (pending, running) = queue.depth().await?;
    Ok(Json(json!({
        "mode": "distributed",
        "airgap": argus_engine::airgap::enabled(),
        "storage": storage,
        "concurrency": workers.iter().map(|w| w.concurrency).sum::<usize>(),
        "workers": workers,
        "queue": { "pending": pending, "running": running },
    })))
}

async fn upload(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    mut form: Multipart,
) -> ApiResult<Response> {
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|_| bad("上传内容无法解析"))?
    {
        if field.name() != Some("file") {
            continue;
        }
        let name = field.file_name().unwrap_or_default().to_string();
        let name = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_string();
        let lower = name.to_lowercase();
        if ![".zip", ".tar.gz", ".tgz", ".tar", ".jar", ".war", ".class"]
            .iter()
            .any(|e| lower.ends_with(e))
        {
            return Err(bad(intake::UNSUPPORTED));
        }
        let data = field
            .bytes()
            .await
            .map_err(|_| ApiError(StatusCode::PAYLOAD_TOO_LARGE, "文件超过 64 MB".into()))?;
        let project = name.clone();
        let input = Input::Archive(name, data.to_vec());
        return submit(&app, &t, project, "upload", input, Range::default());
    }
    Err(bad("缺少 file 字段"))
}

fn summary(scan: &Scan, triage: &HashMap<String, store::Triage>) -> Value {
    let mut severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut status: BTreeMap<String, usize> = BTreeMap::new();
    for b in &scan.briefs {
        let s = triage
            .get(&b.fingerprint)
            .map(|t| t.status)
            .unwrap_or_default();
        *status.entry(wire(&s)).or_default() += 1;
        if matches!(s, Status::Open | Status::Confirmed) {
            *severity.entry(wire(&b.severity)).or_default() += 1;
        }
    }
    json!({
        "id": scan.id, "project": scan.project, "source": scan.source, "state": scan.state,
        "created_at": scan.created_at, "finished_at": scan.finished_at, "error": scan.error,
        "languages": scan.languages, "files": scan.files, "lines": scan.lines,
        "duration_ms": scan.duration_ms, "total": scan.briefs.len(),
        "incremental": scan.incremental, "commit": scan.commit,
        "worker": scan.worker, "stage": scan.stage, "pr": scan.pr,
        "decompiled_classes": scan.decompiled_classes, "decompiler_used": scan.decompiler_used,
        "active": severity, "status": status,
    })
}

fn wire<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

async fn list_scans(Extension(t): Extension<Arc<Tenant>>) -> Json<Value> {
    let scans: Vec<Value> = t
        .store
        .list()
        .iter()
        .map(|s| summary(s, &t.store.triage(&s.project)))
        .collect();
    Json(json!(scans))
}

/// Aggregates the latest successful scan of every project.
async fn overview(Extension(t): Extension<Arc<Tenant>>) -> Json<Value> {
    let scans = t.store.list();
    let mut seen = HashSet::new();
    let mut severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut category: BTreeMap<String, usize> = BTreeMap::new();
    let mut status: BTreeMap<String, usize> = BTreeMap::new();
    let mut titles: HashMap<String, (usize, String)> = HashMap::new();
    let mut languages: BTreeMap<String, usize> = BTreeMap::new();
    // an incremental scan covers only part of a project
    for scan in scans
        .iter()
        .filter(|s| s.state == ScanState::Done && s.incremental.is_none())
    {
        if !seen.insert(scan.project.clone()) {
            continue;
        }
        let triage = t.store.triage(&scan.project);
        let retests = t.store.retests(&scan.project).unwrap_or_default();
        for (lang, lines) in &scan.languages {
            *languages.entry(lang.clone()).or_default() += lines;
        }
        for b in &scan.briefs {
            let s = triage
                .get(&b.fingerprint)
                .map(|t| t.status)
                .unwrap_or_default();
            *status.entry(wire(&s)).or_default() += 1;
            if s == Status::FalsePositive
                || store::closed(triage.get(&b.fingerprint), retests.get(&b.fingerprint))
            {
                continue;
            }
            *severity.entry(wire(&b.severity)).or_default() += 1;
            *category.entry(wire(&b.category)).or_default() += 1;
            let title = match b.category {
                argus_engine::Category::Dependency => "已知漏洞依赖",
                _ => &b.title,
            };
            let entry = titles
                .entry(title.to_string())
                .or_insert((0, wire(&b.severity)));
            entry.0 += 1;
        }
    }
    let mut top: Vec<_> = titles.into_iter().collect();
    top.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
    let top: Vec<Value> = top
        .into_iter()
        .take(6)
        .map(|(title, (count, severity))| json!({ "title": title, "count": count, "severity": severity }))
        .collect();
    let recent: Vec<Value> = scans
        .iter()
        .take(6)
        .map(|s| summary(s, &t.store.triage(&s.project)))
        .collect();
    Json(json!({
        "projects": seen.len(), "scans": scans.len(), "severity": severity,
        "category": category, "status": status, "languages": languages,
        "top": top, "recent": recent,
    }))
}

async fn get_scan(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Value>> {
    let scan = find(&t, &id)?;
    let triage = t.store.triage(&scan.project);
    let mut body = summary(&scan, &triage);
    if scan.state == ScanState::Done {
        let retests = t.store.retests(&scan.project)?;
        let observed = iast::observed(&t, &scan.id)?;
        let result = t.store.result(&id)?;
        let opinions = t.ai.opinions(&id);
        let tickets = integrations::linked(&t, &scan.project)?;
        let proofs = runtime::proofs(&t, &scan.project)?;
        let exemptions = waivers::all(&t)?;
        let findings: Vec<Value> = result
            .findings
            .iter()
            .map(|f| {
                let mut v = json!(f);
                let t = triage.get(&f.fingerprint).cloned().unwrap_or_default();
                v["status"] = json!(t.status);
                v["note"] = json!(t.note);
                v["retest"] = json!(retests.get(&f.fingerprint));
                v["ai"] = json!(opinions.get(&f.fingerprint));
                v["linked_tickets"] = json!(tickets.get(&f.fingerprint));
                v["runtime_proof"] = json!(proofs.get(&f.fingerprint));
                v["iast_observed"] = json!(observed.contains(&f.fingerprint));
                v["waiver"] =
                    waivers::label(&exemptions, &scan.project, &f.fingerprint, &f.rule_id);
                v
            })
            .collect();
        body["findings"] = json!(findings);
        body["dependencies"] = json!(result.dependencies);
        body["warnings"] = json!(result.warnings);
        body["gate"] = json!(hooks::evaluate(&t, &scan)?);
        if let Some(diff) = projects::diff(&t, &scan)? {
            let new: HashSet<&str> = diff.new.iter().map(String::as_str).collect();
            for f in body["findings"].as_array_mut().into_iter().flatten() {
                let fresh = f["fingerprint"].as_str().is_some_and(|x| new.contains(x));
                f["diff"] = json!(if fresh { "new" } else { "existing" });
            }
            body["diff"] = json!(diff);
        }
        body["project_id"] = json!(projects::id_of(&scan.project));
    }
    Ok(Json(body))
}

async fn delete_scan(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<StatusCode> {
    let scan = find(&t, &id)?;
    projects::forget(&t, &scan)?;
    t.store.delete(&id)?;
    t.ai.forget(&id);
    t.db.delete(db::Kind::IastEvents, &id)?;
    t.db.delete(db::Kind::ResilienceRuns, &id)?;
    let server = app.clone();
    tokio::task::spawn_blocking(move || {
        for key in [
            objects::input_key(&t.id, &id),
            objects::snapshot_key(&t.id, &id),
        ] {
            if let Err(e) = server.objects.delete(&key) {
                eprintln!("error: cannot delete {key}: {e}");
            }
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SourceQuery {
    path: String,
}

/// Source comes from the stored result or the archived snapshot, never from the filesystem.
async fn source(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<SourceQuery>,
) -> ApiResult<Json<Value>> {
    find(&t, &id)?;
    let mut result = t.store.result(&id)?;
    let content = match result.files.remove(&q.path) {
        Some(content) => Some(content),
        None => {
            let (server, path) = (app.clone(), q.path.clone());
            tokio::task::spawn_blocking(move || {
                match server.objects.get(&objects::snapshot_key(&t.id, &id))? {
                    Some(data) => objects::read_packed(&data, &path),
                    None => Ok(None),
                }
            })
            .await
            .map_err(io::Error::other)??
        }
    };
    let content = content.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "文件不存在".into()))?;
    Ok(Json(json!({ "path": q.path, "content": content })))
}

#[derive(Deserialize)]
struct TriageBody {
    fingerprints: Vec<String>,
    status: Status,
    note: Option<String>,
}

async fn triage(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<TriageBody>,
) -> ApiResult<Response> {
    let scan = find(&t, &id)?;
    let known: HashSet<&str> = scan.briefs.iter().map(|b| b.fingerprint.as_str()).collect();
    if body.fingerprints.is_empty() || !body.fingerprints.iter().all(|f| known.contains(f.as_str()))
    {
        return Err(bad("发现项不属于该扫描"));
    }
    if body.note.as_ref().is_some_and(|n| n.len() > 2000) {
        return Err(bad("备注过长"));
    }
    t.store.set_triage(
        &scan.project,
        &body.fingerprints,
        body.status,
        body.note.as_deref(),
    )?;
    let detail = format!("{:?} {}", body.status, body.fingerprints.join(","));
    Ok((
        StatusCode::NO_CONTENT,
        axum::Extension(AuditDetail(detail.chars().take(600).collect())),
    )
        .into_response())
}

async fn export_sarif(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let scan = find(&t, &id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let result = t.store.result(&id)?;
    let dismissed = t
        .store
        .triage(&scan.project)
        .into_iter()
        .filter(|(_, t)| t.status == Status::FalsePositive)
        .map(|(fp, t)| {
            let reason = if t.note.is_empty() {
                "误报".into()
            } else {
                t.note
            };
            (fp, reason)
        })
        .collect();
    let disposition = format!("attachment; filename=\"argus-{id}.sarif\"");
    Ok((
        [
            (header::CONTENT_TYPE, "application/sarif+json".to_string()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        serde_json::to_string_pretty(&sarif::export(&result.findings, &dismissed))
            .map_err(io::Error::from)?,
    )
        .into_response())
}

async fn gadgets(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Value>> {
    let scan = find(&t, &id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    Ok(Json(json!({ "chains": t.store.result(&id)?.gadgets })))
}

fn export_sbom(t: &Tenant, id: &str, spdx: bool) -> ApiResult<Response> {
    let scan = find(t, id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let result = t.store.result(id)?;
    let timestamp = sbom::rfc3339(scan.finished_at.unwrap_or(scan.created_at));
    let subject = sbom::Subject {
        name: &scan.project,
        timestamp: &timestamp,
    };
    let (export, kind, suffix): (fn(_, _, _) -> Value, _, _) = if spdx {
        (sbom::spdx, "application/spdx+json", "spdx")
    } else {
        (sbom::cyclonedx, "application/vnd.cyclonedx+json", "cdx")
    };
    let disposition = format!("attachment; filename=\"argus-{id}.{suffix}.json\"");
    Ok((
        [
            (header::CONTENT_TYPE, kind.to_string()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        serde_json::to_string_pretty(&export(&subject, &result.dependencies, &result.findings))
            .map_err(io::Error::from)?,
    )
        .into_response())
}

async fn export_cyclonedx(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    export_sbom(&t, &id, false)
}

async fn export_spdx(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    export_sbom(&t, &id, true)
}

async fn meta(State(app): State<Shared>) -> Json<Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "online": app.config.online,
        "airgap": argus_engine::airgap::enabled(),
        "osv_db": app.osv_db().is_some(),
        "dap_enabled": app.config.cluster.dap,
        "allow_paths": app.config.allow_paths,
    }))
}

async fn assets(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return ApiError(StatusCode::NOT_FOUND, "接口不存在".into()).into_response();
    }
    let (name, file) = match Web::get(path) {
        Some(f) => (path, Some(f)),
        None => ("index.html", Web::get("index.html")),
    };
    let Some(file) = file else {
        return (StatusCode::NOT_FOUND, "web assets missing").into_response();
    };
    let kind = match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    };
    ([(header::CONTENT_TYPE, kind)], file.data.into_owned()).into_response()
}

fn host_allowed(host: &str, extra: &[String]) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
        || extra
            .iter()
            .any(|h| h == "*" || h.eq_ignore_ascii_case(name))
}

/// Applies the role policy, then records what was changed and by whom.
async fn authorize(
    app: &App,
    mut req: Request,
    next: Next,
    method: &Method,
    path: &str,
    mutating: bool,
) -> Response {
    let Some(role) = auth::required(method, path) else {
        return next.run(req).await;
    };
    let Some(actor) = app.auth.identify(req.headers()) else {
        return ApiError(StatusCode::UNAUTHORIZED, "请先登录".into()).into_response();
    };
    let platform_only =
        path.starts_with("/api/users") || (mutating && path.starts_with("/api/tenants"));
    if actor.role < role || (platform_only && !actor.platform) {
        return ApiError(StatusCode::FORBIDDEN, "当前角色无权执行此操作".into()).into_response();
    }
    let tenant = match app.tenants.resolve(&actor, req.headers()) {
        Ok(tenant) => tenant,
        Err(e) => return e.into_response(),
    };
    req.extensions_mut().insert(tenant.clone());
    let name = actor.name.clone();
    req.extensions_mut().insert::<Actor>(actor);
    let response = next.run(req).await;
    if mutating && response.status().is_success() {
        if let Some(action) = action_of(method, path) {
            let detail = response
                .extensions()
                .get::<AuditDetail>()
                .map(|d| d.0.as_str())
                .unwrap_or_default();
            if let Err(e) = tenant.db.audit_append(&name, action, path, detail) {
                eprintln!("error: cannot write the audit log: {e}");
            }
        }
    }
    response
}

/// Writes an audit entry from a handler that records its own work.
pub(crate) fn record(t: &Tenant, actor: &auth::Actor, action: &str, path: &str, detail: &str) {
    let detail: String = argus_engine::redact(detail).chars().take(600).collect();
    if let Err(e) = t.db.audit_append(&actor.name, action, path, &detail) {
        eprintln!("error: cannot write the audit log: {e}");
    }
}

/// Audit name of a successful change; `None` for requests that change nothing.
fn action_of(method: &Method, path: &str) -> Option<&'static str> {
    let delete = *method == Method::DELETE;
    Some(match path {
        "/api/rules/test" | "/api/settings/ai/test" | "/api/auth/tenant" => return None,
        // debugging changes nothing that is kept
        p if p.starts_with("/api/debug/") || p.ends_with("/debug/sessions") => return None,
        // runtime verification records its outcome
        p if p.ends_with("/dap-verify") => return None,
        p if p.ends_with("/cpg/query") || p.ends_with("/symbolic") => return None,
        p if p.ends_with("/workbench/ai-audit") => "ai.audit",
        // the agent records each run itself, including failed ones
        p if p.ends_with("/workbench/ai-agent") => return None,
        // recorded by their handlers: telemetry only when it is new
        p if p.ends_with("/iast/events") || p.ends_with("/resilience/run") => return None,
        // waivers record each state change themselves
        p if p.starts_with("/api/waivers") || p.ends_with("/waivers") => return None,
        p if p.ends_with("/findings/manual") => "finding.manual",
        p if p.contains("/findings/manual/") => {
            if delete {
                "finding.manual.delete"
            } else {
                "finding.manual.update"
            }
        }
        p if p.ends_with("/evidence") => "evidence.add",
        p if p.contains("/evidence/") => "evidence.delete",
        p if p.ends_with("/bookmarks") => {
            if delete {
                "bookmark.delete"
            } else {
                "bookmark.add"
            }
        }
        p if p.ends_with("/checklist") => "checklist.update",
        p if p.ends_with("/retest") => "finding.retest",
        "/api/workspace/import" => "workspace.import",
        "/api/settings/sso" => "settings.sso",
        "/api/settings/osv-db/import" => "osv.import",
        "/api/settings/integrations" => "settings.integrations",
        p if p.ends_with("/pr-review") => "pr.review",
        // each ticket is recorded as it is created
        p if p.ends_with("/tickets") => return None,
        // sign-ins are recorded by name where they happen
        p if p.starts_with("/api/auth/sso/") => return None,
        p if p.starts_with("/api/tenants") => match *method {
            Method::POST => "tenant.create",
            _ => "tenant.update",
        },
        "/api/scans" | "/api/uploads" => "scan.create",
        "/api/auth/logout" => "logout",
        "/api/auth/password" => "user.password",
        "/api/settings/ai" => "settings.ai",
        "/api/settings/gate" => "settings.gate",
        "/api/settings/webhooks" => "settings.webhooks",
        p if p.starts_with("/api/users") => match *method {
            Method::POST => "user.create",
            Method::DELETE => "user.delete",
            _ => "user.update",
        },
        "/api/rules/import/semgrep" => "rule.import",
        p if p.starts_with("/api/rules") => {
            if delete {
                "rule.delete"
            } else {
                "rule.edit"
            }
        }
        p if p.ends_with("/triage") => "triage",
        p if p.ends_with("/ai-triage") => "ai.triage",
        p if p.ends_with("/baseline") => {
            if delete {
                "baseline.clear"
            } else {
                "baseline.set"
            }
        }
        _ if delete => "scan.delete",
        _ => "change",
    })
}

/// Rejects DNS-rebinding and cross-site requests, and sets security headers.
async fn guard(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD);
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    // Git servers cannot send the header; their requests are signed instead
    let exempt = path == "/api/webhooks/git"
        || path.starts_with("/api/webhooks/git/")
        // the identity provider posts the assertion, which is signed
        || path == "/api/auth/sso/saml/acs";
    let mut response = if !host_allowed(host, &app.config.allow_hosts) {
        ApiError(
            StatusCode::FORBIDDEN,
            "Host 不被允许（用 --allow-host 添加）".into(),
        )
        .into_response()
    } else if mutating && !exempt && !req.headers().contains_key("x-argus") {
        // a custom header forces a CORS preflight, which we never grant
        ApiError(StatusCode::FORBIDDEN, "缺少 X-Argus 请求头".into()).into_response()
    } else {
        authorize(&app, req, next, &method, &path, mutating).await
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        // the printable report brings its own policy
        if name != header::CONTENT_SECURITY_POLICY || !headers.contains_key(&name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    response
}

/// The application without a job queue.
pub fn router(config: Config) -> io::Result<Router> {
    if config.cluster.nats_url.is_some() {
        return Err(io::Error::other("NATS 需要通过 `build` 连接"));
    }
    Ok(assemble(config, None)?.0)
}

/// Connects to the job queue if one is configured.
pub async fn build(config: Config) -> io::Result<Router> {
    let queue = match &config.cluster.nats_url {
        Some(url) => Some(Queue::connect(url, &config.cluster.nats_prefix).await?),
        None => None,
    };
    // storage clients block while they connect
    let shared = queue.clone();
    let (router, app) = tokio::task::spawn_blocking(move || assemble(config, shared))
        .await
        .map_err(io::Error::other)??;
    if let Some(queue) = queue {
        tokio::spawn(follow(app, queue));
    }
    Ok(router)
}

fn assemble(config: Config, queue: Option<Queue>) -> io::Result<(Router, Shared)> {
    std::fs::create_dir_all(&config.data_dir)?;
    let db = Arc::new(Db::open(&config.data_dir, config.database_url.as_deref())?);
    let objects = Objects::open(&config.data_dir, config.cluster.s3.as_ref())?;
    let vault = secrets::Vault::new(config.cluster.master_key.as_deref())?;
    if !vault.enabled() {
        eprintln!("warning: ARGUS_MASTER_KEY is not set; stored credentials are not encrypted");
    }
    let tenants = Tenants::open(db.clone(), vault, queue.is_some())?;
    let auth = auth::Auth::open(db.clone(), config.auth)?;
    let app = Arc::new(App {
        config,
        db,
        auth,
        tenants,
        flows: Default::default(),
        ai_calls: Arc::new(Semaphore::new(2)),
        workers: Semaphore::new(LOCAL_CONCURRENCY),
        objects,
        queue,
        debugs: Default::default(),
        probes: Arc::new(Semaphore::new(1)),
    });
    let router = Router::new()
        .route("/api/meta", get(meta))
        .route("/api/health", get(health))
        .route("/api/workers", get(workers))
        .route("/api/overview", get(overview))
        .route("/api/scans", get(list_scans).post(create_scan))
        .route(
            "/api/uploads",
            post(upload).layer(DefaultBodyLimit::max(MAX_UPLOAD)),
        )
        .route("/api/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/api/scans/{id}/source", get(source))
        .route("/api/scans/{id}/triage", put(triage))
        .route("/api/scans/{id}/sarif", get(export_sarif))
        .route("/api/scans/{id}/gadgets", get(gadgets))
        .route("/api/scans/{id}/sbom.cdx.json", get(export_cyclonedx))
        .route("/api/scans/{id}/sbom.spdx.json", get(export_spdx))
        .merge(auth::routes())
        .merge(projects::routes())
        .merge(hooks::routes())
        .merge(registry::routes())
        .merge(ai::routes())
        .merge(tenant::routes())
        .merge(sso::routes())
        .merge(waivers::routes())
        .merge(compliance::routes())
        .merge(osv::routes())
        .merge(integrations::routes())
        .merge(debugger::routes())
        .merge(workbench::routes())
        .merge(cpg::routes())
        .merge(agent::routes())
        .merge(iast::routes())
        .merge(resilience::routes())
        .merge(checklist::routes())
        .merge(retest::routes())
        .merge(dashboard::routes())
        .merge(export::routes())
        .merge(evidence::routes())
        .merge(workspace::routes())
        .merge(runtime::routes())
        .fallback(assets)
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app.clone());
    Ok((router, app))
}

pub async fn serve(config: Config) -> io::Result<()> {
    let addr = config.addr;
    if !addr.ip().is_loopback() && !config.auth {
        eprintln!("warning: listening on {addr} without authentication; anyone who can reach it can scan and read results");
    }
    let router = build(config).await?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("Argus 控制台: http://{addr}");
    axum::serve(listener, router).await
}
