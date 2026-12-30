//! Interactive static debugging sessions over a finished scan. Nothing is run.

use crate::auth::Actor;
use crate::store::ScanState;
use crate::tenant::Tenant;
use crate::{bad, find, objects, ApiError, ApiResult, Shared};
use argus_engine::debug::{Action, BreakpointKind, Debugger, Event, Frame, Program};
use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Sessions live in memory; the least recently used one goes first.
const MAX_SESSIONS: usize = 32;
const MAX_BREAKPOINTS: usize = 100;
const MAX_HISTORY: usize = 200;

struct Session {
    tenant: String,
    owner: String,
    scan: String,
    files: Vec<String>,
    debugger: Debugger,
}

#[derive(Default)]
pub(crate) struct Sessions {
    next: AtomicU64,
    open: Mutex<VecDeque<(String, Arc<Mutex<Session>>)>>,
}

impl Sessions {
    fn add(&self, session: Session) -> (String, Arc<Mutex<Session>>) {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let id = format!("dbg-{}-{n}", crate::store::now());
        let session = Arc::new(Mutex::new(session));
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.len() >= MAX_SESSIONS {
            open.pop_front();
        }
        open.push_back((id.clone(), session.clone()));
        (id, session)
    }

    fn get(&self, id: &str) -> Option<Arc<Mutex<Session>>> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let i = open.iter().position(|(sid, _)| sid == id)?;
        let entry = open.remove(i)?;
        let session = entry.1.clone();
        open.push_back(entry);
        Some(session)
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/debug/sessions", post(create))
        .route("/api/scans/{id}/debug/files", get(files))
        .route("/api/debug/{sid}", get(read))
        .route("/api/debug/{sid}/breakpoints", post(breakpoints))
        .route("/api/debug/{sid}/step", post(step))
        .route("/api/debug/{sid}/variables", post(variables))
}

/// Everything the scan read, from its snapshot and stored result.
pub(crate) fn sources(app: &Shared, t: &Tenant, id: &str) -> io::Result<Vec<(String, String)>> {
    let mut files: BTreeMap<String, String> = t.store.result(id)?.files.into_iter().collect();
    if let Some(data) = app.objects.get(&objects::snapshot_key(&t.id, id))? {
        files.extend(objects::unpack_all(&data)?);
    }
    // bytecode kept for opening call chains is not source
    files.retain(|path, _| !path.ends_with(argus_engine::BYTECODE));
    Ok(files.into_iter().collect())
}

/// What a session can be started in.
async fn files(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Vec<String>>> {
    find(&t, &id)?;
    let files = tokio::task::spawn_blocking(move || sources(&app, &t, &id))
        .await
        .map_err(io::Error::other)??;
    Ok(Json(files.into_iter().map(|f| f.0).collect()))
}

#[derive(Deserialize)]
struct Start {
    /// A taint finding to follow, or else `file`, `line` and optionally `variable`.
    fingerprint: Option<String>,
    file: Option<String>,
    line: Option<usize>,
    variable: Option<String>,
    /// Stop at `line` instead of at the entry of its function.
    #[serde(default)]
    run_to: bool,
}

fn open(app: &Shared, t: &Tenant, id: &str, start: Start) -> ApiResult<(Vec<String>, Debugger)> {
    let files = sources(app, t, id)?;
    let names: Vec<String> = files.iter().map(|f| f.0.clone()).collect();
    let program = Arc::new(Program::new(&files, t.rules.rule_set()));
    let unsupported = || bad("该位置无法进行污点调试（不支持的文件类型）");
    let debugger = if let Some(fingerprint) = start.fingerprint {
        let finding = t
            .store
            .result(id)?
            .findings
            .into_iter()
            .find(|f| f.fingerprint == fingerprint)
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "发现项不存在".into()))?;
        if finding.trace.is_empty() {
            return Err(bad("该发现项没有污点链路，请选择文件、行和变量开始调试"));
        }
        // the outermost function on the trace is the one whose replay gets to the sink
        let mut best = None;
        for s in &finding.trace {
            let Some(d) = Debugger::new(program.clone(), &s.file, s.line) else {
                continue;
            };
            let reaches = d
                .events()
                .iter()
                .any(|e| e.file == finding.file && e.line == finding.line && e.sink.is_some());
            if reaches || best.is_none() {
                best = Some(d);
            }
            if reaches {
                break;
            }
        }
        let mut debugger = best.ok_or_else(unsupported)?;
        debugger.add(finding.file, finding.line, BreakpointKind::Watch, None);
        debugger
    } else {
        let (Some(file), Some(line)) = (start.file, start.line) else {
            return Err(bad("需要 fingerprint，或 file 与 line"));
        };
        if !names.contains(&file) {
            return Err(ApiError(StatusCode::NOT_FOUND, "文件不存在".into()));
        }
        let mut debugger = Debugger::new(program, &file, line).ok_or_else(unsupported)?;
        if let Some(variable) = start.variable.filter(|v| !v.is_empty()) {
            check_name(&variable)?;
            debugger.add(file.clone(), line, BreakpointKind::Source, Some(variable));
        }
        if start.run_to {
            debugger.add(file.clone(), line, BreakpointKind::Watch, None);
            let ahead = debugger
                .events()
                .iter()
                .position(|e| e.file == file && e.line == line);
            for _ in 0..ahead.unwrap_or(0) {
                debugger.act(Action::StepInto);
            }
        }
        debugger
    };
    Ok((names, debugger))
}

fn check_name(name: &str) -> ApiResult<()> {
    if name.is_empty() || name.len() > 200 {
        return Err(bad("变量名无效"));
    }
    Ok(())
}

fn location(e: &Event) -> Value {
    json!({ "file": e.file, "line": e.line, "function": e.function, "kind": e.kind })
}

fn view(id: &str, s: &Session) -> Value {
    let d = &s.debugger;
    let current = d.current();
    let breakpoints: Vec<Value> = d
        .breakpoints()
        .iter()
        .map(|b| {
            let mut v = json!(b);
            v["hits"] = json!(d.hits(b.id));
            v["reachable"] = json!(d.reachable(b));
            v
        })
        .collect();
    let frames: Vec<&Frame> = current.stack.iter().rev().collect();
    let mut history: Vec<Value> = d.history().map(location).collect();
    history.drain(..history.len().saturating_sub(MAX_HISTORY));
    json!({
        "id": id,
        "scan_id": s.scan,
        "entry": { "file": d.file, "line": d.line },
        "location": location(current),
        "position": d.position(),
        "total": d.events().len(),
        "finished": d.position() + 1 == d.events().len(),
        "frames": frames,
        "variables": current.variables,
        "in_branch": current.in_branch,
        "alert": d.alert(),
        "breakpoints": breakpoints,
        "history": history,
        "files": s.files,
    })
}

async fn create(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(start): Json<Start>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if find(&t, &id)?.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let view = tokio::task::spawn_blocking(move || {
        let (files, debugger) = open(&app, &t, &id, start)?;
        let (sid, session) = app.debugs.add(Session {
            tenant: t.id.clone(),
            owner: actor.name,
            scan: id,
            files,
            debugger,
        });
        let session = session.lock().unwrap_or_else(|e| e.into_inner());
        Ok::<_, ApiError>(view(&sid, &session))
    })
    .await
    .map_err(io::Error::other)??;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Runs `change` on the caller's own session and returns its new state.
async fn with(
    app: Shared,
    t: Arc<Tenant>,
    actor: Actor,
    sid: String,
    change: impl FnOnce(&mut Session) -> ApiResult<()> + Send + 'static,
) -> ApiResult<Json<Value>> {
    let missing = || ApiError(StatusCode::NOT_FOUND, "调试会话不存在或已过期".into());
    let session = app.debugs.get(&sid).ok_or_else(missing)?;
    tokio::task::spawn_blocking(move || {
        let mut session = session.lock().unwrap_or_else(|e| e.into_inner());
        // a deleted scan takes its sessions with it
        if session.tenant != t.id
            || session.owner != actor.name
            || t.store.get(&session.scan).is_none()
        {
            return Err(missing());
        }
        change(&mut session)?;
        Ok(Json(view(&sid, &session)))
    })
    .await
    .map_err(io::Error::other)?
}

async fn read(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(sid): UrlPath<String>,
) -> ApiResult<Json<Value>> {
    with(app, t, actor, sid, |_| Ok(())).await
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Change {
    Add {
        file: String,
        line: usize,
        kind: BreakpointKind,
        #[serde(default)]
        variable: Option<String>,
    },
    Remove {
        id: u32,
    },
    Toggle {
        id: u32,
    },
}

async fn breakpoints(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(sid): UrlPath<String>,
    Json(change): Json<Change>,
) -> ApiResult<Json<Value>> {
    with(app, t, actor, sid, move |s| {
        let missing = || ApiError(StatusCode::NOT_FOUND, "断点不存在".into());
        match change {
            Change::Add {
                file,
                line,
                kind,
                variable,
            } => {
                if !s.files.contains(&file) || line == 0 {
                    return Err(bad("断点位置无效"));
                }
                if s.debugger.breakpoints().len() >= MAX_BREAKPOINTS {
                    return Err(bad("断点过多"));
                }
                let variable = variable.filter(|v| !v.is_empty());
                if let Some(v) = &variable {
                    check_name(v)?;
                }
                s.debugger.add(file, line, kind, variable);
            }
            Change::Remove { id } => s.debugger.remove(id).then_some(()).ok_or_else(missing)?,
            Change::Toggle { id } => s.debugger.toggle(id).then_some(()).ok_or_else(missing)?,
        }
        Ok(())
    })
    .await
}

#[derive(Deserialize)]
struct Step {
    action: Action,
}

async fn step(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(sid): UrlPath<String>,
    Json(body): Json<Step>,
) -> ApiResult<Json<Value>> {
    with(app, t, actor, sid, move |s| {
        s.debugger.act(body.action);
        Ok(())
    })
    .await
}

#[derive(Deserialize)]
struct Set {
    name: String,
    tainted: bool,
}

async fn variables(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(sid): UrlPath<String>,
    Json(body): Json<Set>,
) -> ApiResult<Json<Value>> {
    with(app, t, actor, sid, move |s| {
        check_name(&body.name)?;
        s.debugger.set_variable(&body.name, body.tainted);
        Ok(())
    })
    .await
}
