//! Runtime verification: stop a running program on a finding's sink through its
//! debugger and keep what it held there as evidence.

use crate::auth::Actor;
use crate::dap::{self, Client, Preset, StackFrame, Stop, Variable};
use crate::db::Kind;
use crate::jdwp;
use crate::store::{now, ScanState};
use crate::tenant::Tenant;
use crate::{bad, find, projects, ApiError, ApiResult, Shared};
use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_BODY: usize = 64 * 1024;

#[derive(Clone, Deserialize)]
struct Trigger {
    url: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Deserialize)]
struct Request {
    host: String,
    port: u16,
    preset: Preset,
    /// The scanned root as the debugged program sees it.
    source_root: String,
    /// Extra `attach` arguments for the adapter.
    #[serde(default)]
    attach: Map<String, Value>,
    /// A payload fragment that must show up in the stopped program's variables.
    #[serde(default)]
    marker: Option<String>,
    #[serde(default)]
    trigger: Option<Trigger>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

impl Request {
    fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.unwrap_or(20).clamp(3, 120))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    VerifiedExploitable,
    NotHit,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub status: Outcome,
    pub message: String,
    pub scan_id: String,
    pub checked_at: u64,
    pub checked_by: String,
    pub preset: Preset,
    pub endpoint: String,
    /// The breakpoint, as sent to the adapter.
    pub source: String,
    pub line: usize,
    /// `None` when no marker was asked for, so the hit only shows reachability.
    pub marker: Option<String>,
    pub thread: String,
    pub frames: Vec<StackFrame>,
    pub variables: Vec<Variable>,
    /// What the triggering request got back.
    pub response: Option<String>,
}

/// Proofs by fingerprint; they belong to the project, so rescans keep them.
type Proofs = HashMap<String, Proof>;

pub(crate) fn proofs(t: &Tenant, project: &str) -> io::Result<Proofs> {
    Ok(t.db
        .load(Kind::Proofs, &projects::id_of(project))?
        .unwrap_or_default())
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new().route("/api/scans/{id}/findings/{fp}/dap-verify", post(verify))
}

fn check(request: &Request) -> ApiResult<()> {
    let host = &request.host;
    if host.is_empty()
        || host.len() > 255
        || host.contains(|c: char| c.is_whitespace() || c == '/')
        || request.port == 0
    {
        return Err(bad("调试地址无效"));
    }
    argus_engine::airgap::check_host(host)?;
    if let Some(t) = &request.trigger {
        argus_engine::airgap::check_url(&t.url)?;
    }
    if request.source_root.trim().is_empty() || request.source_root.len() > 1000 {
        return Err(bad("请填写被调试进程中的源码根目录"));
    }
    if request.marker.as_ref().is_some_and(|m| m.len() > 500) {
        return Err(bad("标记过长"));
    }
    if let Some(t) = &request.trigger {
        if !(t.url.starts_with("http://") || t.url.starts_with("https://")) || t.url.len() > 2000 {
            return Err(bad("触发请求只支持 http(s) 地址"));
        }
        let method = t.method.as_deref().unwrap_or("GET");
        if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&method) {
            return Err(bad("不支持的请求方法"));
        }
        if t.headers.len() > 30 || t.body.as_ref().is_some_and(|b| b.len() > MAX_BODY) {
            return Err(bad("触发请求过大"));
        }
    }
    Ok(())
}

/// Sends the trigger on its own thread: the program cannot answer while stopped.
fn fire(trigger: Trigger, timeout: Duration) -> mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let agent = argus_engine::airgap::agent()
            .timeout(timeout)
            .redirects(0)
            .build();
        let mut request = agent.request(trigger.method.as_deref().unwrap_or("GET"), &trigger.url);
        for (name, value) in &trigger.headers {
            request = request.set(name, value);
        }
        let sent = match &trigger.body {
            Some(body) => request.send_string(body),
            None => request.call(),
        };
        let _ = sender.send(match sent {
            Ok(response) => format!("HTTP {}", response.status()),
            Err(ureq::Error::Status(code, _)) => format!("HTTP {code}"),
            // the error text would repeat the URL and whatever it carries
            Err(ureq::Error::Transport(t)) => format!("触发请求失败：{}", t.kind()),
        });
    });
    receiver
}

/// Live values can hold credentials of the running system.
fn redact(mut v: Variable, marker: Option<&str>) -> Variable {
    let name = v.name.to_ascii_lowercase();
    let secret = [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "authorization",
        "cookie",
        "private_key",
    ]
    .iter()
    .any(|s| name.contains(s));
    let carries_payload = marker.is_some_and(|m| v.value.contains(m));
    v.value = if secret && !carries_payload {
        "******".into()
    } else {
        argus_engine::redact(&v.value).replace('\0', "\\0")
    };
    v
}

struct Hit {
    stop: Stop,
    /// Whether the marker was among the variables.
    matched: bool,
}

struct Attempt {
    verified: bool,
    hit: Option<Hit>,
    response: Option<mpsc::Receiver<String>>,
}

/// Keeps the stop as evidence and says whether it is the one looked for.
fn keep(request: &Request, stop: Stop, attempt: &mut Attempt) -> bool {
    let matched = request
        .marker
        .as_deref()
        .is_none_or(|m| stop.variables.iter().any(|v| v.value.contains(m)));
    attempt.hit = Some(Hit { stop, matched });
    matched
}

/// Breaks in a JVM through its own debug port, with no adapter in between.
fn probe_jvm(
    request: &Request,
    source: &str,
    line: usize,
    attempt: &mut Attempt,
) -> io::Result<()> {
    let timeout = request.timeout();
    let deadline = Instant::now() + timeout;
    let mut session = jdwp::Session::attach(&request.host, request.port, source, line, deadline)?;
    attempt.response = request.trigger.clone().map(|t| fire(t, timeout));
    let outcome = loop {
        let thread = match session.next_hit(deadline) {
            Ok(thread) => thread,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => break Ok(()),
            Err(e) => break Err(e),
        };
        match session.snapshot(thread, deadline) {
            Ok(stop) => {
                if keep(request, stop, attempt) {
                    break Ok(());
                }
            }
            Err(e) => break Err(e),
        }
        if let Err(e) = session.resume(thread, deadline) {
            break Err(e);
        }
    };
    // a class loaded by the request itself is only armed while waiting
    attempt.verified = session.armed();
    outcome
}

/// Attaches, waits on the breakpoint and detaches again.
fn probe(request: &Request, source: &str, line: usize, attempt: &mut Attempt) -> io::Result<()> {
    let preset = request.preset;
    let mut arguments = preset.attach();
    arguments.extend(request.attach.clone());
    let through_adapter = arguments.remove("adapter").is_some_and(|a| a == "dap");
    if preset == Preset::Java && !through_adapter {
        return probe_jvm(request, source, line, attempt);
    }
    let timeout = request.timeout();
    let deadline = Instant::now() + timeout;
    let connect = || Client::tcp(&request.host, request.port, Duration::from_secs(5));
    let mut client = connect()?;
    attempt.verified = client.configure(
        preset.adapter_id(),
        "attach",
        Value::Object(arguments),
        source,
        line,
        deadline,
    )?;
    // js-debug runs the program in a second session it asks the client to open
    let _parent = if preset == Preset::Node {
        let (start, configuration) = client.child_session(deadline)?;
        let mut child = connect()?;
        attempt.verified = child.configure(
            preset.adapter_id(),
            &start,
            configuration,
            source,
            line,
            deadline,
        )?;
        Some(std::mem::replace(&mut client, child))
    } else {
        None
    };
    // the trigger must not run ahead of the breakpoint
    attempt.verified = attempt.verified || client.confirmed(deadline);
    attempt.response = request.trigger.clone().map(|t| fire(t, timeout));

    let mut thread = None;
    let outcome = loop {
        let stopped = match client.event("stopped", deadline) {
            Ok(stopped) => stopped,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => break Ok(()),
            Err(e) => break Err(e),
        };
        let id = stopped["threadId"].as_i64().unwrap_or_default();
        thread = Some(id);
        if stopped["reason"] == "breakpoint" {
            match client.snapshot(id, deadline) {
                Ok(stop) => {
                    if keep(request, stop, attempt) {
                        break Ok(());
                    }
                }
                Err(e) => break Err(e),
            }
        }
        // someone else's request, or an unrelated stop: let it run on
        if let Err(e) = client.request("continue", serde_json::json!({ "threadId": id }), deadline)
        {
            break Err(e);
        }
        thread = None;
    };
    client.detach(source, thread);
    outcome
}

/// The whole verification, turned into evidence; failures are evidence too.
fn run(request: &Request, mut proof: Proof) -> Proof {
    let mut attempt = Attempt {
        verified: false,
        hit: None,
        response: None,
    };
    let outcome = probe(request, &proof.source, proof.line, &mut attempt);
    proof.response = attempt
        .response
        .and_then(|r| r.recv_timeout(Duration::from_secs(5)).ok());
    let marker = request.marker.as_deref();
    match attempt.hit {
        Some(Hit { stop, matched }) => {
            (proof.status, proof.message) = match (matched, marker) {
                (true, Some(_)) => (
                    Outcome::VerifiedExploitable,
                    "断点命中，且变量中出现了攻击标记".into(),
                ),
                (true, None) => (
                    Outcome::VerifiedExploitable,
                    "断点命中（未设置标记，仅证明代码可达）".into(),
                ),
                (false, _) => (
                    Outcome::NotHit,
                    "断点命中过，但变量中没有出现攻击标记".into(),
                ),
            };
            proof.thread = stop.thread;
            proof.frames = stop.frames;
            proof.variables = stop
                .variables
                .into_iter()
                .map(|v| redact(v, marker))
                .collect();
        }
        None => match outcome {
            Ok(()) => {
                proof.status = Outcome::NotHit;
                proof.message = if attempt.verified {
                    "等待超时，断点未被执行到".into()
                } else if request.preset == Preset::Java {
                    "等待超时；该行所在的类未加载或行号不匹配，请检查触发请求与源码根目录".into()
                } else {
                    "等待超时；调试器未确认该断点，请检查源码根目录".into()
                };
            }
            Err(e) => {
                proof.status = Outcome::Error;
                proof.message = if e.kind() == io::ErrorKind::TimedOut {
                    "调试适配器响应超时".into()
                } else {
                    dap::clip(&e.to_string(), 500)
                };
            }
        },
    }
    proof
}

fn record(t: &Tenant, project: &str, fingerprint: &str, proof: &Proof) -> io::Result<()> {
    let mut all = proofs(t, project)?;
    // a failed attempt must not erase evidence already collected
    let keep = proof.status == Outcome::Error
        && all
            .get(fingerprint)
            .is_some_and(|p| p.status == Outcome::VerifiedExploitable);
    if !keep {
        all.insert(fingerprint.into(), proof.clone());
        t.db.save(Kind::Proofs, &projects::id_of(project), &all)?;
    }
    let status = serde_json::to_value(proof.status).unwrap_or_default();
    let detail = format!(
        "{} {}:{} @ {} {}：{}",
        status.as_str().unwrap_or_default(),
        proof.source,
        proof.line,
        proof.endpoint,
        proof.scan_id,
        proof.message
    );
    t.db.audit_append(
        &proof.checked_by,
        "dap.verify",
        fingerprint,
        &dap::clip(&detail, 600),
    )
}

async fn verify(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath((id, fingerprint)): UrlPath<(String, String)>,
    Json(request): Json<Request>,
) -> ApiResult<Json<Proof>> {
    if !app.config.cluster.dap {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "动态验证未开启：启动服务时设置 ARGUS_DAP_ENABLED=true".into(),
        ));
    }
    check(&request)?;
    let scan = find(&t, &id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let finding = t
        .store
        .result(&id)?
        .findings
        .into_iter()
        .find(|f| f.fingerprint == fingerprint)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "发现项不存在".into()))?;
    // one at a time: two clients would fight over the same breakpoints
    let permit = app
        .clone()
        .probes
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::CONFLICT, "另一个动态验证正在进行".into()))?;
    let root = request.source_root.trim();
    let proof = Proof {
        status: Outcome::Error,
        message: String::new(),
        scan_id: id,
        checked_at: now(),
        checked_by: actor.name,
        preset: request.preset,
        endpoint: format!("{}:{}", request.host, request.port),
        source: format!("{}/{}", root.trim_end_matches(['/', '\\']), finding.file),
        line: finding.line,
        marker: request.marker.clone().filter(|m| !m.is_empty()),
        thread: String::new(),
        frames: Vec::new(),
        variables: Vec::new(),
        response: None,
    };
    let mut request = request;
    request.marker.clone_from(&proof.marker);
    // recorded in the task itself, so that a closed browser loses nothing
    let proof = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let proof = run(&request, proof);
        record(&t, &scan.project, &fingerprint, &proof).map(|()| proof)
    })
    .await
    .map_err(io::Error::other)??;
    Ok(Json(proof))
}
