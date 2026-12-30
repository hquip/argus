//! Defensive boundary testing of a QA deployment: ordinary but unusual inputs
//! (empty, long, extreme numbers, wrong types, missing fields or credentials)
//! sent to the routes of a scan, recording crashes, leaked stack traces,
//! missing authentication and slow replies. Only loopback and private-network
//! targets are accepted.

use crate::auth::Actor;
use crate::db::Kind;
use crate::store::now;
use crate::tenant::Tenant;
use crate::workbench::with_sources;
use crate::{bad, find, ApiResult, Shared};
use argus_engine::airgap;
use argus_engine::redact;
use argus_engine::routes::{self as entrypoints, Route, PROTECTED};
use axum::extract::{Path as UrlPath, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use url::{Host, Url};

const MAX_ROUTES: usize = 40;
const MAX_REQUESTS: usize = 400;
const MAX_RUNS: usize = 20;
const TIMEOUT: Duration = Duration::from_secs(10);
const SLOW_MS: u64 = 3000;
const BUDGET: Duration = Duration::from_secs(120);
const MAX_REPLY: u64 = 64 * 1024;
const LONG: usize = 8192;
/// Long values placed in a path, which servers cap far lower than bodies.
const LONG_SEGMENT: usize = 2048;

#[derive(Deserialize)]
struct RouteRef {
    method: String,
    path: String,
}

#[derive(Deserialize)]
struct RunBody {
    base_url: String,
    /// Empty: every extracted route.
    #[serde(default)]
    routes: Vec<RouteRef>,
    /// Sent with every case except the missing-credential one; never stored.
    #[serde(default)]
    authorization: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct Outcome {
    method: String,
    route: String,
    case: String,
    /// The path and query that were requested.
    target: String,
    status: Option<u16>,
    latency_ms: u64,
    issues: Vec<String>,
    /// Start of the reply, only for cases with issues.
    excerpt: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct Run {
    created_at: u64,
    actor: String,
    base_url: String,
    routes: usize,
    requests: usize,
    issues: usize,
    /// Routes or cases left out by the limits.
    truncated: bool,
    results: Vec<Outcome>,
}

/// A validated target and the only addresses it may be reached at.
struct Target {
    base: String,
    addresses: Vec<SocketAddr>,
}

/// Loopback or private network. Link-local is left out: cloud metadata lives there.
fn private(ip: IpAddr) -> bool {
    let link_local = match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    airgap::is_internal(ip) && !link_local
}

fn target(base_url: &str) -> Result<Target, String> {
    let refused = || "只允许本机或内网测试环境地址，禁止访问公网主机".to_string();
    let text = base_url.trim().trim_end_matches('/');
    let url = Url::parse(text).map_err(|_| "目标地址无效".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || text.contains('\\')
    {
        return Err("目标地址应为 http(s)://主机[:端口][/前缀]".into());
    }
    airgap::check_url(url.as_str()).map_err(|e| e.to_string())?;
    let port = url.port_or_known_default().unwrap_or(80);
    let addresses: Vec<SocketAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![(ip, port).into()],
        Some(Host::Ipv6(ip)) => vec![(ip, port).into()],
        Some(Host::Domain(name)) => (name, port)
            .to_socket_addrs()
            .map_err(|_| format!("无法解析目标主机 {name}"))?
            .collect(),
        None => return Err("目标地址缺少主机".into()),
    };
    if addresses.is_empty() || !addresses.iter().all(|a| private(a.ip())) {
        return Err(refused());
    }
    Ok(Target {
        base: url.as_str().trim_end_matches('/').to_string(),
        addresses,
    })
}

/// Names the handler reads from the query or the body.
fn fields(route: &Route, files: &[(String, String)]) -> Vec<String> {
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?:req|request)\.(?:query|body|args|form|json|GET|POST)\.([A-Za-z_]\w*)",
            r#"|(?:\.(?:query|body|args|form|json|GET|POST)(?:\.get)?[\[(]|getParameter\(|@RequestParam\((?:(?:value|name)\s*=\s*)?|Query\(\)\.Get\(|\.(?:Query|FormValue|PostForm)\(|_(?:GET|POST)\[)\s*["']([A-Za-z_][\w-]*)["']"#,
        ))
        .expect("field pattern")
    });
    let Some((_, source)) = files.iter().find(|f| f.0 == route.file) else {
        return Vec::new();
    };
    let body: Vec<&str> = source
        .lines()
        .skip(route.line.saturating_sub(1))
        .take(route.end_line.saturating_sub(route.line) + 1)
        .collect();
    let mut names = Vec::new();
    for hit in FIELD.captures_iter(&body.join("\n")) {
        let Some(name) = hit.get(1).or_else(|| hit.get(2)) else {
            continue;
        };
        let name = name.as_str().to_string();
        if !["get", "getlist", "items", "keys"].contains(&name.as_str()) && !names.contains(&name) {
            names.push(name);
        }
    }
    names.truncate(12);
    names
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The route's path with every parameter replaced by `value`, and whether it has any.
fn fill(path: &str, value: &str) -> (String, bool) {
    let mut any = false;
    let segments: Vec<String> = path
        .split('/')
        .map(|s| {
            if s.starts_with([':', '{', '<', '*', '[']) {
                any = true;
                encode(value)
            } else {
                encode(s)
            }
        })
        .collect();
    let joined = segments.join("/");
    (format!("/{}", joined.trim_start_matches('/')), any)
}

struct Case {
    name: &'static str,
    method: String,
    target: String,
    body: Option<(&'static str, String)>,
    /// Whether to leave the `Authorization` header out.
    anonymous: bool,
}

fn cases(route: &Route, names: &[String]) -> Vec<Case> {
    let method = match route.method.as_str() {
        "ANY" => "GET",
        m => m,
    };
    let has_body = matches!(method, "POST" | "PUT" | "PATCH");
    let long = "a".repeat(LONG);
    let values: [(&str, &str, &str); 7] = [
        ("baseline", "1", "1"),
        ("empty_string", "", ""),
        ("long_string", &long[..LONG_SEGMENT], &long),
        ("int_zero", "0", "0"),
        ("int_negative", "-1", "-1"),
        ("int_max", "2147483647", "2147483647"),
        ("unicode", "测试Ünïcødé✓", "测试Ünïcødé✓"),
    ];
    let make = |name, segment: &str, query: Option<&str>, body, anonymous| {
        let (mut target, _) = fill(&route.path, segment);
        if let Some(value) = query.filter(|_| !names.is_empty()) {
            let pairs: Vec<String> = names
                .iter()
                .map(|n| format!("{}={}", encode(n), encode(value)))
                .collect();
            target = format!("{target}?{}", pairs.join("&"));
        }
        Case {
            name,
            method: method.to_string(),
            target,
            body,
            anonymous,
        }
    };
    let object = |value: Value| {
        let map: Map<String, Value> = names.iter().map(|n| (n.clone(), value.clone())).collect();
        Some(("application/json", Value::Object(map).to_string()))
    };
    let has_path_params = fill(&route.path, "1").1;
    let mut out = Vec::new();
    for (name, segment, value) in values {
        // with nowhere to put a value, only the baseline differs
        if name != "baseline" && !has_body && !has_path_params && names.is_empty() {
            continue;
        }
        // an empty segment would request a different route
        let segment = if segment.is_empty() { " " } else { segment };
        if has_body {
            let body = match name {
                "int_zero" => object(json!(0)),
                "int_negative" => object(json!(-1)),
                "int_max" => object(json!(2147483647)),
                _ => object(json!(value)),
            };
            out.push(make(name, segment, None, body, false));
        } else {
            out.push(make(name, segment, Some(value), None, false));
        }
    }
    if has_body {
        out.push(make("wrong_type", "1", None, object(json!([true])), false));
        let empty = Some(("application/json", "{}".to_string()));
        out.push(make("missing_fields", "1", None, empty, false));
        let text = Some(("text/plain", "argus".to_string()));
        out.push(make("content_type", "1", None, text, false));
    } else if !names.is_empty() {
        out.push(make("missing_fields", "1", None, None, false));
    }
    if route.auth == PROTECTED {
        let body = has_body.then(|| object(json!("1"))).flatten();
        out.push(make("no_auth", "1", Some("1"), body, true));
    }
    out
}

fn stack_trace(body: &str) -> bool {
    static TRACE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"Traceback \(most recent call last\)",
            r"|\bat [\w$.<>]+ ?\([^()\n]*:\d+(:\d+)?\)",
            r"|Exception in thread |\bjava\.lang\.\w+(Exception|Error)\b",
            r"|goroutine \d+ \[|Stack trace:\n",
        ))
        .expect("trace pattern")
    });
    TRACE.is_match(body)
}

fn send(agent: &ureq::Agent, base: &str, case: &Case, authorization: &str) -> (Outcome, bool) {
    let mut request = agent.request(&case.method, &format!("{base}{}", case.target));
    if !case.anonymous && !authorization.is_empty() {
        request = request.set("Authorization", authorization);
    }
    let started = Instant::now();
    let reply = match &case.body {
        Some((kind, body)) => request.set("Content-Type", kind).send_string(body),
        None => request.call(),
    };
    let mut issues = Vec::new();
    let mut excerpt = String::new();
    let mut status = None;
    let mut reached = true;
    match reply {
        Ok(response) | Err(ureq::Error::Status(_, response)) => {
            let code = response.status();
            status = Some(code);
            let json_type = response.content_type().contains("json");
            let mut bytes = Vec::new();
            let complete = response
                .into_reader()
                .take(MAX_REPLY)
                .read_to_end(&mut bytes)
                .is_ok();
            let text = String::from_utf8_lossy(&bytes);
            if code >= 500 {
                issues.push("server_error");
            }
            if stack_trace(&text) {
                issues.push("stack_trace");
            }
            if case.anonymous && (200..300).contains(&code) {
                issues.push("missing_auth");
            }
            if code >= 400
                && json_type
                && complete
                && (bytes.len() as u64) < MAX_REPLY
                && case.method != "HEAD"
                && serde_json::from_slice::<Value>(&bytes).is_err()
            {
                issues.push("malformed_error");
            }
            if !issues.is_empty() {
                excerpt = redact(&text).chars().take(500).collect();
            }
        }
        Err(ureq::Error::Transport(e)) => {
            reached = e.kind() != ureq::ErrorKind::ConnectionFailed;
            let timed_out = started.elapsed() >= TIMEOUT;
            issues.push(if timed_out { "timeout" } else { "no_response" });
            excerpt = e.kind().to_string();
        }
    }
    let latency_ms = started.elapsed().as_millis() as u64;
    if latency_ms >= SLOW_MS && !issues.contains(&"timeout") {
        issues.push("slow");
    }
    let shown: String = case.target.chars().take(160).collect();
    let outcome = Outcome {
        method: case.method.clone(),
        route: String::new(),
        case: case.name.into(),
        target: shown,
        status,
        latency_ms,
        issues: issues.into_iter().map(str::to_string).collect(),
        excerpt,
    };
    (outcome, reached)
}

fn execute(
    target: Target,
    chosen: Vec<(Route, Vec<String>)>,
    authorization: &str,
    run: &mut Run,
) -> bool {
    let addresses = target.addresses;
    let agent = ureq::AgentBuilder::new()
        // only the addresses that were checked, so a name cannot be re-pointed
        .resolver(move |_: &str| Ok(addresses.clone()))
        .redirects(0)
        .timeout(TIMEOUT)
        .build();
    let started = Instant::now();
    for (route, names) in chosen {
        for case in cases(&route, &names) {
            if run.requests >= MAX_REQUESTS || started.elapsed() >= BUDGET {
                run.truncated = true;
                return true;
            }
            let (mut outcome, reached) = send(&agent, &target.base, &case, authorization);
            if !reached && run.requests == 0 {
                return false;
            }
            outcome.route = route.path.clone();
            run.requests += 1;
            run.issues += outcome.issues.len();
            run.results.push(outcome);
        }
    }
    true
}

async fn start(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<RunBody>,
) -> ApiResult<Json<Run>> {
    find(&t, &id)?;
    if body.base_url.len() > 500
        || body.authorization.len() > 4096
        || body.authorization.chars().any(char::is_control)
    {
        return Err(bad("请求参数无效"));
    }
    let path = format!("/api/scans/{id}/resilience/run");
    let base_url = body.base_url.clone();
    let checked = tokio::task::spawn_blocking(move || target(&base_url))
        .await
        .map_err(io::Error::other)?;
    let target = match checked {
        Ok(target) => target,
        Err(why) => {
            let detail = format!("refused target={}", body.base_url);
            crate::record(&t, &actor, "resilience.refused", &path, &detail);
            return Err(bad(&why));
        }
    };
    let wanted = body.routes;
    let (chosen, truncated) = with_sources(app.clone(), t.clone(), id.clone(), move |files| {
        let mut chosen: Vec<Route> = entrypoints::routes(&files)
            .into_iter()
            .filter(|r| r.path.starts_with('/'))
            .filter(|r| {
                wanted.is_empty()
                    || wanted
                        .iter()
                        .any(|w| w.method == r.method && w.path == r.path)
            })
            .collect();
        chosen.dedup_by(|a, b| a.method == b.method && a.path == b.path);
        let truncated = chosen.len() > MAX_ROUTES;
        chosen.truncate(MAX_ROUTES);
        let chosen: Vec<(Route, Vec<String>)> = chosen
            .into_iter()
            .map(|r| {
                let names = fields(&r, &files);
                (r, names)
            })
            .collect();
        Ok((chosen, truncated))
    })
    .await?;
    if chosen.is_empty() {
        return Err(bad("没有可测试的路由"));
    }
    let _one_at_a_time = app
        .probes
        .clone()
        .try_acquire_owned()
        .map_err(|_| bad("已有动态验证正在运行，请稍后再试"))?;
    let authorization = body.authorization;
    let tenant = t.clone();
    let run = tokio::task::spawn_blocking(move || {
        let _permit = _one_at_a_time;
        let mut run = Run {
            created_at: now(),
            actor: actor.name.clone(),
            base_url: target.base.clone(),
            routes: chosen.len(),
            requests: 0,
            issues: 0,
            truncated,
            results: Vec::new(),
        };
        let reached = execute(target, chosen, &authorization, &mut run);
        // written here so that requests are recorded even if the client has gone
        let detail = format!(
            "target={} routes={} requests={} issues={}{}",
            run.base_url,
            run.routes,
            run.requests,
            run.issues,
            if reached { "" } else { " unreachable" }
        );
        crate::record(&tenant, &actor, "resilience.run", &path, &detail);
        if !reached {
            return Ok(None);
        }
        let mut runs: Vec<Value> = tenant
            .db
            .load(Kind::ResilienceRuns, &id)?
            .unwrap_or_default();
        runs.insert(0, serde_json::to_value(&run)?);
        runs.truncate(MAX_RUNS);
        tenant.db.save(Kind::ResilienceRuns, &id, &runs)?;
        Ok::<_, io::Error>(Some(run))
    })
    .await
    .map_err(io::Error::other)?;
    run?.map(Json).ok_or_else(|| bad("无法连接目标测试环境"))
}

async fn runs(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Vec<Value>>> {
    find(&t, &id)?;
    Ok(Json(
        t.db.load(Kind::ResilienceRuns, &id)?.unwrap_or_default(),
    ))
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/resilience/run", post(start))
        .route("/api/scans/{id}/resilience/runs", get(runs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_and_private_targets() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost:3000/api",
            "https://10.1.2.3",
            "http://192.168.0.9:81",
            "http://[::1]:5000",
        ] {
            assert!(target(ok).is_ok(), "{ok}");
        }
        for no in [
            "http://8.8.8.8",
            "http://169.254.169.254",
            "http://[2001:4860:4860::8888]",
            "http://0.0.0.0:80",
            "http://[::ffff:8.8.8.8]",
            "ftp://127.0.0.1",
            "http://user:pw@127.0.0.1",
            "http://127.0.0.1\\@example.com",
            "http://127.0.0.1?x=1",
        ] {
            assert!(target(no).is_err(), "{no}");
        }
    }
}
