//! Runtime telemetry from QA environments: which sinks requests actually
//! reached, correlated with the static findings of a scan. Only names and
//! locations are kept, never request values.

use crate::auth::Actor;
use crate::db::Kind;
use crate::tenant::Tenant;
use crate::workbench::with_sources;
use crate::{bad, find, ApiResult, Shared};
use argus_engine::routes::Route;
use argus_engine::{redact, routes as entrypoints, Category, Finding};
use axum::extract::{DefaultBodyLimit, Path as UrlPath, State};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex};

const MAX_BATCH: usize = 100;
const MAX_STORED: usize = 2000;
const MAX_BODY: usize = 1024 * 1024;

#[derive(Deserialize)]
struct Incoming {
    #[serde(default)]
    route: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    sink_kind: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    line: usize,
    #[serde(default)]
    stack_trace: Stack,
    #[serde(default)]
    param_names: Vec<String>,
    #[serde(default)]
    observed_at: Value,
    #[serde(default)]
    service_name: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Stack {
    Frames(Vec<String>),
    Text(String),
}

impl Default for Stack {
    fn default() -> Self {
        Stack::Frames(Vec::new())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Body {
    Batch { events: Vec<Incoming> },
    One(Box<Incoming>),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Match {
    pub fingerprint: String,
    pub title: String,
    pub file: String,
    pub line: usize,
    /// `location` when a reported frame is the finding's line, `route` when
    /// only the request's route leads to it.
    pub basis: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Event {
    route: String,
    method: String,
    sink_kind: String,
    file: String,
    line: usize,
    stack_trace: Vec<String>,
    param_names: Vec<String>,
    observed_at: String,
    service_name: String,
    /// Times the same observation arrived.
    count: u64,
    pub matches: Vec<Match>,
}

static WRITES: Mutex<()> = Mutex::new(());

fn load(t: &Tenant, scan: &str) -> io::Result<Vec<Event>> {
    Ok(t.db.load(Kind::IastEvents, scan)?.unwrap_or_default())
}

/// Fingerprints of the findings that runtime telemetry has been matched to.
pub fn observed(t: &Tenant, scan: &str) -> io::Result<BTreeSet<String>> {
    Ok(load(t, scan)?
        .into_iter()
        .flat_map(|e| e.matches)
        .map(|m| m.fingerprint)
        .collect())
}

fn clean(text: &str, most: usize) -> String {
    let text: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(most)
        .collect();
    redact(&text)
}

/// A parameter's name; whatever follows it, such as a value, is dropped.
fn name_only(text: &str) -> String {
    let name: String = text
        .chars()
        .take_while(|c| c.is_alphanumeric() || "_-.[]".contains(*c))
        .take(64)
        .collect();
    redact(&name)
}

fn sanitize(e: Incoming) -> Event {
    let frames = match e.stack_trace {
        Stack::Frames(f) => f,
        Stack::Text(t) => t.lines().map(str::to_string).collect(),
    };
    let route = e.route.split(['?', '#']).next().unwrap_or_default();
    let observed_at = match e.observed_at {
        Value::String(s) => clean(&s, 40),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    Event {
        route: clean(route, 300),
        method: clean(&e.method, 10).to_ascii_uppercase(),
        sink_kind: clean(&e.sink_kind, 30).to_ascii_lowercase(),
        file: clean(&e.file, 500).replace('\\', "/"),
        line: e.line,
        stack_trace: frames.iter().take(30).map(|f| clean(f, 300)).collect(),
        param_names: e
            .param_names
            .iter()
            .take(50)
            .map(|n| name_only(n))
            .filter(|n| !n.is_empty())
            .collect(),
        observed_at,
        service_name: clean(&e.service_name, 100),
        count: 1,
        matches: Vec::new(),
    }
}

/// The kind of sink a weakness is about, where telemetry can tell it apart.
fn sink_of(cwe: &str) -> Option<&'static str> {
    Some(match cwe {
        "CWE-89" => "sql",
        "CWE-77" | "CWE-78" => "command",
        "CWE-22" | "CWE-23" | "CWE-73" => "file",
        "CWE-918" => "http",
        "CWE-502" => "deserialize",
        _ => return None,
    })
}

/// Whether a runtime path names `file`, a path inside the scanned sources.
fn same_file(runtime: &str, file: &str, files: &[(String, String)]) -> bool {
    let tail = |long: &str, short: &str| {
        long.strip_suffix(short)
            .is_some_and(|rest| rest.ends_with('/'))
    };
    runtime == file
        || tail(runtime, file)
        // reported relative to a subdirectory of the sources
        || (tail(file, runtime) && files.iter().filter(|f| tail(&f.0, runtime)).count() == 1)
}

fn is_param(segment: &str) -> bool {
    segment.starts_with([':', '{', '<', '*', '['])
}

fn same_route(route: &Route, method: &str, path: &str) -> bool {
    let split = |p: &str| -> Vec<String> {
        p.split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    let (template, seen) = (split(&route.path), split(path));
    (route.method == "ANY" || route.method == method)
        && template.len() == seen.len()
        && template
            .iter()
            .zip(&seen)
            .all(|(t, s)| is_param(t) || t == s)
}

fn correlate(
    event: &Event,
    findings: &[Finding],
    routes: &[Route],
    files: &[(String, String)],
) -> Vec<Match> {
    let mut frames: Vec<(&str, usize)> = vec![(&event.file, event.line)];
    frames.extend(event.stack_trace.iter().filter_map(|frame| {
        // `path:line`, optionally followed by the function
        let (file, rest) = frame.split_once(':')?;
        let line = rest.split(|c: char| !c.is_ascii_digit()).next()?;
        Some((file.trim(), line.parse().ok()?))
    }));
    let reached: Vec<&Route> = routes
        .iter()
        .filter(|r| same_route(r, &event.method, &event.route))
        .collect();
    let mut matches: Vec<Match> = findings
        .iter()
        .filter(|f| {
            matches!(
                f.category,
                Category::Taint | Category::Pattern | Category::Manual
            )
        })
        .filter(|f| sink_of(&f.cwe).is_none_or(|kind| kind == event.sink_kind))
        .filter_map(|f| {
            let at_line = frames.iter().enumerate().any(|(i, &(file, line))| {
                // the sink's own statement may span a few lines
                let near = if i == 0 { 2 } else { 0 };
                line.abs_diff(f.line) <= near && same_file(file, &f.file, files)
            });
            let on_route = reached.iter().any(|r| {
                let inside =
                    |file: &str, line| file == r.file && (r.line..=r.end_line).contains(&line);
                inside(&f.file, f.line) || f.trace.iter().any(|s| inside(&s.file, s.line))
            });
            let basis = if at_line {
                "location"
            } else if on_route {
                "route"
            } else {
                return None;
            };
            Some(Match {
                fingerprint: f.fingerprint.clone(),
                title: f.title.clone(),
                file: f.file.clone(),
                line: f.line,
                basis: basis.into(),
            })
        })
        .take(20)
        .collect();
    matches.sort_by_key(|m| m.basis != "location");
    matches
}

async fn ingest(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<Body>,
) -> ApiResult<Json<Value>> {
    let batch = match body {
        Body::Batch { events } => events,
        Body::One(event) => vec![*event],
    };
    if batch.is_empty() || batch.len() > MAX_BATCH {
        return Err(bad("每次请上报 1 到 100 条事件"));
    }
    let events: Vec<Event> = batch.into_iter().map(sanitize).collect();
    if events.iter().any(|e| e.sink_kind.is_empty()) {
        return Err(bad("缺少 sink_kind"));
    }
    find(&t, &id)?;
    let result = t.store.result(&id)?;
    let (tenant, scan) = (t.clone(), id.clone());
    let (accepted, added, matched) = with_sources(app, t.clone(), id.clone(), move |files| {
        let routes = entrypoints::routes(&files);
        let _guard = WRITES.lock().unwrap_or_else(|e| e.into_inner());
        let mut stored = load(&tenant, &scan)?;
        let (mut added, accepted) = (Vec::new(), events.len());
        let mut matched = BTreeSet::new();
        for mut event in events {
            event.matches = correlate(&event, &result.findings, &routes, &files);
            matched.extend(event.matches.iter().map(|m| m.fingerprint.clone()));
            let key = |e: &Event| {
                (
                    e.method.clone(),
                    e.route.clone(),
                    e.sink_kind.clone(),
                    e.file.clone(),
                    e.line,
                    e.service_name.clone(),
                )
            };
            match stored.iter().position(|s| key(s) == key(&event)) {
                Some(at) => {
                    event.count = stored[at].count + 1;
                    event.param_names.append(&mut stored[at].param_names);
                    event.param_names.sort();
                    event.param_names.dedup();
                    event.param_names.truncate(50);
                    stored[at] = event;
                }
                None => {
                    added.push(format!("{} {}:{}", event.sink_kind, event.file, event.line));
                    stored.push(event);
                }
            }
        }
        let excess = stored.len().saturating_sub(MAX_STORED);
        stored.drain(..excess);
        tenant.db.save(Kind::IastEvents, &scan, &stored)?;
        Ok((accepted, added, matched.len()))
    })
    .await?;
    let reply = Json(json!({ "accepted": accepted, "new": added.len(), "matched": matched }));
    // repeats of a known observation would only flood the audit log
    if !added.is_empty() {
        let detail = format!("new={} matched={matched} {}", added.len(), added.join(", "));
        crate::record(
            &t,
            &actor,
            "iast.ingest",
            &format!("/api/scans/{id}/iast/events"),
            &detail,
        );
    }
    Ok(reply)
}

async fn list(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Json<Vec<Event>>> {
    find(&t, &id)?;
    let mut events = load(&t, &id)?;
    events.reverse();
    Ok(Json(events))
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new().route(
        "/api/scans/{id}/iast/events",
        get(list)
            .post(ingest)
            .layer(DefaultBodyLimit::max(MAX_BODY)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_by_stack_frame_or_route_and_respects_the_sink_kind() {
        let app = "const app = express();\napp.get('/orders/:id', (req, res) => {\n  db.query('select ' + req.params.id);\n  res.end();\n});\n";
        let files = vec![("src/web/app.js".to_string(), app.to_string())];
        let routes = entrypoints::routes(&files);
        let finding: Finding = serde_json::from_value(json!({
            "fingerprint": "f1", "rule_id": "r", "category": "taint", "title": "t",
            "severity": "high", "cwe": "CWE-89", "owasp": "", "file": "src/web/app.js",
            "line": 3, "message": "", "remediation": "", "snippet": ""
        }))
        .unwrap();
        let findings = [finding];
        let basis = |value: Value| {
            let event = sanitize(serde_json::from_value(value).unwrap());
            correlate(&event, &findings, &routes, &files)
                .first()
                .map(|m| m.basis.clone())
        };
        let frame = json!({"sink_kind": "sql", "file": "lib/db.js", "line": 9,
            "stack_trace": ["/srv/app/src/web/app.js:3 in handler"]});
        assert_eq!(basis(frame).as_deref(), Some("location"));
        // relative to a subdirectory of the sources
        let short = json!({"sink_kind": "sql", "file": "web/app.js", "line": 4});
        assert_eq!(basis(short).as_deref(), Some("location"));
        let route = json!({"sink_kind": "sql", "method": "get", "route": "/orders/7"});
        assert_eq!(basis(route).as_deref(), Some("route"));
        let other_method = json!({"sink_kind": "sql", "method": "POST", "route": "/orders/7"});
        assert_eq!(basis(other_method), None);
        let other_sink = json!({"sink_kind": "file", "file": "src/web/app.js", "line": 3});
        assert_eq!(basis(other_sink), None);
    }
}
