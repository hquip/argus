//! The Rules Center: persisted custom rules and on/off switches, plus its API.

use crate::store::write_json;
use crate::{bad, ApiError, ApiResult, Shared};
use argus_engine::{RuleInfo, RuleKind, RuleSet, RuleSpec, MAX_CUSTOM_TAINT};
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_RULES: usize = 200;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Saved {
    /// Custom rule YAML exactly as written, by id.
    custom: BTreeMap<String, String>,
    disabled: BTreeSet<String>,
}

pub struct Registry {
    path: PathBuf,
    builtin: Vec<RuleInfo>,
    saved: Mutex<Saved>,
}

#[derive(Serialize)]
pub struct Entry {
    #[serde(flatten)]
    rule: RuleInfo,
    source: &'static str,
    enabled: bool,
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "规则不存在".into())
}

fn parse(yaml: &str) -> ApiResult<RuleSpec> {
    argus_engine::parse_rule(yaml).map_err(|e| bad(&e))
}

impl Registry {
    pub fn open(dir: &Path) -> io::Result<Registry> {
        let path = dir.join("rules.json");
        let saved = match std::fs::read(&path) {
            // refuse to start rather than overwrite rules we cannot read
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Saved::default(),
            Err(e) => return Err(e),
        };
        Ok(Registry {
            path,
            builtin: argus_engine::builtin_rules(),
            saved: Mutex::new(saved),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Saved> {
        self.saved.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Persists a change, leaving memory untouched if it cannot be written.
    fn change(&self, apply: impl FnOnce(&mut Saved) -> ApiResult<()>) -> ApiResult<()> {
        let mut saved = self.lock();
        let mut next = saved.clone();
        apply(&mut next)?;
        write_json(&self.path, &next)?;
        *saved = next;
        Ok(())
    }

    pub fn rule_set(&self) -> RuleSet {
        let saved = self.lock();
        RuleSet {
            custom: saved
                .custom
                .values()
                .filter_map(|yaml| argus_engine::parse_rule(yaml).ok())
                .collect(),
            disabled: saved.disabled.iter().cloned().collect(),
        }
    }

    fn entries(&self) -> Vec<Entry> {
        let saved = self.lock();
        let custom = saved.custom.values().filter_map(|yaml| {
            let spec = argus_engine::parse_rule(yaml).ok()?;
            Some((RuleInfo::custom(&spec, yaml), "custom"))
        });
        self.builtin
            .iter()
            .map(|r| (r.clone(), "builtin"))
            .chain(custom)
            .map(|(rule, source)| Entry {
                enabled: !saved.disabled.contains(&rule.id),
                rule,
                source,
            })
            .collect()
    }

    fn entry(&self, id: &str) -> ApiResult<Entry> {
        self.entries()
            .into_iter()
            .find(|e| e.rule.id == id)
            .ok_or_else(not_found)
    }

    fn is_builtin(&self, id: &str) -> bool {
        self.builtin.iter().any(|r| r.id == id)
    }

    /// Creates a rule, or replaces `existing`.
    fn save(&self, existing: Option<&str>, yaml: String) -> ApiResult<Entry> {
        let spec = parse(&yaml)?;
        let id = spec.id.clone();
        self.change(|saved| {
            match existing {
                Some(old) => {
                    if !saved.custom.contains_key(old) {
                        return Err(not_found());
                    }
                    if old != id {
                        return Err(bad("不能修改规则 id"));
                    }
                }
                None if saved.custom.contains_key(&id) => {
                    return Err(ApiError(StatusCode::CONFLICT, "规则 id 已存在".into()));
                }
                None if saved.custom.len() >= MAX_RULES => {
                    return Err(bad("自定义规则数量已达上限"));
                }
                None => {}
            }
            saved.custom.insert(id.clone(), yaml);
            let taint = saved
                .custom
                .values()
                .filter_map(|y| argus_engine::parse_rule(y).ok())
                .filter(|r| r.kind == RuleKind::Taint)
                .count();
            if taint > MAX_CUSTOM_TAINT {
                return Err(bad("自定义污点规则数量已达上限"));
            }
            Ok(())
        })?;
        self.entry(&id)
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/rules", get(list).post(create))
        .route("/api/rules/test", post(test))
        .route(
            "/api/rules/{ns}/{name}",
            get(inspect).put(update).delete(remove),
        )
        .route("/api/rules/{ns}/{name}/toggle", put(toggle))
}

async fn list(State(app): State<Shared>) -> Json<Value> {
    Json(json!({ "rules": app.rules.entries() }))
}

async fn inspect(
    State(app): State<Shared>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
) -> ApiResult<Json<Entry>> {
    app.rules.entry(&format!("{ns}/{name}")).map(Json)
}

#[derive(Deserialize)]
struct RuleBody {
    yaml: String,
}

async fn create(
    State(app): State<Shared>,
    Json(body): Json<RuleBody>,
) -> ApiResult<(StatusCode, Json<Entry>)> {
    let entry = app.rules.save(None, body.yaml)?;
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn update(
    State(app): State<Shared>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
    Json(body): Json<RuleBody>,
) -> ApiResult<Json<Entry>> {
    let id = format!("{ns}/{name}");
    if app.rules.is_builtin(&id) {
        return Err(bad("内置规则不可修改"));
    }
    app.rules.save(Some(&id), body.yaml).map(Json)
}

async fn remove(
    State(app): State<Shared>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
) -> ApiResult<StatusCode> {
    let id = format!("{ns}/{name}");
    if app.rules.is_builtin(&id) {
        return Err(bad("内置规则不可删除，只能停用"));
    }
    app.rules.change(|saved| {
        saved.custom.remove(&id).ok_or_else(not_found)?;
        saved.disabled.remove(&id);
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ToggleBody {
    enabled: bool,
}

async fn toggle(
    State(app): State<Shared>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Entry>> {
    let id = format!("{ns}/{name}");
    app.rules.entry(&id)?;
    app.rules.change(|saved| {
        if body.enabled {
            saved.disabled.remove(&id);
        } else {
            saved.disabled.insert(id.clone());
        }
        Ok(())
    })?;
    app.rules.entry(&id).map(Json)
}

/// Either a draft (`yaml`) or a built-in rule (`id`), run against a snippet.
#[derive(Deserialize)]
struct TestBody {
    yaml: Option<String>,
    id: Option<String>,
    language: String,
    code: String,
}

async fn test(State(app): State<Shared>, Json(body): Json<TestBody>) -> ApiResult<Json<Value>> {
    let spec = body.yaml.as_deref().map(parse).transpose()?;
    let Ok(_permit) = app.workers.acquire().await else {
        return Err(bad("服务正在关闭"));
    };
    let findings = tokio::task::spawn_blocking(move || match (spec, body.id) {
        (Some(spec), _) => argus_engine::dry_run(&spec, &body.language, &body.code),
        (None, Some(id)) => argus_engine::dry_run_builtin(&id, &body.language, &body.code),
        (None, None) => Err("需要提供 yaml 或 id".into()),
    })
    .await
    .map_err(|_| io::Error::other("rule test panicked"))?
    .map_err(|e| bad(&e))?;
    Ok(Json(json!({ "findings": findings })))
}
