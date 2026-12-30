//! The Rules Center: persisted custom rules and on/off switches, plus its API.

use crate::auth::AuditDetail;
use crate::db::{Db, Kind};
use crate::tenant::Tenant;
use crate::{bad, ApiError, ApiResult, Shared};
use argus_engine::{RuleInfo, RuleKind, RuleSet, RuleSpec, MAX_CUSTOM_TAINT};
use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex};

const MAX_RULES: usize = 200;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Saved {
    /// Custom rule YAML exactly as written, by id.
    custom: BTreeMap<String, String>,
    disabled: BTreeSet<String>,
}

pub struct Registry {
    db: Arc<Db>,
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
    pub fn open(db: Arc<Db>) -> io::Result<Registry> {
        // refuse to start rather than overwrite rules we cannot read
        let saved = db.load(Kind::Rules, "rules")?.unwrap_or_default();
        Ok(Registry {
            db,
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
        self.db.save(Kind::Rules, "rules", &next)?;
        *saved = next;
        Ok(())
    }

    /// Custom rules and switched off ids, in a form that can travel to a worker.
    pub fn export(&self) -> (Vec<String>, Vec<String>) {
        let saved = self.lock();
        (
            saved.custom.values().cloned().collect(),
            saved.disabled.iter().cloned().collect(),
        )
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

async fn list(Extension(t): Extension<Arc<Tenant>>) -> Json<Value> {
    Json(json!({ "rules": t.rules.entries() }))
}

async fn inspect(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
) -> ApiResult<Json<Entry>> {
    t.rules.entry(&format!("{ns}/{name}")).map(Json)
}

#[derive(Deserialize)]
struct RuleBody {
    yaml: String,
}

async fn create(
    Extension(t): Extension<Arc<Tenant>>,
    Json(body): Json<RuleBody>,
) -> ApiResult<(StatusCode, Extension<AuditDetail>, Json<Entry>)> {
    let entry = t.rules.save(None, body.yaml)?;
    let detail = AuditDetail(entry.rule.id.clone());
    Ok((StatusCode::CREATED, Extension(detail), Json(entry)))
}

async fn update(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
    Json(body): Json<RuleBody>,
) -> ApiResult<Json<Entry>> {
    let id = format!("{ns}/{name}");
    if t.rules.is_builtin(&id) {
        return Err(bad("内置规则不可修改"));
    }
    t.rules.save(Some(&id), body.yaml).map(Json)
}

async fn remove(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
) -> ApiResult<StatusCode> {
    let id = format!("{ns}/{name}");
    if t.rules.is_builtin(&id) {
        return Err(bad("内置规则不可删除，只能停用"));
    }
    t.rules.change(|saved| {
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
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath((ns, name)): UrlPath<(String, String)>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Entry>> {
    let id = format!("{ns}/{name}");
    t.rules.entry(&id)?;
    t.rules.change(|saved| {
        if body.enabled {
            saved.disabled.remove(&id);
        } else {
            saved.disabled.insert(id.clone());
        }
        Ok(())
    })?;
    t.rules.entry(&id).map(Json)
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
