//! Tenants: isolated workspaces, each with its own records.

use crate::ai::Ai;
use crate::auth::{Actor, AuditDetail};
use crate::db::{valid_tenant, Db, Kind, DEFAULT_TENANT};
use crate::registry::Registry;
use crate::secrets::Vault;
use crate::store::{now, Store};
use crate::{bad, hooks, integrations, sso, ApiError, ApiResult, Shared};
use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

const COOKIE: &str = "argus_tenant";
/// Lets API clients pick a tenant without a cookie.
const HEADER: &str = "x-argus-tenant";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Info {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub disabled: bool,
    pub created_at: u64,
}

/// Everything a request may touch once its tenant is known.
pub struct Tenant {
    pub id: String,
    pub db: Arc<Db>,
    pub store: Store,
    pub rules: Registry,
    pub ai: Ai,
    pub vault: Vault,
    pub waivers: Mutex<()>,
    /// Serialises deliveries to code hosts and issue trackers.
    pub posting: Mutex<()>,
}

pub struct Tenants {
    root: Arc<Db>,
    vault: Vault,
    /// Workers change scans behind this process's back.
    shared: bool,
    open: Mutex<HashMap<String, Arc<Tenant>>>,
}

impl Tenants {
    /// Seeds the default tenant and loads every other one.
    pub fn open(root: Arc<Db>, vault: Vault, shared: bool) -> io::Result<Tenants> {
        let tenants = Tenants {
            root,
            vault,
            shared,
            open: Mutex::new(HashMap::new()),
        };
        if tenants.info(DEFAULT_TENANT)?.is_none() {
            tenants.save(&Info {
                id: DEFAULT_TENANT.into(),
                name: "默认租户".into(),
                disabled: false,
                created_at: now(),
            })?;
        }
        for info in tenants.list()? {
            tenants.load(&info.id)?;
        }
        Ok(tenants)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Tenant>>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, info: &Info) -> io::Result<()> {
        self.root.save(Kind::Tenants, &info.id, info)
    }

    pub fn info(&self, id: &str) -> io::Result<Option<Info>> {
        if !valid_tenant(id) {
            return Ok(None);
        }
        self.root.load(Kind::Tenants, id)
    }

    pub fn list(&self) -> io::Result<Vec<Info>> {
        let mut all: Vec<Info> = self.root.list(Kind::Tenants)?;
        all.sort_by_key(|t| (t.id != DEFAULT_TENANT, t.created_at, t.id.clone()));
        Ok(all)
    }

    fn load(&self, id: &str) -> io::Result<Arc<Tenant>> {
        let mut open = self.lock();
        if let Some(tenant) = open.get(id) {
            return Ok(tenant.clone());
        }
        let db = Arc::new(self.root.scoped(id)?);
        let vault = self.vault.clone();
        let tenant = Arc::new(Tenant {
            id: id.into(),
            store: Store::open(db.clone(), self.shared)?,
            rules: Registry::open(db.clone())?,
            ai: Ai::open(db.clone(), vault.clone(), id)?,
            db,
            vault,
            waivers: Mutex::new(()),
            posting: Mutex::new(()),
        });
        hooks::reseal(&tenant)?;
        sso::reseal(&tenant)?;
        integrations::reseal(&tenant)?;
        open.insert(id.into(), tenant.clone());
        Ok(tenant)
    }

    /// A tenant that exists and is in service.
    pub fn get(&self, id: &str) -> io::Result<Option<Arc<Tenant>>> {
        match self.info(id)? {
            Some(info) if !info.disabled => self.load(&info.id).map(Some),
            _ => Ok(None),
        }
    }

    /// The tenant a request works in: the one it names, if the actor belongs to it.
    pub fn resolve(&self, actor: &Actor, headers: &HeaderMap) -> ApiResult<Arc<Tenant>> {
        let denied = || ApiError(StatusCode::FORBIDDEN, "无权访问该租户".into());
        if let Some(named) = headers.get(HEADER) {
            let id = named.to_str().map_err(|_| denied())?;
            if !actor.may_access(id) {
                return Err(denied());
            }
            return self.get(id)?.ok_or_else(denied);
        }
        // a remembered choice that no longer applies falls back to another tenant
        if let Some(id) = remembered(headers).filter(|id| actor.may_access(id)) {
            if let Some(tenant) = self.get(id)? {
                return Ok(tenant);
            }
        }
        for info in self.list()? {
            if actor.may_access(&info.id) && !info.disabled {
                return Ok(self.load(&info.id)?);
            }
        }
        Err(denied())
    }
}

fn remembered(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

fn check_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(bad("租户名称需为 1 到 64 个字符"));
    }
    Ok(name.into())
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/tenants", get(list).post(create))
        .route("/api/tenants/{id}", put(update))
        .route("/api/auth/tenant", put(switch))
}

async fn list(
    State(app): State<Shared>,
    Extension(actor): Extension<Actor>,
    Extension(current): Extension<Arc<Tenant>>,
) -> ApiResult<Json<Value>> {
    let tenants: Vec<Info> = app
        .tenants
        .list()?
        .into_iter()
        .filter(|t| actor.platform || (!t.disabled && actor.may_access(&t.id)))
        .collect();
    Ok(Json(json!({
        "tenants": tenants,
        "current": current.id,
        "manage": actor.platform,
    })))
}

#[derive(Deserialize)]
struct NewTenant {
    id: String,
    name: String,
}

async fn create(State(app): State<Shared>, Json(body): Json<NewTenant>) -> ApiResult<Response> {
    if !valid_tenant(&body.id) {
        return Err(bad("租户标识需为 2-32 位小写字母、数字或 -"));
    }
    let info = Info {
        name: check_name(&body.name)?,
        id: body.id,
        disabled: false,
        created_at: now(),
    };
    if app.tenants.info(&info.id)?.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "租户已存在".into()));
    }
    app.tenants.save(&info)?;
    app.tenants.load(&info.id)?;
    let detail = AuditDetail(info.id.clone());
    Ok((StatusCode::CREATED, Extension(detail), Json(info)).into_response())
}

#[derive(Deserialize)]
struct TenantChange {
    name: Option<String>,
    disabled: Option<bool>,
}

async fn update(
    State(app): State<Shared>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<TenantChange>,
) -> ApiResult<Response> {
    let mut info = app
        .tenants
        .info(&id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "租户不存在".into()))?;
    if let Some(name) = body.name {
        info.name = check_name(&name)?;
    }
    if let Some(disabled) = body.disabled {
        if disabled && info.id == DEFAULT_TENANT {
            return Err(bad("默认租户不能停用"));
        }
        info.disabled = disabled;
    }
    app.tenants.save(&info)?;
    let detail = AuditDetail(format!("{} disabled={}", info.id, info.disabled));
    Ok((Extension(detail), Json(info)).into_response())
}

#[derive(Deserialize)]
struct Choice {
    id: String,
}

async fn switch(
    State(app): State<Shared>,
    Extension(actor): Extension<Actor>,
    Json(body): Json<Choice>,
) -> ApiResult<Response> {
    if !actor.may_access(&body.id) || app.tenants.get(&body.id)?.is_none() {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权访问该租户".into()));
    }
    let value = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000",
        body.id
    );
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, value)]).into_response())
}
