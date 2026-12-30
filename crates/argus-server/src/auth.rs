//! Local accounts, cookie sessions, the role policy and the audit log API.

use crate::db::{chain_intact, hex, Db, Kind, DEFAULT_TENANT};
use crate::store::now;
use crate::tenant::Tenant;
use crate::{bad, ApiError, ApiResult, Shared};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

const COOKIE: &str = "argus_session";
const SESSION_SECONDS: u64 = 12 * 3600;
const MIN_PASSWORD: usize = 8;
/// Wrong passwords tolerated for one account within the lock window.
const MAX_FAILURES: u32 = 5;
const LOCK_SECONDS: u64 = 300;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Reviewer,
    Admin,
}

#[derive(Clone, Serialize, Deserialize)]
struct User {
    username: String,
    role: Role,
    /// Empty for single-sign-on accounts, which cannot log in with a password.
    password_hash: String,
    created_at: u64,
    /// Tenants this account belongs to; none means the default one.
    #[serde(default)]
    tenants: Vec<String>,
    /// The identity provider that owns this account, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display: Option<String>,
}

impl User {
    /// Administrators of the whole installation manage users and tenants, and
    /// see every tenant. Other tenants' identity providers cannot create one.
    fn platform(&self) -> bool {
        let trusted = match self.source {
            None => self.tenants.is_empty(),
            Some(_) => self.tenants == [DEFAULT_TENANT],
        };
        self.role == Role::Admin && trusted
    }

    fn actor(&self) -> Actor {
        Actor {
            name: self.username.clone(),
            role: self.role,
            platform: self.platform(),
            tenants: self.tenants.clone(),
        }
    }

    fn public(&self) -> Value {
        json!({
            "username": self.username, "role": self.role, "created_at": self.created_at,
            "tenants": self.tenants, "source": self.source, "display": self.display,
            "platform": self.platform(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Session {
    id: String,
    username: String,
    expires: u64,
}

/// Who is making the request.
#[derive(Clone, Debug)]
pub struct Actor {
    pub name: String,
    pub role: Role,
    pub platform: bool,
    tenants: Vec<String>,
}

impl Actor {
    pub fn may_access(&self, tenant: &str) -> bool {
        self.platform
            || if self.tenants.is_empty() {
                tenant == DEFAULT_TENANT
            } else {
                self.tenants.iter().any(|t| t == tenant)
            }
    }
}

/// Set on a response to say more in the audit entry than the path does.
#[derive(Clone)]
pub struct AuditDetail(pub String);

pub struct Auth {
    db: Arc<Db>,
    pub enabled: bool,
    /// Serialises account changes, so the last administrator cannot be removed.
    users: Mutex<()>,
    failures: Mutex<HashMap<String, (u32, u64)>>,
}

pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex(&buffer)
}

fn hash_password(password: &str) -> io::Result<String> {
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|h| h.to_string())
        .map_err(|e| io::Error::other(format!("无法计算口令哈希：{e}")))
}

fn verify(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

fn valid_username(name: &str) -> bool {
    (2..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn check_password(password: &str) -> ApiResult<()> {
    if (MIN_PASSWORD..=128).contains(&password.len()) {
        Ok(())
    } else {
        Err(bad("口令长度需为 8 到 128 个字符"))
    }
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

fn session_id(token: &str) -> String {
    hex(&Sha256::digest(token))
}

impl Auth {
    pub fn open(db: Arc<Db>, enabled: bool) -> io::Result<Auth> {
        let auth = Auth {
            db,
            enabled,
            users: Mutex::new(()),
            failures: Mutex::new(HashMap::new()),
        };
        if enabled && auth.all_users()?.is_empty() {
            auth.bootstrap()?;
        }
        Ok(auth)
    }

    /// Creates the first administrator, from the environment or with a printed password.
    fn bootstrap(&self) -> io::Result<()> {
        let username = std::env::var("ARGUS_ADMIN_USER")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "admin".into());
        let given = std::env::var("ARGUS_ADMIN_PASSWORD")
            .ok()
            .filter(|v| !v.is_empty());
        let password = given.clone().unwrap_or_else(|| random_hex(12));
        if !valid_username(&username) || check_password(&password).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ARGUS_ADMIN_USER 需为 2-32 位小写字母/数字，ARGUS_ADMIN_PASSWORD 至少 8 位",
            ));
        }
        self.db.save(
            Kind::Users,
            &username,
            &User {
                username: username.clone(),
                role: Role::Admin,
                password_hash: hash_password(&password)?,
                created_at: now(),
                tenants: vec![],
                source: None,
                display: None,
            },
        )?;
        self.db
            .audit_append("system", "user.bootstrap", &username, "")?;
        if given.is_none() {
            println!("已创建管理员 {username}，初始口令（只显示这一次）：{password}");
        }
        Ok(())
    }

    fn all_users(&self) -> io::Result<Vec<User>> {
        let mut users: Vec<User> = self.db.list(Kind::Users)?;
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(users)
    }

    fn user(&self, name: &str) -> io::Result<Option<User>> {
        if !valid_username(name) {
            return Ok(None);
        }
        self.db.load(Kind::Users, name)
    }

    pub fn identify(&self, headers: &HeaderMap) -> Option<Actor> {
        if !self.enabled {
            return Some(Actor {
                name: "local".into(),
                role: Role::Admin,
                platform: true,
                tenants: vec![],
            });
        }
        let id = session_id(session_token(headers)?);
        let session: Session = self.db.load(Kind::Sessions, &id).ok()??;
        if session.expires <= now() {
            let _ = self.db.delete(Kind::Sessions, &id);
            return None;
        }
        // the role is read afresh so that demotions apply at once
        let user = self.user(&session.username).ok()??;
        Some(user.actor())
    }

    /// The `Set-Cookie` value of a new session.
    fn start_session(&self, user: &User) -> io::Result<String> {
        let token = random_hex(32);
        let id = session_id(&token);
        self.db.save(
            Kind::Sessions,
            &id,
            &Session {
                id: id.clone(),
                username: user.username.clone(),
                expires: now() + SESSION_SECONDS,
            },
        )?;
        Ok(cookie(&token, SESSION_SECONDS))
    }

    /// Creates or refreshes the account behind a verified external identity and
    /// signs it in. The name is derived, so it never takes over a local account.
    pub fn sign_in_external(
        &self,
        app: &Shared,
        tenant: &str,
        provider: &str,
        subject: &str,
        display: &str,
        role: Role,
    ) -> io::Result<String> {
        let digest = Sha256::digest(format!("{provider}\n{tenant}\n{subject}"));
        let username = format!("sso-{}", hex(&digest[..10]));
        let _guard = self.users.lock().unwrap_or_else(|e| e.into_inner());
        let previous = self.user(&username)?;
        let user = User {
            username,
            role,
            password_hash: String::new(),
            created_at: previous.map_or_else(now, |u| u.created_at),
            tenants: vec![tenant.into()],
            source: Some(provider.into()),
            display: Some(display.chars().take(128).collect()),
        };
        self.db.save(Kind::Users, &user.username, &user)?;
        let session = self.start_session(&user)?;
        audit_login(app, &user, provider)?;
        Ok(session)
    }

    fn end_sessions(&self, username: &str) -> io::Result<()> {
        for s in self.db.list::<Session>(Kind::Sessions)? {
            if s.username == username || s.expires <= now() {
                self.db.delete(Kind::Sessions, &s.id)?;
            }
        }
        Ok(())
    }

    pub fn locked_out(&self, name: &str) -> bool {
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures
            .get(name)
            .is_some_and(|&(n, since)| n >= MAX_FAILURES && now() < since + LOCK_SECONDS)
    }

    pub fn record_failure(&self, name: &str) {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures.retain(|_, v| now() < v.1 + LOCK_SECONDS);
        let entry = failures.entry(name.to_string()).or_insert((0, now()));
        entry.0 += 1;
    }
}

/// The least role that may make a request; `None` for endpoints open to anyone.
pub fn required(method: &Method, path: &str) -> Option<Role> {
    let read = matches!(*method, Method::GET | Method::HEAD);
    if !path.starts_with("/api/")
        || matches!(
            path,
            "/api/auth/login" | "/api/auth/me" | "/api/meta" | "/api/health" | "/api/webhooks/git"
        )
        || path.starts_with("/api/webhooks/git/")
        || path.starts_with("/api/auth/sso/")
    {
        return None;
    }
    if path.starts_with("/api/auth/") {
        return Some(Role::Viewer);
    }
    // only administrators decide on waivers
    if path.starts_with("/api/waivers/") {
        return Some(Role::Admin);
    }
    if ["/api/settings", "/api/users", "/api/audit"]
        .iter()
        .any(|p| path.starts_with(p))
    {
        return Some(Role::Admin);
    }
    if read {
        return Some(Role::Viewer);
    }
    let rule_change = path.starts_with("/api/rules") && path != "/api/rules/test";
    let scan_removal = *method == Method::DELETE && !path.ends_with("/baseline");
    Some(if rule_change || scan_removal {
        Role::Admin
    } else {
        Role::Reviewer
    })
}

fn cookie(value: &str, max_age: u64) -> String {
    let secure = if std::env::var_os("ARGUS_COOKIE_SECURE").is_some() {
        "; Secure"
    } else {
        ""
    };
    format!("{COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}")
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
}

async fn login(State(app): State<Shared>, Json(body): Json<Login>) -> ApiResult<Response> {
    if !app.auth.enabled {
        return Err(bad("未启用账号认证"));
    }
    let name = body.username.trim().to_lowercase();
    let label: String = name.chars().take(32).collect();
    if app.auth.locked_out(&name) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "失败次数过多，请 5 分钟后再试".into(),
        ));
    }
    let user = app.auth.user(&name)?;
    let checker = app.clone();
    let password = body.password;
    let checked = tokio::task::spawn_blocking(move || {
        // hash even for unknown names, so that timing does not reveal accounts
        let ok = match &user {
            Some(u) => verify(&password, &u.password_hash),
            None => {
                let _ = hash_password(&password);
                false
            }
        };
        user.filter(|_| ok)
    })
    .await
    .map_err(|_| io::Error::other("口令校验异常"))?;
    let Some(user) = checked else {
        checker.auth.record_failure(&name);
        app.db.audit_append(&label, "login.failed", &label, "")?;
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "用户名或口令错误".into(),
        ));
    };
    app.auth
        .failures
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&name);
    let session = app.auth.start_session(&user)?;
    audit_login(&app, &user, "password")?;
    Ok(([(header::SET_COOKIE, session)], Json(user.public())).into_response())
}

/// Recorded where the account works: its first tenant.
fn audit_login(app: &Shared, user: &User, method: &str) -> io::Result<()> {
    let tenant = user.tenants.first().map_or(DEFAULT_TENANT, String::as_str);
    app.db
        .scoped(tenant)?
        .audit_append(&user.username, "login", &user.username, method)
}

async fn logout(State(app): State<Shared>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = session_token(&headers) {
        app.db.delete(Kind::Sessions, &session_id(token))?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie("", 0))],
    )
        .into_response())
}

async fn me(State(app): State<Shared>, headers: HeaderMap) -> Json<Value> {
    let actor = app.auth.identify(&headers);
    let user = actor.map(|a| {
        let display = app
            .auth
            .user(&a.name)
            .ok()
            .flatten()
            .and_then(|u| u.display);
        json!({ "username": a.name, "role": a.role, "platform": a.platform, "display": display })
    });
    Json(json!({ "auth": app.auth.enabled, "user": user }))
}

#[derive(Deserialize)]
struct PasswordChange {
    current: String,
    password: String,
}

async fn change_password(
    State(app): State<Shared>,
    Extension(actor): Extension<Actor>,
    Json(body): Json<PasswordChange>,
) -> ApiResult<StatusCode> {
    check_password(&body.password)?;
    let _guard = app.auth.users.lock().unwrap_or_else(|e| e.into_inner());
    let mut user = app
        .auth
        .user(&actor.name)?
        .ok_or_else(|| bad("账号不存在"))?;
    if !verify(&body.current, &user.password_hash) {
        return Err(bad("当前口令错误"));
    }
    user.password_hash = hash_password(&body.password)?;
    app.db.save(Kind::Users, &user.username, &user)?;
    app.auth.end_sessions(&user.username)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_users(State(app): State<Shared>) -> ApiResult<Json<Value>> {
    let users: Vec<Value> = app.auth.all_users()?.iter().map(User::public).collect();
    Ok(Json(json!({ "users": users })))
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    password: String,
    role: Role,
    #[serde(default)]
    tenants: Vec<String>,
}

fn check_tenants(app: &Shared, tenants: &[String]) -> ApiResult<()> {
    for id in tenants {
        if app.tenants.info(id)?.is_none() {
            return Err(bad("租户不存在"));
        }
    }
    Ok(())
}

fn detail(status: StatusCode, text: String) -> Response {
    (status, Extension(AuditDetail(text))).into_response()
}

async fn create_user(State(app): State<Shared>, Json(body): Json<NewUser>) -> ApiResult<Response> {
    if !valid_username(&body.username) {
        return Err(bad("用户名需为 2-32 位小写字母、数字、- 或 _"));
    }
    check_password(&body.password)?;
    check_tenants(&app, &body.tenants)?;
    let _guard = app.auth.users.lock().unwrap_or_else(|e| e.into_inner());
    if app.auth.user(&body.username)?.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "用户已存在".into()));
    }
    let user = User {
        username: body.username,
        role: body.role,
        password_hash: hash_password(&body.password)?,
        created_at: now(),
        tenants: body.tenants,
        source: None,
        display: None,
    };
    app.db.save(Kind::Users, &user.username, &user)?;
    let text = format!("{} ({:?})", user.username, user.role);
    Ok(detail(StatusCode::CREATED, text))
}

#[derive(Deserialize)]
struct UserChange {
    role: Option<Role>,
    password: Option<String>,
    tenants: Option<Vec<String>>,
}

fn other_admin(auth: &Auth, name: &str) -> ApiResult<bool> {
    Ok(auth
        .all_users()?
        .iter()
        .any(|u| u.platform() && u.source.is_none() && u.username != name))
}

async fn update_user(
    State(app): State<Shared>,
    UrlPath(name): UrlPath<String>,
    Json(body): Json<UserChange>,
) -> ApiResult<Response> {
    let _guard = app.auth.users.lock().unwrap_or_else(|e| e.into_inner());
    let mut user = app
        .auth
        .user(&name)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "用户不存在".into()))?;
    let mut changes = vec![name.clone()];
    let was_platform = user.platform();
    if let Some(tenants) = body.tenants {
        check_tenants(&app, &tenants)?;
        changes.push(format!("租户改为 {}", tenants.join(",")));
        user.tenants = tenants;
    }
    if let Some(role) = body.role {
        user.role = role;
        changes.push(format!("角色改为 {role:?}"));
    }
    if was_platform && !user.platform() && !other_admin(&app.auth, &name)? {
        return Err(bad("至少保留一个管理员"));
    }
    if let Some(password) = body.password {
        if user.source.is_some() {
            return Err(bad("单点登录账号没有本地口令"));
        }
        check_password(&password)?;
        user.password_hash = hash_password(&password)?;
        changes.push("重置口令".into());
    }
    app.db.save(Kind::Users, &user.username, &user)?;
    app.auth.end_sessions(&name)?;
    Ok(detail(StatusCode::NO_CONTENT, changes.join(" ")))
}

async fn delete_user(
    State(app): State<Shared>,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<StatusCode> {
    let _guard = app.auth.users.lock().unwrap_or_else(|e| e.into_inner());
    let user = app
        .auth
        .user(&name)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "用户不存在".into()))?;
    if user.platform() && !other_admin(&app.auth, &name)? {
        return Err(bad("至少保留一个管理员"));
    }
    app.db.delete(Kind::Users, &name)?;
    app.auth.end_sessions(&name)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn audit_log(Extension(tenant): Extension<Arc<Tenant>>) -> ApiResult<Json<Value>> {
    let entries = tenant.db.audit()?;
    let intact = chain_intact(&entries);
    let total = entries.len();
    let newest: Vec<_> = entries.into_iter().rev().take(500).collect();
    Ok(Json(
        json!({ "entries": newest, "total": total, "intact": intact }),
    ))
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", put(change_password))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{name}", put(update_user).delete(delete_user))
        .route("/api/audit", get(audit_log))
}
