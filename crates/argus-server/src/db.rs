//! Where records live: a private directory by default, PostgreSQL when configured.

use crate::pgtls::{self, SslMode};
use crate::store::now;
use postgres::config::SslMode as Negotiate;
use postgres::{Client, NoTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};

/// Holds what existed before there were tenants, and everything in single-tenant use.
pub const DEFAULT_TENANT: &str = "default";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Users,
    Sessions,
    Projects,
    Scans,
    Results,
    Triage,
    Rules,
    AiSettings,
    AiOpinions,
    /// Webhook and quality gate settings.
    Webhooks,
    Waivers,
    Sso,
    /// Code host and issue tracker settings.
    Integrations,
    /// Tickets raised per project.
    Tickets,
    /// Runtime evidence gathered per project.
    Proofs,
    /// Lines pinned by auditors, per project.
    Bookmarks,
    /// Metadata of the screenshots attached to findings, per project.
    Evidence,
    /// Manual audit checklist progress, per project.
    Checklists,
    /// Remediation retests, per project.
    Retests,
    /// Runtime telemetry and boundary test runs, per scan.
    IastEvents,
    ResilienceRuns,
    /// Shared by all tenants, like users and sessions.
    Tenants,
}

impl Kind {
    fn global(self) -> bool {
        matches!(self, Kind::Users | Kind::Sessions | Kind::Tenants)
    }
}

impl Kind {
    fn table(self) -> &'static str {
        match self {
            Kind::Users => "users",
            Kind::Sessions => "sessions",
            Kind::Projects => "projects",
            Kind::Scans => "scans",
            Kind::Results => "findings",
            Kind::Triage => "triage",
            Kind::Rules => "rules",
            Kind::AiSettings => "ai_settings",
            Kind::AiOpinions => "ai_opinions",
            Kind::Webhooks => "webhooks",
            Kind::Waivers => "waivers",
            Kind::Sso => "sso",
            Kind::Integrations => "integrations",
            Kind::Tickets => "tickets",
            Kind::Proofs => "proofs",
            Kind::Bookmarks => "bookmarks",
            Kind::Evidence => "evidence",
            Kind::Checklists => "checklists",
            Kind::Retests => "retests",
            Kind::IastEvents => "iast_events",
            Kind::ResilienceRuns => "resilience_runs",
            Kind::Tenants => "tenants",
        }
    }

    /// Scan results hold source text, which JSONB cannot always represent.
    fn binary(self) -> bool {
        self == Kind::Results
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub at: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    /// Hash of the previous entry, so that edits and gaps are detectable.
    pub prev: String,
    pub hash: String,
}

impl AuditEntry {
    fn digest(&self) -> String {
        let fields = serde_json::json!([
            self.seq,
            self.at,
            self.actor,
            self.action,
            self.target,
            self.detail,
            self.prev
        ]);
        hex(&Sha256::digest(fields.to_string()))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether the entries, oldest first, form an unbroken chain.
pub fn chain_intact(entries: &[AuditEntry]) -> bool {
    let mut prev = String::new();
    entries.iter().zip(1..).all(|(e, seq)| {
        let ok = e.seq == seq && e.prev == prev && e.hash == e.digest();
        prev.clone_from(&e.hash);
        ok
    })
}

type Job = Box<dyn FnOnce(&mut Client) + Send>;

enum Backend {
    File(PathBuf),
    /// The blocking client may not run on async threads, so it has its own.
    Postgres(Mutex<Sender<Job>>),
}

struct Core {
    backend: Backend,
    /// Serializes audit appends within this process.
    appending: Mutex<()>,
}

/// The records of one tenant; users, sessions and tenants are the same from every handle.
pub struct Db {
    core: Arc<Core>,
    tenant: String,
}

const MIGRATIONS: &[&str] = &[
    "CREATE TABLE users (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE sessions (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE projects (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE scans (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE findings (id TEXT PRIMARY KEY, body BYTEA NOT NULL);
     CREATE TABLE triage (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE rules (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE ai_settings (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE ai_opinions (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE webhooks (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE audit_logs (seq BIGINT PRIMARY KEY, body JSONB NOT NULL);
     CREATE FUNCTION argus_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS
       $$ BEGIN RAISE EXCEPTION 'audit_logs is append-only'; END $$;
     CREATE TRIGGER audit_logs_rows BEFORE UPDATE OR DELETE ON audit_logs
       FOR EACH ROW EXECUTE FUNCTION argus_audit_immutable();
     CREATE TRIGGER audit_logs_truncate BEFORE TRUNCATE ON audit_logs
       FOR EACH STATEMENT EXECUTE FUNCTION argus_audit_immutable();",
    "CREATE TABLE waivers (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE sso (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     CREATE TABLE tenants (id TEXT PRIMARY KEY, body JSONB NOT NULL);
     DO $$ DECLARE t TEXT; BEGIN
       FOREACH t IN ARRAY ARRAY['users','sessions','projects','scans','findings','triage',
         'rules','ai_settings','ai_opinions','webhooks','waivers','sso','tenants'] LOOP
         EXECUTE format('ALTER TABLE %I ADD COLUMN tenant_id TEXT NOT NULL DEFAULT %L',
           t, 'default');
         EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', t, t || '_pkey');
         EXECUTE format('ALTER TABLE %I ADD PRIMARY KEY (tenant_id, id)', t);
       END LOOP;
     END $$;
     ALTER TABLE audit_logs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';
     ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_pkey;
     ALTER TABLE audit_logs ADD PRIMARY KEY (tenant_id, seq);",
    "CREATE TABLE integrations (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));
     CREATE TABLE tickets (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
    "CREATE TABLE proofs (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
    "CREATE TABLE bookmarks (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
    "CREATE TABLE evidence (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
    "CREATE TABLE checklists (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
    "CREATE TABLE retests (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
    "CREATE TABLE iast_events (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));
     CREATE TABLE resilience_runs (id TEXT NOT NULL, body JSONB NOT NULL,
       tenant_id TEXT NOT NULL DEFAULT 'default', PRIMARY KEY (tenant_id, id));",
];

fn failed(e: postgres::Error) -> io::Error {
    let detail = e.as_db_error().map(|d| d.message().to_string());
    io::Error::other(format!(
        "PostgreSQL: {}",
        detail.unwrap_or_else(|| e.to_string())
    ))
}

fn migrate(client: &mut Client) -> Result<(), postgres::Error> {
    let mut tx = client.transaction()?;
    // several instances may start at once
    tx.batch_execute(
        "SELECT pg_advisory_xact_lock(727274);
         CREATE TABLE IF NOT EXISTS schema_migrations (version INT PRIMARY KEY)",
    )?;
    let applied: i32 = tx
        .query_one(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            &[],
        )?
        .get(0);
    for (sql, version) in MIGRATIONS.iter().zip(1i32..) {
        if version > applied {
            tx.batch_execute(sql)?;
            tx.execute("INSERT INTO schema_migrations VALUES ($1)", &[&version])?;
        }
    }
    tx.commit()
}

fn connect(url: &str) -> io::Result<Sender<Job>> {
    let (jobs, queue) = channel::<Job>();
    let (ready, started) = channel();
    let target = pgtls::parse(url, std::env::var_os("PGSSLROOTCERT").map(PathBuf::from))?;
    let mut config: postgres::Config = target.url.parse().map_err(failed)?;
    for host in config.get_hosts() {
        if let postgres::config::Host::Tcp(host) = host {
            argus_engine::airgap::check_host(host)?;
        }
    }
    for address in config.get_hostaddrs() {
        argus_engine::airgap::check_host(&address.to_string())?;
    }
    let tls = match target.mode {
        SslMode::Disable => {
            config.ssl_mode(Negotiate::Disable);
            None
        }
        mode => {
            config.ssl_mode(if mode == SslMode::Prefer {
                Negotiate::Prefer
            } else {
                Negotiate::Require
            });
            Some(pgtls::connector(&target)?)
        }
    };
    let open = move || match &tls {
        Some(tls) => config.connect(tls.clone()),
        None => config.connect(NoTls),
    };
    std::thread::Builder::new()
        .name("argus-postgres".into())
        .spawn(move || {
            let mut client = match open().and_then(|mut c| {
                migrate(&mut c)?;
                Ok(c)
            }) {
                Ok(c) => {
                    let _ = ready.send(Ok(()));
                    c
                }
                Err(e) => {
                    let _ = ready.send(Err(failed(e)));
                    return;
                }
            };
            for job in queue {
                if client.is_closed() {
                    if let Ok(fresh) = open() {
                        client = fresh;
                    }
                }
                job(&mut client);
            }
        })?;
    started
        .recv()
        .map_err(|_| io::Error::other("PostgreSQL 线程已退出"))??;
    Ok(jobs)
}

fn file_path(dir: &Path, kind: Kind, id: &str) -> io::Result<PathBuf> {
    if id.is_empty() || id.starts_with('.') || id.contains(['/', '\\']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "无效的记录 id"));
    }
    Ok(match kind {
        Kind::Scans => dir.join(format!("scans/{id}.meta.json")),
        Kind::Results => dir.join(format!("scans/{id}.result.json")),
        Kind::AiOpinions => dir.join(format!("scans/{id}.ai.json")),
        Kind::IastEvents => dir.join(format!("scans/{id}.iast.json")),
        Kind::ResilienceRuns => dir.join(format!("scans/{id}.resilience.json")),
        Kind::Users
        | Kind::Sessions
        | Kind::Projects
        | Kind::Tickets
        | Kind::Proofs
        | Kind::Bookmarks
        | Kind::Evidence
        | Kind::Checklists
        | Kind::Retests => dir.join(format!("{}/{id}.json", kind.table())),
        Kind::Triage
        | Kind::Rules
        | Kind::AiSettings
        | Kind::Webhooks
        | Kind::Waivers
        | Kind::Sso
        | Kind::Integrations => dir.join(format!("{id}.json")),
        Kind::Tenants => dir.join(format!("tenants/{id}/tenant.json")),
    })
}

/// Atomic write of a file only this user may read.
fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("{}-{n}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(&tmp)?.write_all(bytes)?;
    std::fs::rename(tmp, path)
}

/// Whether `id` can name a tenant: it becomes part of paths and object keys.
pub fn valid_tenant(id: &str) -> bool {
    (2..=32).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn private_dirs(dir: &Path) -> io::Result<()> {
    for sub in ["scans", "users", "sessions", "projects", "tenants"] {
        std::fs::create_dir_all(dir.join(sub))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl Db {
    pub fn open(dir: &Path, database_url: Option<&str>) -> io::Result<Db> {
        let backend = match database_url {
            Some(url) => Backend::Postgres(Mutex::new(connect(url)?)),
            None => {
                private_dirs(dir)?;
                Backend::File(dir.to_path_buf())
            }
        };
        Ok(Db {
            core: Arc::new(Core {
                backend,
                appending: Mutex::new(()),
            }),
            tenant: DEFAULT_TENANT.into(),
        })
    }

    pub fn scoped(&self, tenant: &str) -> io::Result<Db> {
        if !valid_tenant(tenant) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "无效的租户 id"));
        }
        let db = Db {
            core: self.core.clone(),
            tenant: tenant.into(),
        };
        if let Backend::File(dir) = &db.core.backend {
            private_dirs(&db.dir(dir, Kind::Scans))?;
        }
        Ok(db)
    }

    /// The default tenant keeps the layout from before there were tenants.
    fn dir(&self, root: &Path, kind: Kind) -> PathBuf {
        if kind.global() || self.tenant == DEFAULT_TENANT {
            root.to_path_buf()
        } else {
            root.join("tenants").join(&self.tenant)
        }
    }

    fn path(&self, root: &Path, kind: Kind, id: &str) -> io::Result<PathBuf> {
        file_path(&self.dir(root, kind), kind, id)
    }

    /// The `tenant_id` of the rows this handle may touch.
    fn owner(&self, kind: Kind) -> String {
        if kind.global() {
            DEFAULT_TENANT.into()
        } else {
            self.tenant.clone()
        }
    }

    /// Runs `work` on the database thread and waits for it.
    fn query<T: Send + 'static>(
        jobs: &Mutex<Sender<Job>>,
        work: impl FnOnce(&mut Client) -> Result<T, postgres::Error> + Send + 'static,
    ) -> io::Result<T> {
        let (reply, result) = channel();
        let gone = || io::Error::other("PostgreSQL 线程已退出");
        jobs.lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(Box::new(move |client| {
                let _ = reply.send(work(client).map_err(failed));
            }))
            .map_err(|_| gone())?;
        result.recv().map_err(|_| gone())?
    }

    pub fn get(&self, kind: Kind, id: &str) -> io::Result<Option<Vec<u8>>> {
        match &self.core.backend {
            Backend::File(dir) => match std::fs::read(self.path(dir, kind, id)?) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Backend::Postgres(jobs) => {
                let (tenant, id) = (self.owner(kind), id.to_string());
                Self::query(jobs, move |c| {
                    let column = if kind.binary() { "body" } else { "body::text" };
                    let sql = format!(
                        "SELECT {column} FROM {} WHERE tenant_id = $1 AND id = $2",
                        kind.table()
                    );
                    Ok(c.query_opt(&sql, &[&tenant, &id])?.map(|row| {
                        if kind.binary() {
                            row.get::<_, Vec<u8>>(0)
                        } else {
                            row.get::<_, String>(0).into_bytes()
                        }
                    }))
                })
            }
        }
    }

    /// A record that must parse if it exists; refuses rather than overwrite what it cannot read.
    pub fn load<T: serde::de::DeserializeOwned>(
        &self,
        kind: Kind,
        id: &str,
    ) -> io::Result<Option<T>> {
        match self.get(kind, id)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn save<T: Serialize>(&self, kind: Kind, id: &str, value: &T) -> io::Result<()> {
        let bytes = serde_json::to_vec(value)?;
        match &self.core.backend {
            Backend::File(dir) => {
                let path = self.path(dir, kind, id)?;
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                write_file(&path, &bytes)
            }
            Backend::Postgres(jobs) => {
                let (tenant, id) = (self.owner(kind), id.to_string());
                Self::query(jobs, move |c| {
                    let value = if kind.binary() {
                        "$3"
                    } else {
                        "$3::text::jsonb"
                    };
                    let sql = format!(
                        "INSERT INTO {} (tenant_id, id, body) VALUES ($1, $2, {value}) \
                         ON CONFLICT (tenant_id, id) DO UPDATE SET body = EXCLUDED.body",
                        kind.table()
                    );
                    if kind.binary() {
                        c.execute(&sql, &[&tenant, &id, &bytes])
                    } else {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        c.execute(&sql, &[&tenant, &id, &text])
                    }
                })
                .map(|_| ())
            }
        }
    }

    /// Overwrites a record only if it still exists, so that deletion wins over a late writer.
    pub fn replace<T: Serialize>(&self, kind: Kind, id: &str, value: &T) -> io::Result<bool> {
        match &self.core.backend {
            Backend::File(dir) => {
                let path = self.path(dir, kind, id)?;
                if !path.exists() {
                    return Ok(false);
                }
                write_file(&path, &serde_json::to_vec(value)?)?;
                Ok(true)
            }
            Backend::Postgres(jobs) => {
                let (tenant, id) = (self.owner(kind), id.to_string());
                let text = serde_json::to_string(value)?;
                Self::query(jobs, move |c| {
                    let sql = format!(
                        "UPDATE {} SET body = $3::text::jsonb WHERE tenant_id = $1 AND id = $2",
                        kind.table()
                    );
                    c.execute(&sql, &[&tenant, &id, &text]).map(|n| n > 0)
                })
            }
        }
    }

    pub fn is_postgres(&self) -> bool {
        matches!(self.core.backend, Backend::Postgres(_))
    }

    pub fn delete(&self, kind: Kind, id: &str) -> io::Result<()> {
        match &self.core.backend {
            Backend::File(dir) => match std::fs::remove_file(self.path(dir, kind, id)?) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Backend::Postgres(jobs) => {
                let (tenant, id) = (self.owner(kind), id.to_string());
                Self::query(jobs, move |c| {
                    let sql = format!(
                        "DELETE FROM {} WHERE tenant_id = $1 AND id = $2",
                        kind.table()
                    );
                    c.execute(&sql, &[&tenant, &id])
                })
                .map(|_| ())
            }
        }
    }

    /// Every record of a kind that keeps one per id; unreadable ones are skipped.
    pub fn list<T: serde::de::DeserializeOwned>(&self, kind: Kind) -> io::Result<Vec<T>> {
        let raw: Vec<Vec<u8>> = match &self.core.backend {
            Backend::File(dir) if kind == Kind::Tenants => {
                let mut out = Vec::new();
                for entry in std::fs::read_dir(dir.join("tenants"))? {
                    match std::fs::read(entry?.path().join("tenant.json")) {
                        Ok(bytes) => out.push(bytes),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
                out
            }
            Backend::File(dir) => {
                let sample = self.path(dir, kind, "x")?;
                let suffix = sample
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix('x'))
                    .unwrap_or(".json");
                let mut out = Vec::new();
                for entry in std::fs::read_dir(sample.parent().unwrap_or(dir))? {
                    let path = entry?.path();
                    if path.to_string_lossy().ends_with(suffix) {
                        out.push(std::fs::read(path)?);
                    }
                }
                out
            }
            Backend::Postgres(jobs) => {
                let tenant = self.owner(kind);
                Self::query(jobs, move |c| {
                    let table = kind.table();
                    let sql = format!("SELECT body::text FROM {table} WHERE tenant_id = $1");
                    Ok(c.query(&sql, &[&tenant])?
                        .iter()
                        .map(|r| r.get::<_, String>(0).into_bytes())
                        .collect())
                })?
            }
        };
        Ok(raw
            .iter()
            .filter_map(|b| serde_json::from_slice(b).ok())
            .collect())
    }

    pub fn audit_append(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
    ) -> io::Result<()> {
        let _appending = self
            .core
            .appending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // `argus workspace` appends from a second process, so the newest
        // entry is read back every time, under a lock for the file store
        let _locked = match &self.core.backend {
            Backend::File(dir) => {
                let path = self.dir(dir, Kind::Scans).join("audit.lock");
                let file = std::fs::File::options()
                    .create(true)
                    .append(true)
                    .open(path)?;
                file.lock()?;
                Some(file)
            }
            Backend::Postgres(_) => None,
        };
        let head = self.audit_head()?;
        let mut entry = AuditEntry {
            seq: head.0 + 1,
            at: now(),
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            detail: detail.into(),
            prev: head.1.clone(),
            hash: String::new(),
        };
        entry.hash = entry.digest();
        let line = serde_json::to_string(&entry)?;
        match &self.core.backend {
            Backend::File(dir) => {
                let mut options = std::fs::OpenOptions::new();
                options.create(true).append(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let path = self.dir(dir, Kind::Scans).join("audit.jsonl");
                writeln!(options.open(path)?, "{line}")?;
            }
            Backend::Postgres(jobs) => {
                let (tenant, seq) = (self.tenant.clone(), entry.seq as i64);
                Self::query(jobs, move |c| {
                    c.execute(
                        "INSERT INTO audit_logs (tenant_id, seq, body) \
                         VALUES ($1, $2, $3::text::jsonb)",
                        &[&tenant, &seq, &line],
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Sequence number and hash of the newest audit entry.
    fn audit_head(&self) -> io::Result<(u64, String)> {
        let line = match &self.core.backend {
            Backend::File(dir) => {
                match std::fs::File::open(self.dir(dir, Kind::Scans).join("audit.jsonl")) {
                    Ok(mut file) => {
                        let len = file.seek(SeekFrom::End(0))?;
                        file.seek(SeekFrom::Start(len.saturating_sub(64 * 1024)))?;
                        let mut tail = Vec::new();
                        file.read_to_end(&mut tail)?;
                        let tail = String::from_utf8_lossy(&tail);
                        tail.lines().next_back().map(str::to_string)
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e),
                }
            }
            Backend::Postgres(jobs) => {
                let tenant = self.tenant.clone();
                Self::query(jobs, move |c| {
                    let sql = "SELECT body::text FROM audit_logs WHERE tenant_id = $1 \
                               ORDER BY seq DESC LIMIT 1";
                    Ok(c.query_opt(sql, &[&tenant])?.map(|r| r.get(0)))
                })?
            }
        };
        match line {
            Some(line) => {
                let last: AuditEntry = serde_json::from_str(&line)?;
                Ok((last.seq, last.hash))
            }
            None => Ok(Default::default()),
        }
    }

    /// Oldest first.
    pub fn audit(&self) -> io::Result<Vec<AuditEntry>> {
        let lines: Vec<String> = match &self.core.backend {
            Backend::File(dir) => {
                match std::fs::read_to_string(self.dir(dir, Kind::Scans).join("audit.jsonl")) {
                    Ok(text) => text.lines().map(str::to_string).collect(),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
                    Err(e) => return Err(e),
                }
            }
            Backend::Postgres(jobs) => {
                let tenant = self.tenant.clone();
                Self::query(jobs, move |c| {
                    let sql = "SELECT body::text FROM audit_logs WHERE tenant_id = $1 ORDER BY seq";
                    Ok(c.query(sql, &[&tenant])?.iter().map(|r| r.get(0)).collect())
                })?
            }
        };
        lines
            .iter()
            .map(|l| serde_json::from_str(l).map_err(io::Error::from))
            .collect()
    }
}
