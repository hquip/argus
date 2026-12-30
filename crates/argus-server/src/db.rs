//! Where records live: a private directory by default, PostgreSQL when configured.

use crate::store::now;
use postgres::{Client, NoTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Mutex;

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

pub struct Db {
    backend: Backend,
    /// Sequence number and hash of the newest audit entry.
    head: Mutex<(u64, String)>,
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
    let url = url.to_string();
    std::thread::Builder::new()
        .name("argus-postgres".into())
        .spawn(move || {
            let mut client = match Client::connect(&url, NoTls).and_then(|mut c| {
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
                    if let Ok(fresh) = Client::connect(&url, NoTls) {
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
        Kind::Users | Kind::Sessions | Kind::Projects => {
            dir.join(format!("{}/{id}.json", kind.table()))
        }
        Kind::Triage | Kind::Rules | Kind::AiSettings | Kind::Webhooks => {
            dir.join(format!("{id}.json"))
        }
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

impl Db {
    pub fn open(dir: &Path, database_url: Option<&str>) -> io::Result<Db> {
        let backend = match database_url {
            Some(url) => Backend::Postgres(Mutex::new(connect(url)?)),
            None => {
                for sub in ["scans", "users", "sessions", "projects"] {
                    std::fs::create_dir_all(dir.join(sub))?;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
                }
                Backend::File(dir.to_path_buf())
            }
        };
        let db = Db {
            backend,
            head: Mutex::new((0, String::new())),
        };
        if let Some(last) = db.audit()?.pop() {
            *db.head.lock().unwrap_or_else(|e| e.into_inner()) = (last.seq, last.hash);
        }
        Ok(db)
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
        match &self.backend {
            Backend::File(dir) => match std::fs::read(file_path(dir, kind, id)?) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Backend::Postgres(jobs) => {
                let id = id.to_string();
                Self::query(jobs, move |c| {
                    let column = if kind.binary() { "body" } else { "body::text" };
                    let sql = format!("SELECT {column} FROM {} WHERE id = $1", kind.table());
                    Ok(c.query_opt(&sql, &[&id])?.map(|row| {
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
        match &self.backend {
            Backend::File(dir) => write_file(&file_path(dir, kind, id)?, &bytes),
            Backend::Postgres(jobs) => {
                let id = id.to_string();
                Self::query(jobs, move |c| {
                    let value = if kind.binary() {
                        "$2"
                    } else {
                        "$2::text::jsonb"
                    };
                    let sql = format!(
                        "INSERT INTO {} (id, body) VALUES ($1, {value}) \
                         ON CONFLICT (id) DO UPDATE SET body = EXCLUDED.body",
                        kind.table()
                    );
                    if kind.binary() {
                        c.execute(&sql, &[&id, &bytes])
                    } else {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        c.execute(&sql, &[&id, &text])
                    }
                })
                .map(|_| ())
            }
        }
    }

    /// Overwrites a record only if it still exists, so that deletion wins over a late writer.
    pub fn replace<T: Serialize>(&self, kind: Kind, id: &str, value: &T) -> io::Result<bool> {
        match &self.backend {
            Backend::File(dir) => {
                let path = file_path(dir, kind, id)?;
                if !path.exists() {
                    return Ok(false);
                }
                write_file(&path, &serde_json::to_vec(value)?)?;
                Ok(true)
            }
            Backend::Postgres(jobs) => {
                let id = id.to_string();
                let text = serde_json::to_string(value)?;
                Self::query(jobs, move |c| {
                    let sql = format!(
                        "UPDATE {} SET body = $2::text::jsonb WHERE id = $1",
                        kind.table()
                    );
                    c.execute(&sql, &[&id, &text]).map(|n| n > 0)
                })
            }
        }
    }

    pub fn is_postgres(&self) -> bool {
        matches!(self.backend, Backend::Postgres(_))
    }

    pub fn delete(&self, kind: Kind, id: &str) -> io::Result<()> {
        match &self.backend {
            Backend::File(dir) => match std::fs::remove_file(file_path(dir, kind, id)?) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Backend::Postgres(jobs) => {
                let id = id.to_string();
                Self::query(jobs, move |c| {
                    let sql = format!("DELETE FROM {} WHERE id = $1", kind.table());
                    c.execute(&sql, &[&id])
                })
                .map(|_| ())
            }
        }
    }

    /// Every record of a kind that keeps one per id; unreadable ones are skipped.
    pub fn list<T: serde::de::DeserializeOwned>(&self, kind: Kind) -> io::Result<Vec<T>> {
        let raw: Vec<Vec<u8>> = match &self.backend {
            Backend::File(dir) => {
                let sample = file_path(dir, kind, "x")?;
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
            Backend::Postgres(jobs) => Self::query(jobs, move |c| {
                let sql = format!("SELECT body::text FROM {}", kind.table());
                Ok(c.query(&sql, &[])?
                    .iter()
                    .map(|r| r.get::<_, String>(0).into_bytes())
                    .collect())
            })?,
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
        let mut head = self.head.lock().unwrap_or_else(|e| e.into_inner());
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
        match &self.backend {
            Backend::File(dir) => {
                let mut options = std::fs::OpenOptions::new();
                options.create(true).append(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                writeln!(options.open(dir.join("audit.jsonl"))?, "{line}")?;
            }
            Backend::Postgres(jobs) => {
                let seq = entry.seq as i64;
                Self::query(jobs, move |c| {
                    c.execute(
                        "INSERT INTO audit_logs (seq, body) VALUES ($1, $2::text::jsonb)",
                        &[&seq, &line],
                    )
                })?;
            }
        }
        *head = (entry.seq, entry.hash);
        Ok(())
    }

    /// Oldest first.
    pub fn audit(&self) -> io::Result<Vec<AuditEntry>> {
        let lines: Vec<String> = match &self.backend {
            Backend::File(dir) => match std::fs::read_to_string(dir.join("audit.jsonl")) {
                Ok(text) => text.lines().map(str::to_string).collect(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
                Err(e) => return Err(e),
            },
            Backend::Postgres(jobs) => Self::query(jobs, |c| {
                Ok(
                    c.query("SELECT body::text FROM audit_logs ORDER BY seq", &[])?
                        .iter()
                        .map(|r| r.get(0))
                        .collect(),
                )
            })?,
        };
        lines
            .iter()
            .map(|l| serde_json::from_str(l).map_err(io::Error::from))
            .collect()
    }
}
