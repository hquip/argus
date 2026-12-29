//! Embedded JSON store: one directory, no external database.

use argus_engine::{Category, Finding, ScanResult, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// 待确认
    #[default]
    Open,
    /// 确认
    Confirmed,
    /// 误报
    FalsePositive,
    /// 已修复
    Fixed,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Triage {
    pub status: Status,
    #[serde(default)]
    pub note: String,
    pub updated_at: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanState {
    Queued,
    Running,
    Done,
    Failed,
}

/// The parts of a finding that lists and dashboards need.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Brief {
    pub fingerprint: String,
    pub severity: Severity,
    pub category: Category,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scan {
    pub id: String,
    pub project: String,
    pub source: String,
    pub state: ScanState,
    pub created_at: u64,
    pub finished_at: Option<u64>,
    pub error: Option<String>,
    #[serde(default)]
    pub briefs: Vec<Brief>,
    #[serde(default)]
    pub languages: BTreeMap<String, usize>,
    #[serde(default)]
    pub files: usize,
    #[serde(default)]
    pub lines: usize,
    #[serde(default)]
    pub duration_ms: u64,
}

type TriageMap = HashMap<String, HashMap<String, Triage>>;

struct Inner {
    scans: BTreeMap<String, Scan>,
    triage: TriageMap,
}

pub struct Store {
    dir: PathBuf,
    inner: Mutex<Inner>,
    counter: AtomicU64,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(value)?)?;
    std::fs::rename(tmp, path)
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() < 64 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

impl Store {
    pub fn open(dir: &Path) -> io::Result<Store> {
        std::fs::create_dir_all(dir.join("scans"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut scans = BTreeMap::new();
        for entry in std::fs::read_dir(dir.join("scans"))? {
            let path = entry?.path();
            if !path.to_string_lossy().ends_with(".meta.json") {
                continue;
            }
            let Ok(mut scan) = serde_json::from_slice::<Scan>(&std::fs::read(&path)?) else {
                continue;
            };
            if matches!(scan.state, ScanState::Queued | ScanState::Running) {
                scan.state = ScanState::Failed;
                scan.error = Some("服务重启，扫描中断".into());
            }
            scans.insert(scan.id.clone(), scan);
        }
        let triage = match std::fs::read(dir.join("triage.json")) {
            // refuse to start rather than overwrite review decisions we cannot read
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => TriageMap::new(),
            Err(e) => return Err(e),
        };
        Ok(Store {
            dir: dir.to_path_buf(),
            inner: Mutex::new(Inner { scans, triage }),
            counter: AtomicU64::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join("scans").join(format!("{id}.meta.json"))
    }

    fn result_path(&self, id: &str) -> PathBuf {
        self.dir.join("scans").join(format!("{id}.result.json"))
    }

    pub fn create(&self, project: String, source: &str) -> io::Result<Scan> {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or_default();
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let scan = Scan {
            id: format!("{millis:012x}-{n:04x}"),
            project,
            source: source.into(),
            state: ScanState::Queued,
            created_at: now(),
            finished_at: None,
            error: None,
            briefs: vec![],
            languages: BTreeMap::new(),
            files: 0,
            lines: 0,
            duration_ms: 0,
        };
        write_json(&self.meta_path(&scan.id), &scan)?;
        self.lock().scans.insert(scan.id.clone(), scan.clone());
        Ok(scan)
    }

    fn update(&self, id: &str, change: impl FnOnce(&mut Scan)) -> io::Result<()> {
        let mut inner = self.lock();
        // a scan deleted while running stays deleted
        let Some(scan) = inner.scans.get_mut(id) else {
            return Ok(());
        };
        change(scan);
        write_json(&self.meta_path(id), scan)
    }

    pub fn set_running(&self, id: &str) -> io::Result<()> {
        self.update(id, |s| s.state = ScanState::Running)
    }

    pub fn fail(&self, id: &str, error: String) -> io::Result<()> {
        self.update(id, |s| {
            s.state = ScanState::Failed;
            s.finished_at = Some(now());
            s.error = Some(error);
        })
    }

    pub fn finish(&self, id: &str, result: &ScanResult) -> io::Result<()> {
        write_json(&self.result_path(id), result)?;
        let Some(project) = self.get(id).map(|s| s.project) else {
            let _ = std::fs::remove_file(self.result_path(id));
            return Ok(());
        };
        {
            // a "fixed" finding that is still there goes back to review
            let mut inner = self.lock();
            if let Some(map) = inner.triage.get_mut(&project) {
                for f in &result.findings {
                    if let Some(t) = map.get_mut(&f.fingerprint) {
                        if t.status == Status::Fixed {
                            t.status = Status::Open;
                            t.note = "复扫时再次发现，已重新打开".into();
                            t.updated_at = now();
                        }
                    }
                }
                write_json(&self.dir.join("triage.json"), &inner.triage)?;
            }
        }
        self.update(id, |s| {
            s.state = ScanState::Done;
            s.finished_at = Some(now());
            s.briefs = result
                .findings
                .iter()
                .map(|f: &Finding| Brief {
                    fingerprint: f.fingerprint.clone(),
                    severity: f.severity,
                    category: f.category,
                    title: f.title.clone(),
                })
                .collect();
            s.languages = result.stats.languages.clone();
            s.files = result.stats.files;
            s.lines = result.stats.lines;
            s.duration_ms = result.stats.duration_ms;
        })
    }

    pub fn get(&self, id: &str) -> Option<Scan> {
        self.lock().scans.get(id).cloned()
    }

    /// Newest first.
    pub fn list(&self) -> Vec<Scan> {
        self.lock().scans.values().rev().cloned().collect()
    }

    pub fn result(&self, id: &str) -> io::Result<ScanResult> {
        Ok(serde_json::from_slice(&std::fs::read(
            self.result_path(id),
        )?)?)
    }

    pub fn delete(&self, id: &str) -> io::Result<bool> {
        if self.lock().scans.remove(id).is_none() {
            return Ok(false);
        }
        std::fs::remove_file(self.meta_path(id))?;
        match std::fs::remove_file(self.result_path(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(true),
        }
    }

    pub fn triage(&self, project: &str) -> HashMap<String, Triage> {
        self.lock().triage.get(project).cloned().unwrap_or_default()
    }

    pub fn set_triage(
        &self,
        project: &str,
        fingerprints: &[String],
        status: Status,
        note: Option<&str>,
    ) -> io::Result<()> {
        let mut inner = self.lock();
        let map = inner.triage.entry(project.to_string()).or_default();
        for fp in fingerprints {
            let entry = map.entry(fp.clone()).or_default();
            entry.status = status;
            if let Some(note) = note {
                entry.note = note.to_string();
            }
            entry.updated_at = now();
        }
        write_json(&self.dir.join("triage.json"), &inner.triage)
    }
}
