//! Scans and review decisions, cached in memory and persisted through [`Db`].

use crate::db::{Db, Kind};
use crate::projects;
use argus_engine::{Category, Finding, ScanResult, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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
    #[serde(default)]
    pub rule_id: String,
    pub severity: Severity,
    pub category: Category,
    pub title: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: usize,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental: Option<argus_engine::Incremental>,
    /// The Git commit that was scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Which worker ran it, and what it is doing now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<PrRef>,
    /// Set when the sources were reconstructed from bytecode.
    #[serde(default)]
    pub decompiled_classes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompiler_used: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Github,
    Gitlab,
}

/// How the last delivery of review comments went.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrReview {
    pub at: u64,
    pub ok: bool,
    pub comments: usize,
    pub message: String,
}

/// The pull or merge request a scan belongs to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrRef {
    pub provider: Provider,
    /// `owner/name`, or a GitLab project id.
    pub repo: String,
    pub number: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<PrReview>,
}

impl PrRef {
    /// The repository goes into API paths, so only plain names are accepted.
    pub fn valid(&self) -> bool {
        self.number > 0
            && self.repo.len() <= 200
            && self.repo.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
    }
}

fn brief(f: &Finding) -> Brief {
    Brief {
        fingerprint: f.fingerprint.clone(),
        rule_id: f.rule_id.clone(),
        severity: f.severity,
        category: f.category,
        title: f.title.clone(),
        file: f.file.clone(),
        line: f.line,
    }
}

/// Worst first, after those already as severe.
fn insert(findings: &mut Vec<Finding>, finding: Finding) {
    let at = findings
        .iter()
        .position(|f| f.severity > finding.severity)
        .unwrap_or(findings.len());
    findings.insert(at, finding);
}

/// A screenshot attached to a finding; the image itself is in object storage.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub fingerprint: String,
    pub name: String,
    pub mime: String,
    pub size: usize,
    pub author: String,
    pub created_at: u64,
}

/// Where the remediation of one finding stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestState {
    /// 待整改
    #[default]
    Pending,
    /// 已提交修复
    Submitted,
    /// 复测通过
    Passed,
    /// 复测未通过
    Failed,
}

impl RetestState {
    pub fn label(self) -> &'static str {
        match self {
            RetestState::Pending => "待整改",
            RetestState::Submitted => "已提交修复",
            RetestState::Passed => "复测通过",
            RetestState::Failed => "复测未通过",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Retest {
    pub status: RetestState,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub verifier: String,
    #[serde(default)]
    pub at: u64,
}

/// Retests by finding fingerprint, per project.
pub type Retests = std::collections::BTreeMap<String, Retest>;

/// Whether a finding counts as remediated. A retest outranks the triage status.
pub fn closed(triage: Option<&Triage>, retest: Option<&Retest>) -> bool {
    match retest.map(|r| r.status).unwrap_or_default() {
        RetestState::Passed => true,
        RetestState::Submitted | RetestState::Failed => false,
        RetestState::Pending => triage.is_some_and(|t| t.status == Status::Fixed),
    }
}

/// How far an auditor got with one checklist item.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Review {
    #[default]
    Pending,
    Passed,
    Risk,
    NotApplicable,
}

impl Review {
    pub fn id(self) -> &'static str {
        match self {
            Review::Pending => "pending",
            Review::Passed => "passed",
            Review::Risk => "risk",
            Review::NotApplicable => "not_applicable",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Review::Pending => "待审",
            Review::Passed => "通过",
            Review::Risk => "存在风险",
            Review::NotApplicable => "不适用",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Mark {
    pub status: Review,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub at: u64,
}

/// Marks by checklist item id; items never touched are absent.
pub type Checklist = std::collections::BTreeMap<String, Mark>;

/// A line an auditor pinned, shared by every scan of the project.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: String,
    pub file: String,
    pub line: usize,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub note: String,
    pub author: String,
    pub created_at: u64,
}

/// Marks a scan done and copies what lists need out of its result.
pub fn complete(s: &mut Scan, result: &ScanResult) {
    s.state = ScanState::Done;
    s.stage = None;
    s.finished_at = Some(now());
    s.briefs = result.findings.iter().map(brief).collect();
    s.languages = result.stats.languages.clone();
    s.files = result.stats.files;
    s.lines = result.stats.lines;
    s.duration_ms = result.stats.duration_ms;
    s.incremental = result.incremental.clone();
    s.decompiled_classes = result.decompiled_classes;
    s.decompiler_used = result.decompiler_used.clone();
}

fn pending(scan: &Scan) -> bool {
    matches!(scan.state, ScanState::Queued | ScanState::Running)
}

type TriageMap = HashMap<String, HashMap<String, Triage>>;

struct Inner {
    scans: BTreeMap<String, Scan>,
    triage: TriageMap,
}

pub struct Store {
    db: Arc<Db>,
    inner: Mutex<Inner>,
    /// Workers change scans behind this process's back.
    shared: bool,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() < 64 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

impl Store {
    pub fn open(db: Arc<Db>, shared: bool) -> io::Result<Store> {
        let mut scans = BTreeMap::new();
        for mut scan in db.list::<Scan>(Kind::Scans)? {
            if !shared && pending(&scan) {
                scan.state = ScanState::Failed;
                scan.error = Some("服务重启，扫描中断".into());
            }
            scans.insert(scan.id.clone(), scan);
        }
        // refuse to start rather than overwrite review decisions we cannot read
        let triage = db.load(Kind::Triage, "triage")?.unwrap_or_default();
        Ok(Store {
            db,
            inner: Mutex::new(Inner { scans, triage }),
            shared,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn create(&self, project: String, source: &str) -> io::Result<Scan> {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or_default();
        // shared by every store, so that ids are unique across tenants
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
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
            incremental: None,
            commit: None,
            worker: None,
            stage: None,
            pr: None,
            decompiled_classes: 0,
            decompiler_used: None,
        };
        self.db.save(Kind::Scans, &scan.id, &scan)?;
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
        self.db.save(Kind::Scans, id, scan)
    }

    pub fn set_running(&self, id: &str) -> io::Result<()> {
        self.update(id, |s| s.state = ScanState::Running)
    }

    pub fn set_stage(&self, id: &str, stage: &str) -> io::Result<()> {
        self.update(id, |s| s.stage = Some(stage.into()))
    }

    pub fn set_commit(&self, id: &str, commit: Option<String>) -> io::Result<()> {
        self.update(id, |s| s.commit = commit)
    }

    pub fn set_pr(&self, id: &str, pr: PrRef) -> io::Result<()> {
        self.update(id, |s| s.pr = Some(pr))
    }

    pub fn fail(&self, id: &str, error: String) -> io::Result<()> {
        self.update(id, |s| {
            s.state = ScanState::Failed;
            s.finished_at = Some(now());
            s.stage = None;
            s.error = Some(error);
        })
    }

    pub fn finish(&self, id: &str, result: &ScanResult, commit: Option<String>) -> io::Result<()> {
        self.db.save(Kind::Results, id, result)?;
        let Some(project) = self.get(id).map(|s| s.project) else {
            self.db.delete(Kind::Results, id)?;
            return Ok(());
        };
        self.reopen(&project, result.findings.iter().map(|f| &f.fingerprint))?;
        self.update(id, |s| {
            s.commit = commit;
            complete(s, result);
        })
    }

    /// Puts an imported scan in place of the one just created for it.
    pub fn restore(&self, scan: &Scan, result: &ScanResult) -> io::Result<()> {
        let mut inner = self.lock();
        self.db.save(Kind::Results, &scan.id, result)?;
        let mut scan = scan.clone();
        scan.briefs = result.findings.iter().map(brief).collect();
        self.db.save(Kind::Scans, &scan.id, &scan)?;
        inner.scans.insert(scan.id.clone(), scan);
        Ok(())
    }

    /// A "fixed" finding that is still there goes back to review.
    pub fn reopen<'a>(
        &self,
        project: &str,
        found: impl Iterator<Item = &'a String>,
    ) -> io::Result<()> {
        let mut inner = self.lock();
        let Some(map) = inner.triage.get_mut(project) else {
            return Ok(());
        };
        for fingerprint in found {
            if let Some(t) = map.get_mut(fingerprint) {
                if t.status == Status::Fixed {
                    t.status = Status::Open;
                    t.note = "复扫时再次发现，已重新打开".into();
                    t.updated_at = now();
                }
            }
        }
        self.db.save(Kind::Triage, "triage", &inner.triage)
    }

    /// Takes over what a worker has written since.
    fn refresh(&self, inner: &mut Inner) {
        if !self.shared {
            return;
        }
        for scan in inner.scans.values_mut().filter(|s| pending(s)) {
            match self.db.load::<Scan>(Kind::Scans, &scan.id) {
                Ok(Some(fresh)) => *scan = fresh,
                Ok(None) => {}
                Err(e) => eprintln!("error: cannot refresh scan {}: {e}", scan.id),
            }
        }
    }

    pub fn get(&self, id: &str) -> Option<Scan> {
        let mut inner = self.lock();
        self.refresh(&mut inner);
        inner.scans.get(id).cloned()
    }

    /// Newest first.
    pub fn list(&self) -> Vec<Scan> {
        let mut inner = self.lock();
        self.refresh(&mut inner);
        inner.scans.values().rev().cloned().collect()
    }

    pub fn result(&self, id: &str) -> io::Result<ScanResult> {
        self.db
            .load(Kind::Results, id)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "扫描结果缺失"))
    }

    /// Adds what an auditor found to a finished scan; `false` if it is there already.
    pub fn add_finding(&self, id: &str, finding: Finding, source: &str) -> io::Result<bool> {
        let mut inner = self.lock();
        let mut result = self.result(id)?;
        if result
            .findings
            .iter()
            .any(|f| f.fingerprint == finding.fingerprint)
        {
            return Ok(false);
        }
        if !result.files.contains_key(&finding.file) {
            result.files.insert(finding.file.clone(), source.into());
        }
        insert(&mut result.findings, finding);
        let Some(scan) = inner.scans.get_mut(id) else {
            return Ok(false);
        };
        self.save_findings(id, scan, &result)
    }

    /// Rewrites (`Some`) or removes a hand-recorded finding, keeping its
    /// fingerprint; `false` if the scan has no such manual finding.
    pub fn change_manual_finding(
        &self,
        id: &str,
        fingerprint: &str,
        replacement: Option<(Finding, &str)>,
    ) -> io::Result<bool> {
        let mut inner = self.lock();
        let mut result = self.result(id)?;
        let Some(at) = result
            .findings
            .iter()
            .position(|f| f.fingerprint == fingerprint && f.category == Category::Manual)
        else {
            return Ok(false);
        };
        result.findings.remove(at);
        if let Some((finding, source)) = replacement {
            if !result.files.contains_key(&finding.file) {
                result.files.insert(finding.file.clone(), source.into());
            }
            insert(&mut result.findings, finding);
        }
        let Some(scan) = inner.scans.get_mut(id) else {
            return Ok(false);
        };
        self.save_findings(id, scan, &result)
    }

    fn save_findings(&self, id: &str, scan: &mut Scan, result: &ScanResult) -> io::Result<bool> {
        self.db.save(Kind::Results, id, result)?;
        scan.briefs = result.findings.iter().map(brief).collect();
        self.db.save(Kind::Scans, id, scan)?;
        Ok(true)
    }

    /// Whether a scan of `project` other than `but` has this finding.
    pub fn seen_elsewhere(&self, project: &str, but: &str, fingerprint: &str) -> bool {
        self.lock().scans.values().any(|s| {
            s.id != but
                && s.project == project
                && s.briefs.iter().any(|b| b.fingerprint == fingerprint)
        })
    }

    pub fn evidence(&self, project: &str) -> io::Result<Vec<Evidence>> {
        Ok(self
            .db
            .load(Kind::Evidence, &projects::id_of(project))?
            .unwrap_or_default())
    }

    pub fn change_evidence<T>(
        &self,
        project: &str,
        change: impl FnOnce(&mut Vec<Evidence>) -> T,
    ) -> io::Result<T> {
        let _held = self.lock();
        let mut all = self.evidence(project)?;
        let out = change(&mut all);
        self.db
            .save(Kind::Evidence, &projects::id_of(project), &all)?;
        Ok(out)
    }

    pub fn bookmarks(&self, project: &str) -> io::Result<Vec<Bookmark>> {
        Ok(self
            .db
            .load(Kind::Bookmarks, &projects::id_of(project))?
            .unwrap_or_default())
    }

    pub fn change_bookmarks<T>(
        &self,
        project: &str,
        change: impl FnOnce(&mut Vec<Bookmark>) -> T,
    ) -> io::Result<T> {
        let _held = self.lock();
        let mut all = self.bookmarks(project)?;
        let out = change(&mut all);
        self.db
            .save(Kind::Bookmarks, &projects::id_of(project), &all)?;
        Ok(out)
    }

    pub fn checklist(&self, project: &str) -> io::Result<Checklist> {
        Ok(self
            .db
            .load(Kind::Checklists, &projects::id_of(project))?
            .unwrap_or_default())
    }

    pub fn change_checklist<T>(
        &self,
        project: &str,
        change: impl FnOnce(&mut Checklist) -> T,
    ) -> io::Result<T> {
        let _held = self.lock();
        let mut all = self.checklist(project)?;
        let out = change(&mut all);
        self.db
            .save(Kind::Checklists, &projects::id_of(project), &all)?;
        Ok(out)
    }

    pub fn retests(&self, project: &str) -> io::Result<Retests> {
        Ok(self
            .db
            .load(Kind::Retests, &projects::id_of(project))?
            .unwrap_or_default())
    }

    pub fn change_retests<T>(
        &self,
        project: &str,
        change: impl FnOnce(&mut Retests) -> T,
    ) -> io::Result<T> {
        let _held = self.lock();
        let mut all = self.retests(project)?;
        let out = change(&mut all);
        self.db
            .save(Kind::Retests, &projects::id_of(project), &all)?;
        Ok(out)
    }

    pub fn delete(&self, id: &str) -> io::Result<bool> {
        if self.lock().scans.remove(id).is_none() {
            return Ok(false);
        }
        self.db.delete(Kind::Scans, id)?;
        self.db.delete(Kind::Results, id)?;
        Ok(true)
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
        self.db.save(Kind::Triage, "triage", &inner.triage)
    }
}
