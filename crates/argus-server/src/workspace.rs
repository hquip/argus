//! Portable `.zip` bundles that carry an audit between offline installations.
//! Restoring creates a new scan; merging adds another auditor's records to an
//! existing one and never overwrites what is already there.

use crate::auth::{Actor, Role};
use crate::db::{Db, Kind, DEFAULT_TENANT};
use crate::objects::{self, Objects};
use crate::secrets::Vault;
use crate::store::{
    self, Bookmark, Checklist, Evidence, RetestState, Retests, Review, Scan, ScanState, Status,
    Triage,
};
use crate::tenant::{Tenant, Tenants};
use crate::waivers::{self, Waiver};
use crate::{bad, evidence, find, ApiResult, AuditDetail, Shared};
use argus_engine::{Category, Finding, ScanResult};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Cursor, Read, Write};
use std::path::Path;
use std::sync::Arc;
use zip::write::SimpleFileOptions;

const FORMAT: &str = "argus-workspace";
const VERSION: u32 = 1;
pub const MAX_BUNDLE: usize = 256 * 1024 * 1024;
const MAX_ENTRY: u64 = 128 * 1024 * 1024;
const MAX_SOURCE: u64 = 256 * 1024 * 1024;
const MAX_NOTE: usize = 2000;
const MAX_BOOKMARKS: usize = 2000;

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: String,
    version: u32,
    argus: String,
    exported_at: u64,
    scan_id: String,
    project: String,
    include_source: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode<'a> {
    /// Restore as a new scan.
    New,
    /// Add to the scan with this id.
    Merge(&'a str),
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Count {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub mode: &'static str,
    pub scan_id: String,
    pub project: String,
    pub findings: Count,
    pub triage: Count,
    pub bookmarks: Count,
    pub evidence: Count,
    pub waivers: Count,
    pub checklist: Count,
    pub retests: Count,
    /// Why records were left out or kept as they were.
    pub notes: Vec<String>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// The bundle of a finished scan.
fn export(t: &Tenant, objects: &Objects, id: &str, include_source: bool) -> io::Result<Vec<u8>> {
    let scan = t.store.get(id).ok_or_else(|| invalid("扫描不存在"))?;
    if scan.state != ScanState::Done {
        return Err(invalid("扫描尚未完成"));
    }
    let mut result = t.store.result(id)?;
    let snapshot = match include_source {
        true => objects.get(&objects::snapshot_key(&t.id, id))?,
        false => {
            result.files.clear();
            None
        }
    };
    let known: HashSet<&str> = scan.briefs.iter().map(|b| b.fingerprint.as_str()).collect();
    let triage: BTreeMap<String, Triage> = t
        .store
        .triage(&scan.project)
        .into_iter()
        .filter(|(fp, _)| known.contains(fp.as_str()))
        .collect();
    let mut exemptions = waivers::all(t)?;
    exemptions.retain(|w| w.project == scan.project);
    let mut shots = t.store.evidence(&scan.project)?;
    shots.retain(|e| known.contains(e.fingerprint.as_str()));

    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut add = |name: &str, data: &[u8]| -> io::Result<()> {
        zip.start_file(name, SimpleFileOptions::default())?;
        zip.write_all(data)
    };
    let manifest = Manifest {
        format: FORMAT.into(),
        version: VERSION,
        argus: env!("CARGO_PKG_VERSION").into(),
        exported_at: store::now(),
        scan_id: scan.id.clone(),
        project: scan.project.clone(),
        include_source: snapshot.is_some(),
    };
    add("manifest.json", &serde_json::to_vec_pretty(&manifest)?)?;
    add("scan.json", &serde_json::to_vec_pretty(&scan)?)?;
    add("result.json", &serde_json::to_vec(&result)?)?;
    add("triage.json", &serde_json::to_vec_pretty(&triage)?)?;
    add("waivers.json", &serde_json::to_vec_pretty(&exemptions)?)?;
    add(
        "bookmarks.json",
        &serde_json::to_vec_pretty(&t.store.bookmarks(&scan.project)?)?,
    )?;
    add(
        "checklist.json",
        &serde_json::to_vec_pretty(&t.store.checklist(&scan.project)?)?,
    )?;
    let mut retests = t.store.retests(&scan.project)?;
    retests.retain(|fp, _| known.contains(fp.as_str()));
    add("retests.json", &serde_json::to_vec_pretty(&retests)?)?;
    let project = crate::projects::id_of(&scan.project);
    let mut carried = Vec::new();
    for shot in shots {
        let key = objects::evidence_key(&t.id, &project, &shot.id);
        if let Some(data) = objects.get(&key)? {
            add(&format!("evidence/{}", shot.id), &data)?;
            carried.push(shot);
        }
    }
    add("evidence.json", &serde_json::to_vec_pretty(&carried)?)?;
    if let Some(data) = snapshot {
        add("source.tar.gz", &data)?;
    }
    Ok(zip.finish()?.into_inner())
}

struct Bundle(zip::ZipArchive<Cursor<Vec<u8>>>);

impl Bundle {
    fn open(data: Vec<u8>) -> io::Result<Bundle> {
        let zip = zip::ZipArchive::new(Cursor::new(data))
            .map_err(|_| invalid("不是有效的工作区压缩包"))?;
        Ok(Bundle(zip))
    }

    fn read(&mut self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let entry = match self.0.by_name(name) {
            Ok(entry) => entry,
            Err(zip::result::ZipError::FileNotFound) => return Ok(None),
            Err(e) => return Err(invalid(format!("无法读取 {name}：{e}"))),
        };
        let mut data = Vec::new();
        entry.take(MAX_ENTRY + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_ENTRY {
            return Err(invalid(format!("{name} 超过大小上限")));
        }
        Ok(Some(data))
    }

    fn json<T: DeserializeOwned>(&mut self, name: &str) -> io::Result<T> {
        let data = self
            .read(name)?
            .ok_or_else(|| invalid(format!("工作区缺少 {name}")))?;
        serde_json::from_slice(&data).map_err(|e| invalid(format!("{name} 格式错误：{e}")))
    }
}

/// The source files of a snapshot, refusing oversized ones.
pub(crate) fn unpack_source(data: &[u8]) -> io::Result<BTreeMap<String, String>> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(data));
    let mut files = BTreeMap::new();
    let mut total = 0;
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let mut text = String::new();
        entry
            .take(MAX_SOURCE - total + 1)
            .read_to_string(&mut text)?;
        total += text.len() as u64;
        if total > MAX_SOURCE {
            return Err(invalid("源码快照超过大小上限"));
        }
        files.insert(path, text);
    }
    Ok(files)
}

/// Who the records are imported for.
struct Importer<'a> {
    t: &'a Tenant,
    objects: &'a Objects,
    actor: &'a str,
    /// Only an administrator may bring waivers in as already approved.
    admin: bool,
}

fn import(by: &Importer, data: Vec<u8>, mode: Mode) -> io::Result<Summary> {
    let mut bundle = Bundle::open(data)?;
    let manifest: Manifest = bundle.json("manifest.json")?;
    if manifest.format != FORMAT || manifest.version != VERSION {
        return Err(invalid("不支持的工作区格式或版本"));
    }
    let from: Scan = bundle.json("scan.json")?;
    let result: ScanResult = bundle.json("result.json")?;
    if from.project.is_empty() || from.project.len() > 1000 || from.state != ScanState::Done {
        return Err(invalid("工作区中的扫描记录无效"));
    }
    let packed = bundle.read("source.tar.gz")?;
    let shipped = packed.as_deref().map(unpack_source).transpose()?;

    let t = by.t;
    let mut summary = Summary {
        mode: if mode == Mode::New { "new" } else { "merge" },
        scan_id: String::new(),
        project: String::new(),
        findings: Count::default(),
        triage: Count::default(),
        bookmarks: Count::default(),
        evidence: Count::default(),
        waivers: Count::default(),
        checklist: Count::default(),
        retests: Count::default(),
        notes: Vec::new(),
    };
    let (scan, sources) = match mode {
        Mode::New => {
            let mut scan = t.store.create(from.project.clone(), "import")?;
            scan = Scan {
                id: scan.id,
                source: "import".into(),
                pr: None,
                worker: None,
                stage: None,
                ..from.clone()
            };
            let mut files = result.files.clone();
            if let Some(shipped) = shipped {
                let list: Vec<_> = shipped.into_iter().collect();
                let key = objects::snapshot_key(&t.id, &scan.id);
                by.objects.put(&key, &objects::pack(&list)?)?;
                files.extend(list);
            } else {
                summary
                    .notes
                    .push("工作区不含源码，代码工作台中无法查看文件".into());
            }
            t.store.restore(&scan, &result)?;
            summary.findings.added = result.findings.len();
            (scan, files)
        }
        Mode::Merge(id) => {
            let scan = t.store.get(id).ok_or_else(|| invalid("目标扫描不存在"))?;
            if scan.state != ScanState::Done {
                return Err(invalid("目标扫描尚未完成"));
            }
            let mut files = t.store.result(id)?.files;
            if let Some(data) = by.objects.get(&objects::snapshot_key(&t.id, id))? {
                files.extend(objects::unpack_all(&data)?);
            }
            merge_findings(t, id, &result, &files, &mut summary)?;
            (
                t.store.get(id).ok_or_else(|| invalid("目标扫描不存在"))?,
                files,
            )
        }
    };
    summary.scan_id = scan.id.clone();
    summary.project = scan.project.clone();
    let known: HashSet<String> = scan.briefs.iter().map(|b| b.fingerprint.clone()).collect();

    merge_triage(
        t,
        &scan.project,
        bundle.json("triage.json")?,
        &known,
        &mut summary,
    )?;
    merge_bookmarks(
        t,
        &scan.project,
        bundle.json("bookmarks.json")?,
        &sources,
        &mut summary,
    )?;
    merge_evidence(by, &scan.project, &mut bundle, &known, &mut summary)?;
    merge_waivers(by, &scan, bundle.json("waivers.json")?, &mut summary)?;
    if bundle.read("retests.json")?.is_some() {
        merge_retests(t, &scan, bundle.json("retests.json")?, &mut summary)?;
    }
    // bundles written before the checklist existed have no entry for it
    if bundle.read("checklist.json")?.is_some() {
        merge_checklist(
            t,
            &scan.project,
            bundle.json("checklist.json")?,
            &mut summary,
        )?;
    }
    Ok(summary)
}

fn same_finding(a: &Finding, b: &Finding) -> bool {
    a.title == b.title
        && a.message == b.message
        && a.severity == b.severity
        && a.remediation == b.remediation
}

fn merge_findings(
    t: &Tenant,
    id: &str,
    incoming: &ScanResult,
    sources: &BTreeMap<String, String>,
    summary: &mut Summary,
) -> io::Result<()> {
    let have: HashMap<String, Finding> = t
        .store
        .result(id)?
        .findings
        .into_iter()
        .map(|f| (f.fingerprint.clone(), f))
        .collect();
    let mut absent = 0;
    for finding in &incoming.findings {
        if let Some(mine) = have.get(&finding.fingerprint) {
            if finding.category == Category::Manual && !same_finding(mine, finding) {
                summary
                    .notes
                    .push(format!("手工发现项内容不同，保留现有版本：{}", mine.title));
            }
            summary.findings.skipped += 1;
        } else if finding.category != Category::Manual {
            // the target's own scan decides what the engine found
            absent += 1;
            summary.findings.skipped += 1;
        } else if let Some(source) = sources.get(&finding.file) {
            t.store.add_finding(id, finding.clone(), source)?;
            summary.findings.added += 1;
        } else {
            summary.findings.skipped += 1;
            summary.notes.push(format!(
                "目标扫描没有文件 {}，未导入手工发现项：{}",
                finding.file, finding.title
            ));
        }
    }
    if absent > 0 {
        summary
            .notes
            .push(format!("{absent} 个自动发现项不在目标扫描中，未导入"));
    }
    Ok(())
}

/// `mine` followed by `theirs`, unless it is already there or would not fit.
fn joined(mine: &str, theirs: &str, max: usize) -> Option<String> {
    if theirs.is_empty() || mine.contains(theirs) {
        return None;
    }
    let text = match mine {
        "" => theirs.to_string(),
        _ => format!("{mine}\n[导入] {theirs}"),
    };
    (text.len() <= max).then_some(text)
}

fn merge_triage(
    t: &Tenant,
    project: &str,
    incoming: BTreeMap<String, Triage>,
    known: &HashSet<String>,
    summary: &mut Summary,
) -> io::Result<()> {
    let have = t.store.triage(project);
    for (fp, theirs) in incoming {
        let count = &mut summary.triage;
        if !known.contains(&fp) {
            count.skipped += 1;
            continue;
        }
        let Some(mine) = have.get(&fp) else {
            let note: String = theirs.note.chars().take(MAX_NOTE).collect();
            t.store
                .set_triage(project, &[fp], theirs.status, Some(&note))?;
            count.added += 1;
            continue;
        };
        let decided = mine.status == Status::Open && theirs.status != Status::Open;
        if !decided && theirs.status != Status::Open && theirs.status != mine.status {
            summary.notes.push(format!(
                "研判结论冲突，保留现有结论：{fp}（现有 {:?}，导入 {:?}）",
                mine.status, theirs.status
            ));
        }
        let note = joined(&mine.note, &theirs.note, MAX_NOTE);
        if decided || note.is_some() {
            let status = if decided { theirs.status } else { mine.status };
            t.store
                .set_triage(project, &[fp], status, note.as_deref())?;
            count.updated += 1;
        } else {
            count.skipped += 1;
        }
    }
    Ok(())
}

fn merge_bookmarks(
    t: &Tenant,
    project: &str,
    incoming: Vec<Bookmark>,
    sources: &BTreeMap<String, String>,
    summary: &mut Summary,
) -> io::Result<()> {
    let count = &mut summary.bookmarks;
    t.store.change_bookmarks(project, |all| {
        for theirs in incoming {
            let at = all
                .iter_mut()
                .find(|b| b.file == theirs.file && b.line == theirs.line);
            if let Some(mine) = at {
                let label = joined(&mine.label, &theirs.label, 200);
                let note = joined(&mine.note, &theirs.note, 4096);
                if label.is_none() && note.is_none() {
                    count.skipped += 1;
                    continue;
                }
                mine.label = label
                    .unwrap_or_else(|| mine.label.clone())
                    .replace('\n', " ");
                mine.note = note.unwrap_or_else(|| mine.note.clone());
                count.updated += 1;
            } else if all.len() < MAX_BOOKMARKS
                && (sources.is_empty() || sources.contains_key(&theirs.file))
            {
                all.push(theirs);
                count.added += 1;
            } else {
                count.skipped += 1;
            }
        }
    })
}

/// A finding nobody retested takes the other auditor's result; others keep theirs.
fn merge_retests(
    t: &Tenant,
    scan: &Scan,
    incoming: Retests,
    summary: &mut Summary,
) -> io::Result<()> {
    let count = &mut summary.retests;
    let notes = &mut summary.notes;
    let have = t.store.get(&scan.id).map(|s| s.briefs).unwrap_or_default();
    let known: HashSet<&str> = have.iter().map(|b| b.fingerprint.as_str()).collect();
    t.store.change_retests(&scan.project, |all| {
        for (fp, theirs) in incoming {
            if !known.contains(fp.as_str()) {
                count.skipped += 1;
                continue;
            }
            let Some(mine) = all.get_mut(&fp) else {
                all.insert(fp, theirs);
                count.added += 1;
                continue;
            };
            let undecided = mine.status == RetestState::Pending;
            let mut changed = false;
            if undecided && theirs.status != RetestState::Pending {
                mine.status = theirs.status;
                mine.verifier = theirs.verifier;
                mine.at = theirs.at;
                changed = true;
            } else if theirs.status != RetestState::Pending && theirs.status != mine.status {
                notes.push(format!(
                    "复测结论冲突，保留现有结论：{fp}（现有 {}，导入 {}）",
                    mine.status.label(),
                    theirs.status.label()
                ));
            }
            if let Some(note) = joined(&mine.note, &theirs.note, MAX_NOTE) {
                mine.note = note;
                changed = true;
            }
            match changed {
                true => count.updated += 1,
                false => count.skipped += 1,
            }
        }
    })
}

/// Unreviewed items take the other auditor's mark; reviewed ones keep their status.
fn merge_checklist(
    t: &Tenant,
    project: &str,
    incoming: Checklist,
    summary: &mut Summary,
) -> io::Result<()> {
    let count = &mut summary.checklist;
    let notes = &mut summary.notes;
    t.store.change_checklist(project, |all| {
        for (id, theirs) in incoming {
            if !crate::checklist::known(&id) {
                count.skipped += 1;
                continue;
            }
            let Some(mine) = all.get_mut(&id) else {
                all.insert(id, theirs);
                count.added += 1;
                continue;
            };
            let mut changed = false;
            if mine.status == Review::Pending && theirs.status != Review::Pending {
                mine.status = theirs.status;
                changed = true;
            } else if theirs.status != Review::Pending && theirs.status != mine.status {
                notes.push(format!(
                    "检查项 {id} 结论不一致，保留现有的 {}（对方：{}）",
                    mine.status.id(),
                    theirs.status.id()
                ));
            }
            if let Some(note) = joined(&mine.note, &theirs.note, 4096) {
                mine.note = note;
                changed = true;
            }
            match changed {
                true => count.updated += 1,
                false => count.skipped += 1,
            }
        }
    })
}

fn merge_evidence(
    by: &Importer,
    project: &str,
    bundle: &mut Bundle,
    known: &HashSet<String>,
    summary: &mut Summary,
) -> io::Result<()> {
    let t = by.t;
    let incoming: Vec<Evidence> = bundle.json("evidence.json")?;
    let id_of_project = crate::projects::id_of(project);
    let key = |id: &str| objects::evidence_key(&t.id, &id_of_project, id);
    for mut shot in incoming {
        // the id becomes part of a storage path
        let safe = !shot.id.is_empty()
            && shot.id.len() <= 64
            && shot.id.bytes().all(|b| b.is_ascii_hexdigit());
        let data = match safe {
            true => bundle.read(&format!("evidence/{}", shot.id))?,
            false => None,
        };
        let image = data.filter(|d| d.len() <= evidence::MAX_IMAGE);
        let Some((data, mime)) = image.and_then(|d| evidence::kind_of(&d).map(|m| (d, m))) else {
            summary.evidence.skipped += 1;
            continue;
        };
        if !known.contains(&shot.fingerprint) {
            summary.evidence.skipped += 1;
            continue;
        }
        let mine = t.store.evidence(project)?;
        let same: Vec<_> = mine
            .iter()
            .filter(|e| e.fingerprint == shot.fingerprint)
            .collect();
        let mut duplicate = false;
        for e in &same {
            if e.size == data.len() && by.objects.get(&key(&e.id))?.as_deref() == Some(&data[..]) {
                duplicate = true;
                break;
            }
        }
        if duplicate || same.len() >= evidence::MAX_PER_FINDING {
            summary.evidence.skipped += 1;
            continue;
        }
        if mine.iter().any(|e| e.id == shot.id) {
            shot.id = crate::auth::random_hex(12);
        }
        shot.mime = mime.into();
        shot.size = data.len();
        shot.name = shot
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();
        by.objects.put(&key(&shot.id), &data)?;
        t.store.change_evidence(project, |all| all.push(shot))?;
        summary.evidence.added += 1;
    }
    Ok(())
}

fn merge_waivers(
    by: &Importer,
    scan: &Scan,
    incoming: Vec<Waiver>,
    summary: &mut Summary,
) -> io::Result<()> {
    let have = waivers::all(by.t)?;
    let mut demoted = 0;
    for mut waiver in incoming {
        let safe = !waiver.id.is_empty()
            && waiver.id.len() <= 64
            && waiver
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        waiver.project = scan.project.clone();
        waiver.scan = scan.id.clone();
        let duplicate = have.iter().any(|w| {
            w.id == waiver.id
                || (w.project == waiver.project
                    && w.scope == waiver.scope
                    && w.fingerprint == waiver.fingerprint
                    && w.rule_id == waiver.rule_id
                    && w.reason == waiver.reason)
        });
        if !safe || duplicate {
            summary.waivers.skipped += 1;
            continue;
        }
        if !by.admin && waiver.status == waivers::State::Approved {
            waiver.status = waivers::State::Pending;
            waiver.decided_by = None;
            waiver.decided_at = None;
            demoted += 1;
        }
        by.t.db.save(Kind::Waivers, &waiver.id, &waiver)?;
        by.t.db.audit_append(
            by.actor,
            "waiver.imported",
            &waiver.id,
            &format!("{:?} {} {}", waiver.status, waiver.rule_id, waiver.project),
        )?;
        summary.waivers.added += 1;
    }
    if demoted > 0 {
        summary
            .notes
            .push(format!("{demoted} 条已批准的豁免需由管理员重新审批"));
    }
    Ok(())
}

/// The tenant's records under a data directory, for use without a server.
pub(crate) fn open_offline(
    data: &Path,
    database_url: Option<&str>,
    tenant: &str,
) -> io::Result<(Arc<Tenant>, Objects)> {
    std::fs::create_dir_all(data)?;
    let db = Arc::new(Db::open(data, database_url)?);
    let vault = Vault::new(std::env::var("ARGUS_MASTER_KEY").ok().as_deref())?;
    // `shared`: a scan still running elsewhere must not be marked as interrupted
    let tenants = Tenants::open(db, vault, true)?;
    let t = tenants.get(tenant)?.ok_or_else(|| invalid("租户不存在"))?;
    let objects = Objects::open(data, objects::S3Config::from_env().as_ref())?;
    Ok((t, objects))
}

/// `argus workspace export`.
pub fn export_offline(
    data: &Path,
    database_url: Option<&str>,
    tenant: Option<&str>,
    scan: &str,
    include_source: bool,
) -> io::Result<Vec<u8>> {
    let (t, objects) = open_offline(data, database_url, tenant.unwrap_or(DEFAULT_TENANT))?;
    if !store::valid_id(scan) {
        return Err(invalid("扫描不存在"));
    }
    let bundle = export(&t, &objects, scan, include_source)?;
    let detail = format!("source={include_source}");
    t.db.audit_append("cli", "workspace.export", scan, &detail)?;
    Ok(bundle)
}

/// `argus workspace import`.
pub fn import_offline(
    data: &Path,
    database_url: Option<&str>,
    tenant: Option<&str>,
    bundle: Vec<u8>,
    mode: Mode,
) -> io::Result<Summary> {
    let (t, objects) = open_offline(data, database_url, tenant.unwrap_or(DEFAULT_TENANT))?;
    let by = Importer {
        t: &t,
        objects: &objects,
        actor: "cli",
        admin: true,
    };
    let summary = import(&by, bundle, mode)?;
    let detail = serde_json::to_string(&summary)?;
    let detail: String = detail.chars().take(600).collect();
    t.db.audit_append("cli", "workspace.import", &summary.scan_id, &detail)?;
    Ok(summary)
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/workspace/export", get(download))
        .route(
            "/api/workspace/import",
            post(receive).layer(DefaultBodyLimit::max(MAX_BUNDLE)),
        )
}

#[derive(Deserialize)]
struct ExportQuery {
    include_source: Option<bool>,
}

async fn download(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    UrlPath(id): UrlPath<String>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    if find(&t, &id)?.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let include_source = q.include_source.unwrap_or(true);
    let scan = id.clone();
    let bundle = tokio::task::spawn_blocking(move || {
        let bundle = export(&t, &app.objects, &scan, include_source)?;
        let detail = format!("source={include_source}");
        t.db.audit_append(&actor.name, "workspace.export", &scan, &detail)?;
        Ok::<_, io::Error>(bundle)
    })
    .await
    .map_err(io::Error::other)??;
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"argus-workspace-{id}.zip\""),
            ),
        ],
        bundle,
    )
        .into_response())
}

#[derive(Deserialize)]
struct ImportQuery {
    #[serde(default)]
    mode: String,
    target: Option<String>,
}

async fn receive(
    State(app): State<Shared>,
    Extension(t): Extension<Arc<Tenant>>,
    Extension(actor): Extension<Actor>,
    Query(q): Query<ImportQuery>,
    body: Bytes,
) -> ApiResult<Response> {
    let target = match (q.mode.as_str(), q.target) {
        ("new", _) => None,
        ("merge", Some(target)) => {
            find(&t, &target)?;
            Some(target)
        }
        _ => return Err(bad("mode 需为 new，或 merge 并指定 target")),
    };
    let summary = tokio::task::spawn_blocking(move || {
        let by = Importer {
            t: &t,
            objects: &app.objects,
            actor: &actor.name,
            admin: actor.role >= Role::Admin,
        };
        let mode = target.as_deref().map_or(Mode::New, Mode::Merge);
        import(&by, body.to_vec(), mode)
    })
    .await
    .map_err(io::Error::other)??;
    let detail = serde_json::to_string(&summary).map_err(io::Error::from)?;
    let detail = AuditDetail(detail.chars().take(600).collect());
    Ok((StatusCode::OK, Extension(detail), Json(summary)).into_response())
}
