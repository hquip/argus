//! Cross-project figures for the overview: exposure over time, closure and
//! checklist progress.

use crate::store::{self, Brief, Retests, Scan, ScanState, Status, Triage};
use crate::tenant::Tenant;
use crate::{checklist, ApiResult, Shared};
use argus_engine::Severity;
use axum::extract::Extension;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

const TREND_POINTS: usize = 60;

#[derive(Clone, Copy, Debug, Default, Serialize)]
struct Counts {
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
}

impl Counts {
    fn add(&mut self, severity: Severity) {
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
        }
    }

    fn score(&self) -> usize {
        self.critical * 10 + self.high * 5 + self.medium * 2 + self.low
    }
}

#[derive(Serialize)]
struct Point {
    at: u64,
    scan_id: String,
    project: String,
    /// Open findings across all projects once this scan had finished.
    #[serde(flatten)]
    open: Counts,
}

#[derive(Serialize)]
struct Ranked {
    project: String,
    scan_id: String,
    #[serde(flatten)]
    open: Counts,
    score: usize,
    closed: usize,
    tracked: usize,
    checklist: usize,
}

#[derive(Serialize)]
struct Named {
    name: String,
    count: usize,
}

#[derive(Serialize)]
struct Metrics {
    projects: usize,
    scans: usize,
    open_critical: usize,
    open_high: usize,
    closed: usize,
    tracked: usize,
    closure_rate: usize,
    checklist_progress: usize,
    trend: Vec<Point>,
    ranking: Vec<Ranked>,
    cwes: Vec<Named>,
    categories: BTreeMap<String, usize>,
}

struct Records {
    triage: HashMap<String, Triage>,
    retests: Retests,
}

impl Records {
    fn closed(&self, fp: &str) -> bool {
        store::closed(self.triage.get(fp), self.retests.get(fp))
    }

    fn dismissed(&self, fp: &str) -> bool {
        self.triage
            .get(fp)
            .is_some_and(|t| t.status == Status::FalsePositive)
    }

    fn open(&self, briefs: &[Brief]) -> Counts {
        let mut counts = Counts::default();
        for b in briefs {
            if !self.closed(&b.fingerprint) && !self.dismissed(&b.fingerprint) {
                counts.add(b.severity);
            }
        }
        counts
    }
}

fn percent(part: usize, whole: usize) -> usize {
    (part * 100).checked_div(whole).unwrap_or_default()
}

fn metrics(t: &Tenant) -> io::Result<Metrics> {
    let all = t.store.list();
    // an incremental scan covers only part of a project
    let mut done: Vec<&Scan> = all
        .iter()
        .filter(|s| s.state == ScanState::Done && s.incremental.is_none())
        .collect();
    done.sort_by_key(|s| (s.finished_at.unwrap_or(s.created_at), s.id.clone()));
    let mut history: BTreeMap<&str, Vec<&Scan>> = BTreeMap::new();
    for scan in &done {
        history.entry(&scan.project).or_default().push(scan);
    }
    let mut records = HashMap::new();
    for project in history.keys() {
        let found = Records {
            triage: t.store.triage(project),
            retests: t.store.retests(project)?,
        };
        records.insert(*project, found);
    }

    let mut latest: BTreeMap<&str, Counts> = BTreeMap::new();
    let mut trend = Vec::with_capacity(done.len());
    for scan in &done {
        latest.insert(
            &scan.project,
            records[scan.project.as_str()].open(&scan.briefs),
        );
        let mut open = Counts::default();
        for c in latest.values() {
            open.critical += c.critical;
            open.high += c.high;
            open.medium += c.medium;
            open.low += c.low;
        }
        trend.push(Point {
            at: scan.finished_at.unwrap_or(scan.created_at),
            scan_id: scan.id.clone(),
            project: scan.project.clone(),
            open,
        });
    }
    trend.drain(..trend.len().saturating_sub(TREND_POINTS));

    let mut ranking = Vec::new();
    let mut cwes: HashMap<String, usize> = HashMap::new();
    let mut categories: BTreeMap<String, usize> = BTreeMap::new();
    for (project, scans) in &history {
        let records = &records[project];
        let Some(last) = scans.last() else { continue };
        // a verified fix stays counted after a rescan no longer finds it
        let current: HashSet<&str> = last.briefs.iter().map(|b| b.fingerprint.as_str()).collect();
        let fixed: HashSet<&str> = scans
            .iter()
            .flat_map(|s| &s.briefs)
            .map(|b| b.fingerprint.as_str())
            .filter(|fp| !current.contains(fp) && records.closed(fp))
            .collect();
        let tracked: HashSet<&str> = current
            .iter()
            .copied()
            .filter(|fp| !records.dismissed(fp))
            .collect();
        let closed = tracked.iter().filter(|fp| records.closed(fp)).count() + fixed.len();
        let result = t.store.result(&last.id)?;
        for f in &result.findings {
            if records.closed(&f.fingerprint) || records.dismissed(&f.fingerprint) {
                continue;
            }
            if !f.cwe.is_empty() {
                *cwes.entry(f.cwe.clone()).or_default() += 1;
            }
            let category = serde_json::to_value(f.category)?;
            let category = category.as_str().unwrap_or_default().to_string();
            *categories.entry(category).or_default() += 1;
        }
        let open = records.open(&last.briefs);
        ranking.push(Ranked {
            project: project.to_string(),
            scan_id: last.id.clone(),
            score: open.score(),
            open,
            closed,
            tracked: tracked.len() + fixed.len(),
            checklist: checklist::percent(&t.store.checklist(project)?),
        });
    }
    ranking.sort_by(|a, b| b.score.cmp(&a.score).then(a.project.cmp(&b.project)));
    let mut cwes: Vec<Named> = cwes
        .into_iter()
        .map(|(name, count)| Named { name, count })
        .collect();
    cwes.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    cwes.truncate(8);
    let closed = ranking.iter().map(|r| r.closed).sum();
    let tracked = ranking.iter().map(|r| r.tracked).sum();
    Ok(Metrics {
        projects: ranking.len(),
        scans: all.len(),
        open_critical: ranking.iter().map(|r| r.open.critical).sum(),
        open_high: ranking.iter().map(|r| r.open.high).sum(),
        closed,
        tracked,
        closure_rate: percent(closed, tracked),
        checklist_progress: ranking
            .iter()
            .map(|r| r.checklist)
            .sum::<usize>()
            .checked_div(ranking.len())
            .unwrap_or_default(),
        trend,
        ranking,
        cwes,
        categories,
    })
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new().route("/api/dashboard/metrics", get(show))
}

async fn show(Extension(t): Extension<Arc<Tenant>>) -> ApiResult<Json<Metrics>> {
    let found = tokio::task::spawn_blocking(move || metrics(&t))
        .await
        .map_err(io::Error::other)??;
    Ok(Json(found))
}
