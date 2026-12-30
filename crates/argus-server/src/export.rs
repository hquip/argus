//! Formal report exports: Word, PDF and HTML from the same records.

use crate::compliance::{Assessment, Standard};
use crate::objects::{self, Objects};
use crate::store::{self, Retests, Scan, ScanState, Status, Triage};
use crate::tenant::Tenant;
use crate::{checklist, compliance, doc, docx, hooks, pdf, projects, report};
use crate::{find, ApiResult, Shared};
use argus_engine::routes::Route;
use argus_engine::{Finding, ScanResult};
use axum::extract::{Extension, Path as UrlPath, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Html,
    Docx,
    Pdf,
}

/// What goes into a report.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default)]
pub struct Choices {
    pub exclude_false_positives: bool,
    pub checklist: bool,
    pub routes: bool,
}

impl Default for Choices {
    fn default() -> Self {
        Choices {
            exclude_false_positives: true,
            checklist: true,
            routes: true,
        }
    }
}

#[derive(Clone)]
pub struct Shot {
    pub name: String,
    pub mime: String,
    pub data: Vec<u8>,
}

pub(crate) struct Data {
    pub(crate) scan: Scan,
    pub(crate) result: ScanResult,
    pub(crate) triage: HashMap<String, Triage>,
    pub(crate) retests: Retests,
    pub(crate) gate: Option<Value>,
    pub(crate) diff: Option<projects::Diff>,
    pub(crate) compliance: Vec<Assessment>,
    pub(crate) checklist: Option<checklist::View>,
    /// Unauthenticated routes first.
    pub(crate) routes: Option<Vec<Route>>,
    pub(crate) evidence: HashMap<String, Vec<Shot>>,
    pub(crate) exclude_false_positives: bool,
}

impl Data {
    pub(crate) fn status(&self, f: &Finding) -> Status {
        self.triage
            .get(&f.fingerprint)
            .map(|t| t.status)
            .unwrap_or_default()
    }

    pub(crate) fn closed(&self, f: &Finding) -> bool {
        store::closed(
            self.triage.get(&f.fingerprint),
            self.retests.get(&f.fingerprint),
        )
    }

    pub(crate) fn triage_line(&self, f: &Finding) -> String {
        let status = doc::status(self.status(f));
        match self.triage.get(&f.fingerprint) {
            Some(t) if !t.note.is_empty() => format!("{status}：{}", t.note),
            _ => status.into(),
        }
    }

    /// The findings to report, most severe first.
    pub(crate) fn findings(&self) -> Vec<&Finding> {
        let mut out: Vec<&Finding> = self
            .result
            .findings
            .iter()
            .filter(|f| !self.exclude_false_positives || self.status(f) != Status::FalsePositive)
            .collect();
        out.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| (&a.file, a.line).cmp(&(&b.file, b.line)))
        });
        out
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn gather(t: &Tenant, objects: &Objects, id: &str, choices: Choices) -> io::Result<Data> {
    let scan = t.store.get(id).ok_or_else(|| invalid("扫描不存在"))?;
    if scan.state != ScanState::Done {
        return Err(invalid("扫描尚未完成"));
    }
    let result = t.store.result(id)?;
    let checklist = match choices.checklist {
        true => Some(checklist::view(
            &t.store.checklist(&scan.project)?,
            &result.findings,
        )),
        false => None,
    };
    let routes = match choices.routes {
        true => {
            let files = match objects.get(&objects::snapshot_key(&t.id, id))? {
                Some(data) => crate::workspace::unpack_source(&data)?,
                None => result.files.clone().into_iter().collect(),
            };
            let files: Vec<(String, String)> = files.into_iter().collect();
            let mut routes = argus_engine::routes::routes(&files);
            routes.sort_by_key(|r| r.auth != "unauthenticated");
            Some(routes)
        }
        false => None,
    };
    let project = projects::id_of(&scan.project);
    let mut shots: HashMap<String, Vec<Shot>> = HashMap::new();
    for e in t.store.evidence(&scan.project)? {
        let Some(data) = objects.get(&objects::evidence_key(&t.id, &project, &e.id))? else {
            continue;
        };
        shots.entry(e.fingerprint).or_default().push(Shot {
            name: e.name,
            mime: e.mime,
            data,
        });
    }
    let assess = |standard| {
        compliance::assess(t, &scan, standard).map_err(|_| io::Error::other("合规评估失败"))
    };
    Ok(Data {
        triage: t.store.triage(&scan.project),
        retests: t.store.retests(&scan.project)?,
        gate: hooks::evaluate(t, &scan)?,
        diff: projects::diff(t, &scan)?,
        compliance: vec![assess(Standard::Owasp)?, assess(Standard::Mlps2)?],
        checklist,
        routes,
        evidence: shots,
        exclude_false_positives: choices.exclude_false_positives,
        result,
        scan,
    })
}

fn html(data: &Data) -> String {
    let shots = data
        .evidence
        .iter()
        .map(|(fp, shots)| {
            let uris = shots.iter().map(|s| {
                let uri = format!("data:{};base64,{}", s.mime, STANDARD.encode(&s.data));
                (s.name.clone(), uri)
            });
            (fp.clone(), uris.collect())
        })
        .collect();
    report::render(&report::Input {
        data,
        evidence: shots,
    })
}

fn produce(
    t: &Tenant,
    objects: &Objects,
    id: &str,
    format: Format,
    choices: Choices,
) -> io::Result<Vec<u8>> {
    let data = gather(t, objects, id, choices)?;
    Ok(match format {
        Format::Html => html(&data).into_bytes(),
        Format::Docx => docx::write(&doc::build(&data))?,
        Format::Pdf => {
            let blocks = doc::build(&data);
            pdf::print(&blocks).unwrap_or_else(|| pdf::write(&blocks))
        }
    })
}

/// `argus report`.
pub fn report_offline(
    data: &Path,
    database_url: Option<&str>,
    tenant: Option<&str>,
    scan: &str,
    format: Format,
    choices: Choices,
) -> io::Result<Vec<u8>> {
    let tenant = tenant.unwrap_or(crate::db::DEFAULT_TENANT);
    let (t, objects) = crate::workspace::open_offline(data, database_url, tenant)?;
    if !store::valid_id(scan) {
        return Err(invalid("扫描不存在"));
    }
    produce(&t, &objects, scan, format, choices)
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/report.html", get(as_html))
        .route("/api/scans/{id}/report.docx", get(as_docx))
        .route("/api/scans/{id}/report.pdf", get(as_pdf))
}

async fn respond(
    app: Shared,
    t: Arc<Tenant>,
    id: String,
    format: Format,
    choices: Choices,
) -> ApiResult<Response> {
    if find(&t, &id)?.state != ScanState::Done {
        return Err(crate::bad("扫描尚未完成"));
    }
    let scan = id.clone();
    let body =
        tokio::task::spawn_blocking(move || produce(&t, &app.objects, &scan, format, choices))
            .await
            .map_err(io::Error::other)??;
    Ok(match format {
        // shown in the browser, under the policy that allows its print button
        Format::Html => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CONTENT_SECURITY_POLICY, report::CSP),
            ],
            body,
        )
            .into_response(),
        Format::Docx | Format::Pdf => {
            let (kind, suffix) = match format {
                Format::Pdf => ("application/pdf", "pdf"),
                _ => (
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "docx",
                ),
            };
            let disposition = format!("attachment; filename=\"argus-{id}.{suffix}\"");
            (
                [
                    (header::CONTENT_TYPE, kind.to_string()),
                    (header::CONTENT_DISPOSITION, disposition),
                ],
                body,
            )
                .into_response()
        }
    })
}

macro_rules! handler {
    ($name:ident, $format:expr) => {
        async fn $name(
            State(app): State<Shared>,
            Extension(t): Extension<Arc<Tenant>>,
            UrlPath(id): UrlPath<String>,
            Query(choices): Query<Choices>,
        ) -> ApiResult<Response> {
            respond(app, t, id, $format, choices).await
        }
    };
}

handler!(as_html, Format::Html);
handler!(as_docx, Format::Docx);
handler!(as_pdf, Format::Pdf);
