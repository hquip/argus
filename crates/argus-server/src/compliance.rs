//! Findings arranged by the control items of OWASP Top 10:2021 and of
//! GB/T 22239-2019 (等保 2.0, level 3).

use crate::report::esc;
use crate::store::{Scan, ScanState, Status};
use crate::tenant::Tenant;
use crate::time::format_utc;
use crate::{bad, find, store::now, waivers, ApiResult, Shared};
use argus_engine::{Category, Finding, Severity};
use axum::extract::{Extension, Path as UrlPath, Query};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Standard {
    Owasp,
    Mlps2,
}

/// A control and the weaknesses that speak against it. Without any, the control
/// cannot be judged from source code.
struct Control {
    id: &'static str,
    name: &'static str,
    cwes: &'static [u32],
}

const fn control(id: &'static str, name: &'static str, cwes: &'static [u32]) -> Control {
    Control { id, name, cwes }
}

const OWASP: &[Control] = &[
    control("A01", "失效的访问控制", &[22, 284, 601]),
    control("A02", "加密机制失效", &[311, 327, 328, 330]),
    control("A03", "注入", &[74, 78, 79, 89, 90, 94, 643]),
    control("A04", "不安全设计", &[501, 653, 770]),
    control("A05", "安全配置错误", &[250, 614, 732]),
    control("A06", "易受攻击和过时的组件", &[1104, 1395]),
    control("A07", "身份识别和认证失败", &[287, 798]),
    control("A08", "软件和数据完整性故障", &[494, 502]),
    control("A09", "安全日志和监控失败", &[]),
    control("A10", "服务端请求伪造（SSRF）", &[918]),
];

const MLPS: &[Control] = &[
    control("8.1.3.2", "安全区域边界 · 访问控制", &[284]),
    control("8.1.4.1", "安全计算环境 · 身份鉴别", &[287, 614, 798]),
    control(
        "8.1.4.2",
        "安全计算环境 · 访问控制",
        &[22, 250, 284, 601, 653, 732],
    ),
    control("8.1.4.3", "安全计算环境 · 安全审计", &[]),
    control(
        "8.1.4.4",
        "安全计算环境 · 入侵防范",
        &[
            74, 78, 79, 89, 90, 94, 120, 134, 643, 770, 918, 1104, 1336, 1395,
        ],
    ),
    control("8.1.4.5", "安全计算环境 · 恶意代码防范", &[494]),
    control("8.1.4.7", "安全计算环境 · 数据完整性", &[494, 501, 502]),
    control(
        "8.1.4.8",
        "安全计算环境 · 数据保密性",
        &[311, 327, 328, 330, 798],
    ),
    control("8.1.4.9", "安全计算环境 · 数据备份恢复", &[]),
    control("8.1.4.11", "安全计算环境 · 个人信息保护", &[]),
];

fn applies(standard: Standard, control: &Control, f: &Finding) -> bool {
    let cwe: Option<u32> = f.cwe.strip_prefix("CWE-").and_then(|n| n.parse().ok());
    let listed = cwe.is_some_and(|c| control.cwes.contains(&c));
    match standard {
        // rules name their own OWASP category; the CWE decides for those that do not
        Standard::Owasp => match f.owasp.get(..3) {
            Some(own) if OWASP.iter().any(|c| c.id == own) => own == control.id,
            _ => listed,
        },
        // a vulnerable component is an intrusion risk whatever its weakness
        Standard::Mlps2 => {
            listed || (control.id == "8.1.4.4" && f.category == Category::Dependency)
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Verdict {
    Pass,
    Warning,
    Fail,
    /// Not something a code scan can judge.
    Manual,
}

#[derive(Serialize)]
pub(crate) struct Item {
    pub(crate) fingerprint: String,
    pub(crate) title: String,
    pub(crate) severity: Severity,
    pub(crate) location: String,
    pub(crate) waived: bool,
    pub(crate) fails: bool,
}

#[derive(Serialize)]
pub(crate) struct Outcome {
    pub(crate) id: &'static str,
    pub(crate) name: &'static str,
    pub(crate) status: Verdict,
    pub(crate) fail: usize,
    pub(crate) warning: usize,
    pub(crate) findings: Vec<Item>,
}

#[derive(Default, Serialize)]
pub(crate) struct Summary {
    pub(crate) pass: usize,
    pub(crate) warning: usize,
    pub(crate) fail: usize,
    pub(crate) manual: usize,
    /// Open findings no control of this standard covers.
    pub(crate) unmapped: usize,
}

#[derive(Serialize)]
pub(crate) struct Assessment {
    pub(crate) standard: Standard,
    pub(crate) title: &'static str,
    pub(crate) scan: String,
    pub(crate) project: String,
    pub(crate) summary: Summary,
    pub(crate) controls: Vec<Outcome>,
}

/// Open critical and high findings fail a control; lower ones and waived ones
/// leave a warning. Dismissed and fixed findings do not count.
pub(crate) fn assess(t: &Tenant, scan: &Scan, standard: Standard) -> ApiResult<Assessment> {
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    let result = t.store.result(&scan.id)?;
    let triage = t.store.triage(&scan.project);
    let exemptions = waivers::active(t)?;
    let mut open: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| {
            let status = triage.get(&f.fingerprint).map(|t| t.status);
            matches!(status.unwrap_or_default(), Status::Open | Status::Confirmed)
        })
        .collect();
    open.sort_by_key(|f| f.severity);

    let (table, title) = match standard {
        Standard::Owasp => (OWASP, "OWASP Top 10:2021"),
        Standard::Mlps2 => (MLPS, "网络安全等级保护 2.0（GB/T 22239-2019 第三级）"),
    };
    let mut summary = Summary {
        unmapped: open
            .iter()
            .filter(|f| !table.iter().any(|c| applies(standard, c, f)))
            .count(),
        ..Default::default()
    };
    let controls = table
        .iter()
        .map(|control| {
            let findings: Vec<Item> = open
                .iter()
                .filter(|f| applies(standard, control, f))
                .map(|f| {
                    let waived = exemptions
                        .iter()
                        .any(|w| w.covers(&scan.project, &f.fingerprint, &f.rule_id));
                    Item {
                        fingerprint: f.fingerprint.clone(),
                        title: f.title.clone(),
                        severity: f.severity,
                        location: format!("{}:{}", f.file, f.line),
                        waived,
                        fails: !waived && matches!(f.severity, Severity::Critical | Severity::High),
                    }
                })
                .collect();
            let fail = findings.iter().filter(|i| i.fails).count();
            let warning = findings.len() - fail;
            let status = if fail > 0 {
                summary.fail += 1;
                Verdict::Fail
            } else if warning > 0 {
                summary.warning += 1;
                Verdict::Warning
            } else if control.cwes.is_empty() {
                summary.manual += 1;
                Verdict::Manual
            } else {
                summary.pass += 1;
                Verdict::Pass
            };
            Outcome {
                id: control.id,
                name: control.name,
                status,
                fail,
                warning,
                findings,
            }
        })
        .collect();
    Ok(Assessment {
        standard,
        title,
        scan: scan.id.clone(),
        project: scan.project.clone(),
        summary,
        controls,
    })
}

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
     form-action 'none'; frame-ancestors 'none'";

const STYLE: &str = "
body{margin:0 auto;max-width:960px;padding:32px 24px;color:#111827;background:#fff;
 font:14px/1.55 -apple-system,'Segoe UI','PingFang SC','Microsoft YaHei','Noto Sans CJK SC',sans-serif}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:24px 0 8px}
.muted{color:#6b7280}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{border:1px solid #e5e7eb;padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f3f4f6}
.pass{color:#166534}.warning{color:#a16207}.fail{color:#991b1b}.manual{color:#6b7280}
@media print{@page{size:A4;margin:14mm}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 body{max-width:none;padding:0;font-size:12px}h2{break-after:avoid}tr{break-inside:avoid}}";

pub(crate) fn verdict(v: &Verdict) -> (&'static str, &'static str) {
    match v {
        Verdict::Pass => ("pass", "通过"),
        Verdict::Warning => ("warning", "警告"),
        Verdict::Fail => ("fail", "不通过"),
        Verdict::Manual => ("manual", "需人工评估"),
    }
}

fn render(a: &Assessment) -> String {
    let s = &a.summary;
    let mut html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>合规报告 · {project}</title>\
<style>{STYLE}</style></head><body><h1>合规基线报告 · {title}</h1>\
<p class=\"muted\">项目 {project} · 扫描 {scan} · 生成于 {at}。按 Ctrl/⌘+P 打印或另存为 PDF。</p>\
<p><b class=\"pass\">通过 {}</b> · <b class=\"warning\">警告 {}</b> · <b class=\"fail\">不通过 {}</b> · \
<b class=\"manual\">需人工评估 {}</b> · 未归类问题 {}</p>\
<p class=\"muted\">本报告依据源代码静态扫描自动映射，只反映扫描能够发现的问题，不能替代正式的合规测评。\
未处置的严重/高危问题判为不通过；中低危或已豁免问题判为警告。</p>\
<table><tr><th>控制项</th><th>名称</th><th>结论</th><th>不通过项</th><th>警告项</th></tr>",
        s.pass,
        s.warning,
        s.fail,
        s.manual,
        s.unmapped,
        project = esc(&a.project),
        title = a.title,
        scan = esc(&a.scan),
        at = format_utc(now()),
    );
    for c in &a.controls {
        let (class, label) = verdict(&c.status);
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{}</td><td class=\"{class}\">{label}</td><td>{}</td><td>{}</td></tr>",
            c.id, c.name, c.fail, c.warning
        );
    }
    html.push_str("</table>");
    for c in a.controls.iter().filter(|c| !c.findings.is_empty()) {
        let _ = write!(
            html,
            "<h2>{} {}</h2><table><tr><th>严重级别</th><th>问题</th><th>位置</th></tr>",
            c.id, c.name
        );
        for i in &c.findings {
            let severity = match i.severity {
                Severity::Critical => "严重",
                Severity::High => "高危",
                Severity::Medium => "中危",
                Severity::Low => "低危",
            };
            let waived = if i.waived { "（已豁免）" } else { "" };
            let _ = write!(
                html,
                "<tr><td>{severity}</td><td>{}{waived}</td><td>{}</td></tr>",
                esc(&i.title),
                esc(&i.location)
            );
        }
        html.push_str("</table>");
    }
    html.push_str("</body></html>");
    html
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scans/{id}/compliance", get(summary))
        .route("/api/scans/{id}/compliance-report.html", get(report))
}

#[derive(Deserialize)]
struct Asked {
    standard: Standard,
}

async fn summary(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(asked): Query<Asked>,
) -> ApiResult<Json<Assessment>> {
    Ok(Json(assess(&t, &find(&t, &id)?, asked.standard)?))
}

async fn report(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    Query(asked): Query<Asked>,
) -> ApiResult<Response> {
    let html = render(&assess(&t, &find(&t, &id)?, asked.standard)?);
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CONTENT_SECURITY_POLICY, CSP),
    ];
    Ok((headers, html).into_response())
}
