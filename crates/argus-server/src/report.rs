//! The self-contained HTML audit report, laid out for printing to PDF.

use crate::doc::retest_line;
use crate::export::Data;
use crate::store::Status;
use argus_engine::{sbom, Category, Finding, Reachability, Severity};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

/// Allows the one inline script that opens the print dialog, by its hash.
pub const CSP: &str =
    "default-src 'none'; img-src data:; script-src 'sha256-lzODH++CLLjlbG5O38PvF0enxjn85dBHXRx91TKqHvQ='; \
     style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const SCRIPT: &str =
    "document.getElementById('print').addEventListener('click',()=>window.print())";
const DETAILED: usize = 30;

const STYLE: &str = "
*{box-sizing:border-box}
body{margin:0 auto;max-width:960px;padding:32px 24px;color:#111827;background:#fff;
 font:14px/1.55 -apple-system,'Segoe UI','PingFang SC','Microsoft YaHei','Noto Sans CJK SC',sans-serif}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:32px 0 12px;border-bottom:2px solid #111827;padding-bottom:4px}
h3{font-size:14px;margin:0 0 4px}
.muted{color:#6b7280}
.cards{display:flex;gap:12px;margin-top:16px}
.card{flex:1;border:1px solid #e5e7eb;border-top-width:4px;border-radius:6px;padding:10px 12px}
.card b{display:block;font-size:26px;font-variant-numeric:tabular-nums}
.critical{border-color:#b91c1c}.high{border-color:#ea580c}.medium{border-color:#ca8a04}.low{border-color:#2563eb}
.tag{display:inline-block;border:1px solid;border-radius:4px;padding:0 6px;font-size:12px;white-space:nowrap}
.verdict{margin-top:16px;padding:10px 14px;border:1px solid;border-radius:6px}
.pass{color:#166534}.fail{color:#991b1b}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{border:1px solid #e5e7eb;padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f3f4f6}
article{border:1px solid #e5e7eb;border-radius:6px;padding:12px 14px;margin-bottom:12px}
pre{background:#f8f9fa;border:1px solid #e5e7eb;border-radius:4px;padding:8px;margin:6px 0;
 white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}
ol{margin:6px 0;padding-left:20px}code{font-size:12px}
figure{margin:8px 0;break-inside:avoid}figure img{max-width:100%;border:1px solid #e5e7eb;border-radius:4px}
figcaption{font-size:12px;color:#6b7280}
#print{float:right;padding:6px 14px;border:1px solid #111827;border-radius:6px;background:#111827;color:#fff;cursor:pointer}
@media print{
 @page{size:A4;margin:14mm}
 *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 body{max-width:none;padding:0;font-size:12px}
 #print{display:none}
 h2,h3{break-after:avoid}
 article,tr,.cards,.verdict{break-inside:avoid}
}";

pub(crate) struct Input<'a> {
    pub data: &'a Data,
    /// (name, data URI) of the screenshots attached to each fingerprint.
    pub evidence: HashMap<String, Vec<(String, String)>>,
}

/// Everything taken from the scanned project goes through here.
pub fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn severity(s: Severity) -> (&'static str, &'static str) {
    match s {
        Severity::Critical => ("critical", "严重"),
        Severity::High => ("high", "高危"),
        Severity::Medium => ("medium", "中危"),
        Severity::Low => ("low", "低危"),
    }
}

fn tag(s: Severity) -> String {
    let (class, label) = severity(s);
    format!("<span class=\"tag {class}\">{label}</span>")
}

fn reach(r: Reachability) -> &'static str {
    match r {
        Reachability::Reachable => "可达",
        Reachability::Unreachable => "不可达",
        Reachability::Unknown => "未知",
    }
}

fn category(c: Category) -> &'static str {
    match c {
        Category::Taint => "污点分析",
        Category::Pattern => "规则匹配",
        Category::Secret => "敏感信息",
        Category::Dependency => "依赖漏洞",
        Category::Iac => "配置审计",
        Category::Manual => "手工审计",
    }
}

/// UTC date and time of a Unix timestamp.
fn utc(seconds: u64) -> String {
    let t = sbom::rfc3339(seconds);
    format!("{} {} UTC", &t[..10], &t[11..16])
}

fn location(f: &Finding) -> String {
    format!("{}:{}", esc(&f.file), f.line)
}

fn screenshots(out: &mut String, images: Option<&Vec<(String, String)>>) {
    let Some(images) = images else { return };
    out.push_str("<b>证据截图</b>");
    for (name, uri) in images {
        let _ = write!(
            out,
            "<figure><img src=\"{uri}\" alt=\"{0}\"><figcaption>{0}</figcaption></figure>",
            esc(name)
        );
    }
}

pub fn render(input: &Input) -> String {
    let Input { data, evidence } = input;
    let (scan, result, triage) = (&data.scan, &data.result, &data.triage);
    let (diff, gate) = (&data.diff, &data.gate);
    let status = |f: &Finding| {
        triage
            .get(&f.fingerprint)
            .map(|t| t.status)
            .unwrap_or_default()
    };
    // dismissed and resolved findings are counted apart, not reported as open
    let mut open: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| match status(f) {
            Status::Open | Status::Confirmed => true,
            Status::FalsePositive => !data.exclude_false_positives,
            Status::Fixed => false,
        })
        .collect();
    open.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| (&a.file, a.line).cmp(&(&b.file, b.line)))
    });
    let new: HashSet<&str> = diff
        .iter()
        .flat_map(|d| d.new.iter().map(String::as_str))
        .collect();
    let mut out = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Argus 审计报告 · {project}</title><style>{STYLE}</style></head><body>\
         <button id=\"print\" type=\"button\">打印 / 保存为 PDF</button>\
         <h1>代码安全审计报告</h1>\
         <p class=\"muted\">{project}<br>扫描 {id} · {time} · {files} 个文件 · {lines} 行 · Argus {version}</p>",
        project = esc(&scan.project),
        id = esc(&scan.id),
        time = utc(scan.created_at),
        files = scan.files,
        lines = scan.lines,
        version = env!("CARGO_PKG_VERSION"),
    );

    // findings verified as fixed stay in the details but are not counted as open
    let outstanding: Vec<&Finding> = open
        .iter()
        .copied()
        .filter(|f| status(f) != Status::FalsePositive && !data.closed(f))
        .collect();
    out.push_str("<h2>执行摘要</h2><div class=\"cards\">");
    for s in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let (class, label) = severity(s);
        let n = outstanding.iter().filter(|f| f.severity == s).count();
        let _ = write!(out, "<div class=\"card {class}\">{label}<b>{n}</b></div>");
    }
    out.push_str("</div>");
    let dismissed = result
        .findings
        .iter()
        .filter(|f| status(f) == Status::FalsePositive)
        .count();
    let closed = result
        .findings
        .iter()
        .filter(|f| status(f) != Status::FalsePositive && data.closed(f))
        .count();
    let _ = write!(
        out,
        "<p class=\"muted\">未整改 {} 项；已整改 {closed} 项；误报 {dismissed} 项{}。</p>",
        outstanding.len(),
        if data.exclude_false_positives {
            "（本报告不含误报）"
        } else {
            ""
        }
    );
    if let Some(gate) = gate {
        if gate["passed"] == true {
            out.push_str("<div class=\"verdict pass\"><b>质量门禁：通过</b></div>");
        } else {
            let reasons: Vec<String> = gate["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r.as_str().map(esc))
                .collect();
            let _ = write!(
                out,
                "<div class=\"verdict fail\"><b>质量门禁：未通过</b> {}</div>",
                reasons.join("；")
            );
        }
    }
    if let Some(d) = diff {
        let _ = write!(
            out,
            "<p>与基线 {} 相比：新增 <b>{}</b>，存量 <b>{}</b>，已消除 <b>{}</b>。</p>",
            esc(&d.baseline),
            d.new.len(),
            d.existing.len(),
            d.fixed.len()
        );
    }

    out.push_str("<h2>重点问题</h2>");
    if outstanding.is_empty() {
        out.push_str("<p>没有未关闭的问题。</p>");
    } else {
        out.push_str(
            "<table><thead><tr><th>级别</th><th>问题</th><th>类型</th><th>位置</th></tr></thead><tbody>",
        );
        for f in outstanding.iter().take(10) {
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{}{}</td><td>{}</td><td><code>{}</code></td></tr>",
                tag(f.severity),
                esc(&f.title),
                if new.contains(f.fingerprint.as_str()) {
                    " <span class=\"tag\">新增</span>"
                } else {
                    ""
                },
                category(f.category),
                location(f)
            );
        }
        out.push_str("</tbody></table>");
    }

    out.push_str("<h2>技术详情</h2>");
    let technical: Vec<&&Finding> = open
        .iter()
        .filter(|f| {
            matches!(
                f.category,
                Category::Taint | Category::Pattern | Category::Secret | Category::Manual
            )
        })
        .collect();
    // anything with screenshots is shown in full, however far down the list
    let mut listed = 0;
    for (i, f) in technical.iter().enumerate() {
        if i >= DETAILED && !evidence.contains_key(&f.fingerprint) {
            continue;
        }
        listed += 1;
        let _ = write!(
            out,
            "<article><h3>{} {}</h3><div class=\"muted\"><code>{}</code> · {} {} · {}</div>\
             <p>{}</p><pre>{}</pre>",
            tag(f.severity),
            esc(&f.title),
            location(f),
            esc(&f.cwe),
            esc(&f.owasp),
            esc(&f.rule_id),
            esc(&f.message),
            esc(&f.snippet)
        );
        if let Some(retest) = data.retests.get(&f.fingerprint) {
            let _ = write!(
                out,
                "<p><b>复测：</b>{}</p>",
                esc(&retest_line(Some(retest)))
            );
        }
        if !f.trace.is_empty() {
            out.push_str(if f.category == Category::Manual {
                "<b>取证步骤</b><ol>"
            } else {
                "<b>数据流</b><ol>"
            });
            for step in &f.trace {
                let _ = write!(
                    out,
                    "<li>{} <code>{}:{}</code><pre>{}</pre></li>",
                    esc(&step.note),
                    esc(&step.file),
                    step.line,
                    esc(&step.code)
                );
            }
            out.push_str("</ol>");
        }
        screenshots(&mut out, evidence.get(&f.fingerprint));
        let _ = write!(
            out,
            "<p><b>修复建议：</b>{}</p></article>",
            esc(&f.remediation)
        );
    }
    if technical.len() > listed {
        let _ = write!(
            out,
            "<p class=\"muted\">另有 {} 项未在此展开，完整清单见 SARIF 导出。</p>",
            technical.len() - listed
        );
    }
    let others: Vec<&&Finding> = open
        .iter()
        .filter(|f| !technical.iter().any(|t| t.fingerprint == f.fingerprint))
        .filter(|f| evidence.contains_key(&f.fingerprint))
        .collect();
    if !others.is_empty() {
        out.push_str("<h2>其他发现项的证据截图</h2>");
        for f in others {
            let _ = write!(
                out,
                "<article><h3>{} {}</h3><div class=\"muted\"><code>{}</code></div>",
                tag(f.severity),
                esc(&f.title),
                location(f)
            );
            screenshots(&mut out, evidence.get(&f.fingerprint));
            out.push_str("</article>");
        }
    }

    out.push_str("<h2>配置审计（IaC）</h2>");
    let iac: Vec<&&Finding> = open
        .iter()
        .filter(|f| f.category == Category::Iac)
        .collect();
    if iac.is_empty() {
        out.push_str("<p>没有未关闭的配置问题。</p>");
    } else {
        out.push_str(
            "<table><thead><tr><th>级别</th><th>问题</th><th>位置</th><th>修复建议</th></tr></thead><tbody>",
        );
        for f in iac {
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                tag(f.severity),
                esc(&f.title),
                location(f),
                esc(&f.remediation)
            );
        }
        out.push_str("</tbody></table>");
    }

    out.push_str("<h2>依赖可达性（SCA）</h2>");
    let vulnerable: Vec<_> = result
        .dependencies
        .iter()
        .filter(|d| !d.advisories.is_empty())
        .collect();
    let count = |r: Reachability| vulnerable.iter().filter(|d| d.reachability == r).count();
    let _ = write!(
        out,
        "<p>共 {} 个依赖，其中 {} 个存在已知漏洞：可达 {}，不可达 {}，未知 {}。可达性依据静态调用图判断，只说明依赖包是否被调用，不代表漏洞函数一定被执行。</p>",
        result.dependencies.len(),
        vulnerable.len(),
        count(Reachability::Reachable),
        count(Reachability::Unreachable),
        count(Reachability::Unknown)
    );
    if !vulnerable.is_empty() {
        out.push_str(
            "<table><thead><tr><th>依赖</th><th>版本</th><th>公告</th><th>可达性</th><th>引用位置</th></tr></thead><tbody>",
        );
        for d in vulnerable {
            let places: Vec<String> = d
                .evidence
                .iter()
                .map(|e| format!("<code>{}:{}</code>", esc(&e.file), e.line))
                .collect();
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&d.name),
                esc(&d.version),
                esc(&d.advisories.join(", ")),
                reach(d.reachability),
                places.join("<br>")
            );
        }
        out.push_str("</tbody></table>");
    }
    appendix(&mut out, data);
    let _ = write!(out, "<script>{SCRIPT}</script></body></html>");
    out
}

/// Retest records, the manual checklist and the entry points.
fn appendix(out: &mut String, data: &Data) {
    let findings = data.findings();
    let retested: Vec<&&Finding> = findings
        .iter()
        .filter(|f| data.retests.contains_key(&f.fingerprint))
        .collect();
    out.push_str("<h2>复测记录</h2>");
    let closed = findings.iter().filter(|f| data.closed(f)).count();
    let _ = write!(
        out,
        "<p>已整改 {closed} / {} 项；有复测记录 {} 项。</p>",
        findings.len(),
        retested.len()
    );
    if !retested.is_empty() {
        out.push_str(
            "<table><thead><tr><th>发现</th><th>位置</th><th>复测</th></tr></thead><tbody>",
        );
        for f in retested {
            let _ = write!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                esc(&f.title),
                location(f),
                esc(&retest_line(data.retests.get(&f.fingerprint)))
            );
        }
        out.push_str("</tbody></table>");
    }
    if let Some(list) = &data.checklist {
        let _ = write!(
            out,
            "<h2>手工审计清单</h2><p>完成度 {}%（已审 {}/{}），存在风险 {} 项。</p>\
             <table><thead><tr><th>类别</th><th>检查项</th><th>结论</th><th>审计笔记</th></tr></thead><tbody>",
            list.percent, list.reviewed, list.total, list.risks
        );
        for i in &list.items {
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                i.category,
                i.title,
                i.status.label(),
                esc(&i.note)
            );
        }
        out.push_str("</tbody></table>");
    }
    if let Some(routes) = &data.routes {
        let open = routes
            .iter()
            .filter(|r| r.auth == "unauthenticated")
            .count();
        let _ = write!(
            out,
            "<h2>接口入口概览</h2><p>共 {} 个接口，其中未鉴权 {open} 个。</p>",
            routes.len()
        );
        if !routes.is_empty() {
            out.push_str("<table><thead><tr><th>方法</th><th>路径</th><th>处理函数</th><th>鉴权</th><th>位置</th></tr></thead><tbody>");
            for r in routes {
                let auth = match r.auth {
                    "unauthenticated" => "<b class=\"fail\">未鉴权</b>",
                    "protected" => "已鉴权",
                    _ => "未知",
                };
                let _ = write!(
                    out,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{auth}</td><td><code>{}:{}</code></td></tr>",
                    esc(&r.method),
                    esc(&r.path),
                    esc(&r.handler),
                    esc(&r.file),
                    r.line
                );
            }
            out.push_str("</tbody></table>");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates_and_script_hash() {
        assert_eq!(super::utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::utc(951_827_696), "2000-02-29 12:34 UTC");
        // the policy names the script by hash; editing one needs the other
        use sha2::{Digest, Sha256};
        assert_eq!(
            crate::db::hex(&Sha256::digest(super::SCRIPT)),
            "9733831fef822cb8e56c6e4edfc3ef1747a7c639fce5d0475d1c7dd532aa1ef4"
        );
    }
}
