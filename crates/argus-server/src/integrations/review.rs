//! Inline review comments on GitHub pull requests and GitLab merge requests.

use super::{load, request, Forge};
use crate::auth::AuditDetail;
use crate::store::{now, PrRef, PrReview, Provider, Scan, ScanState, Status};
use crate::tenant::Tenant;
use crate::{bad, find, hooks, waivers, ApiError, ApiResult};
use argus_engine::Finding;
use axum::body::Bytes;
use axum::extract::{Extension, Path as UrlPath};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

/// New inline comments per run; the rest are only listed in the summary.
const MAX_INLINE: usize = 30;
const MAX_ROWS: usize = 50;
const MAX_PAGES: usize = 30;

/// New-side lines a comment may attach to, with the old line of unchanged ones.
type Lines = BTreeMap<usize, Option<usize>>;

struct File {
    old_path: String,
    lines: Lines,
}

type Changes = BTreeMap<String, File>;

/// Reads the hunks of a unified diff.
fn diff_lines(patch: &str) -> Lines {
    let mut out = Lines::new();
    let (mut old, mut new) = (0, 0);
    for line in patch.lines() {
        if let Some(header) = line.strip_prefix("@@ -") {
            let start = |s: &str| {
                s.split([',', ' '])
                    .next()
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(0)
            };
            old = start(header);
            new = header.split_once('+').map_or(0, |(_, rest)| start(rest));
        } else if new == 0 && old == 0 {
            continue;
        } else if line.starts_with('+') {
            out.insert(new, None);
            new += 1;
        } else if line.starts_with('-') {
            old += 1;
        } else if !line.starts_with('\\') {
            out.insert(new, Some(old));
            old += 1;
            new += 1;
        }
    }
    out
}

/// Repository text must not mention people or break the table it sits in.
fn clean(text: &str) -> String {
    text.replace('@', "@\u{200b}")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace(['\r', '\n'], " ")
}

fn label(f: &Finding) -> &'static str {
    match f.severity {
        argus_engine::Severity::Critical => "严重",
        argus_engine::Severity::High => "高危",
        argus_engine::Severity::Medium => "中危",
        argus_engine::Severity::Low => "低危",
    }
}

fn flow(f: &Finding) -> String {
    let mut steps: Vec<String> = f
        .trace
        .iter()
        .map(|s| format!("{}:{}", s.file, s.line))
        .collect();
    steps.dedup();
    clean(&steps.join(" → "))
}

struct Issue<'a> {
    finding: &'a Finding,
    /// A changed line to comment on: the finding itself or a step of its flow.
    anchor: Option<(&'a str, usize)>,
}

/// Open findings at or above the threshold that this change touches.
fn relevant<'a>(
    findings: &'a [Finding],
    changes: &'a Changes,
    wanted: impl Fn(&Finding) -> bool,
) -> Vec<Issue<'a>> {
    let commentable = |file: &'a str, line: usize| {
        changes
            .get(file)
            .is_some_and(|f| f.lines.contains_key(&line))
            .then_some((file, line))
    };
    let mut out: Vec<Issue> = findings
        .iter()
        .filter(|f| wanted(f))
        .filter(|f| {
            f.incremental
                || changes.contains_key(&f.file)
                || f.trace.iter().any(|s| changes.contains_key(&s.file))
        })
        .map(|finding| Issue {
            finding,
            anchor: commentable(&finding.file, finding.line).or_else(|| {
                finding
                    .trace
                    .iter()
                    .rev()
                    .find_map(|s| commentable(&s.file, s.line))
            }),
        })
        .collect();
    out.sort_by_key(|i| (i.finding.severity, &i.finding.file, i.finding.line));
    out
}

struct Markers<'a>(&'a str);

impl Markers<'_> {
    fn summary(&self) -> String {
        format!("<!-- argus:{}:summary -->", self.0)
    }

    fn finding(&self, f: &Finding) -> String {
        format!("<!-- argus:{}:{} -->", self.0, f.fingerprint)
    }
}

fn comment(markers: &Markers, f: &Finding) -> String {
    let mut text = format!(
        "{}\n**Argus · {} · {}**（{}）\n\n{}\n\n**修复建议：** {}",
        markers.finding(f),
        label(f),
        clean(&f.title),
        clean(&f.cwe),
        clean(&f.message),
        clean(&f.remediation),
    );
    if !f.trace.is_empty() {
        text.push_str(&format!("\n\n**污点流：** {}", flow(f)));
    }
    text
}

fn summary(markers: &Markers, scan: &Scan, gate: Option<&Value>, issues: &[Issue]) -> String {
    let verdict = match gate {
        Some(g) if g["passed"] == true => "✅ 通过".to_string(),
        Some(g) => {
            let reasons: Vec<&str> = g["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            format!("❌ 未通过（{}）", reasons.join("；"))
        }
        None => "未知".into(),
    };
    let commit: String = scan
        .commit
        .iter()
        .flat_map(|c| c.chars().take(10))
        .collect();
    let mut text = format!(
        "{}\n## Argus 代码审计\n\n**质量门禁：** {verdict}\n\n扫描 `{}` · 提交 `{commit}` · 本次变更相关问题 {} 项\n",
        markers.summary(),
        scan.id,
        issues.len(),
    );
    if !issues.is_empty() {
        text.push_str("\n| 级别 | 问题 | CWE | 位置 | 污点流 |\n|---|---|---|---|---|\n");
    }
    for issue in issues.iter().take(MAX_ROWS) {
        let f = issue.finding;
        let place = clean(&format!("{}:{}", f.file, f.line));
        text.push_str(&format!(
            "| {} | {} | {} | {place} | {} |\n",
            label(f),
            clean(&f.title),
            clean(&f.cwe),
            flow(f),
        ));
    }
    if issues.len() > MAX_ROWS {
        text.push_str(&format!("\n另有 {} 项未列出。\n", issues.len() - MAX_ROWS));
    }
    text
}

/// Every element of a paginated list.
fn pages(url: &str, headers: &[(&str, String)]) -> Result<Vec<Value>, String> {
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let found = request(
            "GET",
            &format!("{url}?per_page=100&page={page}"),
            headers,
            None,
        )?;
        let list = found.as_array().ok_or("返回内容不是列表")?;
        all.extend(list.iter().cloned());
        if list.len() < 100 {
            return Ok(all);
        }
    }
    Err("分页过多".into())
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn stale(head: &str, scan: &Scan) -> Result<(), String> {
    if scan.commit.as_deref() == Some(head) {
        return Ok(());
    }
    let short = |c: &str| c.chars().take(10).collect::<String>();
    Err(format!(
        "PR 当前提交为 {}，扫描的是 {}，请扫描最新提交",
        short(head),
        scan.commit.as_deref().map_or("未知提交".into(), short)
    ))
}

struct Outcome {
    comments: usize,
    issues: usize,
}

struct Post<'a> {
    forge: &'a Forge,
    markers: Markers<'a>,
    pr: &'a PrRef,
    scan: &'a Scan,
    gate: Option<Value>,
    findings: &'a [Finding],
    wanted: &'a dyn Fn(&Finding) -> bool,
}

impl Post<'_> {
    fn github(&self) -> Result<Outcome, String> {
        let token = self.forge.token.as_deref().ok_or("未配置 GitHub 令牌")?;
        let headers = [
            ("authorization", format!("Bearer {token}")),
            ("x-github-api-version", "2022-11-28".to_string()),
        ];
        let pull = format!(
            "{}/repos/{}/pulls/{}",
            self.forge.api_url, self.pr.repo, self.pr.number
        );
        let head = text(&request("GET", &pull, &headers, None)?["head"]["sha"]);
        stale(&head, self.scan)?;
        let changes: Changes = pages(&format!("{pull}/files"), &headers)?
            .iter()
            .filter(|f| f["status"] != "removed")
            .map(|f| {
                let path = text(&f["filename"]);
                let file = File {
                    old_path: path.clone(),
                    lines: diff_lines(f["patch"].as_str().unwrap_or_default()),
                };
                (path, file)
            })
            .collect();
        let issues = relevant(self.findings, &changes, self.wanted);
        let posted: String = pages(&format!("{pull}/comments"), &headers)?
            .iter()
            .map(|c| text(&c["body"]))
            .collect();
        let fresh: Vec<(&Issue, &str, usize)> = issues
            .iter()
            .filter(|i| !posted.contains(&self.markers.finding(i.finding)))
            .filter_map(|i| i.anchor.map(|(file, line)| (i, file, line)))
            .take(MAX_INLINE)
            .collect();
        let body = summary(&self.markers, self.scan, self.gate.as_ref(), &issues);
        let existing = pages(&format!("{pull}/reviews"), &headers)?
            .iter()
            .find(|r| text(&r["body"]).contains(&self.markers.summary()))
            .and_then(|r| r["id"].as_u64());
        let inline = |i: &Issue, file: &str, line: usize| {
            json!({
                "path": file, "line": line, "side": "RIGHT",
                "body": comment(&self.markers, i.finding),
            })
        };
        match existing {
            Some(id) => {
                let url = format!("{pull}/reviews/{id}");
                request("PUT", &url, &headers, Some(&json!({ "body": body })))?;
                for (issue, file, line) in &fresh {
                    let mut one = inline(issue, file, *line);
                    one["commit_id"] = json!(head);
                    let url = format!("{pull}/comments");
                    request("POST", &url, &headers, Some(&one))?;
                }
            }
            None => {
                let comments: Vec<Value> = fresh
                    .iter()
                    .map(|(i, file, line)| inline(i, file, *line))
                    .collect();
                let review = json!({
                    "commit_id": head, "event": "COMMENT", "body": body, "comments": comments,
                });
                request("POST", &format!("{pull}/reviews"), &headers, Some(&review))?;
            }
        }
        Ok(Outcome {
            comments: fresh.len(),
            issues: issues.len(),
        })
    }

    fn gitlab(&self) -> Result<Outcome, String> {
        let token = self.forge.token.as_deref().ok_or("未配置 GitLab 令牌")?;
        let headers = [("private-token", token.to_string())];
        let request_url = format!(
            "{}/api/v4/projects/{}/merge_requests/{}",
            self.forge.api_url,
            self.pr.repo.replace('/', "%2F"),
            self.pr.number
        );
        let merge = request("GET", &request_url, &headers, None)?;
        let refs = &merge["diff_refs"];
        let head = text(&refs["head_sha"]);
        stale(&head, self.scan)?;
        let changes: Changes = pages(&format!("{request_url}/diffs"), &headers)?
            .iter()
            .filter(|f| f["deleted_file"] != true)
            .map(|f| {
                let file = File {
                    old_path: text(&f["old_path"]),
                    lines: diff_lines(f["diff"].as_str().unwrap_or_default()),
                };
                (text(&f["new_path"]), file)
            })
            .collect();
        let issues = relevant(self.findings, &changes, self.wanted);
        let posted: String = pages(&format!("{request_url}/discussions"), &headers)?
            .iter()
            .flat_map(|d| d["notes"].as_array().into_iter().flatten())
            .map(|n| text(&n["body"]))
            .collect();
        let mut comments = 0;
        for issue in &issues {
            let Some((file, line)) = issue.anchor else {
                continue;
            };
            if comments == MAX_INLINE || posted.contains(&self.markers.finding(issue.finding)) {
                continue;
            }
            let mut position = json!({
                "position_type": "text",
                "base_sha": refs["base_sha"],
                "start_sha": refs["start_sha"],
                "head_sha": refs["head_sha"],
                "new_path": file,
                "old_path": changes[file].old_path,
                "new_line": line,
            });
            // GitLab needs both sides to place a comment on an unchanged line
            if let Some(old) = changes[file].lines[&line] {
                position["old_line"] = json!(old);
            }
            let discussion = json!({
                "body": comment(&self.markers, issue.finding), "position": position,
            });
            let url = format!("{request_url}/discussions");
            request("POST", &url, &headers, Some(&discussion))?;
            comments += 1;
        }
        let body =
            json!({ "body": summary(&self.markers, self.scan, self.gate.as_ref(), &issues) });
        let notes = format!("{request_url}/notes");
        let existing = pages(&notes, &headers)?
            .iter()
            .find(|n| text(&n["body"]).contains(&self.markers.summary()))
            .and_then(|n| n["id"].as_u64());
        match existing {
            Some(id) => request("PUT", &format!("{notes}/{id}"), &headers, Some(&body))?,
            None => request("POST", &notes, &headers, Some(&body))?,
        };
        Ok(Outcome {
            comments,
            issues: issues.len(),
        })
    }
}

fn deliver(t: &Tenant, scan: &Scan, pr: &PrRef) -> io::Result<Result<Outcome, String>> {
    // one delivery at a time, so that two runs cannot both find nothing posted
    let _guard = t.posting.lock().unwrap_or_else(|e| e.into_inner());
    let settings = load(t)?;
    let result = t.store.result(&scan.id)?;
    let triage = t.store.triage(&scan.project);
    let exemptions = waivers::active(t)?;
    let minimum = settings.pr.min_severity;
    let wanted = |f: &Finding| {
        let status = triage
            .get(&f.fingerprint)
            .map(|t| t.status)
            .unwrap_or_default();
        f.severity <= minimum
            && matches!(status, Status::Open | Status::Confirmed)
            && !exemptions
                .iter()
                .any(|w| w.covers(&scan.project, &f.fingerprint, &f.rule_id))
    };
    let post = Post {
        forge: match pr.provider {
            Provider::Github => &settings.pr.github,
            Provider::Gitlab => &settings.pr.gitlab,
        },
        markers: Markers(&t.id),
        pr,
        scan,
        gate: hooks::evaluate(t, scan)?,
        findings: &result.findings,
        wanted: &wanted,
    };
    let outcome = match pr.provider {
        Provider::Github => post.github(),
        Provider::Gitlab => post.gitlab(),
    };
    let status = match &outcome {
        Ok(o) => PrReview {
            at: now(),
            ok: true,
            comments: o.comments,
            message: format!("相关问题 {} 项，新增行内评论 {} 条", o.issues, o.comments),
        },
        Err(e) => PrReview {
            at: now(),
            ok: false,
            comments: 0,
            message: e.clone(),
        },
    };
    let mut pr = pr.clone();
    pr.review = Some(status);
    t.store.set_pr(&scan.id, pr)?;
    Ok(outcome)
}

/// Posts the review of a finished pull request scan when the tenant asked for it.
pub(crate) fn automatic(t: &Tenant, id: &str) {
    let run = || -> io::Result<()> {
        let Some(scan) = t.store.get(id) else {
            return Ok(());
        };
        let Some(pr) = scan.pr.clone() else {
            return Ok(());
        };
        if scan.state != ScanState::Done || !load(t)?.pr.enabled {
            return Ok(());
        }
        let detail = match deliver(t, &scan, &pr)? {
            Ok(o) => format!("{}#{} 行内评论 {} 条", pr.repo, pr.number, o.comments),
            Err(e) => format!("{}#{} 失败 {e}", pr.repo, pr.number),
        };
        t.db.audit_append("system", "pr.review", id, &detail)
    };
    if let Err(e) = run() {
        eprintln!("error: cannot review the pull request of scan {id}: {e}");
    }
}

pub(crate) async fn trigger(
    Extension(t): Extension<Arc<Tenant>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let scan = find(&t, &id)?;
    if scan.state != ScanState::Done {
        return Err(bad("扫描尚未完成"));
    }
    if !load(&t)?.pr.enabled {
        return Err(bad("未启用 PR 评论（设置 → 集成联动）"));
    }
    let pr = if body.is_empty() {
        scan.pr.clone()
    } else {
        Some(serde_json::from_slice::<PrRef>(&body).map_err(|_| bad("请求体无效"))?)
    };
    let Some(mut pr) = pr else {
        return Err(bad("请指定平台、仓库和 PR 编号"));
    };
    pr.review = None;
    if !pr.valid() {
        return Err(bad("仓库或 PR 编号无效"));
    }
    let detail = format!("{}#{}", pr.repo, pr.number);
    let worker = t.clone();
    let outcome = tokio::task::spawn_blocking(move || deliver(&worker, &scan, &pr))
        .await
        .map_err(io::Error::other)??;
    let outcome = outcome.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let detail = format!("{detail} 行内评论 {} 条", outcome.comments);
    Ok((
        Extension(AuditDetail(detail)),
        Json(json!({ "comments": outcome.comments, "issues": outcome.issues })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_hunks_give_the_commentable_lines() {
        let patch = "@@ -1,3 +1,4 @@\n a\n-b\n+c\n+d\n e\n@@ -10 +11 @@\n-x\n+y\n";
        let lines: Vec<_> = diff_lines(patch).into_iter().collect();
        let expected = [(1, Some(1)), (2, None), (3, None), (4, Some(3)), (11, None)];
        assert_eq!(lines, expected);
    }
}
