//! The formal report as a list of blocks, shared by the Word and PDF writers.

use crate::export::{Data, Shot};
use crate::store::{Retest, RetestState, Status};
use argus_engine::{sbom, Finding, Severity};
use std::fmt::Write;

pub enum Block {
    Title(String),
    Heading(u8, String),
    Text(String),
    Code(Vec<String>),
    /// The first row is the header. Widths are relative.
    Table(&'static [u32], Vec<Vec<String>>),
    Image(Shot),
    PageBreak,
}

pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "严重",
        Severity::High => "高危",
        Severity::Medium => "中危",
        Severity::Low => "低危",
    }
}

pub fn status(s: Status) -> &'static str {
    match s {
        Status::Open => "待确认",
        Status::Confirmed => "已确认",
        Status::FalsePositive => "误报",
        Status::Fixed => "已修复",
    }
}

fn time(seconds: u64) -> String {
    let t = sbom::rfc3339(seconds);
    format!("{} {} UTC", &t[..10], &t[11..16])
}

fn row<const N: usize>(cells: [&str; N]) -> Vec<String> {
    cells.iter().map(|c| c.to_string()).collect()
}

pub fn retest_line(retest: Option<&Retest>) -> String {
    let Some(r) = retest else {
        return RetestState::Pending.label().into();
    };
    let mut out = format!("{}（{}，{}）", r.status.label(), r.verifier, time(r.at));
    if !r.note.is_empty() {
        let _ = write!(out, " {}", r.note);
    }
    out
}

pub fn build(data: &Data) -> Vec<Block> {
    let scan = &data.scan;
    let findings = data.findings();
    let mut out = vec![
        Block::Title("代码安全审计报告".into()),
        Block::Text(format!("审计目标：{}", scan.project)),
        Block::Text(format!("扫描编号：{}", scan.id)),
        Block::Text(format!("审计时间：{}", time(scan.created_at))),
        Block::Text(format!(
            "语言：{}",
            scan.languages
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join("、")
        )),
        Block::Text(format!(
            "规模：{} 个文件，{} 行；生成工具：Argus {}",
            scan.files,
            scan.lines,
            env!("CARGO_PKG_VERSION")
        )),
        Block::Heading(1, "一、执行摘要".into()),
    ];
    match &data.gate {
        Some(gate) if gate["passed"] == true => out.push(Block::Text("质量门禁：通过".into())),
        Some(gate) => {
            let reasons: Vec<&str> = gate["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r.as_str())
                .collect();
            out.push(Block::Text(format!(
                "质量门禁：未通过（{}）",
                reasons.join("；")
            )));
        }
        None => {}
    }
    let mut table = vec![row(["严重级别", "发现数", "未整改", "已整改"])];
    for s in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ] {
        let of: Vec<&&Finding> = findings
            .iter()
            .filter(|f| f.severity == s && data.status(f) != Status::FalsePositive)
            .collect();
        let closed = of.iter().filter(|f| data.closed(f)).count();
        table.push(row([
            severity(s),
            &of.len().to_string(),
            &(of.len() - closed).to_string(),
            &closed.to_string(),
        ]));
    }
    out.push(Block::Table(&[3, 2, 2, 2], table));
    if data.exclude_false_positives {
        out.push(Block::Text("本报告不包含已标记为误报的发现。".into()));
    }

    for assessment in &data.compliance {
        out.push(Block::Heading(2, format!("合规对照：{}", assessment.title)));
        let mut table = vec![row(["控制项", "名称", "结论", "不通过", "警告"])];
        for c in &assessment.controls {
            table.push(row([
                c.id,
                c.name,
                crate::compliance::verdict(&c.status).1,
                &c.fail.to_string(),
                &c.warning.to_string(),
            ]));
        }
        out.push(Block::Table(&[2, 6, 2, 1, 1], table));
    }

    if let Some(list) = &data.checklist {
        out.push(Block::Heading(2, "手工审计清单".into()));
        out.push(Block::Text(format!(
            "完成度 {}%（已审 {}/{}），存在风险 {} 项。",
            list.percent, list.reviewed, list.total, list.risks
        )));
        let mut table = vec![row(["类别", "检查项", "结论", "审计笔记"])];
        for i in &list.items {
            table.push(row([
                i.category,
                i.title,
                i.status.label(),
                i.note.as_str(),
            ]));
        }
        out.push(Block::Table(&[3, 4, 2, 5], table));
    }

    if let Some(routes) = &data.routes {
        out.push(Block::Heading(1, "二、接口入口概览".into()));
        let open = routes
            .iter()
            .filter(|r| r.auth == "unauthenticated")
            .count();
        out.push(Block::Text(format!(
            "共识别 {} 个接口，其中未鉴权 {} 个（优先列出）。",
            routes.len(),
            open
        )));
        if !routes.is_empty() {
            let mut table = vec![row(["方法", "路径", "处理函数", "鉴权", "位置"])];
            for r in routes {
                let auth = match r.auth {
                    "unauthenticated" => "未鉴权",
                    "protected" => "已鉴权",
                    _ => "未知",
                };
                table.push(row([
                    &r.method,
                    &r.path,
                    &r.handler,
                    auth,
                    &format!("{}:{}", r.file, r.line),
                ]));
            }
            out.push(Block::Table(&[2, 4, 4, 2, 5], table));
        }
    }

    out.push(Block::PageBreak);
    out.push(Block::Heading(1, "三、发现详情".into()));
    if findings.is_empty() {
        out.push(Block::Text("没有发现项。".into()));
    }
    for (n, f) in findings.iter().enumerate() {
        out.push(Block::Heading(
            2,
            format!("{}. [{}] {}", n + 1, severity(f.severity), f.title),
        ));
        let dash = |s: &str| {
            if s.is_empty() {
                "-".to_string()
            } else {
                s.to_string()
            }
        };
        out.push(Block::Table(
            &[2, 8],
            vec![
                row(["属性", "内容"]),
                row(["规则", &f.rule_id]),
                row([
                    "CWE / OWASP",
                    &format!("{} / {}", dash(&f.cwe), dash(&f.owasp)),
                ]),
                row(["位置", &format!("{}:{}", f.file, f.line)]),
                row(["研判", &data.triage_line(f)]),
                row(["复测", &retest_line(data.retests.get(&f.fingerprint))]),
            ],
        ));
        if !f.message.is_empty() {
            out.push(Block::Text(f.message.clone()));
        }
        if !f.snippet.is_empty() {
            out.push(Block::Heading(3, "代码片段".into()));
            out.push(Block::Code(f.snippet.lines().map(str::to_string).collect()));
        }
        if !f.trace.is_empty() {
            out.push(Block::Heading(3, "污点数据流".into()));
            let steps = f.trace.iter().enumerate().map(|(i, s)| {
                format!(
                    "{}. {}:{}  {}  // {}",
                    i + 1,
                    s.file,
                    s.line,
                    s.code.trim(),
                    s.note
                )
            });
            out.push(Block::Code(steps.collect()));
        }
        if !f.remediation.is_empty() {
            out.push(Block::Heading(3, "修复建议".into()));
            out.push(Block::Text(f.remediation.clone()));
        }
        if let Some(shots) = data.evidence.get(&f.fingerprint) {
            out.push(Block::Heading(3, "证据截图".into()));
            for shot in shots {
                out.push(Block::Image(shot.clone()));
                out.push(Block::Text(format!("图：{}", shot.name)));
            }
        }
    }
    out
}

/// Pixel size of a PNG, JPEG, GIF or WebP image.
pub fn dimensions(data: &[u8]) -> Option<(u32, u32)> {
    let be16 = |i: usize| Some(u16::from_be_bytes(data.get(i..i + 2)?.try_into().ok()?) as u32);
    let le16 = |i: usize| Some(u16::from_le_bytes(data.get(i..i + 2)?.try_into().ok()?) as u32);
    let le24 = |i: usize| Some(le16(i)? | (*data.get(i + 2)? as u32) << 16);
    if data.starts_with(b"\x89PNG") {
        return Some((be16(16)? << 16 | be16(18)?, be16(20)? << 16 | be16(22)?));
    }
    if data.starts_with(b"GIF8") {
        return Some((le16(6)?, le16(8)?));
    }
    if data.starts_with(b"RIFF") {
        return match data.get(12..16)? {
            b"VP8 " => Some((le16(26)? & 0x3fff, le16(28)? & 0x3fff)),
            b"VP8L" => {
                let bits = u32::from_le_bytes(data.get(21..25)?.try_into().ok()?);
                Some(((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1))
            }
            b"VP8X" => Some((le24(24)? + 1, le24(27)? + 1)),
            _ => None,
        };
    }
    let mut at = 2;
    while at + 9 < data.len() {
        let marker = data[at + 1];
        if data[at] != 0xff {
            return None;
        }
        if matches!(marker, 0xc0..=0xcf) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
            return Some((be16(at + 7)?, be16(at + 5)?));
        }
        at += 2 + be16(at + 2)? as usize;
    }
    None
}
