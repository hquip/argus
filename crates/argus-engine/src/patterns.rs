//! Line-oriented pattern rules for risky constructs that need no data flow.

use crate::ir::Lang;
use crate::rules::{RuleKind, RuleSpec, DOCKERFILE};
use crate::{lower, Category, Finding};
use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;

const YAML: &str = include_str!("../rules/patterns.yaml");

pub fn builtin() -> &'static [RuleSpec] {
    static RULES: OnceLock<Vec<RuleSpec>> = OnceLock::new();
    RULES.get_or_init(|| serde_yaml_ng::from_str(YAML).expect("built-in rule file"))
}

/// A compiled regex with bounded memory, for untrusted rule text.
pub fn compile(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).size_limit(1 << 20).build()
}

fn applies(rule: &RuleSpec, path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    rule.languages.iter().any(|id| {
        if id == DOCKERFILE {
            name == "Dockerfile" || name.ends_with(".Dockerfile") || name.starts_with("Dockerfile.")
        } else {
            lower::language_of(name).is_some_and(|l| l.id() == id)
        }
    })
}

fn is_comment(path: &str, line: &str) -> bool {
    let t = line.trim_start();
    // `#` starts a preprocessor line or an attribute in these languages
    let hash = !matches!(
        lower::language_of(path),
        Some(Lang::C | Lang::Cpp | Lang::CSharp | Lang::Rust)
    );
    // a block comment continuation, not a pointer dereference
    let star = t == "*" || t.starts_with("* ") || t.starts_with("*/");
    star || (hash && t.starts_with('#')) || ["//", "/*", "<!--"].iter().any(|p| t.starts_with(p))
}

/// Matches the built-in pattern rules and the given user-defined ones.
pub fn scan(files: &[(String, String)], custom: &[RuleSpec]) -> Vec<Finding> {
    let compiled: Vec<_> = builtin()
        .iter()
        .chain(custom.iter().filter(|r| r.kind == RuleKind::Pattern))
        .filter_map(|r| {
            let pattern = compile(r.pattern.as_deref()?).ok()?;
            let not = r.pattern_not.as_deref().and_then(|p| compile(p).ok());
            Some((r, pattern, not))
        })
        .collect();
    let mut out = Vec::new();
    for (path, text) in files {
        let rules: Vec<_> = compiled.iter().filter(|(r, ..)| applies(r, path)).collect();
        if rules.is_empty() {
            continue;
        }
        // names of earlier build stages are not images
        let stages: Vec<&str> = text
            .lines()
            .filter_map(|l| l.split_once(" AS ").or_else(|| l.split_once(" as ")))
            .map(|(_, s)| s.trim())
            .collect();
        for (i, line) in text.lines().enumerate() {
            if is_comment(path, line) {
                continue;
            }
            for (rule, re, not) in &rules {
                if !re.is_match(line) || not.as_ref().is_some_and(|n| n.is_match(line)) {
                    continue;
                }
                if rule.id == "pattern/docker-latest" {
                    let image = line.split_whitespace().nth(1).unwrap_or_default();
                    if image == "scratch" || stages.contains(&image) {
                        continue;
                    }
                }
                out.push(Finding {
                    fingerprint: String::new(),
                    rule_id: rule.id.clone(),
                    category: Category::Pattern,
                    title: rule.title.clone(),
                    severity: rule.severity,
                    cwe: rule.cwe.clone(),
                    owasp: rule.owasp.clone(),
                    file: path.clone(),
                    line: i + 1,
                    message: if rule.message.is_empty() {
                        format!("匹配规则：{}", rule.title)
                    } else {
                        rule.message.clone()
                    },
                    remediation: rule.remediation.clone(),
                    snippet: line.trim().chars().take(300).collect(),
                    trace: vec![],
                });
            }
        }
    }
    out
}
