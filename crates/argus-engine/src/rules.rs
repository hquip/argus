//! The rule registry: built-in rules, user-defined YAML rules and dry runs.

use crate::ir::Lang;
use crate::taint::catalog::{self, Args, Matcher, Sink, Vuln, MAX_CUSTOM};
use crate::{iac, patterns, secrets, semgrep, taint, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

const MAX_YAML: usize = 16 * 1024;
const MAX_CODE: usize = 128 * 1024;
pub const DOCKERFILE: &str = "dockerfile";
/// File groups that pattern rules can target besides programming languages.
pub const FILE_GROUPS: [(&str, &[&str]); 3] = [
    ("xml", &["xml"]),
    (
        "config",
        &[
            "properties",
            "yml",
            "yaml",
            "json",
            "toml",
            "ini",
            "conf",
            "env",
            "config",
        ],
    ),
    (
        "html",
        &["html", "htm", "jsp", "ftl", "vm", "twig", "vue", "cshtml"],
    ),
];

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// A regular expression matched line by line.
    #[default]
    Pattern,
    /// Calls that must not receive external input.
    Taint,
    /// Built-in credential detectors.
    Secret,
    /// Built-in configuration checks.
    Iac,
}

/// A rule as written in YAML.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub kind: RuleKind,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwe: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owasp: String,
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Lines matching this are not reported.
    #[serde(
        default,
        rename = "pattern-not",
        skip_serializing_if = "Option::is_none"
    )]
    pub pattern_not: Option<String>,
    /// Callee names (`run_query`) or dotted paths (`Db.run`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanitizers: Vec<String>,
    /// Zero-based sink argument to check; every argument when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<usize>,
    /// Framework or topic the rule belongs to.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub framework: String,
    /// Only files matching this are checked.
    #[serde(default, rename = "if-file", skip_serializing_if = "Option::is_none")]
    pub if_file: Option<String>,
    /// Files matching this are not checked.
    #[serde(
        default,
        rename = "unless-file",
        skip_serializing_if = "Option::is_none"
    )]
    pub unless_file: Option<String>,
    /// Set for rules imported from Semgrep, whose YAML is read separately.
    #[serde(skip)]
    pub semgrep: Option<Arc<semgrep::Matcher>>,
}

impl Default for RuleSpec {
    fn default() -> Self {
        RuleSpec {
            id: String::new(),
            title: String::new(),
            kind: RuleKind::Pattern,
            severity: Severity::Medium,
            cwe: String::new(),
            owasp: String::new(),
            languages: vec![],
            message: String::new(),
            remediation: String::new(),
            pattern: None,
            pattern_not: None,
            sinks: vec![],
            sanitizers: vec![],
            argument: None,
            framework: String::new(),
            if_file: None,
            unless_file: None,
            semgrep: None,
        }
    }
}

/// A registry entry.
#[derive(Clone, Debug, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub kind: RuleKind,
    pub severity: Severity,
    pub cwe: String,
    pub owasp: String,
    pub languages: Vec<String>,
    pub remediation: String,
    pub framework: String,
    pub yaml: String,
}

impl RuleInfo {
    fn new(spec: &RuleSpec, yaml: String) -> RuleInfo {
        RuleInfo {
            id: spec.id.clone(),
            title: spec.title.clone(),
            kind: spec.kind,
            severity: spec.severity,
            cwe: spec.cwe.clone(),
            owasp: spec.owasp.clone(),
            languages: spec.languages.clone(),
            remediation: spec.remediation.clone(),
            framework: match (spec.framework.as_str(), spec.kind) {
                ("", _) if spec.semgrep.is_some() => "Semgrep",
                ("", RuleKind::Taint) => "数据流分析",
                ("", RuleKind::Secret) => "密钥泄露",
                ("", RuleKind::Iac) => "部署配置",
                ("", RuleKind::Pattern) => "通用",
                (framework, _) => framework,
            }
            .to_string(),
            yaml,
        }
    }

    pub fn custom(spec: &RuleSpec, yaml: &str) -> RuleInfo {
        RuleInfo::new(spec, yaml.to_string())
    }
}

/// What a scan applies on top of the built-in engine.
#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    pub custom: Vec<RuleSpec>,
    pub disabled: HashSet<String>,
}

fn all_languages() -> Vec<&'static str> {
    Lang::ALL
        .iter()
        .map(|l| l.id())
        .chain([DOCKERFILE])
        .chain(FILE_GROUPS.map(|g| g.0))
        .collect()
}

fn check_regex(field: &str, pattern: &str) -> Result<(), String> {
    let re =
        patterns::compile(pattern).map_err(|e| format!("{field} 不是合法的正则表达式：{e}"))?;
    if re.is_match("") {
        return Err(format!("{field} 会匹配空行，请写得更具体"));
    }
    Ok(())
}

/// Parses and validates a user-defined rule. Errors are meant for the rule's author.
pub fn parse_rule(yaml: &str) -> Result<RuleSpec, String> {
    if yaml.len() > MAX_YAML {
        return Err("规则超过 16 KB".into());
    }
    if semgrep::is_semgrep(yaml) {
        return semgrep::parse(yaml);
    }
    let mut spec: RuleSpec =
        serde_yaml_ng::from_str(yaml).map_err(|e| format!("YAML 解析失败：{e}"))?;
    let slug = spec.id.strip_prefix("custom/").unwrap_or_default();
    if slug.is_empty()
        || slug.len() > 64
        || !slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("id 必须形如 custom/my-rule（小写字母、数字、连字符）".into());
    }
    if spec.title.trim().is_empty() || spec.title.chars().count() > 120 {
        return Err("title 必填且不超过 120 字".into());
    }
    if !spec.cwe.is_empty()
        && !spec
            .cwe
            .strip_prefix("CWE-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("cwe 应形如 CWE-79".into());
    }
    if spec.languages.is_empty() {
        return Err("languages 至少填写一种语言".into());
    }
    let known = all_languages();
    if let Some(bad) = spec.languages.iter().find(|l| !known.contains(&l.as_str())) {
        return Err(format!("不支持的语言 {bad}，可选：{}", known.join(", ")));
    }
    spec.languages.sort();
    spec.languages.dedup();
    match spec.kind {
        RuleKind::Secret | RuleKind::Iac => return Err("kind 只能是 pattern 或 taint".into()),
        RuleKind::Pattern => {
            let pattern = spec.pattern.as_deref().ok_or("pattern 规则缺少 pattern")?;
            check_regex("pattern", pattern)?;
            if let Some(not) = &spec.pattern_not {
                check_regex("pattern-not", not)?;
            }
            for (field, file) in [
                ("if-file", &spec.if_file),
                ("unless-file", &spec.unless_file),
            ] {
                if let Some(file) = file {
                    check_regex(field, file)?;
                }
            }
            if !spec.sinks.is_empty() || !spec.sanitizers.is_empty() || spec.argument.is_some() {
                return Err("sinks / sanitizers / argument 仅用于 taint 规则".into());
            }
        }
        RuleKind::Taint => {
            if spec.sinks.is_empty() {
                return Err("taint 规则至少需要一个 sinks 条目".into());
            }
            if spec.pattern.is_some() || spec.pattern_not.is_some() {
                return Err("pattern 仅用于 pattern 规则".into());
            }
            if spec.languages.iter().any(|l| l == DOCKERFILE) {
                return Err("taint 规则不适用于 dockerfile".into());
            }
            if spec
                .sinks
                .iter()
                .chain(&spec.sanitizers)
                .any(|s| s.is_empty() || s.len() > 100 || s.contains(char::is_whitespace))
            {
                return Err("sinks / sanitizers 应为函数名或点分路径".into());
            }
        }
    }
    Ok(spec)
}

fn yaml_of(spec: &RuleSpec) -> String {
    serde_yaml_ng::to_string(spec).unwrap_or_default()
}

fn sink_name(matcher: &Matcher) -> String {
    match matcher {
        Matcher::Func(f) | Matcher::Builtin(f) => f.to_string(),
        Matcher::Method(m, ..) => format!(".{m}"),
        Matcher::New(t) => format!("new {t}"),
        Matcher::Callee(c) => c.clone(),
    }
}

/// Every built-in rule. Pattern rules are YAML files; the taint and secret entries
/// describe the engine's own catalog.
pub fn builtin() -> Vec<RuleInfo> {
    let sinks = catalog::sinks();
    let taint = Vuln::BUILTIN.iter().map(|&vuln| {
        let info = vuln.info();
        let of_vuln = || sinks.iter().filter(move |s| s.vuln == vuln);
        let languages: Vec<String> = Lang::ALL
            .iter()
            .filter(|&&l| of_vuln().any(|s| s.lang == l))
            .map(|l| l.id().to_string())
            .collect();
        let mut spec = RuleSpec {
            id: info.id.into(),
            title: info.title.into(),
            kind: RuleKind::Taint,
            severity: info.severity,
            cwe: info.cwe.into(),
            owasp: info.owasp.into(),
            languages,
            message: String::new(),
            remediation: info.remediation.into(),
            pattern: None,
            pattern_not: None,
            sinks: vec![],
            sanitizers: vec![],
            argument: None,
            ..RuleSpec::default()
        };
        let mut yaml = yaml_of(&spec);
        yaml.push_str("sinks:\n");
        for lang in &spec.languages {
            let names: BTreeSet<String> = of_vuln()
                .filter(|s| s.lang.id() == lang)
                .map(|s| sink_name(&s.matcher))
                .collect();
            let names: Vec<String> = names.into_iter().collect();
            yaml.push_str(&format!("  {lang}: [{}]\n", names.join(", ")));
        }
        spec.sinks.clear();
        RuleInfo::new(&spec, yaml)
    });
    let pattern = patterns::builtin()
        .iter()
        .map(|spec| RuleInfo::new(spec, yaml_of(spec)));
    let secret = secrets::rules().map(|(id, title, severity, pattern)| {
        let mut spec = RuleSpec {
            id: id.into(),
            title: title.into(),
            kind: RuleKind::Secret,
            severity,
            cwe: "CWE-798".into(),
            owasp: "A07:2021".into(),
            languages: vec![],
            message: String::new(),
            remediation: String::new(),
            pattern: Some(pattern.into()),
            pattern_not: None,
            sinks: vec![],
            sanitizers: vec![],
            argument: None,
            ..RuleSpec::default()
        };
        let yaml = yaml_of(&spec);
        spec.pattern = None;
        RuleInfo::new(&spec, yaml)
    });
    let config = iac::RULES.iter().map(|r| {
        let spec = RuleSpec {
            id: r.id.into(),
            title: r.title.into(),
            kind: RuleKind::Iac,
            severity: r.severity,
            cwe: r.cwe.into(),
            owasp: "A05:2021".into(),
            languages: vec![r.target.into()],
            message: String::new(),
            remediation: r.remediation.into(),
            pattern: None,
            pattern_not: None,
            sinks: vec![],
            sanitizers: vec![],
            argument: None,
            ..RuleSpec::default()
        };
        RuleInfo::new(&spec, yaml_of(&spec))
    });
    taint.chain(pattern).chain(secret).chain(config).collect()
}

fn custom_taint(rules: &RuleSet) -> impl Iterator<Item = &RuleSpec> {
    rules
        .custom
        .iter()
        .filter(|r| r.kind == RuleKind::Taint && !rules.disabled.contains(&r.id))
        .take(MAX_CUSTOM)
}

pub(crate) fn taint_extra(rules: &RuleSet) -> (taint::Extra, Vec<&RuleSpec>) {
    let mut extra = taint::Extra::default();
    let specs: Vec<&RuleSpec> = custom_taint(rules).collect();
    for (i, spec) in specs.iter().enumerate() {
        let vuln = Vuln::Custom(i as u16);
        for lang in Lang::ALL {
            if !spec.languages.iter().any(|l| l == lang.id()) {
                continue;
            }
            for name in &spec.sinks {
                extra.sinks.push(Sink {
                    lang,
                    vuln,
                    matcher: Matcher::Callee(name.clone()),
                    args: spec.argument.map_or(Args::From(0), Args::At),
                });
            }
            for name in &spec.sanitizers {
                extra.sanitizers.push((lang, name.clone(), vuln.bit()));
            }
        }
    }
    (extra, specs)
}

/// Runs one rule against a snippet of `language`.
pub fn dry_run(spec: &RuleSpec, language: &str, code: &str) -> Result<Vec<Finding>, String> {
    if code.len() > MAX_CODE {
        return Err("代码片段超过 128 KB".into());
    }
    let file = if language == DOCKERFILE {
        "Dockerfile".to_string()
    } else if language == "kubernetes" {
        "snippet.yaml".to_string()
    } else if language == "terraform" {
        "snippet.tf".to_string()
    } else if FILE_GROUPS.iter().any(|g| g.0 == language) || language == "generic" {
        "snippet.txt".to_string()
    } else {
        let lang = Lang::ALL
            .iter()
            .find(|l| l.id() == language)
            .ok_or("未知语言")?;
        format!("snippet.{}", lang.extensions()[0])
    };
    let file = match FILE_GROUPS.iter().find(|g| g.0 == language) {
        Some(group) => format!("snippet.{}", group.1[0]),
        None => file,
    };
    let files = vec![(file, code.to_string())];
    let mut rules = RuleSet::default();
    let findings = match spec.kind {
        RuleKind::Secret => secrets::scan(&files).0,
        RuleKind::Iac => iac::scan(&files).0,
        _ if spec.id.starts_with("custom/") || spec.semgrep.is_some() => {
            rules.custom.push(spec.clone());
            let mut out = patterns::scan(&files, &rules.custom, None);
            out.extend(crate::taint_findings(&files, &rules, None, &None, &mut 0).0);
            out
        }
        _ => {
            let mut out = patterns::scan(&files, &[], None);
            out.extend(crate::taint_findings(&files, &rules, None, &None, &mut 0).0);
            out
        }
    };
    Ok(findings
        .into_iter()
        .filter(|f| f.rule_id == spec.id)
        .collect())
}

/// Dry run of a built-in rule, looked up by id.
pub fn dry_run_builtin(id: &str, language: &str, code: &str) -> Result<Vec<Finding>, String> {
    let info = builtin()
        .into_iter()
        .find(|r| r.id == id)
        .ok_or("规则不存在")?;
    let spec = RuleSpec {
        id: info.id,
        title: info.title,
        kind: info.kind,
        severity: info.severity,
        cwe: info.cwe,
        owasp: info.owasp,
        languages: info.languages,
        message: String::new(),
        remediation: info.remediation,
        pattern: None,
        pattern_not: None,
        sinks: vec![],
        sanitizers: vec![],
        argument: None,
        ..RuleSpec::default()
    };
    dry_run(&spec, language, code)
}
