//! Line-oriented pattern rules for risky constructs that need no data flow.

use crate::cache::Cache;
use crate::ir::Lang;
use crate::rules::{RuleKind, RuleSpec, DOCKERFILE, FILE_GROUPS};
use crate::secrets::MINIFIED_LINE;
use crate::{lower, semgrep, Category, Finding};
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
    let extension = name.rsplit_once('.').map_or("", |n| n.1);
    rule.languages.iter().any(|id| {
        if id == DOCKERFILE {
            name == "Dockerfile" || name.ends_with(".Dockerfile") || name.starts_with("Dockerfile.")
        } else if id == "generic" {
            true
        } else if let Some(group) = FILE_GROUPS.iter().find(|g| g.0 == id) {
            group.1.contains(&extension)
        } else {
            lower::language_of(name).is_some_and(|l| l.id() == id)
        }
    })
}

pub fn is_comment(path: &str, line: &str) -> bool {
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

/// A deep copy reads back bytes this code has just serialised.
fn round_trip(previous: &[&str]) -> bool {
    previous
        .iter()
        .any(|l| l.contains("new ByteArrayInputStream(") && l.contains(".toByteArray()"))
}

fn finding(rule: &RuleSpec, path: &str, line: usize, text: &str) -> Finding {
    Finding {
        fingerprint: String::new(),
        rule_id: rule.id.clone(),
        category: Category::Pattern,
        title: rule.title.clone(),
        severity: rule.severity,
        cwe: rule.cwe.clone(),
        owasp: rule.owasp.clone(),
        file: path.to_string(),
        line,
        message: if rule.message.is_empty() {
            format!("匹配规则：{}", rule.title)
        } else {
            rule.message.clone()
        },
        remediation: rule.remediation.clone(),
        snippet: text.trim().chars().take(300).collect(),
        trace: vec![],
        reachability: None,
        evidence: vec![],
        call_chain: vec![],
        incremental: false,
        infeasible: None,
    }
}

/// Matches the built-in pattern rules and the given user-defined ones.
pub fn scan(
    files: &[(String, String)],
    custom: &[RuleSpec],
    cache: Option<&Cache>,
) -> Vec<Finding> {
    let regex = |p: &Option<String>| p.as_deref().and_then(|p| compile(p).ok());
    let compiled: Vec<_> = builtin()
        .iter()
        .chain(custom.iter().filter(|r| r.kind == RuleKind::Pattern))
        .filter_map(|r| {
            let pattern = compile(r.pattern.as_deref()?).ok()?;
            let conditions = [&r.pattern_not, &r.if_file, &r.unless_file].map(regex);
            Some((r, pattern, conditions))
        })
        .collect();
    let imported: Vec<_> = custom
        .iter()
        .filter_map(|r| Some((r, r.semgrep.as_ref()?)))
        .collect();
    let mut out = Vec::new();
    let custom = cache.and_then(|_| serde_json::to_string(custom).ok());
    for (path, text) in files {
        let entry = cache.zip(custom.as_ref()).map(|(cache, custom)| {
            let key = cache.key([path.as_bytes(), text.as_bytes(), custom.as_bytes()]);
            (cache, key)
        });
        if let Some(found) = entry
            .as_ref()
            .and_then(|(c, k)| c.get::<Vec<Finding>>("patterns", k))
        {
            out.extend(found);
            continue;
        }
        let start = out.len();
        let rules: Vec<_> = compiled
            .iter()
            .filter(|(r, _, [_, only, unless])| {
                applies(r, path)
                    && only.as_ref().is_none_or(|re| re.is_match(text))
                    && !unless.as_ref().is_some_and(|re| re.is_match(text))
            })
            .collect();
        let semgrep: Vec<_> = imported.iter().filter(|(r, _)| applies(r, path)).collect();
        if !semgrep.is_empty() {
            let target = semgrep::Target::new(path, text);
            let lines: Vec<&str> = text.lines().collect();
            for (rule, matcher) in semgrep {
                for line in matcher.lines(&target) {
                    let text = lines.get(line - 1).copied().unwrap_or_default();
                    out.push(finding(rule, path, line, text));
                }
            }
        }
        let script = path.ends_with(".js") || path.ends_with(".css");
        let mut recent = [""; 3];
        // an instance that only writes YAML parses nothing
        let dumps_only = text.contains(".dump") && !text.contains(".load");
        let lines = (!rules.is_empty()).then(|| text.lines().enumerate());
        for (i, line) in lines.into_iter().flatten() {
            // a minified bundle is build output, not source
            if is_comment(path, line) || (script && line.len() > MINIFIED_LINE) {
                continue;
            }
            let previous = recent;
            recent = [previous[1], previous[2], line];
            for (rule, re, [not, ..]) in &rules {
                if re.is_match(line)
                    && !not.as_ref().is_some_and(|n| n.is_match(line))
                    && !(rule.id == "pattern/java-native-deserialize" && round_trip(&previous))
                    && !(rule.id == "pattern/snakeyaml-constructor" && dumps_only)
                {
                    out.push(finding(rule, path, i + 1, line));
                }
            }
        }
        if let Some((cache, key)) = &entry {
            cache.put("patterns", key, &out[start..].to_vec());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_expression_compiles() {
        for rule in builtin() {
            let all = [
                &rule.pattern,
                &rule.pattern_not,
                &rule.if_file,
                &rule.unless_file,
            ];
            for pattern in all.into_iter().flatten() {
                assert!(compile(pattern).is_ok(), "{}: {pattern}", rule.id);
            }
        }
    }
}
