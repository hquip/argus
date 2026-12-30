//! Semgrep rule files, matched on the syntax tree with `$X` metavariables and `...`.

use crate::ir::Lang;
use crate::rules::{RuleKind, RuleSpec, DOCKERFILE};
use crate::{lower, patterns, Severity};
use regex::Regex;
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::Arc;
use tree_sitter::{Node, Parser, Tree};

const ELLIPSIS: &str = "__ELLIPSIS";
const METAVAR: &str = "__MV_";
/// Node comparisons allowed per pattern and file, against pathological patterns.
const BUDGET: usize = 2_000_000;
const MAX_PATTERN: usize = 4 * 1024;
const MAX_PACK_FILES: usize = 2_000;
const MAX_PACK_BYTES: u64 = 16 * 1024 * 1024;

/// A pattern parsed for one language.
struct Compiled {
    source: String,
    tree: Tree,
    start: usize,
    end: usize,
}

enum Formula {
    /// The same text parsed for each language that accepts it.
    Pattern(Vec<(Lang, Compiled)>),
    Regex(Regex),
    Either(Vec<Formula>),
    All(Vec<Clause>),
}

enum Clause {
    Is(Formula),
    Inside(Formula),
    Not(Formula),
    NotInside(Formula),
    NotRegex(Regex),
    MetavariableRegex(String, Regex),
}

pub struct Matcher {
    formula: Formula,
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("semgrep")
    }
}

/// A rule that was not imported, and why.
#[derive(Clone, Debug, Serialize)]
pub struct Skipped {
    pub file: String,
    pub id: String,
    pub reason: String,
}

#[derive(Default)]
pub struct Pack {
    /// Imported rules as `(id, YAML holding that single rule)`.
    pub rules: Vec<(String, String)>,
    pub skipped: Vec<Skipped>,
}

/// Whether `yaml` is written in Semgrep's format.
pub fn is_semgrep(yaml: &str) -> bool {
    yaml.lines().any(|l| l.trim_end() == "rules:")
}

/// Reads a YAML rule file, or a zip holding several.
pub fn read_pack(name: &str, data: &[u8]) -> Result<Pack, String> {
    let mut pack = Pack::default();
    if !data.starts_with(b"PK") {
        let text = std::str::from_utf8(data).map_err(|_| "规则文件不是 UTF-8 文本")?;
        read_file(name, text, &mut pack)?;
        return Ok(pack);
    }
    let bad = |e| format!("无法读取 zip：{e}");
    let mut zip = zip::ZipArchive::new(Cursor::new(data)).map_err(bad)?;
    if zip.len() > MAX_PACK_FILES {
        return Err("规则包内文件过多".into());
    }
    let mut total = 0;
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(bad)?;
        let file = entry.name().to_string();
        let yaml = file.ends_with(".yml") || file.ends_with(".yaml");
        let test = file.ends_with(".test.yml") || file.ends_with(".test.yaml");
        if !entry.is_file() || !yaml || test {
            continue;
        }
        let mut text = String::new();
        let read = entry
            .take(MAX_PACK_BYTES - total + 1)
            .read_to_string(&mut text);
        total += text.len() as u64;
        if total > MAX_PACK_BYTES {
            return Err("规则包解压后超过 16 MB".into());
        }
        if let Err(e) = read
            .map_err(|e| e.to_string())
            .and_then(|_| read_file(&file, &text, &mut pack))
        {
            pack.skipped.push(Skipped {
                file,
                id: String::new(),
                reason: e,
            });
        }
    }
    Ok(pack)
}

fn read_file(file: &str, text: &str, pack: &mut Pack) -> Result<(), String> {
    let doc: Value = serde_yaml_ng::from_str(text).map_err(|e| format!("YAML 解析失败：{e}"))?;
    let rules = doc
        .get("rules")
        .and_then(Value::as_sequence)
        .ok_or("缺少 rules 数组")?;
    for rule in rules {
        let mut one = Mapping::new();
        one.insert("rules".into(), Value::Sequence(vec![rule.clone()]));
        let yaml = serde_yaml_ng::to_string(&one).map_err(|e| e.to_string())?;
        match crate::rules::parse_rule(&yaml) {
            Ok(spec) => pack.rules.push((spec.id, yaml)),
            Err(reason) => pack.skipped.push(Skipped {
                file: file.to_string(),
                id: rule
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                reason,
            }),
        }
    }
    Ok(())
}

fn languages(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "python" | "py" | "python2" | "python3" => "python",
        "javascript" | "js" | "typescript" | "ts" => "javascript",
        "java" => "java",
        "go" | "golang" => "go",
        "php" => "php",
        "c" => "c",
        "cpp" | "c++" => "cpp",
        "csharp" | "c#" => "csharp",
        "rust" => "rust",
        "kotlin" | "kt" => "kotlin",
        "dockerfile" | "docker" => DOCKERFILE,
        "xml" => "xml",
        "html" => "html",
        "yaml" | "json" => "config",
        "generic" | "regex" | "none" => "generic",
        _ => return None,
    })
}

/// The leading `CWE-89` or `A03:2021` of the first metadata entry.
fn label(value: Option<&Value>, prefix: &str) -> String {
    let first = match value {
        Some(Value::Sequence(list)) => list.iter().filter_map(Value::as_str).next(),
        other => other.and_then(Value::as_str),
    };
    first
        .filter(|v| v.starts_with(prefix))
        .map(|v| {
            v.split([' ', '-'])
                .take(if prefix == "CWE" { 2 } else { 1 })
                .collect::<Vec<_>>()
                .join("-")
                .trim_end_matches(':')
                .to_string()
        })
        .unwrap_or_default()
}

pub(crate) fn parse(yaml: &str) -> Result<RuleSpec, String> {
    let doc: Value = serde_yaml_ng::from_str(yaml).map_err(|e| format!("YAML 解析失败：{e}"))?;
    let rules = doc.get("rules").and_then(Value::as_sequence);
    let Some([rule]) = rules.map(Vec::as_slice) else {
        return Err("编辑时 rules 数组应只含一条规则；批量请使用“导入 Semgrep 规则”".into());
    };
    let map = rule.as_mapping().ok_or("规则应为键值结构")?;
    let text = |key: &str| rule.get(key).and_then(Value::as_str).unwrap_or_default();

    let slug: String = text("id")
        .to_ascii_lowercase()
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '-',
        })
        .collect();
    if slug.trim_matches(['-', '.']).is_empty() || slug.len() > 160 {
        return Err("缺少合法的 id".into());
    }
    let mode = text("mode");
    if !mode.is_empty() && mode != "search" {
        return Err(format!("暂不支持 mode: {mode}"));
    }

    let mut names = Vec::new();
    for language in rule
        .get("languages")
        .and_then(Value::as_sequence)
        .ok_or("缺少 languages")?
    {
        let name = language.as_str().unwrap_or_default();
        names.push(languages(name).ok_or_else(|| format!("暂不支持语言 {name}"))?);
    }
    names.sort();
    names.dedup();
    let code: Vec<Lang> = Lang::ALL
        .into_iter()
        .filter(|l| names.contains(&l.id()))
        .collect();

    let severity = match text("severity").to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "ERROR" | "HIGH" => Severity::High,
        "WARNING" | "MEDIUM" | "" => Severity::Medium,
        "INFO" | "LOW" | "INVENTORY" | "EXPERIMENT" => Severity::Low,
        other => return Err(format!("未知的 severity：{other}")),
    };

    const KNOWN: &[&str] = &[
        "id",
        "languages",
        "severity",
        "message",
        "metadata",
        "mode",
        "fix",
        "fix-regex",
        "min-version",
        "max-version",
        "options",
    ];
    let mut body = Mapping::new();
    for (key, value) in map {
        if !key.as_str().is_some_and(|k| KNOWN.contains(&k)) {
            body.insert(key.clone(), value.clone());
        }
    }
    if body.contains_key("paths") {
        return Err("暂不支持 paths 过滤".into());
    }
    let formula = formula(&Value::Mapping(body), &code)?;

    let metadata = rule.get("metadata");
    let meta = |key: &str| metadata.and_then(|m| m.get(key));
    let references: Vec<&str> = meta("references")
        .and_then(Value::as_sequence)
        .map(|list| list.iter().filter_map(Value::as_str).take(5).collect())
        .unwrap_or_default();
    let message = text("message").trim().to_string();
    let title = text("id").rsplit('.').next().unwrap_or_default();

    Ok(RuleSpec {
        id: format!("semgrep/{slug}"),
        title: title.chars().take(120).collect(),
        kind: RuleKind::Pattern,
        severity,
        cwe: label(meta("cwe"), "CWE"),
        owasp: label(meta("owasp"), "A"),
        languages: names.into_iter().map(String::from).collect(),
        message,
        remediation: match references.is_empty() {
            true => String::new(),
            false => format!("参考：{}", references.join(" ")),
        },
        semgrep: Some(Arc::new(Matcher { formula })),
        ..RuleSpec::default()
    })
}

fn regex(value: &Value, what: &str) -> Result<Regex, String> {
    let text = value.as_str().ok_or_else(|| format!("{what} 应为字符串"))?;
    patterns::compile(&format!("(?m){text}"))
        .map_err(|e| format!("{what} 不受支持的正则表达式：{e}"))
}

/// A mapping with exactly one formula key, or the body of a rule.
fn formula(value: &Value, langs: &[Lang]) -> Result<Formula, String> {
    let map = value.as_mapping().ok_or("模式应为键值结构")?;
    let entries: Vec<_> = map.iter().collect();
    let [(key, value)] = entries.as_slice() else {
        return Err("需要且只能有一个 pattern / patterns / pattern-either / pattern-regex".into());
    };
    let list = || value.as_sequence().ok_or("应为数组".to_string());
    match key.as_str().unwrap_or_default() {
        "pattern" => pattern(value, langs),
        "pattern-regex" => regex(value, "pattern-regex").map(Formula::Regex),
        "pattern-either" => list()?
            .iter()
            .map(|v| formula(v, langs))
            .collect::<Result<_, _>>()
            .map(Formula::Either),
        "patterns" => {
            let clauses = list()?
                .iter()
                .map(|v| clause(v, langs))
                .collect::<Result<Vec<_>, _>>()?;
            if !clauses.iter().any(|c| matches!(c, Clause::Is(_))) {
                return Err("patterns 中至少需要一个正向 pattern".into());
            }
            Ok(Formula::All(clauses))
        }
        other => Err(format!("暂不支持的操作符 {other}")),
    }
}

fn clause(value: &Value, langs: &[Lang]) -> Result<Clause, String> {
    let map = value.as_mapping().ok_or("模式应为键值结构")?;
    let Some((key, inner)) = map.iter().next().filter(|_| map.len() == 1) else {
        return Err("patterns 的每一项只能有一个操作符".into());
    };
    Ok(match key.as_str().unwrap_or_default() {
        "pattern-inside" => Clause::Inside(pattern(inner, langs)?),
        "pattern-not-inside" => Clause::NotInside(pattern(inner, langs)?),
        "pattern-not" => Clause::Not(pattern(inner, langs)?),
        "pattern-not-regex" => Clause::NotRegex(regex(inner, "pattern-not-regex")?),
        "metavariable-regex" => {
            let name = inner.get("metavariable").and_then(Value::as_str);
            let name = name.and_then(|n| n.strip_prefix('$'));
            let re = inner.get("regex").ok_or("metavariable-regex 缺少 regex")?;
            Clause::MetavariableRegex(
                name.ok_or("metavariable-regex 缺少 metavariable")?.into(),
                regex(re, "metavariable-regex")?,
            )
        }
        _ => Clause::Is(formula(value, langs)?),
    })
}

fn pattern(value: &Value, langs: &[Lang]) -> Result<Formula, String> {
    let text = value.as_str().ok_or("pattern 应为字符串")?.trim();
    if text.is_empty() || text.len() > MAX_PATTERN {
        return Err("pattern 为空或过长".into());
    }
    if text.contains("<...") {
        return Err("暂不支持深度匹配 <... ...>".into());
    }
    if langs.is_empty() {
        return Err("该语言仅支持 pattern-regex".into());
    }
    let compiled: Vec<(Lang, Compiled)> = langs
        .iter()
        .filter_map(|&lang| compile(lang, text).map(|c| (lang, c)))
        .collect();
    if compiled.is_empty() {
        return Err(format!(
            "无法按目标语言解析 pattern：{}",
            text.chars().take(80).collect::<String>()
        ));
    }
    Ok(Formula::Pattern(compiled))
}

/// `$X` and `...` rewritten into identifiers every grammar accepts.
fn placeholders(lang: Lang, text: &str) -> String {
    static VAR: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let var = VAR.get_or_init(|| Regex::new(r"\$(?:\.\.\.)?([A-Z_][A-Z0-9_]*)").unwrap());
    let text = var.replace_all(text, |c: &regex::Captures<'_>| match c[0].contains("...") {
        true => ELLIPSIS.to_string(),
        false => format!("{METAVAR}{}", &c[1]),
    });
    // a `...` on its own line stands for statements
    let terminated = !matches!(lang, Lang::Python | Lang::Kotlin | Lang::Go);
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            let alone = line.trim() == "...";
            let line = line.replace("...", ELLIPSIS);
            if alone && terminated {
                format!("{line};")
            } else {
                line
            }
        })
        .collect();
    lines.join("\n")
}

fn parse_source(lang: Lang, source: &str) -> Option<Tree> {
    let grammar = lower::grammar(&format!("p.{}", lang.extensions()[0]))?;
    let mut parser = Parser::new();
    parser.set_language(&grammar).ok()?;
    parser.parse(source, None)
}

/// Parses `text` inside whatever surroundings the grammar needs.
fn compile(lang: Lang, text: &str) -> Option<Compiled> {
    let text = placeholders(lang, text);
    let wrappers: &[(&str, &str)] = match lang {
        Lang::Java => &[
            ("class __W { void __w() { ", " } }"),
            ("class __W { void __w() { ", "; } }"),
            ("class __W { ", " }"),
            ("", ""),
            ("", " class __W {}"),
        ],
        Lang::CSharp => &[
            ("class __W { void __w() { ", " } }"),
            ("class __W { void __w() { ", "; } }"),
            ("class __W { ", " }"),
            ("", ""),
        ],
        Lang::Go => &[("package p\nfunc __w() {\n", "\n}"), ("package p\n", "")],
        Lang::Php => &[("<?php ", ""), ("<?php ", ";")],
        Lang::C | Lang::Cpp => &[("void __w() { ", " }"), ("void __w() { ", "; }"), ("", "")],
        Lang::Rust => &[("fn __w() { ", " }"), ("fn __w() { ", "; }"), ("", "")],
        Lang::Kotlin => &[("fun __w() {\n", "\n}"), ("", "")],
        Lang::Python | Lang::JavaScript => &[("", "")],
    };
    wrappers.iter().find_map(|(before, after)| {
        let source = format!("{before}{text}{after}");
        let tree = parse_source(lang, &source)?;
        if tree.root_node().has_error() {
            return None;
        }
        let (start, end) = (
            before.len(),
            before.len() + text.trim_end_matches(';').len(),
        );
        Some(Compiled {
            source,
            tree,
            start,
            end,
        })
    })
}

fn children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .filter(|c| !matches!(c.kind(), "," | ";") && !c.kind().contains("comment"))
        .collect()
}

impl Compiled {
    fn text(&self, node: Node<'_>) -> &str {
        self.source[node.byte_range()].trim_end_matches(';')
    }

    /// The nodes the pattern text stands for: one expression or statement, or a
    /// run of sibling statements.
    fn roots(&self) -> Vec<Node<'_>> {
        let mut node = self.tree.root_node();
        // descend to the smallest node holding the whole pattern
        while let Some(child) = children(node)
            .into_iter()
            .find(|c| c.start_byte() <= self.start && c.end_byte() >= self.end)
        {
            node = child;
        }
        if node.start_byte() < self.start || node.end_byte() > self.end + 1 {
            return children(node)
                .into_iter()
                .filter(|c| c.start_byte() >= self.start && c.end_byte() <= self.end + 1)
                .collect();
        }
        // take the outermost node of that extent, then shed statement wrappers
        while let Some(parent) = node.parent().filter(|p| {
            p.start_byte() >= self.start && p.end_byte() <= self.end + 1 && p.parent().is_some()
        }) {
            node = parent;
        }
        while matches!(
            node.kind(),
            "expression_statement" | "statement_list" | "module" | "program"
        ) {
            match children(node).as_slice() {
                [only] => node = *only,
                [] => break,
                several => return several.to_vec(),
            }
        }
        vec![node]
    }
}

type Bindings = BTreeMap<String, String>;

#[derive(Clone, Debug)]
struct Found {
    start: usize,
    end: usize,
    bindings: Bindings,
}

struct Matching<'a> {
    pattern: &'a Compiled,
    code: &'a str,
    budget: usize,
}

impl<'a> Matching<'a> {
    fn node(&mut self, p: Node<'a>, t: Node<'_>, bound: &mut Bindings) -> bool {
        if self.budget == 0 {
            return false;
        }
        self.budget -= 1;
        let pattern = self.pattern.text(p);
        let text = &self.code[t.byte_range()];
        if pattern == ELLIPSIS {
            return t.is_named();
        }
        if let Some(name) = pattern.strip_prefix(METAVAR) {
            if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                let text = text.trim_end_matches(';');
                return t.is_named()
                    && bound.entry(name.into()).or_insert_with(|| text.into()) == text;
            }
        }
        // "..." matches any string literal
        if pattern.trim_matches(['"', '\'', '`']) == ELLIPSIS {
            return t.kind().contains("string");
        }
        // `$X = value` also covers declarations with an initialiser
        if p.kind().contains("assignment") {
            if let (Some(left), Some(right)) = (
                p.child_by_field_name("left"),
                p.child_by_field_name("right"),
            ) {
                if t.kind() == "variable_declarator" {
                    let name = t.child_by_field_name("name");
                    let value = t.child_by_field_name("value").or_else(|| {
                        let last = t.named_child_count().checked_sub(1)?;
                        t.named_child(last as u32).filter(|v| Some(*v) != name)
                    });
                    if let (Some(name), Some(value)) = (name, value) {
                        return self.node(left, name, bound) && self.node(right, value, bound);
                    }
                }
            }
        }
        if p.kind() != t.kind() {
            return false;
        }
        let inner = children(p);
        if inner.is_empty() {
            return pattern == text;
        }
        let mut targets = children(t);
        // modifiers and annotations the pattern does not mention are ignored
        if !inner.iter().any(|c| c.kind() == "modifiers") {
            targets.retain(|c| c.kind() != "modifiers");
        }
        self.sequence(&inner, &targets, bound, true)
    }

    /// Matches `p` against `t`; unless `whole`, a prefix of `t` is enough.
    fn sequence(
        &mut self,
        p: &[Node<'a>],
        t: &[Node<'_>],
        bound: &mut Bindings,
        whole: bool,
    ) -> bool {
        let Some((first, rest)) = p.split_first() else {
            return !whole || t.is_empty();
        };
        if self.pattern.text(*first) == ELLIPSIS {
            // an ellipsis never swallows brackets or keywords
            let mut skipped = 0;
            loop {
                let mut trial = bound.clone();
                if self.sequence(rest, &t[skipped..], &mut trial, whole) {
                    *bound = trial;
                    return true;
                }
                if skipped == t.len() || !t[skipped].is_named() || self.budget == 0 {
                    return false;
                }
                skipped += 1;
            }
        }
        let Some((target, others)) = t.split_first() else {
            return false;
        };
        self.node(*first, *target, bound) && self.sequence(rest, others, bound, whole)
    }
}

fn structural(pattern: &Compiled, code: &str, tree: &Tree) -> Vec<Found> {
    let roots = pattern.roots();
    let mut matching = Matching {
        pattern,
        code,
        budget: BUDGET,
    };
    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let mut bindings = Bindings::new();
        match roots.as_slice() {
            [] => break,
            [root] => {
                if node.is_named() && matching.node(*root, node, &mut bindings) {
                    out.push(Found {
                        start: node.start_byte(),
                        end: node.end_byte(),
                        bindings,
                    });
                }
            }
            roots => {
                let siblings = children(node);
                for i in 0..siblings.len() {
                    let mut bindings = Bindings::new();
                    if matching.sequence(roots, &siblings[i..], &mut bindings, false) {
                        out.push(Found {
                            start: siblings[i].start_byte(),
                            end: node.end_byte(),
                            bindings,
                        });
                    }
                }
            }
        }
        stack.extend(children(node).into_iter().rev());
    }
    out
}

/// One source file, parsed once however many rules look at it.
pub(crate) struct Target<'a> {
    pub lang: Option<Lang>,
    pub text: &'a str,
    pub tree: Option<Tree>,
}

impl<'a> Target<'a> {
    pub fn new(path: &str, text: &'a str) -> Target<'a> {
        let lang = lower::language_of(path);
        let tree = lower::grammar(path).and_then(|grammar| {
            let mut parser = Parser::new();
            parser.set_language(&grammar).ok()?;
            parser.parse(text, None)
        });
        Target { lang, text, tree }
    }
}

fn compatible(a: &Bindings, b: &Bindings) -> bool {
    a.iter().all(|(k, v)| b.get(k).is_none_or(|w| v == w))
}

fn within(inner: &Found, outer: &Found) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn evaluate(formula: &Formula, target: &Target<'_>) -> Vec<Found> {
    match formula {
        Formula::Pattern(by_lang) => by_lang
            .iter()
            .filter(|(lang, _)| Some(*lang) == target.lang)
            .zip(target.tree.as_ref())
            .flat_map(|((_, pattern), tree)| structural(pattern, target.text, tree))
            .collect(),
        Formula::Regex(re) => re
            .captures_iter(target.text)
            .filter_map(|c| {
                let all = c.get(0)?;
                let bindings = re
                    .capture_names()
                    .flatten()
                    .filter_map(|n| Some((n.to_string(), c.name(n)?.as_str().to_string())))
                    .collect();
                Some(Found {
                    start: all.start(),
                    end: all.end(),
                    bindings,
                })
            })
            .collect(),
        Formula::Either(any) => any.iter().flat_map(|f| evaluate(f, target)).collect(),
        Formula::All(clauses) => {
            let mut found: Option<Vec<Found>> = None;
            for clause in clauses {
                let Clause::Is(formula) = clause else {
                    continue;
                };
                let next = evaluate(formula, target);
                found = Some(match found {
                    None => next,
                    // keep the narrower of two overlapping matches
                    Some(found) => found
                        .iter()
                        .flat_map(|a| {
                            next.iter().filter_map(move |b| {
                                let narrow = if within(a, b) {
                                    a
                                } else if within(b, a) {
                                    b
                                } else {
                                    return None;
                                };
                                compatible(&a.bindings, &b.bindings).then(|| {
                                    let mut merged = narrow.clone();
                                    merged.bindings.extend(a.bindings.clone());
                                    merged.bindings.extend(b.bindings.clone());
                                    merged
                                })
                            })
                        })
                        .collect(),
                });
            }
            let mut found = found.unwrap_or_default();
            for clause in clauses {
                match clause {
                    Clause::Is(_) => {}
                    Clause::Inside(f) => {
                        let outer = evaluate(f, target);
                        found.retain(|m| {
                            outer
                                .iter()
                                .any(|o| within(m, o) && compatible(&m.bindings, &o.bindings))
                        });
                    }
                    Clause::NotInside(f) => {
                        let outer = evaluate(f, target);
                        found.retain(|m| {
                            !outer
                                .iter()
                                .any(|o| within(m, o) && compatible(&m.bindings, &o.bindings))
                        });
                    }
                    Clause::Not(f) => {
                        let not = evaluate(f, target);
                        found.retain(|m| {
                            !not.iter().any(|n| {
                                within(m, n) && within(n, m) && compatible(&m.bindings, &n.bindings)
                            })
                        });
                    }
                    Clause::NotRegex(re) => {
                        let not: Vec<_> = re.find_iter(target.text).collect();
                        found.retain(|m| {
                            !not.iter().any(|n| n.start() < m.end && m.start < n.end())
                        });
                    }
                    Clause::MetavariableRegex(name, re) => found.retain(|m| {
                        // Semgrep anchors the expression at the start of the value
                        let value = m.bindings.get(name);
                        value.is_some_and(|v| re.find(v).is_some_and(|x| x.start() == 0))
                    }),
                }
            }
            found
        }
    }
}

impl Matcher {
    /// One-based lines where matches begin.
    pub(crate) fn lines(&self, target: &Target<'_>) -> Vec<usize> {
        let mut lines: Vec<usize> = evaluate(&self.formula, target)
            .iter()
            .map(|m| target.text[..m.start].matches('\n').count() + 1)
            .collect();
        lines.sort_unstable();
        lines.dedup();
        lines
    }
}
