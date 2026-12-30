//! Tells guarded Java deserialization from unguarded: `resolveClass` overrides
//! and `ObjectInputFilter`s that only admit listed classes, and Jackson type
//! validators that only admit listed bases.

use crate::{Category, Finding, Severity};
use regex::Regex;
use std::collections::HashMap;
use tree_sitter::{Node, Parser, Tree};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Guard {
    /// Only listed classes get through.
    Allow,
    /// Listed classes are refused, everything else gets through.
    Block,
    None,
}

const WEAK_RULE: &str = "pattern/deserialize-weak-filter";

struct Source<'s> {
    path: &'s str,
    text: &'s str,
    tree: Tree,
}

impl<'s> Source<'s> {
    fn text(&self, n: Node) -> &'s str {
        &self.text[n.byte_range()]
    }

    fn field(&self, n: Node, name: &str) -> &'s str {
        n.child_by_field_name(name).map_or("", |c| self.text(c))
    }

    fn nodes(&self) -> Vec<Node<'_>> {
        descendants(self.tree.root_node())
    }
}

fn descendants(root: Node) -> Vec<Node> {
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        let mut cursor = out[i].walk();
        let children: Vec<_> = out[i].named_children(&mut cursor).collect();
        out.extend(children);
        i += 1;
    }
    out
}

fn line(n: Node) -> usize {
    n.start_position().row + 1
}

/// What the code of a `resolveClass` or filter does with a class name.
fn classify(src: &Source, body: Node) -> Guard {
    let test = Regex::new(
        r"(?i)\b(contains|containsKey|equals|startsWith|matches|\w*(allow|permit|safe|whitelist|accept|block|deny|black|forbid)\w*)\s*\(",
    )
    .expect("membership pattern");
    let deny = Regex::new(r"(?i)\b\w*(isblock|isdeny|isdenied|isblack|isforbid)\w*\s*\(")
        .expect("deny pattern");
    let negation = Regex::new(r"!([^=]|$)|==\s*false").expect("negation pattern");
    let rejects = |t: &str| t.contains("throw ") || t.contains("REJECTED");
    let whole = src.text(body);
    let mut guard = Guard::None;
    for n in descendants(body) {
        let (then, ternary) = match n.kind() {
            "if_statement" => ("consequence", false),
            "ternary_expression" => ("consequence", true),
            "switch_expression" if rejects(whole) => return Guard::Allow,
            _ => continue,
        };
        let condition = src.field(n, "condition");
        if !test.is_match(condition) {
            continue;
        }
        let negated = negation.is_match(condition) != deny.is_match(condition);
        let then = src.field(n, then);
        let refused = if rejects(then) {
            true
        } else if then.contains("ALLOWED") || then.contains("return ") {
            false
        } else if ternary || !rejects(whole) {
            continue;
        } else {
            false
        };
        // refusing what is not listed, or accepting what is
        if refused == negated {
            if refused || rejects(whole) {
                return Guard::Allow;
            }
        } else {
            guard = Guard::Block;
        }
    }
    guard
}

fn pattern_guard(pattern: &str) -> Guard {
    let parts: Vec<&str> = pattern.split(';').map(str::trim).collect();
    if parts.iter().any(|p| matches!(*p, "!*" | "!**")) {
        Guard::Allow
    } else if parts.iter().any(|p| p.starts_with('!')) {
        Guard::Block
    } else {
        Guard::None
    }
}

struct Program<'s> {
    sources: Vec<Source<'s>>,
    /// Subclasses of `ObjectInputStream` and implementations of `ObjectInputFilter`.
    classes: HashMap<String, Guard>,
    /// (file, line) of each blocklist.
    weak: Vec<(String, usize, String)>,
}

impl<'s> Program<'s> {
    /// The guard of the `resolveClass` or `checkInput` declared in a class body.
    fn declared(&mut self, i: usize, body: Node) -> Option<Guard> {
        let src = &self.sources[i];
        let mut cursor = body.walk();
        let method = body.named_children(&mut cursor).find(|m| {
            m.kind() == "method_declaration"
                && matches!(src.field(*m, "name"), "resolveClass" | "checkInput")
        })?;
        let guard = classify(src, method.child_by_field_name("body")?);
        if guard == Guard::Block {
            let found = (
                src.path.to_string(),
                line(method),
                src.field(method, "name").to_string(),
            );
            if !self.weak.contains(&found) {
                self.weak.push(found);
            }
        }
        Some(guard)
    }

    /// The guard an expression passed as a filter stands for.
    fn filter(&mut self, i: usize, value: Node, depth: usize) -> Guard {
        if depth > 4 {
            return Guard::None;
        }
        let src = &self.sources[i];
        match value.kind() {
            "string_literal" => pattern_guard(src.text(value).trim_matches('"')),
            "lambda_expression" => value
                .child_by_field_name("body")
                .map_or(Guard::None, |b| classify(src, b)),
            "object_creation_expression" => {
                let name = src.field(value, "type");
                match self.classes.get(name) {
                    Some(guard) => *guard,
                    None => {
                        let mut cursor = value.walk();
                        let body = value
                            .named_children(&mut cursor)
                            .find(|c| c.kind() == "class_body");
                        body.and_then(|b| self.declared(i, b))
                            .unwrap_or(Guard::None)
                    }
                }
            }
            "identifier" | "field_access" | "method_reference" | "method_invocation" => {
                if value.kind() == "method_invocation"
                    && matches!(src.field(value, "name"), "createFilter")
                {
                    let argument = value
                        .child_by_field_name("arguments")
                        .and_then(|a| a.named_child(0));
                    return argument.map_or(Guard::None, |a| self.filter(i, a, depth + 1));
                }
                let text = src.text(value);
                let name = match value.kind() {
                    "method_invocation" => src.field(value, "name"),
                    _ => text.rsplit(['.', ':']).next().unwrap_or(text),
                };
                let root = src.tree.root_node();
                let nodes = descendants(root);
                for n in nodes {
                    match (value.kind(), n.kind()) {
                        ("identifier" | "field_access", "variable_declarator")
                            if src.field(n, "name") == name =>
                        {
                            if let Some(v) = n.child_by_field_name("value") {
                                let v = v.byte_range();
                                return self.reparsed(i, v, depth);
                            }
                        }
                        ("method_reference" | "method_invocation", "method_declaration")
                            if src.field(n, "name") == name =>
                        {
                            let Some(body) = n.child_by_field_name("body") else {
                                continue;
                            };
                            // a factory returns the filter; a reference is the filter
                            if value.kind() == "method_reference" {
                                return classify(src, body);
                            }
                            let returned = descendants(body)
                                .into_iter()
                                .find(|r| r.kind() == "return_statement")
                                .and_then(|r| r.named_child(0))
                                .map(|v| v.byte_range());
                            return returned.map_or(Guard::None, |v| self.reparsed(i, v, depth));
                        }
                        _ => {}
                    }
                }
                Guard::None
            }
            _ => Guard::None,
        }
    }

    fn reparsed(&mut self, i: usize, range: std::ops::Range<usize>, depth: usize) -> Guard {
        let root = self.sources[i].tree.clone();
        match root
            .root_node()
            .descendant_for_byte_range(range.start, range.end)
        {
            Some(node) => self.filter(i, node, depth + 1),
            None => Guard::None,
        }
    }

    /// The guard on the stream constructed at `at`, if that line constructs one.
    fn stream(&mut self, i: usize, at: usize) -> Option<Guard> {
        let tree = self.sources[i].tree.clone();
        let creation = descendants(tree.root_node()).into_iter().find(|n| {
            n.kind() == "object_creation_expression"
                && line(*n) == at
                && self.sources[i]
                    .field(*n, "type")
                    .ends_with("ObjectInputStream")
        })?;
        let mut cursor = creation.walk();
        if let Some(body) = creation
            .named_children(&mut cursor)
            .find(|c| c.kind() == "class_body")
        {
            if let Some(guard) = self.declared(i, body) {
                return Some(guard);
            }
        }
        let mut scope = creation;
        let mut variable = None;
        while let Some(parent) = scope.parent() {
            scope = parent;
            let src = &self.sources[i];
            match scope.kind() {
                "variable_declarator" | "resource" if variable.is_none() => {
                    variable = Some(src.field(scope, "name"));
                }
                "assignment_expression" if variable.is_none() => {
                    variable = Some(src.field(scope, "left"));
                }
                "method_declaration" | "constructor_declaration" | "lambda_expression" => break,
                _ => {}
            }
        }
        let Some(variable) = variable else {
            return Some(Guard::None);
        };
        let mut best = Guard::None;
        for n in descendants(scope) {
            let src = &self.sources[i];
            if n.kind() != "method_invocation" || src.field(n, "name") != "setObjectInputFilter" {
                continue;
            }
            let Some(arguments) = n.child_by_field_name("arguments") else {
                continue;
            };
            let count = arguments.named_child_count();
            let target = match count {
                2 => arguments.named_child(0).map_or("", |a| src.text(a)),
                _ => src.field(n, "object"),
            };
            if target != variable {
                continue;
            }
            let value = arguments.named_child(count.saturating_sub(1) as u32);
            match value.map_or(Guard::None, |v| self.filter(i, v, 0)) {
                Guard::Allow => return Some(Guard::Allow),
                Guard::Block => best = Guard::Block,
                Guard::None => {}
            }
        }
        Some(best)
    }

    /// Whether the validator given to `activateDefaultTyping` on this line lists what it admits.
    fn validated(&self, i: usize, at: usize) -> bool {
        let src = &self.sources[i];
        let nodes = src.nodes();
        let Some(call) = nodes.iter().find(|n| {
            n.kind() == "method_invocation"
                && src.field(**n, "name") == "activateDefaultTyping"
                && (line(**n)..=n.end_position().row + 1).contains(&at)
        }) else {
            return false;
        };
        let Some(first) = call
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
        else {
            return false;
        };
        let mut text = src.text(first);
        if !text.contains("builder") {
            let name = text
                .trim_end_matches("()")
                .rsplit('.')
                .next()
                .unwrap_or(text);
            text = nodes
                .iter()
                .find(|n| {
                    matches!(n.kind(), "variable_declarator" | "method_declaration")
                        && src.field(**n, "name") == name
                })
                .map_or("", |n| src.text(*n));
        }
        text.contains("BasicPolymorphicTypeValidator")
            && (text.contains("allowIfSubType") || text.contains("allowIfBaseType"))
            && !text.contains("Object.class")
            && !text.contains("(\"\")")
    }
}

/// Drops findings on guarded deserialization and reports blocklist guards.
pub fn apply(files: &[(String, String)], findings: &mut Vec<Finding>) {
    let relevant = [
        "ObjectInput",
        "resolveClass",
        "DefaultTyping",
        "setSerialFilter",
    ];
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .is_err()
    {
        return;
    }
    let mut program = Program {
        sources: files
            .iter()
            .filter(|(path, text)| {
                path.ends_with(".java") && relevant.iter().any(|r| text.contains(r))
            })
            .filter_map(|(path, text)| {
                Some(Source {
                    path,
                    text,
                    tree: parser.parse(text, None)?,
                })
            })
            .collect(),
        classes: HashMap::new(),
        weak: Vec::new(),
    };
    for i in 0..program.sources.len() {
        let tree = program.sources[i].tree.clone();
        for n in descendants(tree.root_node()) {
            if n.kind() != "class_declaration" {
                continue;
            }
            let Some(body) = n.child_by_field_name("body") else {
                continue;
            };
            if let Some(guard) = program.declared(i, body) {
                let name = program.sources[i].field(n, "name").to_string();
                program.classes.insert(name, guard);
            }
        }
    }
    // a process-wide filter covers every stream
    let mut global = false;
    for i in 0..program.sources.len() {
        let tree = program.sources[i].tree.clone();
        for n in descendants(tree.root_node()) {
            let src = &program.sources[i];
            if n.kind() != "method_invocation" {
                continue;
            }
            let name = src.field(n, "name");
            if !matches!(
                name,
                "setSerialFilter" | "setObjectInputFilter" | "createFilter"
            ) {
                continue;
            }
            let set_globally = name == "setSerialFilter";
            let value = match name {
                "createFilter" => Some(n),
                _ => n
                    .child_by_field_name("arguments")
                    .and_then(|a| a.named_child(a.named_child_count().saturating_sub(1) as u32)),
            };
            let at = line(n);
            let path = src.path.to_string();
            match value.map_or(Guard::None, |v| program.filter(i, v, 0)) {
                Guard::Allow if set_globally => global = true,
                Guard::Block => {
                    let found = (path, at, name.to_string());
                    if !program.weak.contains(&found) {
                        program.weak.push(found);
                    }
                }
                _ => {}
            }
        }
    }

    findings.retain_mut(|f| {
        let native = f.rule_id == "pattern/java-native-deserialize";
        // Kotlin is not parsed here: a filter anywhere in the file is taken on trust
        if native && !f.file.ends_with(".java") {
            return !files.iter().any(|(p, text)| {
                p == &f.file
                    && (text.contains("ObjectInputFilter") || text.contains("resolveClass"))
            });
        }
        let found = program.sources.iter().position(|s| s.path == f.file);
        if f.rule_id == "pattern/jackson-default-typing" {
            return !found.is_some_and(|i| program.validated(i, f.line));
        }
        if !(native || f.rule_id == "taint/deserialization") {
            return true;
        }
        let Some(guard) = found.and_then(|i| program.stream(i, f.line)) else {
            return true;
        };
        match guard {
            Guard::Allow => return false,
            _ if global => return false,
            Guard::Block => f
                .message
                .push_str("；仅有黑名单过滤，未列出的类仍会被实例化"),
            Guard::None => f.message.push_str("；该流未设置类白名单过滤器"),
        }
        true
    });

    for (path, at, what) in program.weak {
        let snippet = files
            .iter()
            .find(|(p, _)| *p == path)
            .and_then(|(_, text)| text.lines().nth(at - 1))
            .unwrap_or_default();
        findings.push(Finding {
            fingerprint: String::new(),
            rule_id: WEAK_RULE.into(),
            category: Category::Pattern,
            title: "反序列化仅使用黑名单过滤".into(),
            severity: Severity::High,
            cwe: "CWE-502".into(),
            owasp: "A08:2021".into(),
            file: path,
            line: at,
            message: format!("{what} 只拒绝列出的类，新出现的危险类可以通过"),
            remediation: "改为白名单：只接受业务需要的类，其余一律拒绝（过滤串以 !* 结尾）。"
                .into(),
            snippet: snippet.trim().chars().take(300).collect(),
            trace: vec![],
            reachability: None,
            evidence: vec![],
            call_chain: vec![],
            incremental: false,
            infeasible: None,
        });
    }
}
