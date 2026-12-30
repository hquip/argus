//! Path feasibility: collects the branch conditions a path through the source
//! must satisfy and decides whether they can hold together. Offline and
//! static; a witness is an ordinary value that reaches the line.

mod parse;
mod solve;

use crate::{Category, Finding};
use serde::{Deserialize, Serialize};
use solve::{Cond, Types, Value, Verdict};
use std::collections::{BTreeMap, HashMap};
use tree_sitter::{Node, Parser, Tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Feasibility {
    Sat,
    Unsat,
    Unknown,
}

/// One condition the path requires.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Constraint {
    pub file: String,
    pub line: usize,
    /// As required to hold, negations applied.
    pub text: String,
    /// `if`, `guard`, `switch`, `loop`, `assign` or `call`.
    pub kind: String,
    /// Whether the solver understood all of it.
    pub modeled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub feasibility: Feasibility,
    pub constraints: Vec<Constraint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contradiction: Option<String>,
    /// Ordinary values that satisfy the conditions.
    pub witness: BTreeMap<String, String>,
    pub notes: Vec<String>,
}

/// One point of a path: a file, a 1-based line and the enclosing function.
pub struct Point<'a> {
    pub file: &'a str,
    pub line: usize,
    pub function: &'a str,
}

/// The path a finding records, or its line when it has none.
fn points(finding: &Finding) -> Vec<Point<'_>> {
    if finding.trace.is_empty() {
        vec![sink(finding)]
    } else {
        finding
            .trace
            .iter()
            .map(|s| Point {
                file: &s.file,
                line: s.line,
                function: &s.function,
            })
            .collect()
    }
}

fn sink(finding: &Finding) -> Point<'_> {
    Point {
        file: &finding.file,
        line: finding.line,
        function: finding.trace.last().map_or("", |s| &s.function),
    }
}

/// Notes on each taint finding why its path cannot run. With `prune`, drops
/// those whose sink no path at all can reach.
pub fn annotate(files: &[(String, String)], findings: &mut Vec<Finding>, prune: bool) -> usize {
    let mut project = Project::new(files);
    let before = findings.len();
    findings.retain_mut(|f| {
        if f.category != Category::Taint {
            return true;
        }
        // another path may reach a sink whose recorded one is infeasible
        if prune && project.analyze(&[sink(f)]).feasibility == Feasibility::Unsat {
            return false;
        }
        f.infeasible = project.analyze(&points(f)).contradiction;
        true
    });
    before - findings.len()
}

/// Parsed sources, shared between paths.
pub struct Project<'f> {
    files: HashMap<&'f str, &'f str>,
    trees: HashMap<String, Option<Tree>>,
}

impl<'f> Project<'f> {
    pub fn new(files: &'f [(String, String)]) -> Self {
        Project {
            files: files
                .iter()
                .map(|(p, t)| (p.as_str(), t.as_str()))
                .collect(),
            trees: HashMap::new(),
        }
    }

    fn parse(&mut self, path: &str) {
        if self.trees.contains_key(path) {
            return;
        }
        let tree = self.files.get(path).and_then(|source| {
            let mut parser = Parser::new();
            parser.set_language(&crate::lower::grammar(path)?).ok()?;
            parser.parse(source, None)
        });
        self.trees.insert(path.to_string(), tree);
    }

    pub fn finding(&mut self, finding: &Finding) -> Report {
        self.analyze(&points(finding))
    }

    pub fn analyze(&mut self, path: &[Point]) -> Report {
        let mut found = parse::Collector::default();
        let mut missing = false;
        for point in path {
            self.parse(point.file);
        }
        for (i, point) in path.iter().enumerate() {
            let (Some(Some(tree)), Some(source)) =
                (self.trees.get(point.file), self.files.get(point.file))
            else {
                missing = true;
                continue;
            };
            let Some(node) = node_at(tree.root_node(), source, point.line) else {
                missing = true;
                continue;
            };
            found.walk(point.file, source, node);
            if let Some(next) = path.get(i + 1) {
                if next.function != point.function {
                    if let Some(Some(callee)) = self.trees.get(next.file) {
                        let target = node_at(callee.root_node(), self.files[next.file], next.line);
                        found.bind(
                            (point.file, source, node),
                            (next.file, self.files[next.file]),
                            target,
                        );
                    }
                }
            }
        }
        let mut report = decide(found.facts, &found.types);
        report.witness = found.names.present(report.witness);
        if missing {
            report.notes.push("部分路径节点没有可解析的源码".into());
            if report.feasibility == Feasibility::Sat {
                report.feasibility = Feasibility::Unknown;
            }
        }
        report
    }
}

/// The first non-blank node starting on `line`.
fn node_at<'t>(root: Node<'t>, source: &str, line: usize) -> Option<Node<'t>> {
    let row = line.checked_sub(1)?;
    let text = source.lines().nth(row)?;
    let column = text.len() - text.trim_start().len();
    let at = tree_sitter::Point::new(row, column);
    root.descendant_for_point_range(at, at)
}

/// A constraint together with its meaning.
pub(crate) struct Fact {
    pub constraint: Constraint,
    pub cond: Cond,
}

fn decide(facts: Vec<Fact>, types: &Types) -> Report {
    let conds: Vec<Cond> = facts.iter().map(|f| f.cond.clone()).collect();
    let mut notes = Vec::new();
    let mut witness = BTreeMap::new();
    let mut contradiction = None;
    let feasibility = match solve::solve(&conds, types) {
        Verdict::Sat(model) => {
            if facts.is_empty() {
                notes.push("路径上没有分支条件".into());
            }
            witness = model.into_iter().map(|(k, v)| (k, show(&v))).collect();
            Feasibility::Sat
        }
        Verdict::Unsat => {
            // drop every condition the contradiction does not need
            let mut core: Vec<usize> = (0..conds.len()).collect();
            for i in 0..conds.len() {
                let rest: Vec<Cond> = core
                    .iter()
                    .filter(|&&j| j != i)
                    .map(|&j| conds[j].clone())
                    .collect();
                if solve::solve(&rest, types) == Verdict::Unsat {
                    core.retain(|&j| j != i);
                }
            }
            contradiction = Some(
                core.iter()
                    .map(|&i| {
                        let c = &facts[i].constraint;
                        format!("{}（第 {} 行）", c.text, c.line)
                    })
                    .collect::<Vec<_>>()
                    .join(" 与 "),
            );
            Feasibility::Unsat
        }
        Verdict::Unknown => {
            notes.push("存在求解器无法建模的条件（非线性、函数返回值等），不能给出确定结论".into());
            Feasibility::Unknown
        }
    };
    let mut constraints: Vec<Constraint> = facts.into_iter().map(|f| f.constraint).collect();
    constraints.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    Report {
        feasibility,
        constraints,
        contradiction,
        witness,
        notes,
    }
}

/// Values made of anything beyond plain characters are described, not produced.
fn show(value: &Value) -> String {
    match value {
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Str(s) => {
            let plain = s
                .chars()
                .all(|c| c.is_alphanumeric() || " _.-/@:".contains(c))
                && !s.contains("..");
            if plain {
                format!("\"{s}\"")
            } else {
                "（需包含代码要求的特殊字符，不生成示例值）".into()
            }
        }
    }
}
