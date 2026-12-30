//! A code property graph of the scanned sources: syntax (AST), control flow (CFG),
//! data and control dependence (PDG) and calls, built in memory from the parse
//! trees of every supported language.

mod query;

pub use query::{Edge, Preset, QueryResult, PRESETS};

use crate::{callgraph, lower, nav, routes};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;
use tree_sitter::{Node, Parser};

/// Bounds memory on very large projects.
const MAX_NODES: usize = 1_500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Method,
    Parameter,
    Statement,
    Control,
    Return,
    Call,
    Identifier,
    Literal,
    Route,
}

#[derive(Debug)]
pub struct Vertex {
    pub kind: Kind,
    pub name: String,
    pub code: String,
    pub file: usize,
    pub line: usize,
    /// The AST parent; the file vertex is its own.
    pub parent: usize,
    pub method: usize,
    /// The control-flow vertex this one is evaluated in.
    pub stmt: usize,
}

#[derive(Default)]
pub struct Cpg {
    pub(crate) files: Vec<String>,
    pub(crate) lines: Vec<Vec<String>>,
    pub(crate) nodes: Vec<Vertex>,
    pub(crate) children: Vec<Vec<usize>>,
    /// Control flow between statements.
    pub(crate) flows: BTreeSet<(usize, usize)>,
    /// (condition, statement that runs only because of it)
    pub(crate) controls: BTreeSet<(usize, usize)>,
    /// (defining vertex, using statement) -> variables
    pub(crate) reaches: BTreeMap<(usize, usize), BTreeSet<String>>,
    /// (call, callee method)
    pub(crate) calls: BTreeSet<(usize, usize)>,
    /// Method -> its parameters, in order.
    pub(crate) params: HashMap<usize, Vec<usize>>,
    /// Statement -> variables it defines and reads.
    pub(crate) defs: HashMap<usize, BTreeSet<String>>,
    pub(crate) uses: HashMap<usize, BTreeSet<String>>,
    /// Call -> argument expressions: (source text, variables read).
    pub(crate) args: HashMap<usize, Vec<(String, BTreeSet<String>)>>,
    /// Route vertex -> (authentication, handler method).
    pub(crate) routes: BTreeMap<usize, (&'static str, Option<usize>)>,
    /// Vertices through which data enters from a client.
    pub(crate) sources: BTreeSet<usize>,
    /// The same files lowered for the taint engine, indexed like `files`.
    modules: Vec<crate::ir::Module>,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub files: usize,
    pub languages: BTreeMap<String, usize>,
    pub nodes: BTreeMap<Kind, usize>,
    pub edges: BTreeMap<&'static str, usize>,
    pub truncated: bool,
}

/// Expressions that read request data.
static INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        \b(?:req|request|ctx\.request|c\.Request)\.(?:query|params|body|args|form|values|json|cookies|headers|GET|POST|data|URL|PostForm|Form|QueryString|Query|Params|Body)\b
        | \b(?:getParameter|getHeader|getQueryString|getInputStream|getCookies|FormValue|PostFormValue|get_json|getenv)\s*\(
        | \$_(?:GET|POST|REQUEST|COOKIE|FILES)\b
        | \bc\.(?:Query|Param|PostForm|DefaultQuery)\s*\(
        | \bRequest\.(?:Query|Form|QueryString|Params)\b
        ",
    )
    .unwrap()
});

/// Annotations that bind a parameter to the request.
static BOUND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|ModelAttribute)\b|\[From(?:Query|Body|Route|Form|Header)\]|\b(?:web::)?(?:Query|Path|Json|Form)\s*[<(]").unwrap()
});

fn text_of(source: &str, node: Node) -> String {
    let text = &source[node.byte_range()];
    let first = text.lines().next().unwrap_or("");
    first.chars().take(200).collect()
}

fn named(node: Node) -> Vec<Node> {
    lower::named(node)
}

fn is_function(node: Node) -> bool {
    let kind = node.kind();
    matches!(
        kind,
        "arrow_function"
            | "function_expression"
            | "func_literal"
            | "lambda"
            | "lambda_expression"
            | "lambda_literal"
            | "closure_expression"
            | "anonymous_function"
            | "anonymous_function_creation_expression"
    ) || (kind != "variable_declarator" && nav::kind_of(node) == Some("function"))
}

fn is_call(kind: &str) -> bool {
    matches!(
        kind,
        "call" | "new_expression" | "macro_invocation" | "object_creation_expression"
    ) || kind.ends_with("call_expression")
        || kind.ends_with("_invocation")
        || kind.ends_with("invocation_expression")
}

fn is_literal(kind: &str) -> bool {
    matches!(
        kind,
        "string" | "integer" | "float" | "number" | "true" | "false" | "encapsed_string"
    ) || (kind.ends_with("_literal")
        && !matches!(
            kind,
            "composite_literal" | "func_literal" | "lambda_literal"
        ))
        || kind == "template_string"
}

fn is_variable(node: Node) -> bool {
    node.kind() == "variable_name" || nav::is_name(node)
}

fn is_assignment(kind: &str) -> bool {
    matches!(
        kind,
        "assignment_expression"
            | "assignment"
            | "assignment_statement"
            | "augmented_assignment"
            | "augmented_assignment_expression"
            | "compound_assignment_expr"
            | "short_var_declaration"
            | "variable_declarator"
            | "init_declarator"
            | "let_declaration"
            | "property_declaration"
            | "var_spec"
            | "for_in_clause"
            | "range_clause"
    )
}

/// The identifiers an expression reads.
fn variables(source: &str, node: Node, out: &mut BTreeSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if is_variable(n) {
            out.insert(source[n.byte_range()].trim_start_matches('$').to_string());
            continue;
        }
        if is_function(n) {
            continue;
        }
        let callee = if is_call(n.kind()) {
            n.child_by_field_name("function")
                .filter(|f| is_variable(*f))
                .map(|f| f.id())
        } else {
            None
        };
        stack.extend(named(n).into_iter().filter(|c| Some(c.id()) != callee));
    }
}

fn condition(node: Node) -> Option<Node> {
    node.child_by_field_name("condition")
        .or_else(|| node.child_by_field_name("value"))
        .or_else(|| node.child_by_field_name("subject"))
        .or_else(|| node.child_by_field_name("right"))
        .or_else(|| named(node).first().copied())
}

fn is_block(kind: &str) -> bool {
    kind.ends_with("block")
        || kind.ends_with("_body")
        || matches!(
            kind,
            "compound_statement"
                | "statement_list"
                | "program"
                | "module"
                | "source_file"
                | "translation_unit"
                | "compilation_unit"
                | "statements"
                | "declaration_list"
                | "class_declaration"
                | "class_definition"
                | "impl_item"
                | "namespace_declaration"
                | "else_clause"
                | "finally_clause"
                | "statement_block"
                | "function_body"
                | "switch_case"
                | "case_clause"
                | "switch_section"
                | "switch_block_statement_group"
                | "expression_case"
                | "match_arm"
                | "when_entry"
        )
}

struct Builder<'a> {
    cpg: &'a mut Cpg,
    source: &'a str,
    file: usize,
}

impl Builder<'_> {
    fn add(
        &mut self,
        kind: Kind,
        name: String,
        node: Node,
        parent: usize,
        method: usize,
        stmt: usize,
    ) -> usize {
        let id = self.cpg.nodes.len();
        let row = node.start_position().row;
        let code = if matches!(
            kind,
            Kind::Method | Kind::Statement | Kind::Control | Kind::Return
        ) {
            self.cpg.lines[self.file]
                .get(row)
                .map(|l| l.trim().chars().take(200).collect())
                .unwrap_or_default()
        } else {
            text_of(self.source, node)
        };
        self.cpg.nodes.push(Vertex {
            kind,
            name,
            code,
            file: self.file,
            line: row + 1,
            parent,
            method,
            stmt: if stmt == usize::MAX { id } else { stmt },
        });
        self.cpg.children.push(Vec::new());
        if parent != id {
            self.cpg.children[parent].push(id);
        }
        id
    }

    fn full(&mut self) -> bool {
        self.cpg.truncated |= self.cpg.nodes.len() >= MAX_NODES;
        self.cpg.truncated
    }

    fn method(&mut self, node: Node, parent: usize) {
        let name = nav::name_node(node)
            .or_else(|| {
                // `const handler = () => {}`
                node.parent()
                    .filter(|p| p.kind() == "variable_declarator")
                    .and_then(nav::name_node)
            })
            .map_or_else(
                || "<lambda>".to_string(),
                |n| self.source[n.byte_range()].to_string(),
            );
        let outer = self.cpg.nodes[parent].method;
        let id = self.add(Kind::Method, name, node, parent, outer, usize::MAX);
        self.cpg.nodes[id].method = id;
        let mut params = node
            .child_by_field_name("parameters")
            .or_else(|| node.child_by_field_name("parameter"));
        // C and C++ keep them inside the declarator
        let mut at = node.child_by_field_name("declarator");
        while let (None, Some(d)) = (params, at) {
            params = d.child_by_field_name("parameters");
            at = d.child_by_field_name("declarator");
        }
        let params = params.or_else(|| {
            named(node)
                .into_iter()
                .find(|c| matches!(c.kind(), "function_value_parameters" | "lambda_parameters"))
        });
        let list = match params {
            Some(p) if is_variable(p) => vec![p],
            Some(p) => named(p),
            None => Vec::new(),
        };
        for p in list {
            let name = ["name", "pattern", "declarator"]
                .iter()
                .find_map(|f| p.child_by_field_name(f))
                .or_else(|| named(p).into_iter().find(|c| is_variable(*c)))
                .unwrap_or(p);
            let mut names = BTreeSet::new();
            variables(self.source, name, &mut names);
            let Some(name) = names.into_iter().next() else {
                continue;
            };
            if matches!(name.as_str(), "self" | "cls") {
                continue;
            }
            let pid = self.add(Kind::Parameter, name, p, id, id, usize::MAX);
            if BOUND.is_match(&self.source[p.byte_range()]) {
                self.cpg.sources.insert(pid);
            }
            self.cpg.params.entry(id).or_default().push(pid);
        }
        let body = node.child_by_field_name("body").or_else(|| {
            named(node)
                .into_iter()
                .find(|c| c.kind() == "function_body")
        });
        if let Some(body) = body {
            self.flow(body, id, id, Vec::new(), None);
        }
    }

    /// Adds the expression tree under `node`, all evaluated in `stmt`.
    fn expression(&mut self, node: Node, parent: usize, method: usize, stmt: usize) {
        let mut stack = vec![(node, parent)];
        while let Some((n, parent)) = stack.pop() {
            if self.full() {
                return;
            }
            if is_function(n) {
                self.method(n, parent);
                continue;
            }
            let kind = n.kind();
            let mut inside = parent;
            if is_call(kind) {
                inside = self.call(n, parent, method, stmt);
            } else if is_literal(kind) {
                let value = lower::strip_quotes(&self.source[n.byte_range()]);
                self.add(
                    Kind::Literal,
                    value.chars().take(500).collect(),
                    n,
                    parent,
                    method,
                    stmt,
                );
                if kind != "template_string" && kind != "encapsed_string" {
                    continue;
                }
            } else if is_variable(n) {
                let name = self.source[n.byte_range()]
                    .trim_start_matches('$')
                    .to_string();
                self.add(Kind::Identifier, name, n, parent, method, stmt);
                continue;
            }
            if INPUT.is_match(&text_of(self.source, n))
                && named(n)
                    .iter()
                    .all(|c| !INPUT.is_match(&text_of(self.source, *c)))
            {
                self.cpg
                    .sources
                    .insert(if inside == parent { stmt } else { inside });
            }
            stack.extend(named(n).into_iter().rev().map(|c| (c, inside)));
        }
    }

    fn call(&mut self, node: Node, parent: usize, method: usize, stmt: usize) -> usize {
        let callee = ["function", "name", "constructor", "type", "method", "macro"]
            .iter()
            .find_map(|f| node.child_by_field_name(f))
            .or_else(|| node.named_child(0));
        // the last identifier of `a.b.c`
        let mut at = callee;
        while let Some(n) = at.filter(|n| !is_variable(*n)) {
            at = n
                .child_by_field_name("property")
                .or_else(|| n.child_by_field_name("field"))
                .or_else(|| n.child_by_field_name("attribute"))
                .or_else(|| n.child_by_field_name("name"))
                .or_else(|| named(n).last().copied());
        }
        let name = at.map_or_else(String::new, |n| {
            self.source[n.byte_range()]
                .trim_start_matches('$')
                .to_string()
        });
        let id = self.add(Kind::Call, name, node, parent, method, stmt);
        let list = node.child_by_field_name("arguments").or_else(|| {
            named(node)
                .into_iter()
                .find(|c| matches!(c.kind(), "value_arguments" | "call_suffix" | "token_tree"))
        });
        let args = list
            .map(named)
            .unwrap_or_default()
            .into_iter()
            .map(|a| {
                let mut read = BTreeSet::new();
                variables(self.source, a, &mut read);
                (text_of(self.source, a), read)
            })
            .collect();
        self.cpg.args.insert(id, args);
        id
    }

    fn statement(
        &mut self,
        kind: Kind,
        node: Node,
        parent: usize,
        method: usize,
        preds: &[usize],
        controller: Option<usize>,
    ) -> usize {
        let id = self.add(
            kind,
            node.kind().to_string(),
            node,
            parent,
            method,
            usize::MAX,
        );
        for &p in preds {
            self.cpg.flows.insert((p, id));
        }
        if let Some(c) = controller {
            self.cpg.controls.insert((c, id));
        }
        id
    }

    /// Records what a statement, or the head of one, defines and reads.
    fn evaluate(&mut self, id: usize, node: Node, method: usize) {
        let (mut defs, mut uses) = (BTreeSet::new(), BTreeSet::new());
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if is_function(n) {
                continue;
            }
            if is_assignment(n.kind()) {
                let left = ["left", "name", "pattern", "declarator"]
                    .iter()
                    .find_map(|f| n.child_by_field_name(f))
                    .or_else(|| n.named_child(0));
                if let Some(left) = left {
                    variables(self.source, left, &mut defs);
                    let augmented = n.kind().contains("augmented")
                        || n.child_by_field_name("operator")
                            .is_some_and(|o| &self.source[o.byte_range()] != "=");
                    if augmented {
                        variables(self.source, left, &mut uses);
                    }
                    stack.extend(named(n).into_iter().filter(|c| c.id() != left.id()));
                    continue;
                }
            }
            if is_variable(n) {
                uses.insert(
                    self.source[n.byte_range()]
                        .trim_start_matches('$')
                        .to_string(),
                );
                continue;
            }
            stack.extend(named(n));
        }
        self.cpg.defs.insert(id, defs);
        self.cpg.uses.insert(id, uses);
        self.expression(node, id, method, id);
    }

    /// Adds the control flow of `node`; returns the statements execution leaves it from.
    fn flow(
        &mut self,
        node: Node,
        parent: usize,
        method: usize,
        preds: Vec<usize>,
        controller: Option<usize>,
    ) -> Vec<usize> {
        if self.full() {
            return preds;
        }
        let kind = node.kind();
        if is_function(node) {
            self.method(node, parent);
            return preds;
        }
        if is_block(kind) {
            return named(node).into_iter().fold(preds, |preds, c| {
                self.flow(c, parent, method, preds, controller)
            });
        }
        let head = |b: &mut Self, at: Option<Node>| {
            let id = b.statement(Kind::Control, node, parent, method, &preds, controller);
            if let Some(at) = at {
                b.evaluate(id, at, method);
            }
            id
        };
        if kind.starts_with("if_") || kind == "elif_clause" || kind == "unless" {
            let test = condition(node);
            let id = head(self, test);
            let mut exits = Vec::new();
            let mut otherwise = false;
            for c in named(node) {
                if Some(c.id()) == test.map(|t| t.id()) {
                    continue;
                }
                let is_else = c.kind() == "else_clause"
                    || node.child_by_field_name("alternative").map(|a| a.id()) == Some(c.id());
                otherwise |= is_else;
                exits.extend(self.flow(c, parent, method, vec![id], Some(id)));
            }
            if !otherwise {
                exits.push(id);
            }
            return exits;
        }
        let looping = kind.starts_with("for") && kind != "foreign_mod_item"
            || kind.starts_with("while")
            || kind.starts_with("do_")
            || kind.starts_with("loop")
            || kind == "enhanced_for_statement";
        let choosing = kind.starts_with("switch")
            || kind.starts_with("match")
            || kind.starts_with("when")
            || kind.starts_with("select");
        if looping || choosing {
            let body = node
                .child_by_field_name("body")
                .or_else(|| named(node).into_iter().rev().find(|c| is_block(c.kind())));
            let id = self.statement(Kind::Control, node, parent, method, &preds, controller);
            let heads: Vec<Node> = named(node)
                .into_iter()
                .filter(|c| {
                    Some(c.id()) != body.map(|b| b.id()) && !(choosing && is_block(c.kind()))
                })
                .collect();
            let (mut defs, mut uses) = (BTreeSet::new(), BTreeSet::new());
            for h in heads {
                self.evaluate(id, h, method);
                defs.extend(self.cpg.defs.remove(&id).unwrap_or_default());
                uses.extend(self.cpg.uses.remove(&id).unwrap_or_default());
            }
            // `for (x : xs)` names its variable beside the body
            if let Some(name) = node
                .child_by_field_name("name")
                .or_else(|| node.child_by_field_name("left"))
            {
                variables(self.source, name, &mut defs);
            }
            self.cpg.defs.insert(id, defs);
            self.cpg.uses.insert(id, uses);
            let Some(body) = body else {
                return vec![id];
            };
            if choosing {
                let mut exits = vec![id];
                for case in named(body) {
                    exits.extend(self.flow(case, parent, method, vec![id], Some(id)));
                }
                return exits;
            }
            for end in self.flow(body, parent, method, vec![id], Some(id)) {
                self.cpg.flows.insert((end, id));
            }
            return vec![id];
        }
        if kind.starts_with("try") {
            let mut exits = Vec::new();
            for (i, c) in named(node).into_iter().enumerate() {
                let from = if i == 0 {
                    preds.clone()
                } else {
                    [preds.clone(), exits.clone()].concat()
                };
                let out = self.flow(c, parent, method, from, controller);
                exits.extend(out);
            }
            return exits;
        }
        if matches!(
            kind,
            "with_statement"
                | "synchronized_statement"
                | "using_statement"
                | "catch_clause"
                | "except_clause"
                | "lock_statement"
        ) {
            let body = node
                .child_by_field_name("body")
                .or_else(|| named(node).into_iter().rev().find(|c| is_block(c.kind())));
            let mut preds = preds;
            for c in named(node) {
                if Some(c.id()) != body.map(|b| b.id()) {
                    let id = self.statement(Kind::Statement, c, parent, method, &preds, controller);
                    self.evaluate(id, c, method);
                    preds = vec![id];
                }
            }
            return match body {
                Some(body) => self.flow(body, parent, method, preds, controller),
                None => preds,
            };
        }
        // statements that only wrap a control structure
        if let [only] = named(node)[..] {
            let inner = only.kind();
            if inner.starts_with("if_")
                || inner.starts_with("for_")
                || inner.starts_with("while_")
                || inner.starts_with("match_")
                || inner.starts_with("loop_")
                || inner.starts_with("switch_")
                || is_block(inner)
            {
                return self.flow(only, parent, method, preds, controller);
            }
        }
        let leaves =
            kind.starts_with("return") || kind.starts_with("throw") || kind.starts_with("raise");
        let shape = if leaves {
            Kind::Return
        } else {
            Kind::Statement
        };
        let id = self.statement(shape, node, parent, method, &preds, controller);
        self.evaluate(id, node, method);
        if leaves {
            Vec::new()
        } else {
            vec![id]
        }
    }
}

impl Cpg {
    pub fn build(files: &[(String, String)]) -> Cpg {
        let mut cpg = Cpg::default();
        let props = crate::properties(files);
        for (path, source) in files {
            let Some(grammar) = lower::grammar(path) else {
                continue;
            };
            let mut parser = Parser::new();
            if parser.set_language(&grammar).is_err() || cpg.truncated {
                continue;
            }
            let Some(tree) = parser.parse(source, None) else {
                continue;
            };
            let Some(lowered) = lower::lower(path, source, &props) else {
                continue;
            };
            cpg.modules.push(lowered);
            let file = cpg.files.len();
            cpg.files.push(path.clone());
            cpg.lines.push(source.lines().map(str::to_string).collect());
            let mut b = Builder {
                cpg: &mut cpg,
                source,
                file,
            };
            let root = tree.root_node();
            let id = b.cpg.nodes.len();
            b.add(Kind::File, path.clone(), root, id, id + 1, usize::MAX);
            let module = b.add(Kind::Method, "<module>".into(), root, id, id, usize::MAX);
            b.cpg.nodes[module].method = module;
            b.flow(root, module, module, Vec::new(), None);
        }
        cpg.link(files);
        cpg.depend();
        cpg
    }

    /// Call edges and routes, which need the whole project.
    fn link(&mut self, files: &[(String, String)]) {
        let index: HashMap<&str, usize> = self
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.as_str(), i))
            .collect();
        let mut methods: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut calls: HashMap<(usize, usize), Vec<usize>> = HashMap::new();
        for (i, n) in self.nodes.iter().enumerate() {
            match n.kind {
                Kind::Method if n.name != "<module>" => methods.entry(n.file).or_default().push(i),
                Kind::Call => calls.entry((n.file, n.line)).or_default().push(i),
                _ => {}
            }
        }
        // a definition may be reported from its first annotation
        let near = |file: usize, line: usize| {
            methods
                .get(&file)?
                .iter()
                .copied()
                .filter(|&m| self.nodes[m].line.abs_diff(line) <= 10)
                .min_by_key(|&m| (self.nodes[m].line.abs_diff(line), self.nodes[m].line < line))
        };
        let graph = callgraph::Graph::new(files);
        for (file, line, callee_file, callee_line) in graph.links() {
            let (Some(&from), Some(&to)) = (index.get(file), index.get(callee_file)) else {
                continue;
            };
            let Some(method) = near(to, callee_line) else {
                continue;
            };
            let name = &self.nodes[method].name;
            for &call in calls.get(&(from, line)).into_iter().flatten() {
                let called = &self.nodes[call].name;
                if called == name || matches!(name.as_str(), "__init__" | "constructor") {
                    self.calls.insert((call, method));
                }
            }
        }
        let found: Vec<_> = routes::routes(files)
            .into_iter()
            .filter_map(|r| {
                let file = *index.get(r.file.as_str())?;
                let handler = methods
                    .get(&file)
                    .into_iter()
                    .flatten()
                    .copied()
                    .find(|&m| (r.line..=r.end_line).contains(&self.nodes[m].line));
                Some((file, handler, r))
            })
            .collect();
        for (file, handler, r) in found {
            let id = self.nodes.len();
            self.nodes.push(Vertex {
                kind: Kind::Route,
                name: format!("{} {}", r.method, r.path),
                code: self.lines[file]
                    .get(r.line.saturating_sub(1))
                    .map(|l| l.trim().chars().take(200).collect())
                    .unwrap_or_default(),
                file,
                line: r.line,
                parent: handler.unwrap_or(id),
                method: handler.unwrap_or(id),
                stmt: id,
            });
            self.children.push(Vec::new());
            self.routes.insert(id, (r.auth, handler));
            for &p in handler
                .and_then(|h| self.params.get(&h))
                .into_iter()
                .flatten()
            {
                self.sources.insert(p);
            }
        }
    }

    /// Data dependence, from the definitions that reach each statement.
    fn depend(&mut self) {
        let mut preds: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut succs: HashMap<usize, Vec<usize>> = HashMap::new();
        for &(a, b) in &self.flows {
            preds.entry(b).or_default().push(a);
            succs.entry(a).or_default().push(b);
        }
        let mut entry: HashMap<usize, HashMap<String, BTreeSet<usize>>> = HashMap::new();
        for (&method, params) in &self.params {
            let defs = entry.entry(method).or_default();
            for &p in params {
                defs.entry(self.nodes[p].name.clone())
                    .or_default()
                    .insert(p);
            }
        }
        let statements: Vec<usize> = self.uses.keys().copied().collect();
        let mut queue: BTreeSet<usize> = statements.iter().copied().collect();
        let mut out: HashMap<usize, HashMap<String, BTreeSet<usize>>> = HashMap::new();
        let incoming =
            |s: usize, out: &HashMap<usize, HashMap<String, BTreeSet<usize>>>, this: &Cpg| {
                let mut defs = entry
                    .get(&this.nodes[s].method)
                    .cloned()
                    .unwrap_or_default();
                // parameters only hold until something else is assigned
                if preds.contains_key(&s) {
                    defs.clear();
                }
                for p in preds.get(&s).into_iter().flatten() {
                    for (var, from) in out.get(p).into_iter().flatten() {
                        defs.entry(var.clone()).or_default().extend(from);
                    }
                }
                defs
            };
        let mut budget = statements.len().saturating_mul(12) + 1000;
        while let Some(s) = queue.pop_first() {
            if budget == 0 {
                self.truncated = true;
                break;
            }
            budget -= 1;
            let mut defs = incoming(s, &out, self);
            for var in self.defs.get(&s).into_iter().flatten() {
                defs.insert(var.clone(), BTreeSet::from([s]));
            }
            if out.get(&s) != Some(&defs) {
                out.insert(s, defs);
                queue.extend(succs.get(&s).into_iter().flatten());
            }
        }
        for &s in &statements {
            let defs = incoming(s, &out, self);
            for var in &self.uses[&s] {
                for &from in defs.get(var).into_iter().flatten() {
                    self.reaches
                        .entry((from, s))
                        .or_default()
                        .insert(var.clone());
                }
            }
        }
    }

    pub fn stats(&self) -> Stats {
        let mut nodes = BTreeMap::new();
        for n in &self.nodes {
            *nodes.entry(n.kind).or_default() += 1;
        }
        let mut languages = BTreeMap::new();
        for f in &self.files {
            if let Some(lang) = lower::language_of(f) {
                *languages.entry(lang.name().to_string()).or_default() += 1;
            }
        }
        Stats {
            files: self.files.len(),
            languages,
            nodes,
            edges: BTreeMap::from([
                ("ast", self.children.iter().map(Vec::len).sum()),
                ("cfg", self.flows.len()),
                ("cdg", self.controls.len()),
                ("ddg", self.reaches.len()),
                ("call", self.calls.len()),
            ]),
            truncated: self.truncated,
        }
    }
}

/// A function near some selected code.
#[derive(Debug, Serialize)]
pub struct Neighbor {
    pub name: String,
    pub file: String,
    pub line: usize,
    /// Calls away from the selection.
    pub depth: usize,
}

/// What surrounds selected lines: their functions, the routes that lead to them,
/// and the functions calling them or called by them.
#[derive(Debug, Default, Serialize)]
pub struct Context {
    pub methods: Vec<Neighbor>,
    pub routes: Vec<Entry>,
    pub callers: Vec<Neighbor>,
    pub callees: Vec<Neighbor>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub auth: &'static str,
    pub file: String,
    pub line: usize,
}

impl Cpg {
    pub fn context(&self, path: &str, start: usize, end: usize, symbol: &str) -> Context {
        const DEPTH: usize = 3;
        const MOST: usize = 12;
        let Some(file) = self.files.iter().position(|f| f == path) else {
            return Context::default();
        };
        let selected: BTreeSet<usize> = self
            .nodes
            .iter()
            .filter(|n| {
                n.file == file
                    && n.kind != Kind::File
                    && n.kind != Kind::Route
                    && (start..=end).contains(&n.line)
            })
            .map(|n| n.method)
            .filter(|&m| self.nodes[m].name != "<module>")
            .collect();
        let neighbor = |m: usize, depth: usize| Neighbor {
            name: self.nodes[m].name.clone(),
            file: self.files[self.nodes[m].file].clone(),
            line: self.nodes[m].line,
            depth,
        };
        let walk = |up: bool| {
            let mut seen = selected.clone();
            let mut frontier = selected.clone();
            let mut out = Vec::new();
            for depth in 1..=DEPTH {
                let next: BTreeSet<usize> = self
                    .calls
                    .iter()
                    .filter_map(|&(call, callee)| {
                        let caller = self.nodes[call].method;
                        let (from, to) = if up {
                            (callee, caller)
                        } else {
                            (caller, callee)
                        };
                        frontier.contains(&from).then_some(to)
                    })
                    .filter(|m| seen.insert(*m))
                    .collect();
                out.extend(next.iter().map(|&m| neighbor(m, depth)));
                frontier = next;
            }
            out.truncate(MOST);
            (out, seen)
        };
        let (mut callers, above) = walk(true);
        callers.retain(|c| c.name != "<module>");
        let (mut callees, _) = walk(false);
        // a selected name may call something the line range does not cover
        if !symbol.is_empty() {
            for (m, n) in self.nodes.iter().enumerate() {
                if n.kind == Kind::Method
                    && n.name == symbol
                    && !selected.contains(&m)
                    && callees.iter().all(|c| c.name != symbol)
                    && callees.len() < MOST
                {
                    callees.push(neighbor(m, 1));
                }
            }
        }
        let routes = self
            .routes
            .iter()
            .filter(|(&id, (_, handler))| {
                let n = &self.nodes[id];
                handler.is_some_and(|h| above.contains(&h))
                    || (n.file == file && (start..=end).contains(&n.line))
            })
            .take(MOST)
            .map(|(&id, &(auth, _))| {
                let n = &self.nodes[id];
                Entry {
                    name: n.name.clone(),
                    auth,
                    file: self.files[n.file].clone(),
                    line: n.line,
                }
            })
            .collect();
        Context {
            methods: selected.iter().map(|&m| neighbor(m, 0)).collect(),
            routes,
            callers,
            callees,
        }
    }
}
