//! Branch conditions from the syntax tree, and their translation into
//! [`Cond`]. Two mentions of a name are the same variable only when nothing can
//! have written it in between.

use super::solve::{length_of, Cmp, Cond, Lin, StrOp, Types};
use super::{Constraint, Fact};
use std::collections::{BTreeMap, HashMap, HashSet};
use tree_sitter::Node;

const MAX_CONDITION: usize = 400;
const MAX_DEPTH: usize = 40;

/// Methods that leave their receiver unchanged.
const PURE: &[&str] = &[
    "startsWith",
    "startswith",
    "starts_with",
    "StartsWith",
    "endsWith",
    "endswith",
    "ends_with",
    "EndsWith",
    "contains",
    "Contains",
    "includes",
    "equals",
    "Equals",
    "length",
    "len",
    "size",
    "isEmpty",
    "is_empty",
    "isdigit",
    "toString",
    "charAt",
    "indexOf",
    "substring",
    "trim",
    "strip",
    "toLowerCase",
    "toUpperCase",
    "lower",
    "upper",
    "split",
    "matches",
    "hashCode",
];

#[derive(Default)]
pub(crate) struct Names {
    /// Solver variable to the name shown in a witness.
    shown: HashMap<String, String>,
}

impl Names {
    pub(crate) fn present(&self, model: BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for (var, value) in model {
            let Some(name) = self.shown.get(&var) else {
                continue;
            };
            let mut key = name.clone();
            let mut n = 2;
            while out.get(&key).is_some_and(|v| *v != value) {
                key = format!("{name}#{n}");
                n += 1;
            }
            out.insert(key, value);
        }
        out
    }
}

#[derive(Default)]
pub(crate) struct Collector {
    pub facts: Vec<Fact>,
    pub types: Types,
    pub names: Names,
    seen: HashSet<(String, usize, String)>,
    /// Variables bound across a call are renamed to the argument's.
    alias: HashMap<String, String>,
    functions: HashMap<(String, usize), Function>,
}

/// Where the names of one function may change.
#[derive(Default)]
struct Function {
    writes: HashMap<String, Vec<(usize, usize)>>,
    calls: Vec<usize>,
    loops: Vec<(usize, usize)>,
    nested: Vec<(usize, usize)>,
    locals: HashSet<String>,
    /// Declared type text of locals and parameters.
    declared: HashMap<String, String>,
}

struct Scope<'a> {
    file: &'a str,
    source: &'a str,
    key: (String, usize),
    reference_eq: bool,
}

fn is_function(kind: &str) -> bool {
    [
        "function_declaration",
        "function_definition",
        "function_item",
        "function_expression",
        "function",
        "arrow_function",
        "method_declaration",
        "method_definition",
        "constructor_declaration",
        "local_function_statement",
        "lambda_expression",
        "lambda",
        "lambda_literal",
        "closure_expression",
        "func_literal",
        "anonymous_function",
        "generator_function_declaration",
    ]
    .contains(&kind)
}

fn is_loop(kind: &str) -> bool {
    kind.starts_with("for")
        && (kind.ends_with("statement") || kind.ends_with("expression") || kind.ends_with("loop"))
        || kind.starts_with("while")
        || kind.starts_with("enhanced_for")
        || kind == "do_statement"
        || kind == "do_while_statement"
        || kind == "loop_expression"
}

fn is_call(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression"
            | "call"
            | "method_invocation"
            | "invocation_expression"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "object_creation_expression"
            | "new_expression"
    )
}

fn text<'a>(n: Node, source: &'a str) -> &'a str {
    source.get(n.byte_range()).unwrap_or_default()
}

fn children(n: Node) -> Vec<Node> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment"))
        .collect()
}

fn function_of(mut n: Node) -> Node {
    while let Some(p) = n.parent() {
        if is_function(n.kind()) {
            break;
        }
        n = p;
    }
    n
}

/// `name` of `name`, `$name`, `&name` or `mut name`.
fn identifier(n: Node, source: &str) -> Option<String> {
    let t = text(n, source)
        .trim()
        .trim_start_matches(['&', '*'])
        .trim_start_matches("mut ")
        .trim_start_matches("ref ")
        .trim_start_matches("out ");
    let first = t.chars().next()?;
    ((first.is_alphabetic() || first == '_' || first == '$')
        && t.chars().all(|c| c.is_alphanumeric() || "_$.".contains(c)))
    .then(|| t.to_string())
}

/// The targets and value of an assignment or declaration.
fn assignment<'t>(n: Node<'t>) -> Option<(Node<'t>, Option<Node<'t>>)> {
    let k = n.kind();
    if !(k.contains("assignment") || k.contains("declar") || k.starts_with("let_")) {
        return None;
    }
    if is_function(k) || k.contains("class") {
        return None;
    }
    let target = ["left", "name", "pattern", "declarator"]
        .iter()
        .find_map(|f| n.child_by_field_name(f))?;
    if target.kind().contains("declarator") {
        if let Some(inner) = assignment(target) {
            return Some(inner);
        }
    }
    let value = n
        .child_by_field_name("right")
        .or_else(|| n.child_by_field_name("value"));
    Some((target, value))
}

fn scan(n: Node, source: &str, root: usize, ext: &str, f: &mut Function, depth: usize) {
    let lang_c = matches!(ext, "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "php");
    let implicit = matches!(ext, "py" | "php");
    if depth > 200 {
        return;
    }
    let k = n.kind();
    let span = (n.start_byte(), n.end_byte());
    let mut write = |name: String| f.writes.entry(name).or_default().push(span);
    if is_loop(k) {
        f.loops.push(span);
    }
    if is_function(k) && n.start_byte() != root {
        f.nested.push(span);
    }
    if let Some((target, _)) = assignment(n) {
        let targets = if target.kind().ends_with("_list") || target.kind().ends_with("_pattern") {
            children(target)
        } else {
            vec![target]
        };
        for t in targets {
            if let Some(name) = identifier(t, source) {
                // assigning makes a name local in Python and PHP
                if k.contains("declar")
                    || k.starts_with("let_")
                    || (implicit && !name.contains('.'))
                {
                    f.locals.insert(name.clone());
                    let ty = n
                        .child_by_field_name("type")
                        .or_else(|| n.parent().and_then(|p| p.child_by_field_name("type")));
                    if let Some(ty) = ty {
                        f.declared
                            .insert(name.clone(), text(ty, source).to_string());
                    }
                }
                write(name);
            } else {
                // `a[i] = v`, `*p = v`
                let base = text(t, source).split(['[', '(']).next().unwrap_or_default();
                write(base.trim_start_matches('*').trim().to_string());
            }
        }
    }
    if k.contains("parameter") || k == "typed_default_parameter" {
        let name = n
            .child_by_field_name("name")
            .or_else(|| n.child_by_field_name("pattern"))
            .or_else(|| n.child_by_field_name("declarator"));
        if let Some(name) = name.and_then(|x| identifier(x, source)) {
            f.locals.insert(name.clone());
            if let Some(ty) = n.child_by_field_name("type") {
                f.declared.insert(name, text(ty, source).to_string());
            }
        }
    }
    if k == "identifier" && n.parent().is_some_and(|p| p.kind().ends_with("parameters")) {
        f.locals.insert(text(n, source).to_string());
    }
    // bindings that are not spelled as assignments
    if matches!(
        k,
        "for_statement"
            | "for_in_clause"
            | "for_in_statement"
            | "range_clause"
            | "named_expression"
    ) {
        if let Some(t) = n
            .child_by_field_name("left")
            .or_else(|| n.child_by_field_name("name"))
        {
            for part in std::iter::once(t).chain(children(t)) {
                if let Some(name) = identifier(part, source) {
                    write(name);
                }
            }
        }
    }
    if k == "as_pattern_target" {
        write(text(n, source).to_string());
    }
    if k.contains("update") || k == "inc_statement" || k == "dec_statement" {
        for c in children(n) {
            if let Some(name) = identifier(c, source) {
                write(name);
            }
        }
    }
    if matches!(
        k,
        "unary_expression" | "pointer_expression" | "reference_expression"
    ) {
        let t = text(n, source);
        if t.starts_with("++") || t.starts_with("--") || t.starts_with('&') {
            if let Some(name) =
                identifier(n, source).or_else(|| identifier(n.named_child(0)?, source))
            {
                write(name);
            }
        }
    }
    if is_call(k) {
        f.calls.push(n.start_byte());
        let callee = text(n, source).split('(').next().unwrap_or_default();
        if let Some((receiver, method)) = callee.rsplit_once('.') {
            if !PURE.contains(&method.trim()) {
                write(receiver.trim().to_string());
            }
        }
        // the callee may write through what it is handed
        let args = n.child_by_field_name("arguments");
        for a in args.map(children).unwrap_or_default() {
            let t = text(a, source);
            if lang_c || t.starts_with('&') || t.starts_with("ref ") || t.starts_with("out ") {
                if let Some(name) = identifier(a, source) {
                    write(name);
                }
            }
        }
    }
    let mut cursor = n.walk();
    for c in n.named_children(&mut cursor) {
        scan(c, source, root, ext, f, depth + 1);
    }
}

/// Whether control cannot continue past this statement.
fn leaves(n: Node, source: &str) -> bool {
    let k = n.kind();
    if matches!(
        k,
        "return_statement"
            | "throw_statement"
            | "raise_statement"
            | "continue_statement"
            | "break_statement"
            | "return_expression"
            | "continue_expression"
            | "break_expression"
            | "jump_expression"
            | "throw_expression"
    ) {
        return true;
    }
    if k == "if_statement" || k == "if_expression" {
        let then = n
            .child_by_field_name("consequence")
            .or_else(|| n.child_by_field_name("body"));
        let other = n.child_by_field_name("alternative");
        return then.is_some_and(|t| leaves(t, source)) && other.is_some_and(|o| leaves(o, source));
    }
    if k.contains("block")
        || k.ends_with("clause")
        || matches!(
            k,
            "compound_statement" | "statement_list" | "statements" | "expression_statement"
        )
    {
        if let Some(last) = children(n).last() {
            return leaves(*last, source);
        }
    }
    let t = text(n, source);
    [
        "die(",
        "die;",
        "exit(",
        "exit;",
        "panic(",
        "sys.exit(",
        "os.Exit(",
        "process.exit(",
        "abort(",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

impl Collector {
    fn scope<'a>(&mut self, file: &'a str, source: &'a str, node: Node) -> Scope<'a> {
        let function = function_of(node);
        let key = (file.to_string(), function.start_byte());
        let ext = file.rsplit('.').next().unwrap_or_default();
        self.functions.entry(key.clone()).or_insert_with(|| {
            let mut f = Function::default();
            scan(function, source, function.start_byte(), ext, &mut f, 0);
            f
        });
        Scope {
            file,
            source,
            key,
            reference_eq: matches!(ext, "java" | "c" | "h" | "cpp" | "cc" | "cxx" | "hpp"),
        }
    }

    /// The solver variable for `name` as read at byte `at`.
    fn variable(&mut self, scope: &Scope, name: &str, at: usize) -> String {
        let f = &self.functions[&scope.key];
        let base = name.split('.').next().unwrap_or(name);
        let mut writes: Vec<(usize, usize)> = Vec::new();
        for (written, spans) in &f.writes {
            // a write to `a` or `a.b` changes `a.b.c`
            if written == name || name.starts_with(&format!("{written}.")) {
                writes.extend(spans);
            }
        }
        let inside = |outer: &(usize, usize), p: usize| outer.0 <= p && p < outer.1;
        let unstable = writes.iter().any(|w| {
            f.loops.iter().any(|l| inside(l, at) && inside(l, w.0))
                || f.nested.iter().any(|n| inside(n, w.0) && !inside(n, at))
        });
        let mut version = if unstable {
            format!("at{at}")
        } else {
            writes.iter().filter(|w| w.1 <= at).count().to_string()
        };
        // fields and globals can be changed by any call
        if name.contains('.') || !f.locals.contains(base) {
            version.push_str(&format!("c{}", f.calls.iter().filter(|&&c| c < at).count()));
        }
        let var = format!("{}#{}:{name}@{version}", scope.file, scope.key.1);
        let var = self.alias.get(&var).cloned().unwrap_or(var);
        if let Some(ty) = f.declared.get(name) {
            let ty = ty.trim();
            if [
                "int", "long", "short", "byte", "Integer", "Long", "int32", "int64", "uint", "i32",
                "i64", "u32", "u64", "usize", "size_t", "Int",
            ]
            .contains(&ty)
            {
                self.types.ints.insert(var.clone());
            }
            if ["String", "string", "str", "&str"].contains(&ty) {
                self.types.strings.insert(var.clone());
            }
        }
        self.names
            .shown
            .entry(var.clone())
            .or_insert_with(|| name.to_string());
        var
    }

    fn push(&mut self, scope: &Scope, at: Node, text: String, kind: &str, cond: Cond) {
        let line = at.start_position().row + 1;
        if !self
            .seen
            .insert((scope.file.to_string(), line, text.clone()))
        {
            return;
        }
        self.facts.push(Fact {
            constraint: Constraint {
                file: scope.file.to_string(),
                line,
                text,
                kind: kind.to_string(),
                modeled: modeled(&cond),
            },
            cond,
        });
    }

    /// Requires `condition` to be `value`.
    fn require(&mut self, scope: &Scope, condition: Node, value: bool, kind: &str) {
        let mut inner = condition;
        while matches!(
            inner.kind(),
            "parenthesized_expression" | "condition_clause"
        ) {
            match children(inner).last() {
                Some(c) => inner = *c,
                None => break,
            }
        }
        let source = text(inner, scope.source);
        let flat = source.split_whitespace().collect::<Vec<_>>().join(" ");
        let cond = if source.len() > MAX_CONDITION {
            Cond::Opaque
        } else {
            let mut parser = Expression {
                tokens: tokens(source),
                at: 0,
                depth: 0,
                byte: inner.start_byte(),
                scope,
                collector: self,
            };
            let cond = parser.or();
            if parser.at == parser.tokens.len() {
                cond
            } else {
                Cond::Opaque
            }
        };
        let (shown, cond) = if value {
            (flat, cond)
        } else {
            (format!("!({flat})"), Cond::Not(Box::new(cond)))
        };
        self.push(scope, inner, shown, kind, cond);
    }

    /// Conditions dominating `node` within its function.
    pub(crate) fn walk(&mut self, file: &str, source: &str, node: Node) {
        let scope = self.scope(file, source, node);
        let mut child = node;
        let mut depth = 0;
        while let Some(parent) = child.parent() {
            depth += 1;
            if depth > 200 || is_function(child.kind()) {
                break;
            }
            self.enclosing(&scope, parent, child);
            self.preceding(&scope, parent, child);
            child = parent;
        }
    }

    fn enclosing(&mut self, scope: &Scope, parent: Node, child: Node) {
        let k = parent.kind();
        let condition = parent.child_by_field_name("condition");
        let within = |n: Option<Node>| {
            n.is_some_and(|n| {
                n.start_byte() <= child.start_byte() && child.end_byte() <= n.end_byte()
            })
        };
        match k {
            "if_statement" | "if_expression" => {
                let Some(condition) = condition else { return };
                if within(Some(condition)) {
                    return;
                }
                let mut cursor = parent.walk();
                let others: Vec<Node> = parent
                    .children_by_field_name("alternative", &mut cursor)
                    .collect();
                let then = parent
                    .child_by_field_name("consequence")
                    .or_else(|| parent.child_by_field_name("body"));
                let position = others.iter().position(|o| within(Some(*o)));
                if within(then) {
                    self.require(scope, condition, true, "if");
                } else if let Some(i) = position {
                    self.require(scope, condition, false, "if");
                    for o in &others[..i] {
                        if let Some(c) = o.child_by_field_name("condition") {
                            self.require(scope, c, false, "if");
                        }
                    }
                    if let Some(c) = others[i].child_by_field_name("condition") {
                        self.require(scope, c, true, "if");
                    }
                } else if then.is_none() {
                    // grammars without branch fields: condition, then, else
                    let branches: Vec<Node> = children(parent)
                        .into_iter()
                        .filter(|n| n.start_byte() >= condition.end_byte())
                        .collect();
                    if let Some(i) = branches.iter().position(|b| within(Some(*b))) {
                        self.require(scope, condition, i == 0, "if");
                    }
                }
            }
            "while_statement" | "while_expression" => {
                if let Some(c) = condition.filter(|c| !within(Some(*c))) {
                    self.require(scope, c, true, "loop");
                }
            }
            "ternary_expression" | "conditional_expression" => {
                let Some(condition) = condition else { return };
                if within(parent.child_by_field_name("consequence")) {
                    self.require(scope, condition, true, "if");
                } else if within(parent.child_by_field_name("alternative")) {
                    self.require(scope, condition, false, "if");
                }
            }
            _ => {}
        }
        if matches!(
            child.kind(),
            "switch_case"
                | "case_statement"
                | "expression_case"
                | "switch_block_statement_group"
                | "switch_section"
                | "switch_rule"
        ) {
            self.case(scope, parent, child);
        }
    }

    fn case(&mut self, scope: &Scope, body: Node, case: Node) {
        let mut switch = body;
        while !switch.kind().contains("switch")
            || switch.kind().ends_with("block")
            || switch.kind().ends_with("body")
        {
            match switch.parent() {
                Some(p) => switch = p,
                None => return,
            }
        }
        let Some(subject) = switch
            .child_by_field_name("value")
            .or_else(|| switch.child_by_field_name("condition"))
        else {
            return;
        };
        // a case reached by falling through has no condition of its own
        let ext = scope.file.rsplit('.').next().unwrap_or_default();
        if ext != "go" && case.kind() != "switch_rule" {
            if let Some(previous) = case.prev_named_sibling() {
                let ends = children(previous)
                    .last()
                    .is_some_and(|l| leaves(*l, scope.source));
                if !ends {
                    return;
                }
            }
        }
        let header = text(case, scope.source);
        let header = header.split("->").next().unwrap_or(header);
        let labels: Vec<&str> = header
            .lines()
            .map(str::trim)
            .map_while(|l| l.strip_prefix("case "))
            .map(|l| {
                let quoted = l.rfind(['"', '\'']).map_or(0, |i| i + 1);
                let end = l[quoted..].find(':').map_or(l.len(), |i| quoted + i);
                l[..end].trim()
            })
            .collect();
        if labels.is_empty() {
            return;
        }
        let subject_text = text(subject, scope.source)
            .trim_start_matches('(')
            .trim_end_matches(')');
        let shown = labels
            .iter()
            .map(|l| format!("{subject_text} == {l}"))
            .collect::<Vec<_>>()
            .join(" || ");
        let mut parser = Expression {
            tokens: tokens(&shown.replace(", ", &format!(" || {subject_text} == "))),
            at: 0,
            depth: 0,
            byte: subject.start_byte(),
            scope,
            collector: self,
        };
        let cond = parser.or();
        let cond = if parser.at == parser.tokens.len() {
            cond
        } else {
            Cond::Opaque
        };
        self.push(scope, case, shown, "switch", cond);
    }

    /// The literal assigned by an earlier statement that always runs.
    fn preceding(&mut self, scope: &Scope, parent: Node, child: Node) {
        let mut earlier = Vec::new();
        let mut sibling = child.prev_named_sibling();
        while let Some(n) = sibling {
            earlier.push(n);
            sibling = n.prev_named_sibling();
        }
        // only statement lists execute their earlier siblings first
        let k = parent.kind();
        let list = [
            "block",
            "body",
            "case",
            "section",
            "group",
            "declaration_list",
        ]
        .iter()
        .any(|p| k.contains(p))
            || matches!(
                k,
                "compound_statement"
                    | "statement_list"
                    | "statements"
                    | "module"
                    | "program"
                    | "source_file"
            );
        // a label lets control arrive from elsewhere
        if !list || earlier.iter().any(|n| n.kind() == "labeled_statement") {
            return;
        }
        for statement in earlier.into_iter().rev() {
            let mut n = statement;
            while matches!(
                n.kind(),
                "expression_statement"
                    | "local_variable_declaration"
                    | "lexical_declaration"
                    | "variable_declaration"
                    | "declaration"
            ) {
                match children(n).last() {
                    Some(c) => n = *c,
                    None => break,
                }
            }
            if matches!(n.kind(), "if_statement" | "if_expression") {
                self.guard(scope, n);
            } else if let Some((target, Some(value))) = assignment(n) {
                let simple = text(n, scope.source);
                let augmented = ["+=", "-=", "*=", "/=", "|=", "&="]
                    .iter()
                    .any(|op| simple.contains(op));
                let Some(name) = identifier(target, scope.source) else {
                    continue;
                };
                if augmented || simple.len() > MAX_CONDITION {
                    continue;
                }
                let value_text = text(value, scope.source);
                let mut parser = Expression {
                    tokens: tokens(value_text),
                    at: 0,
                    depth: 0,
                    byte: n.start_byte(),
                    scope,
                    collector: self,
                };
                let read = parser.sum();
                if parser.at != parser.tokens.len() {
                    continue;
                }
                let cond = parser.assigned(&name, statement.end_byte(), read);
                if matches!(
                    cond,
                    Cond::Lin(_) | Cond::Str(..) | Cond::Bool(_) | Cond::Not(_)
                ) {
                    let shown = format!("{name} == {value_text}");
                    self.push(scope, n, shown, "assign", cond);
                }
            }
        }
    }

    /// `if (c) return;` leaves `!c` behind.
    fn guard(&mut self, scope: &Scope, n: Node) {
        let Some(condition) = n.child_by_field_name("condition") else {
            return;
        };
        let then = n
            .child_by_field_name("consequence")
            .or_else(|| n.child_by_field_name("body"))
            .or_else(|| {
                children(n)
                    .into_iter()
                    .find(|c| c.start_byte() >= condition.end_byte())
            });
        let mut cursor = n.walk();
        let others: Vec<Node> = n
            .children_by_field_name("alternative", &mut cursor)
            .collect();
        let exits = then.is_some_and(|t| leaves(t, scope.source));
        if !exits {
            return;
        }
        self.require(scope, condition, false, "guard");
        for other in others {
            if let Some(c) = other.child_by_field_name("condition") {
                let body = other
                    .child_by_field_name("consequence")
                    .or_else(|| other.child_by_field_name("body"));
                if body.is_some_and(|b| leaves(b, scope.source)) {
                    self.require(scope, c, false, "guard");
                }
            } else {
                let inner = children(other);
                if let Some(nested) = inner.iter().find(|c| c.kind().starts_with("if_")) {
                    self.guard(scope, *nested);
                }
            }
        }
    }

    /// Makes a callee's parameters the same variables as identifier or literal
    /// arguments of the call on the caller's line.
    pub(crate) fn bind(
        &mut self,
        caller: (&str, &str, Node),
        callee: (&str, &str),
        target: Option<Node>,
    ) {
        let (file, source, at) = caller;
        let Some(target) = target else { return };
        let function = function_of(target);
        let Some(name) = function.child_by_field_name("name") else {
            return;
        };
        let name = text(name, callee.1);
        let mut statement = at;
        while let Some(p) = statement.parent() {
            if p.start_position().row != at.start_position().row {
                break;
            }
            statement = p;
        }
        let Some(call) = find_call(statement, source, name, 0) else {
            return;
        };
        let args = call
            .child_by_field_name("arguments")
            .map(children)
            .unwrap_or_default();
        let Some(parameters) = function.child_by_field_name("parameters") else {
            return;
        };
        let mut parameters = children(parameters);
        parameters.retain(|p| !matches!(text(*p, callee.1), "self" | "&self" | "cls"));
        if parameters.len() != args.len() {
            return;
        }
        let from = self.scope(file, source, at);
        let into = self.scope(callee.0, callee.1, target);
        for (parameter, argument) in parameters.into_iter().zip(args) {
            let inner = parameter
                .child_by_field_name("name")
                .or_else(|| parameter.child_by_field_name("pattern"))
                .unwrap_or(parameter);
            let Some(param) = identifier(inner, callee.1) else {
                continue;
            };
            let entry = self.variable(&into, &param, function.start_byte());
            if let Some(arg) = identifier(argument, source) {
                let value = self.variable(&from, &arg, call.start_byte());
                for ty in [&mut self.types.ints, &mut self.types.strings] {
                    if ty.contains(&entry) {
                        ty.insert(value.clone());
                    }
                }
                self.alias.insert(entry, value);
            } else if argument.kind().contains("literal")
                || matches!(argument.kind(), "integer" | "string" | "number")
            {
                let shown = format!("{param} == {}", text(argument, source));
                let mut parser = Expression {
                    tokens: tokens(&shown),
                    at: 0,
                    depth: 0,
                    byte: function.start_byte(),
                    scope: &into,
                    collector: self,
                };
                let cond = match parser.or() {
                    Cond::OneWay(c) => *c,
                    c => c,
                };
                self.push(&from, call, shown, "call", cond);
            }
        }
    }
}

fn find_call<'t>(n: Node<'t>, source: &str, name: &str, depth: usize) -> Option<Node<'t>> {
    if depth > MAX_DEPTH {
        return None;
    }
    if is_call(n.kind()) {
        let callee = text(n, source).split('(').next().unwrap_or_default();
        if callee.rsplit(['.', ':', ' ', '>']).next() == Some(name) {
            return Some(n);
        }
    }
    children(n)
        .into_iter()
        .find_map(|c| find_call(c, source, name, depth + 1))
}

fn modeled(c: &Cond) -> bool {
    match c {
        Cond::Opaque => false,
        Cond::And(p) | Cond::Or(p) => p.iter().all(modeled),
        Cond::Not(c) | Cond::OneWay(c) => modeled(c),
        _ => true,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    Int(i128),
    Str(String),
    /// A single-quoted literal.
    Char(String),
    Punct(&'static str),
    Other,
}

fn tokens(source: &str) -> Vec<Token> {
    const PUNCT: &[&str] = &[
        "===", "!==", "==", "!=", "<=", ">=", "&&", "||", "->", "::", "?.", "<", ">", "!", "+",
        "-", "*", "(", ")", ",", ".", "&",
    ];
    let mut out = Vec::new();
    let mut rest = source.trim_start();
    'next: while let Some(c) = rest.chars().next() {
        if c.is_alphabetic() || c == '_' || c == '$' {
            let end = rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(rest.len());
            out.push(Token::Name(rest[..end].to_string()));
            rest = rest[end..].trim_start();
        } else if c.is_ascii_digit() {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                .unwrap_or(rest.len());
            let number = rest[..end].replace('_', "");
            out.push(
                number
                    .trim_end_matches(['L', 'l'])
                    .parse()
                    .map_or(Token::Other, Token::Int),
            );
            rest = rest[end..].trim_start();
        } else if matches!(c, '"' | '\'' | '`') {
            let body = &rest[1..];
            let Some(end) = body.find(c) else {
                out.push(Token::Other);
                break;
            };
            let value = &body[..end];
            // escapes and interpolation are not decoded
            out.push(
                if value.contains('\\') || (c == '`' && value.contains("${")) {
                    Token::Other
                } else if c == '\'' {
                    Token::Char(value.to_string())
                } else {
                    Token::Str(value.to_string())
                },
            );
            rest = body[end + 1..].trim_start();
        } else {
            for p in PUNCT {
                if let Some(after) = rest.strip_prefix(p) {
                    out.push(Token::Punct(p));
                    rest = after.trim_start();
                    continue 'next;
                }
            }
            out.push(Token::Other);
            break;
        }
    }
    out
}

/// An operand: a number expression, a string, a path or something unmodelled.
enum Term {
    Number(BTreeMap<String, i128>, i128),
    Str(String),
    /// A variable or member, with the byte it is read at.
    Path(String),
    Null,
    Cond(Cond),
    Opaque,
}

/// Recursive descent over one condition, shared by all the languages.
struct Expression<'c, 's, 'a> {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
    byte: usize,
    scope: &'s Scope<'a>,
    collector: &'c mut Collector,
}

impl Expression<'_, '_, '_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn eat(&mut self, punct: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Punct(p)) if *p == punct);
        self.at += usize::from(found);
        found
    }

    fn word(&mut self, word: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Name(n)) if n == word);
        self.at += usize::from(found);
        found
    }

    fn or(&mut self) -> Cond {
        let mut parts = vec![self.and()];
        while self.eat("||") || self.word("or") {
            parts.push(self.and());
        }
        if parts.len() == 1 {
            parts.pop().unwrap_or(Cond::Opaque)
        } else {
            Cond::Or(parts)
        }
    }

    fn and(&mut self) -> Cond {
        let mut parts = vec![self.unary()];
        while self.eat("&&") || self.word("and") {
            parts.push(self.unary());
        }
        if parts.len() == 1 {
            parts.pop().unwrap_or(Cond::Opaque)
        } else {
            Cond::And(parts)
        }
    }

    fn unary(&mut self) -> Cond {
        if self.depth > MAX_DEPTH {
            self.at = self.tokens.len();
            return Cond::Opaque;
        }
        self.depth += 1;
        let cond = if self.eat("!") || self.word("not") {
            Cond::Not(Box::new(self.unary()))
        } else {
            self.comparison()
        };
        self.depth -= 1;
        cond
    }

    fn comparison(&mut self) -> Cond {
        let left = self.sum();
        if self.word("is") {
            let negated = self.word("not");
            let right = self.sum();
            let cond = self.equal(left, right, false);
            return if negated {
                Cond::Not(Box::new(cond))
            } else {
                cond
            };
        }
        let op = match self.peek() {
            Some(Token::Punct(p @ ("==" | "===" | "!=" | "!==" | "<" | "<=" | ">" | ">="))) => *p,
            _ => return self.truth(left),
        };
        self.at += 1;
        let right = self.sum();
        match op {
            "==" => self.equal(left, right, true),
            "===" => self.equal(left, right, false),
            "!=" => Cond::Not(Box::new(self.equal(left, right, true))),
            "!==" => Cond::Not(Box::new(self.equal(left, right, false))),
            _ => {
                let (left, right, strict) = match op {
                    "<" => (left, right, true),
                    "<=" => (left, right, false),
                    ">" => (right, left, true),
                    _ => (right, left, false),
                };
                self.linear(left, right, if strict { Cmp::Lt } else { Cmp::Le })
            }
        }
    }

    fn truth(&mut self, term: Term) -> Cond {
        match term {
            Term::Cond(c) => c,
            Term::Path(p) => Cond::Bool(self.var(&p)),
            _ => match term {
                Term::Number(t, k) if t.is_empty() => {
                    if k != 0 {
                        Cond::True
                    } else {
                        Cond::False
                    }
                }
                _ => Cond::Opaque,
            },
        }
    }

    fn var(&mut self, name: &str) -> String {
        match name {
            "true" | "True" => return "true".into(),
            "false" | "False" => return "false".into(),
            _ => {}
        }
        self.collector.variable(self.scope, name, self.byte)
    }

    /// `name == value`, with `name` as it is from byte `after` on.
    fn assigned(&mut self, name: &str, after: usize, value: Term) -> Cond {
        // operands of the value are resolved before the target moves on
        let value = match value {
            Term::Path(p) if matches!(p.as_str(), "true" | "false" | "True" | "False") => {
                Term::Path(p)
            }
            Term::Path(p) => match self.number(Term::Path(p)) {
                Some((t, k)) => Term::Number(t, k),
                None => Term::Opaque,
            },
            v => v,
        };
        self.byte = after;
        match self.equal(Term::Path(name.to_string()), value, false) {
            Cond::OneWay(c) => *c,
            c => c,
        }
    }

    fn number(&mut self, term: Term) -> Option<(BTreeMap<String, i128>, i128)> {
        match term {
            Term::Number(t, k) => Some((t, k)),
            Term::Path(p) if !matches!(p.as_str(), "true" | "false" | "True" | "False") => {
                Some(([(self.var(&p), 1)].into(), 0))
            }
            _ => None,
        }
    }

    fn linear(&mut self, left: Term, right: Term, cmp: Cmp) -> Cond {
        let (Some((mut terms, k)), Some((r, rk))) = (self.number(left), self.number(right)) else {
            return Cond::Opaque;
        };
        for (v, c) in r {
            *terms.entry(v).or_default() -= c;
        }
        Cond::Lin(Lin {
            terms,
            constant: k.saturating_sub(rk),
            cmp,
        })
    }

    /// `loose` is `==`, which compares references in some languages.
    fn equal(&mut self, left: Term, right: Term, loose: bool) -> Cond {
        match (left, right) {
            (Term::Path(p), Term::Str(s)) | (Term::Str(s), Term::Path(p)) => {
                let var = self.var(&p);
                let cond = Cond::Str(var, StrOp::Eq, s.clone());
                // `c == 'a'` compares characters
                let by_value = self.tokens.contains(&Token::Char(s.clone()));
                if loose && self.scope.reference_eq && !by_value {
                    Cond::OneWay(Box::new(cond))
                } else {
                    cond
                }
            }
            (Term::Path(p), Term::Null) | (Term::Null, Term::Path(p)) => {
                Cond::Bool(format!("{}#null", self.var(&p)))
            }
            (Term::Path(p), Term::Path(b)) | (Term::Path(b), Term::Path(p))
                if matches!(b.as_str(), "true" | "false" | "True" | "False") =>
            {
                let cond = Cond::Bool(self.var(&p));
                if b.eq_ignore_ascii_case("true") {
                    cond
                } else {
                    Cond::Not(Box::new(cond))
                }
            }
            (Term::Str(a), Term::Str(b)) => {
                if a == b {
                    Cond::True
                } else {
                    Cond::False
                }
            }
            (l, r) => self.linear(l, r, Cmp::Eq),
        }
    }

    fn sum(&mut self) -> Term {
        let mut total = self.product();
        loop {
            let sign = if self.eat("+") {
                1
            } else if self.eat("-") {
                -1
            } else {
                return total;
            };
            let next = self.product();
            total = match (self.number(total), self.number(next)) {
                (Some((mut t, k)), Some((r, rk))) => {
                    for (v, c) in r {
                        *t.entry(v).or_default() += sign * c;
                    }
                    Term::Number(t, k.saturating_add(rk.saturating_mul(sign)))
                }
                _ => Term::Opaque,
            };
        }
    }

    fn product(&mut self) -> Term {
        let mut total = self.operand();
        while self.eat("*") {
            let next = self.operand();
            total = match (total, next) {
                (Term::Number(a, k), other) if a.is_empty() => self.scaled(other, k),
                (other, Term::Number(b, k)) if b.is_empty() => self.scaled(other, k),
                _ => Term::Opaque,
            };
        }
        total
    }

    fn scaled(&mut self, term: Term, by: i128) -> Term {
        match self.number(term) {
            Some((mut t, k)) => {
                t.values_mut().for_each(|c| *c = c.saturating_mul(by));
                Term::Number(t, k.saturating_mul(by))
            }
            None => Term::Opaque,
        }
    }

    fn arguments(&mut self) -> Vec<Term> {
        let mut args = Vec::new();
        if self.eat(")") {
            return args;
        }
        loop {
            if self.depth > MAX_DEPTH {
                self.at = self.tokens.len();
                return args;
            }
            self.depth += 1;
            args.push(self.sum());
            self.depth -= 1;
            if !self.eat(",") {
                break;
            }
        }
        if !self.eat(")") {
            // something unmodelled inside: give the whole condition up
            self.at = usize::MAX;
        }
        args
    }

    fn operand(&mut self) -> Term {
        let Some(token) = self.peek().cloned() else {
            return Term::Opaque;
        };
        self.at = self.at.saturating_add(1);
        match token {
            Token::Int(n) => Term::Number(BTreeMap::new(), n),
            Token::Punct("-") => {
                let inner = self.operand();
                self.scaled(inner, -1)
            }
            Token::Punct("&") => self.operand(),
            Token::Punct("(") => {
                if self.depth > MAX_DEPTH {
                    self.at = self.tokens.len();
                    return Term::Opaque;
                }
                self.depth += 1;
                let start = self.at;
                let value = self.sum();
                let term = if self.eat(")") {
                    value
                } else {
                    self.at = start;
                    let cond = self.or();
                    self.eat(")");
                    Term::Cond(cond)
                };
                self.depth -= 1;
                term
            }
            Token::Str(s) | Token::Char(s) => {
                // `"admin".equals(role)`
                if self.eat(".") && self.word("equals") && self.eat("(") {
                    let args = self.arguments();
                    if let [Term::Path(p)] = &args[..] {
                        let var = self.var(&p.clone());
                        return Term::Cond(Cond::Str(var, StrOp::Eq, s));
                    }
                    return Term::Opaque;
                }
                Term::Str(s)
            }
            Token::Name(n) if matches!(n.as_str(), "null" | "nil" | "None" | "nullptr") => {
                Term::Null
            }
            Token::Name(n) => self.path(n),
            _ => Term::Opaque,
        }
    }

    /// A dotted name, possibly ending in a call.
    fn path(&mut self, mut name: String) -> Term {
        loop {
            if self.eat(".") || self.eat("->") || self.eat("?.") || self.eat("::") {
                match self.peek().cloned() {
                    Some(Token::Name(n)) => {
                        self.at += 1;
                        name.push('.');
                        name.push_str(&n);
                    }
                    _ => return Term::Opaque,
                }
            } else if self.eat("(") {
                let args = self.arguments();
                let term = self.call(&name, args);
                // a chain on a result is not modelled
                if self.eat(".") {
                    self.at = usize::MAX;
                }
                return term;
            } else {
                break;
            }
        }
        for suffix in [".length", ".Length"] {
            if let Some(base) = name.strip_suffix(suffix) {
                return self.length(base);
            }
        }
        Term::Path(name)
    }

    fn length(&mut self, of: &str) -> Term {
        let var = length_of(&self.var(of));
        Term::Number([(var, 1)].into(), 0)
    }

    fn string(&mut self, of: &str, op: StrOp, value: &str) -> Term {
        let var = self.var(of);
        if matches!(op, StrOp::Prefix | StrOp::Suffix) {
            self.collector.types.strings.insert(var.clone());
        }
        Term::Cond(Cond::Str(var, op, value.to_string()))
    }

    fn call(&mut self, name: &str, args: Vec<Term>) -> Term {
        let (receiver, method) = name.rsplit_once('.').unwrap_or(("", name));
        match (receiver, method, &args[..]) {
            ("", "len", [Term::Path(p)]) | ("", "strlen" | "mb_strlen", [Term::Path(p)]) => {
                self.length(&p.clone())
            }
            (r, "length" | "len" | "size", []) if !r.is_empty() => self.length(r),
            (r, "isEmpty" | "is_empty", []) if !r.is_empty() => {
                let length = self.length(r);
                Term::Cond(self.linear(length, Term::Number(BTreeMap::new(), 0), Cmp::Le))
            }
            ("strings", "HasPrefix" | "HasSuffix" | "Contains", [Term::Path(p), Term::Str(s)])
            | (
                "",
                "str_starts_with" | "str_ends_with" | "str_contains",
                [Term::Path(p), Term::Str(s)],
            ) => {
                let op = if method.ends_with("Prefix") || method.contains("starts") {
                    StrOp::Prefix
                } else if method.ends_with("Suffix") || method.contains("ends") {
                    StrOp::Suffix
                } else {
                    StrOp::Contains
                };
                self.string(&p.clone(), op, s)
            }
            ("Objects", "equals", [Term::Path(p), Term::Str(s)])
            | ("Objects", "equals", [Term::Str(s), Term::Path(p)]) => {
                self.string(&p.clone(), StrOp::Eq, s)
            }
            ("", _, _) => Term::Opaque,
            (r, "startsWith" | "startswith" | "starts_with" | "StartsWith", [Term::Str(s)]) => {
                self.string(r, StrOp::Prefix, s)
            }
            (r, "endsWith" | "endswith" | "ends_with" | "EndsWith", [Term::Str(s)]) => {
                self.string(r, StrOp::Suffix, s)
            }
            (r, "contains" | "includes" | "Contains", [Term::Str(s)]) => {
                self.string(r, StrOp::Contains, s)
            }
            (r, "equals" | "Equals", [Term::Str(s)]) => self.string(r, StrOp::Eq, s),
            _ => Term::Opaque,
        }
    }
}
