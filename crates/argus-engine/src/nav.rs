//! Source navigation for manual audits: text search over the scanned files, and
//! symbol definitions and references from the tree-sitter parse trees. Names are
//! matched as written; types are not resolved.

use crate::{callgraph, lower};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use std::io;
use tree_sitter::{Node, Parser};

const NAME: &str = "name_match";
const EXACT: &str = "exact";
const MAX_HITS: usize = 500;
const MAX_SYMBOLS: usize = 5000;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// One line of one file, with the columns (in characters) of the first match.
#[derive(Debug, Serialize)]
pub struct Hit {
    pub line: usize,
    pub start: usize,
    pub end: usize,
    pub snippet: String,
}

#[derive(Debug, Serialize)]
pub struct FileHits {
    pub file: String,
    pub hits: Vec<Hit>,
}

#[derive(Debug, Serialize)]
pub struct Found {
    pub files: Vec<FileHits>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Default)]
pub struct Query<'a> {
    pub text: &'a str,
    pub regex: bool,
    pub case_sensitive: bool,
    /// `*` stays within a directory, `**` does not; without `/`, matches names.
    pub path_glob: &'a str,
}

fn glob(pattern: &str) -> io::Result<Regex> {
    let mut out = String::from(if pattern.contains('/') { "^" } else { "(^|/)" });
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' if chars.next_if_eq(&'*').is_some() => {
                // `**/` also matches no directory at all
                out.push_str(if chars.next_if_eq(&'/').is_some() {
                    "(.*/)?"
                } else {
                    ".*"
                });
            }
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            c => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    out.push('$');
    Regex::new(&out).map_err(|_| invalid("路径过滤无效"))
}

/// At most 300 characters of `line`, starting shortly before `column`.
fn excerpt(line: &str, column: usize) -> (String, usize) {
    let skip = column.saturating_sub(80);
    (line.chars().skip(skip).take(300).collect(), skip)
}

pub fn search(files: &[(String, String)], query: &Query) -> io::Result<Found> {
    if query.text.is_empty() || query.text.len() > 500 {
        return Err(invalid("请输入 1 到 500 个字符的搜索内容"));
    }
    let pattern = if query.regex {
        query.text.to_string()
    } else {
        regex::escape(query.text)
    };
    let pattern = RegexBuilder::new(&pattern)
        .case_insensitive(!query.case_sensitive)
        .size_limit(1 << 20)
        .build()
        .map_err(|_| invalid("正则表达式无效或过于复杂"))?;
    let paths = match query.path_glob.trim() {
        "" => None,
        g => Some(glob(g)?),
    };
    let mut found = Found {
        files: Vec::new(),
        total: 0,
        truncated: false,
    };
    for (path, text) in files {
        if paths.as_ref().is_some_and(|p| !p.is_match(path)) {
            continue;
        }
        let mut hits = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let Some(m) = pattern.find(line) else {
                continue;
            };
            if found.total == MAX_HITS {
                found.truncated = true;
                break;
            }
            let column = line[..m.start()].chars().count();
            let (snippet, skipped) = excerpt(line, column);
            let start = column - skipped;
            let end = (start + m.as_str().chars().count()).min(snippet.chars().count());
            hits.push(Hit {
                line: i + 1,
                start,
                end,
                snippet,
            });
            found.total += 1;
        }
        if !hits.is_empty() {
            found.files.push(FileHits {
                file: path.clone(),
                hits,
            });
        }
        if found.truncated {
            break;
        }
    }
    Ok(found)
}

/// A function, method, type or module.
#[derive(Clone, Debug, Serialize)]
pub struct Symbol {
    pub name: String,
    pub kind: &'static str,
    pub file: String,
    pub line: usize,
    /// The enclosing definition, empty at top level.
    pub container: String,
    pub snippet: String,
    /// `exact` when the call graph ties it to the code being read, else `name_match`.
    #[serde(rename = "match")]
    pub matched: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct Reference {
    pub file: String,
    pub line: usize,
    pub call: bool,
    /// The function or type the reference sits in.
    pub caller: String,
    pub snippet: String,
    #[serde(rename = "match")]
    pub matched: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Navigation {
    pub symbol: String,
    /// Those in the asking file come first.
    pub definitions: Vec<Symbol>,
    pub references: Vec<Reference>,
    pub truncated: bool,
}

pub(crate) fn kind_of(node: Node) -> Option<&'static str> {
    let kind = node.kind();
    let function = [
        "function_declaration",
        "function_definition",
        "function_item",
        "function_signature_item",
        "method_declaration",
        "method_definition",
        "constructor_declaration",
        "local_function_statement",
        "generator_function_declaration",
    ];
    let types = [
        "class_declaration",
        "class_definition",
        "class_specifier",
        "struct_specifier",
        "struct_item",
        "struct_declaration",
        "enum_declaration",
        "enum_specifier",
        "enum_item",
        "interface_declaration",
        "record_declaration",
        "trait_item",
        "trait_declaration",
        "object_declaration",
        "type_spec",
        "type_alias_declaration",
        "type_definition",
        "namespace_declaration",
        "mod_item",
        "macro_definition",
        "preproc_function_def",
    ];
    if function.contains(&kind) {
        return Some("function");
    }
    if types.contains(&kind) {
        // `struct foo x;` in C only names the type
        let used = matches!(
            kind,
            "struct_specifier" | "enum_specifier" | "class_specifier"
        ) && node.child_by_field_name("body").is_none();
        return (!used).then_some("type");
    }
    // `const handler = () => {}`
    if kind == "variable_declarator"
        && node
            .child_by_field_name("value")
            .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"))
    {
        return Some("function");
    }
    None
}

pub(crate) fn is_name(node: Node) -> bool {
    let kind = node.kind();
    node.child_count() == 0 && (kind.ends_with("identifier") || matches!(kind, "name" | "constant"))
}

/// The identifier that names a definition.
pub(crate) fn name_node(node: Node) -> Option<Node> {
    if let Some(name) = node.child_by_field_name("name") {
        return Some(name);
    }
    // C and C++ bury the name in nested declarators
    let mut at = node.child_by_field_name("declarator")?;
    loop {
        if is_name(at) {
            return Some(at);
        }
        at = at
            .child_by_field_name("declarator")
            .or_else(|| at.child_by_field_name("name"))
            .or_else(|| at.named_child(0))?;
    }
}

/// Whether the name is what a call or construction invokes.
fn is_call(node: Node) -> bool {
    let mut at = node;
    for _ in 0..3 {
        let Some(parent) = at.parent() else {
            return false;
        };
        let kind = parent.kind();
        if kind.contains("call")
            || kind.contains("invocation")
            || kind.contains("creation")
            || kind == "new_expression"
        {
            let callee = ["function", "name", "constructor", "type", "method", "macro"]
                .iter()
                .find_map(|f| parent.child_by_field_name(f))
                .or_else(|| parent.named_child(0));
            // `a` in `a.b()` is not what is called
            return callee.is_some_and(|c| {
                c.start_byte() <= node.start_byte() && node.end_byte() == c.end_byte()
            });
        }
        // only the member part of `a.b.c(…)` is being called
        let last = parent.named_child(parent.named_child_count().saturating_sub(1) as u32);
        if last.map(|n| n.id()) != Some(at.id()) {
            return false;
        }
        at = parent;
    }
    false
}

/// Visits every node with the names of the definitions around it.
fn walk(files: &[(String, String)], keep: impl Fn(&str) -> bool, mut visit: impl Visitor) {
    for (path, text) in files {
        let Some(grammar) = lower::grammar(path) else {
            continue;
        };
        if !keep(text) {
            continue;
        }
        let mut parser = Parser::new();
        if parser.set_language(&grammar).is_err() {
            continue;
        }
        let Some(tree) = parser.parse(text, None) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        // (node, depth of `scopes` outside it)
        let mut stack = vec![(tree.root_node(), 0)];
        let mut scopes: Vec<&str> = Vec::new();
        while let Some((node, depth)) = stack.pop() {
            scopes.truncate(depth);
            let line = node.start_position().row;
            let snippet = lines.get(line).map_or("", |l| l.trim());
            visit.node(path, text, node, &scopes, snippet);
            if kind_of(node).is_some() {
                if let Some(name) = name_node(node) {
                    scopes.push(&text[name.byte_range()]);
                }
            }
            let inside = scopes.len();
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev().map(|c| (c, inside)));
        }
    }
}

trait Visitor {
    fn node(&mut self, path: &str, text: &str, node: Node, scopes: &[&str], snippet: &str);
}

fn symbol(path: &str, text: &str, node: Node, scopes: &[&str], snippet: &str) -> Option<Symbol> {
    let kind = kind_of(node)?;
    let name = name_node(node)?;
    Some(Symbol {
        name: text[name.byte_range()].to_string(),
        kind,
        file: path.to_string(),
        line: name.start_position().row + 1,
        container: scopes.join("."),
        snippet: excerpt(snippet, 0).0,
        matched: NAME,
    })
}

struct Outline(Vec<Symbol>);

impl Visitor for &mut Outline {
    fn node(&mut self, path: &str, text: &str, node: Node, scopes: &[&str], snippet: &str) {
        if self.0.len() < MAX_SYMBOLS {
            self.0.extend(symbol(path, text, node, scopes, snippet));
        }
    }
}

/// Definitions in `file`, or everywhere.
pub fn symbols(files: &[(String, String)], file: Option<&str>) -> Vec<Symbol> {
    let mut out = Outline(Vec::new());
    match file {
        Some(file) => {
            let one: Vec<_> = files.iter().filter(|f| f.0 == file).cloned().collect();
            walk(&one, |_| true, &mut out);
        }
        None => walk(files, |_| true, &mut out),
    }
    out.0
}

struct Lookup<'a> {
    symbol: &'a str,
    found: Navigation,
}

impl Visitor for &mut Lookup<'_> {
    fn node(&mut self, path: &str, text: &str, node: Node, scopes: &[&str], snippet: &str) {
        if kind_of(node).is_some() {
            if let Some(s) = symbol(path, text, node, scopes, snippet) {
                if s.name == self.symbol && self.found.definitions.len() < MAX_HITS {
                    self.found.definitions.push(s);
                }
            }
        }
        if !is_name(node) || &text[node.byte_range()] != self.symbol {
            return;
        }
        // the name in its own definition is not a use of it
        let mut up = node;
        for _ in 0..4 {
            let Some(parent) = up.parent() else { break };
            if kind_of(parent).is_some() && name_node(parent).map(|n| n.id()) == Some(node.id()) {
                return;
            }
            up = parent;
        }
        if self.found.references.len() == MAX_HITS {
            self.found.truncated = true;
            return;
        }
        self.found.references.push(Reference {
            file: path.to_string(),
            line: node.start_position().row + 1,
            call: is_call(node),
            caller: scopes.join("."),
            snippet: excerpt(snippet, 0).0,
            matched: NAME,
        });
    }
}

/// Where `symbol` is defined and used; `from` and `line` are what is being read.
pub fn navigate(files: &[(String, String)], from: &str, line: usize, symbol: &str) -> Navigation {
    navigate_with(files, || callgraph::Graph::new(files), from, line, symbol)
}

/// [`navigate`] with a call graph the caller may already have.
pub fn navigate_with<G: std::borrow::Borrow<callgraph::Graph>>(
    files: &[(String, String)],
    graph: impl FnOnce() -> G,
    from: &str,
    line: usize,
    symbol: &str,
) -> Navigation {
    let mut lookup = Lookup {
        symbol,
        found: Navigation {
            symbol: symbol.to_string(),
            definitions: Vec::new(),
            references: Vec::new(),
            truncated: false,
        },
    };
    if !symbol.is_empty() {
        walk(files, |text| text.contains(symbol), &mut lookup);
    }
    let mut found = lookup.found;
    if !found.definitions.is_empty() {
        rank(&mut found, graph().borrow(), from, line);
    }
    found
        .definitions
        .sort_by_key(|d| (d.matched != EXACT, d.file != from, d.line.abs_diff(line)));
    found.references.sort_by_key(|r| r.matched != EXACT);
    found
}

/// Marks what the call graph can prove: the definitions the line being read
/// means, and the calls that resolve to them.
fn rank(found: &mut Navigation, graph: &callgraph::Graph, from: &str, line: usize) {
    let mut exact: Vec<usize> = graph
        .targets(from, line, &found.symbol)
        .into_iter()
        .filter_map(|(file, at)| named_at(&found.definitions, file, at))
        .collect();
    exact.extend(
        found
            .definitions
            .iter()
            .position(|d| d.file == from && d.line == line),
    );
    for &i in &exact {
        found.definitions[i].matched = EXACT;
    }
    for r in &mut found.references {
        let resolves = graph
            .targets(&r.file, r.line, &found.symbol)
            .into_iter()
            .filter_map(|(file, at)| named_at(&found.definitions, file, at))
            .any(|i| exact.is_empty() || exact.contains(&i));
        if r.call && resolves {
            r.matched = EXACT;
        }
    }
}

/// The definition named at or just below the line where its function starts,
/// which may be an annotation.
fn named_at(definitions: &[Symbol], file: &str, start: usize) -> Option<usize> {
    definitions
        .iter()
        .enumerate()
        .filter(|(_, d)| d.file == file && (start..=start + 10).contains(&d.line))
        .min_by_key(|(_, d)| d.line)
        .map(|(i, _)| i)
}
