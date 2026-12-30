//! Calls that leave the project's own Java sources for code only present as
//! bytecode, traced from the methods a request or another service can call.

use super::gadgets::{ChainStep, Hierarchy};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use tree_sitter::{Node, Parser};

const MAX_DEPTH: usize = 6;
const MAX_EXITS: usize = 2000;
const MAPPINGS: &[&str] = &[
    "RequestMapping",
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
];

/// A call from project source into bytecode.
pub struct Exit {
    /// Source methods from the entrypoint to the caller.
    pub steps: Vec<ChainStep>,
    pub class: String,
    pub method: String,
    pub arguments: usize,
}

struct Call {
    /// Simple or qualified type name of the receiver; empty for the own class.
    receiver: String,
    name: String,
    arguments: usize,
    line: usize,
}

struct Method {
    name: String,
    parameters: usize,
    line: usize,
    entry: bool,
    calls: Vec<Call>,
}

struct Type {
    path: String,
    package: String,
    imports: Vec<String>,
    supertypes: Vec<String>,
    methods: Vec<Method>,
}

fn text<'s>(n: Node, source: &'s str) -> &'s str {
    &source[n.byte_range()]
}

fn field<'s>(n: Node, name: &str, source: &'s str) -> &'s str {
    n.child_by_field_name(name).map_or("", |c| text(c, source))
}

fn children(n: Node) -> Vec<Node> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor).collect()
}

fn descendants(root: Node) -> Vec<Node> {
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        out.extend(children(out[i]));
        i += 1;
    }
    out
}

fn erased(name: &str) -> String {
    name.split('<')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn annotations<'s>(n: Node, source: &'s str) -> Vec<&'s str> {
    children(n)
        .into_iter()
        .filter(|c| c.kind() == "modifiers")
        .flat_map(children)
        .filter(|a| a.kind().ends_with("annotation"))
        .map(|a| field(a, "name", source))
        .map(|a| a.rsplit('.').next().unwrap_or(a))
        .collect()
}

fn public(n: Node, source: &str) -> bool {
    children(n)
        .into_iter()
        .any(|c| c.kind() == "modifiers" && text(c, source).contains("public"))
}

/// Declared types of the fields, parameters and locals under `root`.
fn variables(root: Node, source: &str, out: &mut HashMap<String, String>) {
    for n in descendants(root) {
        match n.kind() {
            "local_variable_declaration" | "field_declaration" => {
                let declared = erased(field(n, "type", source));
                for d in children(n) {
                    if d.kind() != "variable_declarator" {
                        continue;
                    }
                    let mut of = declared.clone();
                    if of == "var" {
                        of = d
                            .child_by_field_name("value")
                            .filter(|v| v.kind() == "object_creation_expression")
                            .map_or(String::new(), |v| erased(field(v, "type", source)));
                    }
                    out.insert(field(d, "name", source).to_string(), of);
                }
            }
            "formal_parameter" | "enhanced_for_statement" | "resource" => {
                let name = field(n, "name", source).to_string();
                out.insert(name, erased(field(n, "type", source)));
            }
            _ => {}
        }
    }
}

fn calls(body: Node, source: &str, scope: &HashMap<String, String>) -> Vec<Call> {
    let mut out = Vec::new();
    for n in descendants(body) {
        let (receiver, name) = match n.kind() {
            "object_creation_expression" => (erased(field(n, "type", source)), "<init>"),
            "method_invocation" => {
                let receiver = match n.child_by_field_name("object") {
                    None => String::new(),
                    Some(o) => match o.kind() {
                        "this" => String::new(),
                        "object_creation_expression" => erased(field(o, "type", source)),
                        "identifier" => scope
                            .get(text(o, source))
                            .cloned()
                            .unwrap_or_else(|| text(o, source).to_string()),
                        "field_access" => match field(o, "object", source) {
                            "this" => scope
                                .get(field(o, "field", source))
                                .cloned()
                                .unwrap_or_default(),
                            _ => text(o, source).to_string(),
                        },
                        // the type of a chained or computed receiver is unknown
                        _ => continue,
                    },
                };
                (receiver, field(n, "name", source))
            }
            _ => continue,
        };
        out.push(Call {
            receiver,
            name: name.to_string(),
            arguments: n
                .child_by_field_name("arguments")
                .map_or(0, |a| a.named_child_count()),
            line: n.start_position().row + 1,
        });
    }
    out
}

/// Project types by dotted name.
fn index(files: &[(String, String)]) -> BTreeMap<String, Type> {
    let mut types = BTreeMap::new();
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .is_err()
    {
        return types;
    }
    for (path, source) in files {
        if !path.ends_with(".java") || path.split('/').any(|p| p == "test") {
            continue;
        }
        let Some(tree) = parser.parse(source, None) else {
            continue;
        };
        let top = children(tree.root_node());
        let named = |n: &Node| {
            let name = text(*n, source);
            let name = name.split_once(' ').map_or("", |(_, rest)| rest);
            name.trim_end_matches(';').trim().to_string()
        };
        let package = top
            .iter()
            .find(|n| n.kind() == "package_declaration")
            .map(named)
            .unwrap_or_default();
        let imports: Vec<String> = top
            .iter()
            .filter(|n| n.kind() == "import_declaration")
            .map(named)
            .collect();
        for class in descendants(tree.root_node()) {
            if !matches!(
                class.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "record_declaration"
                    | "enum_declaration"
            ) {
                continue;
            }
            let Some(body) = class.child_by_field_name("body") else {
                continue;
            };
            let service = annotations(class, source).contains(&"Service");
            let mut fields = HashMap::new();
            for member in children(body) {
                if member.kind() == "field_declaration" {
                    variables(member, source, &mut fields);
                }
            }
            let methods = children(body)
                .into_iter()
                .filter(|m| {
                    matches!(m.kind(), "method_declaration" | "constructor_declaration")
                        && m.child_by_field_name("body").is_some()
                })
                .map(|m| {
                    let mut scope = fields.clone();
                    variables(m, source, &mut scope);
                    let constructor = m.kind() == "constructor_declaration";
                    let mapped = annotations(m, source).iter().any(|a| MAPPINGS.contains(a));
                    Method {
                        name: match constructor {
                            true => "<init>".into(),
                            false => field(m, "name", source).into(),
                        },
                        parameters: m
                            .child_by_field_name("parameters")
                            .map_or(0, |p| p.named_child_count()),
                        line: m.start_position().row + 1,
                        entry: mapped || service && !constructor && public(m, source),
                        calls: m
                            .child_by_field_name("body")
                            .map(|b| calls(b, source, &scope))
                            .unwrap_or_default(),
                    }
                })
                .collect();
            let supertypes = children(class)
                .into_iter()
                .filter(|c| {
                    matches!(
                        c.kind(),
                        "superclass" | "super_interfaces" | "extends_interfaces"
                    )
                })
                .flat_map(descendants)
                .filter(|n| matches!(n.kind(), "type_identifier" | "scoped_type_identifier"))
                .map(|n| text(n, source).to_string())
                .collect();
            let simple = field(class, "name", source);
            let name = match package.as_str() {
                "" => simple.to_string(),
                p => format!("{p}.{simple}"),
            };
            types.insert(
                name,
                Type {
                    path: path.clone(),
                    package: package.clone(),
                    imports: imports.clone(),
                    supertypes,
                    methods,
                },
            );
        }
    }
    types
}

/// The dotted name `written` stands for inside `from`, if the project or the
/// bytecode has it.
fn resolve(
    written: &str,
    from: &Type,
    types: &BTreeMap<String, Type>,
    bytecode: &Hierarchy,
) -> Option<String> {
    let known = |n: &str| types.contains_key(n) || bytecode.contains(n);
    let imported = from
        .imports
        .iter()
        .find(|i| i.rsplit('.').next() == Some(written));
    if let Some(full) = imported {
        return known(full).then(|| full.clone());
    }
    let local = match from.package.as_str() {
        "" => written.to_string(),
        p => format!("{p}.{written}"),
    };
    std::iter::once(local)
        .chain(
            from.imports
                .iter()
                .filter_map(|i| Some(format!("{}{written}", i.strip_suffix('*')?))),
        )
        .chain(written.contains('.').then(|| written.to_string()))
        .find(|n| known(n))
}

/// The first ancestor of a project type that only the bytecode has.
fn inherited(name: &str, types: &BTreeMap<String, Type>, bytecode: &Hierarchy) -> Option<String> {
    let mut at = name.to_string();
    for _ in 0..MAX_DEPTH {
        let t = types.get(&at)?;
        let parent = resolve(t.supertypes.first()?, t, types, bytecode)?;
        if !types.contains_key(&parent) {
            return Some(parent);
        }
        at = parent;
    }
    None
}

/// Every first step out of the sources, shortest route per entrypoint.
pub fn exits(files: &[(String, String)], bytecode: &Hierarchy) -> Vec<Exit> {
    let types = index(files);
    let mut below: HashMap<String, Vec<&str>> = HashMap::new();
    for (name, t) in &types {
        for s in &t.supertypes {
            if let Some(parent) = resolve(s, t, &types, bytecode) {
                below.entry(parent).or_default().push(name);
            }
        }
    }
    let mut out = Vec::new();
    for (name, t) in &types {
        for (i, method) in t.methods.iter().enumerate() {
            if !method.entry {
                continue;
            }
            type Node<'a> = (&'a str, usize);
            let start: Node = (name, i);
            // where each method was reached from, and at which line
            let mut parent: HashMap<Node, Option<(Node, usize)>> = HashMap::from([(start, None)]);
            let mut queue = VecDeque::from([(start, 0)]);
            let mut seen = HashSet::new();
            while let Some((node @ (class, m), depth)) = queue.pop_front() {
                let from = &types[class];
                for call in &from.methods[m].calls {
                    let target = match call.receiver.as_str() {
                        "" => Some(class.to_string()),
                        r => resolve(r, from, &types, bytecode),
                    };
                    let Some(target) = target else {
                        continue;
                    };
                    let mut external = None;
                    if let Some((key, _)) = types.get_key_value(&target) {
                        let implementations = below.get(&target).into_iter().flatten().copied();
                        let mut declared = false;
                        for candidate in std::iter::once(key.as_str()).chain(implementations) {
                            let methods = &types[candidate].methods;
                            for (j, found) in methods.iter().enumerate() {
                                if found.name != call.name || found.parameters != call.arguments {
                                    continue;
                                }
                                declared = true;
                                let next = (candidate, j);
                                if depth < MAX_DEPTH && !parent.contains_key(&next) {
                                    parent.insert(next, Some((node, call.line)));
                                    queue.push_back((next, depth + 1));
                                }
                            }
                        }
                        // a method the project only inherits from the bytecode
                        if !declared && call.name != "<init>" {
                            external = inherited(key, &types, bytecode);
                        }
                    } else {
                        external = Some(target);
                    }
                    let Some(target) = external else {
                        continue;
                    };
                    if seen.insert((target.clone(), call.name.clone(), call.arguments)) {
                        let mut steps = Vec::new();
                        let mut at = Some((node, call.line));
                        while let Some(((c, m), line)) = at {
                            let method = &types[c].methods[m];
                            steps.push(ChainStep {
                                class: c.to_string(),
                                method: method.name.clone(),
                                origin: types[c].path.clone(),
                                line: Some(if line == 0 { method.line } else { line }),
                            });
                            at = parent[&(c, m)];
                        }
                        steps.reverse();
                        out.push(Exit {
                            steps,
                            class: target.replace('.', "/"),
                            method: call.name.clone(),
                            arguments: call.arguments,
                        });
                        if out.len() >= MAX_EXITS {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}
