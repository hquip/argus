use super::*;
use crate::ir::{Call, Func, Param};
use std::collections::HashMap;

pub fn lower(ctx: &mut Ctx, root: Node) {
    let mut top = Vec::new();
    stmts(ctx, root, &mut top);
    ctx.module.funcs.push(Func {
        name: "<module>".into(),
        body: top,
        line: 1,
        ..Default::default()
    });
}

fn module_path(s: &str) -> String {
    strip_quotes(s).trim_start_matches("node:").to_string()
}

fn import(ctx: &mut Ctx, n: Node) {
    let Some(source) = ctx.field_text(n, "source").map(|s| module_path(&s)) else {
        return;
    };
    let mut queue = named(n);
    while let Some(c) = queue.pop() {
        match c.kind() {
            "import_clause" | "named_imports" => queue.extend(named(c)),
            "identifier" => {
                let alias = ctx.text(c).to_string();
                ctx.module.imports.insert(alias, source.clone());
            }
            "namespace_import" => {
                if let Some(id) = named(c).first() {
                    let alias = ctx.text(*id).to_string();
                    ctx.module.imports.insert(alias, source.clone());
                }
            }
            "import_specifier" => {
                let name = ctx.field_text(c, "name").unwrap_or_default();
                let alias = ctx.field_text(c, "alias").unwrap_or_else(|| name.clone());
                ctx.module.imports.insert(alias, format!("{source}.{name}"));
            }
            _ => {}
        }
    }
}

/// `const x = require('m')` and `const {a, b: c} = require('m')`.
fn require(ctx: &mut Ctx, name: Node, value: Node) -> bool {
    if value.kind() != "call_expression"
        || ctx.field_text(value, "function").as_deref() != Some("require")
    {
        return false;
    }
    let Some(source) = value
        .child_by_field_name("arguments")
        .and_then(|a| named(a).first().copied())
        .map(|a| module_path(ctx.text(a)))
    else {
        return false;
    };
    if name.kind() == "identifier" {
        let alias = ctx.text(name).to_string();
        ctx.module.imports.insert(alias, source);
        return true;
    }
    for p in named(name) {
        let (key, alias) = match p.kind() {
            "pair_pattern" => (
                ctx.field_text(p, "key").unwrap_or_default(),
                ctx.field_text(p, "value").unwrap_or_default(),
            ),
            _ => (ctx.text(p).to_string(), ctx.text(p).to_string()),
        };
        ctx.module.imports.insert(alias, format!("{source}.{key}"));
    }
    true
}

fn pattern_names(ctx: &mut Ctx, n: Node, out: &mut Vec<Expr>) {
    match n.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            out.push(Expr::Ident(ctx.text(n).to_string()))
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            for c in named(n) {
                pattern_names(ctx, c, out);
            }
        }
        "pair_pattern" => {
            if let Some(v) = n.child_by_field_name("value") {
                pattern_names(ctx, v, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(l) = n.child_by_field_name("left") {
                pattern_names(ctx, l, out);
            }
        }
        _ => out.push(expr(ctx, n)),
    }
}

fn type_name(ctx: &Ctx, n: Node) -> Option<String> {
    let text = ctx.field_text(n, "type")?;
    let name = text
        .trim_start_matches(':')
        .trim()
        .split('<')
        .next()?
        .trim();
    Some(name.to_string())
}

/// `new Repo()` names the class of the value.
fn constructed(ctx: &Ctx, n: Node) -> Option<String> {
    if n.kind() != "new_expression" {
        return None;
    }
    ctx.field_text(n, "constructor")
}

/// What a class extends and implements, and the types of its members, which
/// is how NestJS wires `@Injectable()` providers into constructors.
fn class_shape(ctx: &mut Ctx, n: Node, class: &str) {
    let mut supers = Vec::new();
    let heritage = named(n)
        .into_iter()
        .filter(|c| c.kind() == "class_heritage");
    for clause in heritage.flat_map(named) {
        let parts = match clause.kind() {
            "extends_clause" | "implements_clause" => named(clause),
            _ => vec![clause],
        };
        for part in parts.into_iter().filter(|p| p.kind() != "type_arguments") {
            let text = ctx.text(part);
            supers.push(text.split('<').next().unwrap_or(text).to_string());
        }
    }
    ctx.module
        .supertypes
        .entry(class.to_string())
        .or_default()
        .extend(supers);
    let decorated = |node: Node| {
        named(node)
            .into_iter()
            .any(|c| c.kind() == "decorator" && ctx.text(c).starts_with("@Injectable"))
    };
    // `export` puts the decorator on the statement around the class
    if decorated(n) || n.parent().is_some_and(decorated) {
        ctx.module.beans.insert(class.to_string());
    }
    let Some(body) = n.child_by_field_name("body") else {
        return;
    };
    for member in named(body) {
        match member.kind() {
            "public_field_definition" | "field_definition" => {
                let name = ctx
                    .field_text(member, "name")
                    .or_else(|| ctx.field_text(member, "property"));
                let ty = type_name(ctx, member).or_else(|| {
                    member
                        .child_by_field_name("value")
                        .and_then(|v| constructed(ctx, v))
                });
                if let (Some(name), Some(ty)) = (name, ty) {
                    ctx.module.fields.insert((class.to_string(), name), ty);
                }
            }
            "method_definition"
                if ctx.field_text(member, "name").as_deref() == Some("constructor") =>
            {
                constructor_fields(ctx, member, class);
            }
            _ => {}
        }
    }
}

fn constructor_fields(ctx: &mut Ctx, n: Node, class: &str) {
    let mut typed = HashMap::new();
    if let Some(list) = n.child_by_field_name("parameters") {
        for p in named(list) {
            let (Some(name), Some(ty)) = (ctx.field_text(p, "pattern"), type_name(ctx, p)) else {
                continue;
            };
            // `private repo: Repo` declares a field as well
            let property = named(p)
                .into_iter()
                .any(|c| c.kind() == "accessibility_modifier")
                || ctx.text(p).starts_with("readonly ");
            if property {
                let key = (class.to_string(), name.clone());
                ctx.module.fields.insert(key, ty.clone());
            }
            typed.insert(name, ty);
        }
    }
    let Some(body) = n.child_by_field_name("body") else {
        return;
    };
    for statement in named(body) {
        for a in named(statement) {
            if a.kind() != "assignment_expression" {
                continue;
            }
            let left = ctx.field_text(a, "left").unwrap_or_default();
            let (Some(field), Some(right)) =
                (left.strip_prefix("this."), a.child_by_field_name("right"))
            else {
                continue;
            };
            let ty = constructed(ctx, right).or_else(|| typed.get(ctx.text(right)).cloned());
            if let Some(ty) = ty {
                let key = (class.to_string(), field.to_string());
                ctx.module.fields.insert(key, ty);
            }
        }
    }
}

fn params(ctx: &mut Ctx, n: Node) -> Vec<Param> {
    let list = n
        .child_by_field_name("parameters")
        .or_else(|| n.child_by_field_name("parameter"));
    let Some(list) = list else {
        return vec![];
    };
    let items = if list.kind() == "identifier" {
        vec![list]
    } else {
        named(list)
    };
    items
        .into_iter()
        .map(|p| {
            let pattern = p.child_by_field_name("pattern").unwrap_or(p);
            let ty = p
                .child_by_field_name("type")
                .map(|t| ctx.text(t).trim_start_matches(':').trim().to_string());
            let name = match pattern.kind() {
                "assignment_pattern" => ctx.field_text(pattern, "left").unwrap_or_default(),
                _ => ctx.text(pattern).to_string(),
            };
            // NestJS binds request data through parameter decorators.
            let source = named(p)
                .into_iter()
                .filter(|c| c.kind() == "decorator")
                .map(|c| ctx.text(c))
                .find(|d| {
                    ["@Query", "@Body", "@Param", "@Headers"]
                        .iter()
                        .any(|k| d.starts_with(k))
                })
                .map(|d| format!("{d} {name}"));
            Param {
                name,
                ty,
                source,
                line: line(p),
            }
        })
        .collect()
}

fn func(ctx: &mut Ctx, n: Node, name: String, class: Option<String>) -> Func {
    let mut body = Vec::new();
    if let Some(b) = n.child_by_field_name("body") {
        if b.kind() == "statement_block" {
            stmts(ctx, b, &mut body);
        } else {
            let line = line(b);
            body.push(Stmt::Return(vec![expr(ctx, b)], line));
        }
    }
    Func {
        name,
        class,
        params: params(ctx, n),
        body,
        line: line(n),
        ret_type: None,
        entry: false,
    }
}

fn is_function(n: Node) -> bool {
    matches!(
        n.kind(),
        "arrow_function" | "function_expression" | "generator_function"
    )
}

/// `exports.f = …` and `module.exports = { f, g() {} }` define functions other files call.
fn exported(ctx: &mut Ctx, n: Node) -> bool {
    let (Some(left), Some(right)) = (
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return false;
    };
    let target = ctx.text(left);
    let named_export = target
        .strip_prefix("module.exports.")
        .or_else(|| target.strip_prefix("exports."));
    if let Some(name) = named_export {
        if is_function(right) {
            let f = func(ctx, right, name.to_string(), None);
            ctx.module.funcs.push(f);
            return true;
        }
    }
    if target != "module.exports" || right.kind() != "object" {
        return false;
    }
    for member in named(right) {
        let f = match member.kind() {
            "method_definition" => {
                let name = ctx.field_text(member, "name").unwrap_or_default();
                func(ctx, member, name, None)
            }
            "pair" => match member.child_by_field_name("value") {
                Some(v) if is_function(v) => {
                    let name = ctx.field_text(member, "key").unwrap_or_default();
                    func(ctx, v, name, None)
                }
                _ => continue,
            },
            _ => continue,
        };
        ctx.module.funcs.push(f);
    }
    true
}

fn block(ctx: &mut Ctx, n: Option<Node>) -> Vec<Stmt> {
    let mut out = Vec::new();
    if let Some(n) = n {
        stmts(ctx, n, &mut out);
    }
    out
}

fn stmts(ctx: &mut Ctx, n: Node, out: &mut Vec<Stmt>) {
    if !ctx.enter() {
        ctx.leave();
        return;
    }
    match n.kind() {
        "import_statement" => import(ctx, n),
        "function_declaration" | "generator_function_declaration" => {
            let name = ctx.field_text(n, "name").unwrap_or_default();
            let f = func(ctx, n, name, None);
            ctx.module.funcs.push(f);
        }
        "class_declaration" => {
            let class = ctx.field_text(n, "name").unwrap_or_default();
            class_shape(ctx, n, &class);
            if let Some(body) = n.child_by_field_name("body") {
                for m in named(body) {
                    if m.kind() == "method_definition" {
                        let name = ctx.field_text(m, "name").unwrap_or_default();
                        let f = func(ctx, m, name, Some(class.clone()));
                        ctx.module.funcs.push(f);
                    }
                }
            }
        }
        "variable_declarator" => {
            let Some(name) = n.child_by_field_name("name") else {
                ctx.leave();
                return;
            };
            let value = n.child_by_field_name("value");
            if let Some(ty) = value.and_then(|v| constructed(ctx, v)) {
                let key = (String::new(), ctx.text(name).to_string());
                ctx.module.fields.insert(key, ty);
            }
            match value {
                Some(v) if require(ctx, name, v) => {}
                Some(v) if is_function(v) && name.kind() == "identifier" => {
                    let fname = ctx.text(name).to_string();
                    let f = func(ctx, v, fname, None);
                    ctx.module.funcs.push(f);
                }
                _ => {
                    let mut targets = Vec::new();
                    pattern_names(ctx, name, &mut targets);
                    let decl_type = n
                        .child_by_field_name("type")
                        .map(|t| ctx.text(t).trim_start_matches(':').trim().to_string());
                    // Every destructured name receives the whole right-hand side.
                    for t in targets {
                        out.push(Stmt::Assign {
                            targets: vec![t],
                            values: value.map(|v| vec![expr(ctx, v)]).unwrap_or_default(),
                            augment: false,
                            decl_type: decl_type.clone(),
                            line: line(n),
                        });
                    }
                }
            }
        }
        "assignment_expression" | "augmented_assignment_expression" => {
            if exported(ctx, n) {
                ctx.leave();
                return;
            }
            if let (Some(l), Some(r)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) {
                let mut targets = Vec::new();
                pattern_names(ctx, l, &mut targets);
                out.push(Stmt::Assign {
                    targets,
                    values: vec![expr(ctx, r)],
                    augment: n.kind() == "augmented_assignment_expression",
                    decl_type: None,
                    line: line(n),
                });
            }
        }
        "return_statement" => {
            let values = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            out.push(Stmt::Return(values, line(n)));
        }
        "if_statement" => {
            if let Some(c) = n.child_by_field_name("condition") {
                out.push(Stmt::Expr(expr(ctx, c)));
            }
            let mut then = block(ctx, n.child_by_field_name("consequence"));
            let condition = n.child_by_field_name("condition").map(|c| ctx.text(c));
            then.splice(
                0..0,
                condition.and_then(super::fold).map_or_else(
                    || condition.map(super::guard::checked).unwrap_or_default(),
                    |_| Vec::new(),
                ),
            );
            let alt = n.child_by_field_name("alternative");
            let mut exhaustive = alt.is_some();
            let mut branches = vec![then];
            if exhaustive {
                branches.push(block(ctx, alt));
            }
            match condition.and_then(super::fold) {
                Some(true) => {
                    branches.truncate(1);
                    exhaustive = true;
                }
                Some(false) => branches[0].clear(),
                None => {}
            }
            out.push(branch(branches, exhaustive));
            if let (Some(c), Some(t)) = (
                n.child_by_field_name("condition"),
                n.child_by_field_name("consequence"),
            ) {
                out.extend(super::guard::guard(ctx.text(c), ctx.text(t)));
            }
        }
        "switch_statement" => {
            if let Some(v) = n.child_by_field_name("value") {
                out.push(Stmt::Expr(expr(ctx, v)));
            }
            let mut branches = Vec::new();
            if let Some(body) = n.child_by_field_name("body") {
                for case in named(body) {
                    branches.push(block(ctx, Some(case)));
                }
            }
            out.push(branch(branches, false));
        }
        "for_statement" | "while_statement" | "do_statement" => {
            let mut body = Vec::new();
            for c in named(n) {
                stmts(ctx, c, &mut body);
            }
            out.push(Stmt::Loop(body));
        }
        "for_in_statement" => {
            let mut body = Vec::new();
            if let (Some(l), Some(r)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) {
                let mut targets = Vec::new();
                pattern_names(ctx, l, &mut targets);
                body.push(Stmt::Assign {
                    targets,
                    values: vec![expr(ctx, r)],
                    augment: false,
                    decl_type: None,
                    line: line(n),
                });
            }
            body.extend(block(ctx, n.child_by_field_name("body")));
            out.push(Stmt::Loop(body));
        }
        "call_expression"
        | "new_expression"
        | "await_expression"
        | "arrow_function"
        | "function_expression" => out.push(Stmt::Expr(expr(ctx, n))),
        _ => {
            for c in named(n) {
                stmts(ctx, c, out);
            }
        }
    }
    ctx.leave();
}

fn expr(ctx: &mut Ctx, n: Node) -> Expr {
    if !ctx.enter() {
        ctx.leave();
        return Expr::Lit(String::new());
    }
    let e = match n.kind() {
        "identifier" | "this" | "shorthand_property_identifier" => {
            Expr::Ident(ctx.text(n).to_string())
        }
        "member_expression" => {
            let object = n.child_by_field_name("object").map(|c| expr(ctx, c));
            let prop = ctx.field_text(n, "property").unwrap_or_default();
            match object {
                Some(o) => Expr::Field(Box::new(o), prop),
                None => Expr::Ident(prop),
            }
        }
        "call_expression" | "new_expression" => {
            let is_new = n.kind() == "new_expression";
            let function = n
                .child_by_field_name(if is_new { "constructor" } else { "function" })
                .map(|f| expr(ctx, f));
            let args = n
                .child_by_field_name("arguments")
                .map(|a| {
                    if a.kind() == "arguments" {
                        named(a).into_iter().map(|c| expr(ctx, c)).collect()
                    } else {
                        vec![expr(ctx, a)]
                    }
                })
                .unwrap_or_default();
            let (recv, name) = match function {
                Some(Expr::Field(b, name)) => (Some(*b), name),
                Some(Expr::Ident(name)) => (None, name),
                Some(other) => (Some(other), String::new()),
                None => (None, String::new()),
            };
            Expr::Call(Box::new(Call {
                recv,
                name,
                args,
                line: line(n),
                is_new,
            }))
        }
        "arrow_function" | "function_expression" | "generator_function" => {
            Expr::Closure(Box::new(func(ctx, n, String::new(), None)))
        }
        "array" => Expr::List(named(n).into_iter().map(|c| expr(ctx, c)).collect()),
        "pair" => {
            let value = n
                .child_by_field_name("value")
                .map(|v| expr(ctx, v))
                .unwrap_or(Expr::Lit(String::new()));
            Expr::Kw(
                ctx.field_text(n, "key").unwrap_or_default(),
                Box::new(value),
            )
        }
        "template_string" => {
            let parts: Vec<_> = named(n)
                .into_iter()
                .filter(|c| c.kind() == "template_substitution")
                .map(|c| expr(ctx, c))
                .collect();
            if parts.is_empty() {
                Expr::Lit(ctx.text(n).to_string())
            } else {
                union(parts)
            }
        }
        "string" | "number" | "true" | "false" | "null" | "undefined" | "regex" => {
            Expr::Lit(ctx.text(n).to_string())
        }
        "binary_expression" => {
            let op = ctx.field_text(n, "operator").unwrap_or_default();
            let parts: Vec<_> = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            if matches!(op.as_str(), "+" | "||" | "??" | "&&") {
                union(parts)
            } else {
                Expr::List(vec![])
            }
        }
        "subscript_expression"
            if n.child_by_field_name("index")
                .is_some_and(|k| k.kind() == "string") =>
        {
            let base = n.child_by_field_name("object").map(|c| expr(ctx, c));
            let key = n
                .child_by_field_name("index")
                .and_then(|k| super::key_of(ctx.text(k)));
            match (base, key) {
                (Some(b), Some(key)) => Expr::Field(Box::new(b), key),
                (b, _) => union(b.into_iter().collect()),
            }
        }
        _ => union(named(n).into_iter().map(|c| expr(ctx, c)).collect()),
    };
    ctx.leave();
    e
}
