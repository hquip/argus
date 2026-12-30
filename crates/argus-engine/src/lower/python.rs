use super::*;
use crate::ir::{Call, Func, Param};

const SCALAR: &[&str] = &["int", "float", "bool", "UUID"];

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

fn import(ctx: &mut Ctx, n: Node) {
    let from = ctx.field_text(n, "module_name");
    let mut cursor = n.walk();
    let names: Vec<_> = n.children_by_field_name("name", &mut cursor).collect();
    for name in names {
        let (path, alias) = if name.kind() == "aliased_import" {
            let path = ctx.field_text(name, "name").unwrap_or_default();
            (path, ctx.field_text(name, "alias").unwrap_or_default())
        } else {
            let path = ctx.text(name).to_string();
            let alias = match &from {
                Some(_) => path.clone(),
                None => path.split('.').next().unwrap_or_default().to_string(),
            };
            let path = match &from {
                Some(_) => path,
                None => alias.clone(),
            };
            (path, alias)
        };
        let full = match &from {
            Some(m) => format!("{}.{path}", m.trim_start_matches('.')),
            None => path,
        };
        ctx.module.imports.insert(alias, full);
    }
}

/// FastAPI injects these; everything else in a route signature is bound from the request.
const INJECTED: &[&str] = &[
    "Request",
    "Response",
    "Session",
    "AsyncSession",
    "BackgroundTasks",
    "WebSocket",
];

fn func(ctx: &mut Ctx, n: Node, class: Option<String>, route: Option<String>) -> Func {
    let entry = route.is_some();
    let fastapi = ctx
        .module
        .imports
        .values()
        .any(|v| v == "fastapi" || v.starts_with("fastapi."));
    let mut params = Vec::new();
    if let Some(list) = n.child_by_field_name("parameters") {
        for p in named(list) {
            let name = match p.kind() {
                "identifier" => ctx.text(p).to_string(),
                "default_parameter" | "typed_default_parameter" => {
                    ctx.field_text(p, "name").unwrap_or_default()
                }
                _ => named(p)
                    .first()
                    .map(|c| ctx.text(*c).to_string())
                    .unwrap_or_default(),
            };
            if class.is_some() && params.is_empty() && (name == "self" || name == "cls") {
                continue;
            }
            let ty = ctx.field_text(p, "type");
            let scalar = ty.as_deref().is_some_and(|t| SCALAR.contains(&t));
            let source = match &route {
                // Flask path converters such as `<int:id>` are validated by the framework.
                Some(r)
                    if !scalar
                        && name != "request"
                        && !r.contains(&format!("int:{name}"))
                        && (r.contains(&format!("<{name}>"))
                            || r.contains(&format!("string:{name}>"))
                            || r.contains(&format!("path:{name}>"))
                            || r.contains(&format!("{{{name}}}"))) =>
                {
                    Some(format!("路由参数 {name}"))
                }
                Some(_)
                    if fastapi
                        && !scalar
                        && name != "request"
                        && !ty.as_deref().is_some_and(|t| INJECTED.contains(&t))
                        && !ctx.text(p).contains("Depends(") =>
                {
                    Some(format!("FastAPI 请求参数 {name}"))
                }
                _ => None,
            };
            params.push(Param {
                name,
                ty,
                source,
                line: line(p),
            });
        }
    }
    let mut body = Vec::new();
    if let Some(b) = n.child_by_field_name("body") {
        stmts(ctx, b, &mut body);
    }
    Func {
        name: ctx.field_text(n, "name").unwrap_or_default(),
        class,
        params,
        body,
        line: line(n),
        ret_type: ctx.field_text(n, "return_type"),
        entry,
    }
}

fn definition(ctx: &mut Ctx, n: Node, class: Option<String>, route: Option<String>) {
    match n.kind() {
        "decorated_definition" => {
            let route = named(n)
                .into_iter()
                .filter(|c| c.kind() == "decorator")
                .map(|c| ctx.text(c).to_string())
                .find(|t| {
                    [".route(", ".get(", ".post(", ".put(", ".delete(", ".patch("]
                        .iter()
                        .any(|m| t.contains(m))
                });
            if let Some(d) = n.child_by_field_name("definition") {
                definition(ctx, d, class, route);
            }
        }
        "function_definition" => {
            let f = func(ctx, n, class, route);
            ctx.module.funcs.push(f);
        }
        "class_definition" => {
            let name = ctx.field_text(n, "name").unwrap_or_default();
            let supers = n
                .child_by_field_name("superclasses")
                .map(|s| {
                    named(s)
                        .into_iter()
                        .map(|c| ctx.text(c).to_string())
                        .collect()
                })
                .unwrap_or_default();
            ctx.module.supertypes.insert(name.clone(), supers);
            if let Some(body) = n.child_by_field_name("body") {
                for c in named(body) {
                    definition(ctx, c, Some(name.clone()), None);
                }
            }
        }
        _ => {}
    }
}

fn block(ctx: &mut Ctx, n: Option<Node>) -> Vec<Stmt> {
    let mut out = Vec::new();
    if let Some(n) = n {
        stmts(ctx, n, &mut out);
    }
    out
}

fn assign(targets: Vec<Expr>, value: Expr, augment: bool, line: usize) -> Stmt {
    Stmt::Assign {
        targets,
        values: vec![value],
        augment,
        decl_type: None,
        line,
    }
}

fn targets(ctx: &mut Ctx, n: Node) -> Vec<Expr> {
    match n.kind() {
        "pattern_list" | "tuple_pattern" => named(n).into_iter().map(|c| expr(ctx, c)).collect(),
        _ => vec![expr(ctx, n)],
    }
}

fn literal_key(ctx: &Ctx, n: Node, field: &str) -> Option<String> {
    let key = n.child_by_field_name(field)?;
    (key.kind() == "string")
        .then(|| super::key_of(ctx.text(key)))
        .flatten()
}

fn stmts(ctx: &mut Ctx, n: Node, out: &mut Vec<Stmt>) {
    if !ctx.enter() {
        ctx.leave();
        return;
    }
    match n.kind() {
        "import_statement" | "import_from_statement" => import(ctx, n),
        "function_definition" | "class_definition" | "decorated_definition" => {
            definition(ctx, n, None, None)
        }
        "assignment" | "augmented_assignment" => {
            if let (Some(l), Some(r)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) {
                let t = targets(ctx, l);
                let v = expr(ctx, r);
                out.push(assign(t, v, n.kind() == "augmented_assignment", line(n)));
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
            let condition = n.child_by_field_name("condition").map(|c| ctx.text(c));
            let constant = condition.and_then(super::fold);
            let mut then = block(ctx, n.child_by_field_name("consequence"));
            then.splice(
                0..0,
                condition.map(super::guard::checked).unwrap_or_default(),
            );
            if constant == Some(false) {
                then.clear();
            }
            let mut branches = vec![then];
            let mut exhaustive = false;
            for c in named(n) {
                if constant == Some(true) {
                    exhaustive = true;
                } else if c.kind() == "elif_clause" {
                    branches.push(block(ctx, c.child_by_field_name("consequence")));
                } else if c.kind() == "else_clause" {
                    exhaustive = true;
                    branches.push(block(ctx, c.child_by_field_name("body")));
                }
            }
            out.push(branch(branches, exhaustive));
            if let (Some(c), Some(t)) = (
                n.child_by_field_name("condition"),
                n.child_by_field_name("consequence"),
            ) {
                out.extend(super::guard::guard(ctx.text(c), ctx.text(t)));
            }
        }
        "for_statement" => {
            let mut body = Vec::new();
            if let (Some(l), Some(r)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) {
                let t = targets(ctx, l);
                let v = expr(ctx, r);
                body.push(assign(t, v, false, line(n)));
            }
            body.extend(block(ctx, n.child_by_field_name("body")));
            out.push(Stmt::Loop(body));
        }
        "while_statement" => {
            out.push(Stmt::Loop(block(ctx, n.child_by_field_name("body"))));
        }
        "with_item" => {
            for c in named(n) {
                if c.kind() == "as_pattern" {
                    let parts = named(c);
                    if parts.len() == 2 {
                        let v = expr(ctx, parts[0]);
                        let t = Expr::Ident(ctx.text(parts[1]).to_string());
                        out.push(assign(vec![t], v, false, line(c)));
                    }
                } else {
                    out.push(Stmt::Expr(expr(ctx, c)));
                }
            }
        }
        "expression_statement" => {
            for c in named(n) {
                if matches!(c.kind(), "assignment" | "augmented_assignment") {
                    stmts(ctx, c, out);
                } else {
                    out.push(Stmt::Expr(expr(ctx, c)));
                }
            }
        }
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
        "identifier" => Expr::Ident(ctx.text(n).to_string()),
        "attribute" => {
            let object = n.child_by_field_name("object").map(|c| expr(ctx, c));
            let attr = ctx.field_text(n, "attribute").unwrap_or_default();
            match object {
                Some(o) => Expr::Field(Box::new(o), attr),
                None => Expr::Ident(attr),
            }
        }
        "call" => {
            let args = n
                .child_by_field_name("arguments")
                .map(|a| {
                    if a.kind() == "argument_list" {
                        named(a).into_iter().map(|c| expr(ctx, c)).collect()
                    } else {
                        vec![expr(ctx, a)]
                    }
                })
                .unwrap_or_default();
            let (recv, name) = match n.child_by_field_name("function").map(|f| expr(ctx, f)) {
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
                is_new: false,
            }))
        }
        "keyword_argument" => {
            let value = n
                .child_by_field_name("value")
                .map(|v| expr(ctx, v))
                .unwrap_or(Expr::Lit(String::new()));
            Expr::Kw(
                ctx.field_text(n, "name").unwrap_or_default(),
                Box::new(value),
            )
        }
        "list" | "tuple" => Expr::List(named(n).into_iter().map(|c| expr(ctx, c)).collect()),
        "string" | "concatenated_string" => {
            let parts: Vec<_> = named(n)
                .into_iter()
                .filter(|c| matches!(c.kind(), "interpolation" | "string"))
                .map(|c| expr(ctx, c))
                .collect();
            if parts.is_empty() {
                Expr::Lit(ctx.text(n).to_string())
            } else {
                union(parts)
            }
        }
        "integer" | "float" | "true" | "false" | "none" => Expr::Lit(ctx.text(n).to_string()),
        "comparison_operator" | "not_operator" => {
            Expr::List(named(n).into_iter().map(|_| Expr::List(vec![])).collect())
        }
        "subscript" if literal_key(ctx, n, "subscript").is_some() => {
            let base = n.child_by_field_name("value").map(|c| expr(ctx, c));
            match (base, literal_key(ctx, n, "subscript")) {
                (Some(b), Some(key)) => Expr::Field(Box::new(b), key),
                _ => Expr::Lit(String::new()),
            }
        }
        "pair" if literal_key(ctx, n, "key").is_some() => {
            let value = n
                .child_by_field_name("value")
                .map(|v| expr(ctx, v))
                .unwrap_or(Expr::Lit(String::new()));
            Expr::Kw(
                ctx.field_text(n, "key").unwrap_or_default(),
                Box::new(value),
            )
        }
        _ => union(named(n).into_iter().map(|c| expr(ctx, c)).collect()),
    };
    ctx.leave();
    e
}
