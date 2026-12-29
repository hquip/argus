use super::*;
use crate::ir::{Call, Func, Param};

const BOUND: &[&str] = &[
    "RequestParam",
    "PathVariable",
    "RequestBody",
    "RequestHeader",
    "CookieValue",
    "ModelAttribute",
    "QueryParam",
    "PathParam",
    "FormParam",
    "HeaderParam",
];
const SCALAR: &[&str] = &[
    "int", "long", "short", "boolean", "float", "double", "Integer", "Long", "Short", "Boolean",
    "Float", "Double", "UUID",
];

pub fn lower(ctx: &mut Ctx, root: Node) {
    walk(ctx, root, None);
}

fn walk(ctx: &mut Ctx, n: Node, class: Option<&str>) {
    if !ctx.enter() {
        ctx.leave();
        return;
    }
    for c in named(n) {
        match c.kind() {
            "import_declaration" => {
                let text = ctx.text(c);
                let path = text
                    .trim_start_matches("import")
                    .trim_start()
                    .trim_start_matches("static ")
                    .trim_end_matches(';')
                    .trim();
                if let Some(last) = path.rsplit('.').next() {
                    ctx.module
                        .imports
                        .insert(last.to_string(), path.to_string());
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                let name = ctx.field_text(c, "name").unwrap_or_default();
                let mut supers = Vec::new();
                for part in named(c) {
                    if matches!(part.kind(), "superclass" | "super_interfaces") {
                        let text = ctx.text(part);
                        let text = text
                            .trim_start_matches("extends")
                            .trim_start_matches("implements");
                        supers.extend(text.split(',').map(|s| base_type(s.trim())));
                    }
                }
                ctx.module.supertypes.insert(name.clone(), supers);
                if let Some(body) = c.child_by_field_name("body") {
                    walk(ctx, body, Some(&name));
                }
            }
            "field_declaration" => {
                let ty = ctx.field_text(c, "type").map(|t| base_type(&t));
                for d in named(c) {
                    if d.kind() == "variable_declarator" {
                        if let (Some(class), Some(ty), Some(name)) =
                            (class, &ty, ctx.field_text(d, "name"))
                        {
                            ctx.module
                                .fields
                                .insert((class.to_string(), name), ty.clone());
                        }
                    }
                }
            }
            "method_declaration" | "constructor_declaration" => {
                if let Some(body) = c.child_by_field_name("body") {
                    let mut out = Vec::new();
                    stmts(ctx, body, &mut out);
                    let f = Func {
                        name: ctx.field_text(c, "name").unwrap_or_default(),
                        class: class.map(str::to_string),
                        params: params(ctx, c),
                        body: out,
                        line: line(c),
                        ret_type: ctx.field_text(c, "type").map(|t| base_type(&t)),
                    };
                    ctx.module.funcs.push(f);
                }
            }
            _ => walk(ctx, c, class),
        }
    }
    ctx.leave();
}

/// `java.util.List<String>` -> `List`.
fn base_type(t: &str) -> String {
    let t = t.split('<').next().unwrap_or(t);
    t.rsplit('.').next().unwrap_or(t).trim().to_string()
}

fn params(ctx: &mut Ctx, n: Node) -> Vec<Param> {
    let Some(list) = n.child_by_field_name("parameters") else {
        return vec![];
    };
    named(list)
        .into_iter()
        .map(|p| {
            let ty = ctx.field_text(p, "type").map(|t| base_type(&t));
            let name = ctx.field_text(p, "name").unwrap_or_default();
            let mut source = None;
            for m in named(p) {
                if m.kind() != "modifiers" {
                    continue;
                }
                for a in named(m) {
                    let ann = ctx.field_text(a, "name").unwrap_or_default();
                    let scalar = ty.as_deref().is_some_and(|t| SCALAR.contains(&t));
                    if BOUND.contains(&ann.as_str()) && !scalar {
                        source = Some(format!("@{ann} {name}"));
                    }
                }
            }
            Param { name, ty, source }
        })
        .collect()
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
        "local_variable_declaration" | "resource" => {
            let ty = ctx.field_text(n, "type").map(|t| base_type(&t));
            let ty = ty.filter(|t| t != "var");
            let declarators: Vec<_> = if n.kind() == "resource" {
                vec![n]
            } else {
                named(n)
                    .into_iter()
                    .filter(|c| c.kind() == "variable_declarator")
                    .collect()
            };
            for d in declarators {
                let Some(name) = ctx.field_text(d, "name") else {
                    continue;
                };
                let values = d
                    .child_by_field_name("value")
                    .map(|v| vec![expr(ctx, v)])
                    .unwrap_or_default();
                out.push(Stmt::Assign {
                    targets: vec![Expr::Ident(name)],
                    values,
                    augment: false,
                    decl_type: ty.clone(),
                    line: line(d),
                });
            }
        }
        "assignment_expression" => {
            let augment = ctx.field_text(n, "operator").as_deref() != Some("=");
            let targets = n
                .child_by_field_name("left")
                .map(|c| vec![expr(ctx, c)])
                .unwrap_or_default();
            let values = n
                .child_by_field_name("right")
                .map(|c| vec![expr(ctx, c)])
                .unwrap_or_default();
            out.push(Stmt::Assign {
                targets,
                values,
                augment,
                decl_type: None,
                line: line(n),
            });
        }
        "return_statement" => {
            let values = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            out.push(Stmt::Return(values, line(n)));
        }
        "if_statement" => {
            if let Some(c) = n.child_by_field_name("condition") {
                out.push(Stmt::Expr(expr(ctx, c)));
            }
            let then = block(ctx, n.child_by_field_name("consequence"));
            let alt = n.child_by_field_name("alternative");
            let exhaustive = alt.is_some();
            let mut branches = vec![then];
            if exhaustive {
                branches.push(block(ctx, alt));
            }
            out.push(branch(branches, exhaustive));
        }
        "switch_expression" => {
            if let Some(c) = n.child_by_field_name("condition") {
                out.push(Stmt::Expr(expr(ctx, c)));
            }
            let mut branches = Vec::new();
            if let Some(body) = n.child_by_field_name("body") {
                for group in named(body) {
                    branches.push(block(ctx, Some(group)));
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
        "enhanced_for_statement" => {
            let mut body = Vec::new();
            if let (Some(name), Some(value)) =
                (ctx.field_text(n, "name"), n.child_by_field_name("value"))
            {
                body.push(Stmt::Assign {
                    targets: vec![Expr::Ident(name)],
                    values: vec![expr(ctx, value)],
                    augment: false,
                    decl_type: ctx.field_text(n, "type").map(|t| base_type(&t)),
                    line: line(n),
                });
            }
            body.extend(block(ctx, n.child_by_field_name("body")));
            out.push(Stmt::Loop(body));
        }
        "method_invocation" | "object_creation_expression" => {
            out.push(Stmt::Expr(expr(ctx, n)));
        }
        _ => {
            for c in named(n) {
                stmts(ctx, c, out);
            }
        }
    }
    ctx.leave();
}

fn args(ctx: &mut Ctx, n: Node) -> Vec<Expr> {
    n.child_by_field_name("arguments")
        .map(|a| named(a).into_iter().map(|c| expr(ctx, c)).collect())
        .unwrap_or_default()
}

fn expr(ctx: &mut Ctx, n: Node) -> Expr {
    if !ctx.enter() {
        ctx.leave();
        return Expr::Lit(String::new());
    }
    let e = match n.kind() {
        "identifier" | "this" => Expr::Ident(ctx.text(n).to_string()),
        "field_access" => {
            let object = n.child_by_field_name("object").map(|c| expr(ctx, c));
            let field = ctx.field_text(n, "field").unwrap_or_default();
            match object {
                Some(o) => Expr::Field(Box::new(o), field),
                None => Expr::Ident(field),
            }
        }
        "method_invocation" => {
            let recv = n.child_by_field_name("object").map(|c| expr(ctx, c));
            Expr::Call(Box::new(Call {
                recv,
                name: ctx.field_text(n, "name").unwrap_or_default(),
                args: args(ctx, n),
                line: line(n),
                is_new: false,
            }))
        }
        "object_creation_expression" => Expr::Call(Box::new(Call {
            recv: None,
            name: ctx
                .field_text(n, "type")
                .map(|t| base_type(&t))
                .unwrap_or_default(),
            args: args(ctx, n),
            line: line(n),
            is_new: true,
        })),
        "lambda_expression" => {
            let mut body = Vec::new();
            if let Some(b) = n.child_by_field_name("body") {
                if b.kind() == "block" {
                    stmts(ctx, b, &mut body);
                } else {
                    body.push(Stmt::Expr(expr(ctx, b)));
                }
            }
            Expr::Closure(Box::new(Func {
                body,
                line: line(n),
                ..Default::default()
            }))
        }
        "binary_expression" => {
            let op = ctx.field_text(n, "operator").unwrap_or_default();
            let parts: Vec<_> = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            if op == "+" {
                union(parts)
            } else {
                Expr::List(vec![])
            }
        }
        k if k.ends_with("_literal") => Expr::Lit(ctx.text(n).to_string()),
        "true" | "false" | "null_literal" => Expr::Lit(ctx.text(n).to_string()),
        "cast_expression" => n
            .child_by_field_name("value")
            .map(|v| expr(ctx, v))
            .unwrap_or(Expr::Lit(String::new())),
        _ => union(named(n).into_iter().map(|c| expr(ctx, c)).collect()),
    };
    ctx.leave();
    e
}
