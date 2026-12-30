use super::*;
use crate::ir::{Call, Func, Param};

pub fn lower(ctx: &mut Ctx, root: Node) {
    for n in named(root) {
        match n.kind() {
            "import_declaration" => imports(ctx, n),
            "type_declaration" => struct_fields(ctx, n),
            "function_declaration" | "method_declaration" => {
                let f = func(ctx, n);
                ctx.module.funcs.push(f);
            }
            "var_declaration" => {
                // package-level variables carry no request data
            }
            _ => {}
        }
    }
}

fn imports(ctx: &mut Ctx, n: Node) {
    for c in named(n) {
        match c.kind() {
            "import_spec_list" => imports(ctx, c),
            "import_spec" => {
                let Some(path) = ctx.field_text(c, "path").map(|p| strip_quotes(&p)) else {
                    continue;
                };
                let mut parts = path.rsplit('/');
                let mut last = parts.next().unwrap_or_default();
                // `github.com/x/echo/v4` is referred to as `echo`
                if last.len() > 1 && last.starts_with('v') && last[1..].parse::<u32>().is_ok() {
                    last = parts.next().unwrap_or(last);
                }
                let alias = ctx
                    .field_text(c, "name")
                    .unwrap_or_else(|| last.to_string());
                ctx.module.imports.insert(alias, path);
            }
            _ => {}
        }
    }
}

fn struct_fields(ctx: &mut Ctx, n: Node) {
    for spec in named(n) {
        let (Some(name), Some(ty)) = (
            ctx.field_text(spec, "name"),
            spec.child_by_field_name("type"),
        ) else {
            continue;
        };
        if ty.kind() == "interface_type" {
            for method in named(ty) {
                let Some(method_name) = ctx.field_text(method, "name") else {
                    continue;
                };
                let params = params(ctx, method, "parameters");
                ctx.module.declarations.push(Func {
                    name: method_name,
                    class: Some(name.clone()),
                    params,
                    body: Vec::new(),
                    line: line(method),
                    ret_type: ctx.field_text(method, "result"),
                    entry: false,
                });
            }
        }
        if ty.kind() != "struct_type" {
            continue;
        }
        for list in named(ty) {
            for field in named(list) {
                let Some(t) = ctx.field_text(field, "type") else {
                    continue;
                };
                let mut cursor = field.walk();
                for fname in field.children_by_field_name("name", &mut cursor) {
                    let key = (name.clone(), ctx.text(fname).to_string());
                    ctx.module.fields.insert(key, t.clone());
                }
            }
        }
    }
}

fn params(ctx: &mut Ctx, n: Node, field: &str) -> Vec<Param> {
    let mut out = Vec::new();
    let Some(list) = n.child_by_field_name(field) else {
        return out;
    };
    for decl in named(list) {
        let ty = ctx.field_text(decl, "type");
        let mut cursor = decl.walk();
        let names: Vec<_> = decl.children_by_field_name("name", &mut cursor).collect();
        if names.is_empty() {
            out.push(Param {
                name: "_".into(),
                ty: ty.clone(),
                source: None,
                line: line(decl),
            });
        }
        for name in names {
            out.push(Param {
                name: ctx.text(name).to_string(),
                ty: ty.clone(),
                source: None,
                line: line(decl),
            });
        }
    }
    out
}

fn func(ctx: &mut Ctx, n: Node) -> Func {
    let receiver = params(ctx, n, "receiver").into_iter().next();
    let class = receiver
        .as_ref()
        .and_then(|r| r.ty.as_ref())
        .map(|t| t.trim_start_matches('*').to_string());
    let mut body = Vec::new();
    // Bind the receiver as a typed local so that `s.db` resolves through struct fields.
    if let Some(r) = receiver {
        body.push(Stmt::Assign {
            targets: vec![Expr::Ident(r.name)],
            values: vec![],
            augment: false,
            decl_type: r.ty,
            line: line(n),
        });
    }
    if let Some(b) = n.child_by_field_name("body") {
        stmts(ctx, b, &mut body);
    }
    let ret_type = n.child_by_field_name("result").map(|r| {
        let text = ctx.text(r);
        text.trim_start_matches('(')
            .split(',')
            .next()
            .unwrap_or_default()
            .trim_end_matches(')')
            .to_string()
    });
    Func {
        name: ctx.field_text(n, "name").unwrap_or_default(),
        class,
        params: params(ctx, n, "parameters"),
        body,
        line: line(n),
        ret_type,
        entry: false,
    }
}

fn block(ctx: &mut Ctx, n: Option<Node>) -> Vec<Stmt> {
    let mut out = Vec::new();
    if let Some(n) = n {
        stmts(ctx, n, &mut out);
    }
    out
}

fn list(ctx: &mut Ctx, n: Option<Node>) -> Vec<Expr> {
    match n {
        Some(n) if n.kind() == "expression_list" => {
            named(n).into_iter().map(|c| expr(ctx, c)).collect()
        }
        Some(n) => vec![expr(ctx, n)],
        None => vec![],
    }
}

fn stmts(ctx: &mut Ctx, n: Node, out: &mut Vec<Stmt>) {
    if !ctx.enter() {
        ctx.leave();
        return;
    }
    match n.kind() {
        "short_var_declaration" | "assignment_statement" => {
            let augment = n
                .child_by_field_name("operator")
                .is_some_and(|o| ctx.text(o) != "=");
            let targets = list(ctx, n.child_by_field_name("left"));
            let values = list(ctx, n.child_by_field_name("right"));
            out.push(Stmt::Assign {
                targets,
                values,
                augment,
                decl_type: None,
                line: line(n),
            });
        }
        "var_spec" | "const_spec" => {
            let mut cursor = n.walk();
            let targets = n
                .children_by_field_name("name", &mut cursor)
                .map(|c| Expr::Ident(ctx.text(c).to_string()))
                .collect();
            let values = list(ctx, n.child_by_field_name("value"));
            out.push(Stmt::Assign {
                targets,
                values,
                augment: false,
                decl_type: ctx.field_text(n, "type"),
                line: line(n),
            });
        }
        "return_statement" => {
            let values = named(n)
                .first()
                .map(|c| list(ctx, Some(*c)))
                .unwrap_or_default();
            out.push(Stmt::Return(values, line(n)));
        }
        "if_statement" => {
            if let Some(init) = n.child_by_field_name("initializer") {
                stmts(ctx, init, out);
            }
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
        "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
            if let Some(init) = n.child_by_field_name("initializer") {
                stmts(ctx, init, out);
            }
            if let Some(v) = n.child_by_field_name("value") {
                out.push(Stmt::Expr(expr(ctx, v)));
            }
            let mut exhaustive = false;
            let mut branches = Vec::new();
            for case in named(n) {
                if !case.kind().ends_with("_case") {
                    continue;
                }
                exhaustive |= case.kind() == "default_case";
                let mut body = Vec::new();
                for c in named(case) {
                    stmts(ctx, c, &mut body);
                }
                branches.push(body);
            }
            out.push(branch(branches, exhaustive));
        }
        "for_statement" => {
            let mut body = Vec::new();
            for c in named(n) {
                if c.kind() == "range_clause" {
                    let targets = list(ctx, c.child_by_field_name("left"));
                    let values = list(ctx, c.child_by_field_name("right"));
                    body.push(Stmt::Assign {
                        targets,
                        values,
                        augment: false,
                        decl_type: None,
                        line: line(c),
                    });
                } else {
                    stmts(ctx, c, &mut body);
                }
            }
            out.push(Stmt::Loop(body));
        }
        "call_expression" | "unary_expression" | "selector_expression" => {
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

fn expr(ctx: &mut Ctx, n: Node) -> Expr {
    if !ctx.enter() {
        ctx.leave();
        return Expr::Lit(String::new());
    }
    let e = match n.kind() {
        "identifier" => Expr::Ident(ctx.text(n).to_string()),
        "selector_expression" => {
            let base = n.child_by_field_name("operand").map(|c| expr(ctx, c));
            let field = ctx.field_text(n, "field").unwrap_or_default();
            match base {
                Some(b) => Expr::Field(Box::new(b), field),
                None => Expr::Ident(field),
            }
        }
        "call_expression" => {
            let function = n.child_by_field_name("function");
            let args = n
                .child_by_field_name("arguments")
                .map(|a| named(a).into_iter().map(|c| expr(ctx, c)).collect())
                .unwrap_or_default();
            let (recv, name) = match function.map(|f| expr(ctx, f)) {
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
        "unary_expression" => {
            let operand = n
                .child_by_field_name("operand")
                .map(|c| expr(ctx, c))
                .unwrap_or(Expr::Lit(String::new()));
            if ctx.field_text(n, "operator").as_deref() == Some("&") {
                Expr::Addr(Box::new(operand))
            } else {
                operand
            }
        }
        "func_literal" => {
            let body = block(ctx, n.child_by_field_name("body"));
            Expr::Closure(Box::new(Func {
                params: params(ctx, n, "parameters"),
                body,
                line: line(n),
                ..Default::default()
            }))
        }
        "composite_literal" => {
            let ty = ctx.field_text(n, "type").unwrap_or_default();
            let args = n
                .child_by_field_name("body")
                .map(|a| named(a).into_iter().map(|c| expr(ctx, c)).collect())
                .unwrap_or_default();
            Expr::Call(Box::new(Call {
                recv: None,
                name: ty,
                args,
                line: line(n),
                is_new: true,
            }))
        }
        k if k.ends_with("_literal") => Expr::Lit(ctx.text(n).to_string()),
        "true" | "false" | "nil" => Expr::Lit(ctx.text(n).to_string()),
        "binary_expression" => {
            let op = ctx.field_text(n, "operator").unwrap_or_default();
            let parts: Vec<_> = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            // comparisons and boolean operators yield a bool, which carries no payload
            if op == "+" {
                union(parts)
            } else {
                Expr::List(vec![])
            }
        }
        "index_expression"
            if n.child_by_field_name("index")
                .is_some_and(|k| k.kind() == "interpreted_string_literal") =>
        {
            let base = n.child_by_field_name("operand").map(|c| expr(ctx, c));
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
