use super::java_const::{self, Const};
use super::*;
use crate::ir::{Call, Func, Param};
use std::collections::HashMap;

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
                let bean = annotations(c).any(|a| {
                    ctx.field_text(a, "name")
                        .is_some_and(|n| BEANS.contains(&n.as_str()))
                });
                if bean {
                    ctx.module.beans.insert(name.clone());
                }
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
                if c.child_by_field_name("body").is_none() {
                    mybatis(ctx, c, class);
                    interface_method(ctx, c, class);
                }
                if let Some(body) = c.child_by_field_name("body") {
                    ctx.consts = java_const::locals(ctx, c);
                    ctx.reflect = reflected(ctx, c);
                    let mut out = Vec::new();
                    stmts(ctx, body, &mut out);
                    let f = Func {
                        name: ctx.field_text(c, "name").unwrap_or_default(),
                        class: class.map(str::to_string),
                        params: params(ctx, c),
                        body: out,
                        line: line(c),
                        ret_type: ctx.field_text(c, "type").map(|t| base_type(&t)),
                        entry: is_handler(ctx, c),
                    };
                    ctx.module.funcs.push(f);
                }
            }
            _ => walk(ctx, c, class),
        }
    }
    ctx.leave();
}

const BEANS: &[&str] = &[
    "Service",
    "Component",
    "Repository",
    "Controller",
    "RestController",
];

/// A method without a body, kept so calls through the interface have a target.
fn interface_method(ctx: &mut Ctx, method: Node, class: Option<&str>) {
    let name = ctx.field_text(method, "name").unwrap_or_default();
    let params = params(ctx, method);
    let Some(list) = method.child_by_field_name("parameters") else {
        return;
    };
    let aliases: Vec<(String, String)> = named(list)
        .into_iter()
        .zip(&params)
        .filter_map(|(node, param)| {
            let alias = annotations(node)
                .find(|a| ctx.field_text(*a, "name").as_deref() == Some("Param"))?;
            let alias = ctx.text(alias).split('"').nth(1)?.to_string();
            Some((alias, param.name.clone()))
        })
        .collect();
    if let (Some(class), false) = (class, aliases.is_empty()) {
        ctx.module
            .sql_aliases
            .insert((class.to_string(), name.clone()), aliases);
    }
    let ret_type = ctx.field_text(method, "type").map(|t| base_type(&t));
    ctx.module.declarations.push(Func {
        name,
        class: class.map(str::to_string),
        params,
        body: Vec::new(),
        line: line(method),
        ret_type,
        entry: false,
    });
}

/// Locals bound to `Class.forName("x.Y")`, `Y.class` or `getMethod("run")` on one.
fn reflected(ctx: &Ctx, method: Node) -> HashMap<String, (String, Option<String>)> {
    let mut found = HashMap::new();
    let mut declarators = Vec::new();
    let mut queue = vec![method];
    while let Some(n) = queue.pop() {
        if n.kind() == "variable_declarator" {
            declarators.push(n);
        }
        queue.extend(named(n));
    }
    declarators.sort_by_key(|n| n.start_byte());
    for d in declarators {
        let (Some(name), Some(value)) = (ctx.field_text(d, "name"), d.child_by_field_name("value"))
        else {
            continue;
        };
        if let Some(target) = reflection(ctx, &found, value) {
            found.insert(name, target);
        }
    }
    found
}

/// The (class, method) a reflective expression names through constants.
fn reflection(
    ctx: &Ctx,
    locals: &HashMap<String, (String, Option<String>)>,
    n: Node,
) -> Option<(String, Option<String>)> {
    let first_string = |n: Node| {
        let first = *named(n.child_by_field_name("arguments")?).first()?;
        match java_const::eval(ctx, &ctx.consts, first, 0)? {
            Const::Str(s) => Some(s),
            _ => None,
        }
    };
    match n.kind() {
        "identifier" => locals.get(ctx.text(n)).cloned(),
        "class_literal" => {
            let class = base_type(ctx.text(n).strip_suffix(".class")?);
            Some((class, None))
        }
        "method_invocation" => {
            let name = ctx.field_text(n, "name")?;
            let object = n.child_by_field_name("object")?;
            match name.as_str() {
                "forName" if ctx.text(object).ends_with("Class") => {
                    let class = first_string(n)?;
                    Some((class.rsplit(['.', '$']).next()?.to_string(), None))
                }
                "getMethod" | "getDeclaredMethod" => {
                    let (class, _) = reflection(ctx, locals, object)?;
                    Some((class, Some(first_string(n)?)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

const HANDLERS: &[&str] = &[
    "RequestMapping",
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
    "Scheduled",
    "EventListener",
    "KafkaListener",
    "RabbitListener",
    "PostConstruct",
    "GET",
    "POST",
    "PUT",
    "DELETE",
];
const SERVLET: &[&str] = &[
    "doGet", "doPost", "doPut", "doDelete", "doFilter", "service", "main", "run",
];

fn annotations<'t>(n: Node<'t>) -> impl Iterator<Item = Node<'t>> {
    named(n)
        .into_iter()
        .filter(|m| m.kind() == "modifiers")
        .flat_map(named)
        .filter(|a| a.kind().ends_with("annotation"))
}

fn is_handler(ctx: &Ctx, method: Node) -> bool {
    let name = ctx.field_text(method, "name").unwrap_or_default();
    SERVLET.contains(&name.as_str())
        || annotations(method).any(|a| {
            ctx.field_text(a, "name")
                .is_some_and(|n| HANDLERS.contains(&n.as_str()))
        })
}

/// A MyBatis annotation that splices `${x}` into SQL text acts as a SQL sink for `x`.
fn mybatis(ctx: &mut Ctx, method: Node, class: Option<&str>) {
    let mut spliced = Vec::new();
    for a in annotations(method) {
        let name = ctx.field_text(a, "name").unwrap_or_default();
        if !matches!(name.as_str(), "Select" | "Insert" | "Update" | "Delete") {
            continue;
        }
        for part in ctx.text(a).split("${").skip(1) {
            if let Some((var, _)) = part.split_once('}') {
                spliced.push(var.split('.').next().unwrap_or(var).to_string());
            }
        }
    }
    if spliced.is_empty() {
        return;
    }
    let line = line(method);
    let body = spliced
        .into_iter()
        .map(|var| {
            Stmt::Expr(Expr::Call(Box::new(Call {
                recv: None,
                name: "__mybatis_sql".into(),
                args: vec![Expr::Ident(var)],
                line,
                is_new: false,
            })))
        })
        .collect();
    let params = params(ctx, method);
    ctx.module.funcs.push(Func {
        name: ctx.field_text(method, "name").unwrap_or_default(),
        class: class.map(str::to_string),
        params,
        body,
        line,
        ret_type: None,
        entry: false,
    });
}

/// Records a weak algorithm that only shows once constants are resolved.
fn weak_algorithm(ctx: &mut Ctx, n: Node) {
    let factory = ctx.field_text(n, "object").unwrap_or_default();
    if ctx.field_text(n, "name").as_deref() != Some("getInstance") {
        return;
    }
    let factory = factory.rsplit('.').next().unwrap_or_default();
    let Some(first) = n
        .child_by_field_name("arguments")
        .and_then(|a| named(a).first().copied())
    else {
        return;
    };
    let Some(Const::Str(algorithm)) = java_const::eval(ctx, &ctx.consts, first, 0) else {
        return;
    };
    let algorithm = algorithm.to_uppercase();
    let rule =
        match factory {
            "MessageDigest"
                if matches!(algorithm.as_str(), "MD2" | "MD4" | "MD5" | "SHA1" | "SHA-1") =>
            {
                "pattern/weak-hash"
            }
            "Cipher" | "KeyGenerator"
                if algorithm.split('/').next().is_some_and(|a| {
                    matches!(a, "DES" | "DESEDE" | "RC2" | "RC4" | "BLOWFISH")
                }) || algorithm.contains("/ECB/")
                    || algorithm == "AES" && factory == "Cipher" =>
            {
                "pattern/weak-cipher"
            }
            _ => return,
        };
    ctx.module.weak.push((line(n), rule));
}

fn constant(ctx: &Ctx, n: Option<Node>) -> Option<Const> {
    java_const::eval(ctx, &ctx.consts, n?, 0)
}

/// Statements of the cases a switch on a constant actually runs, with fall-through.
fn taken_cases(ctx: &mut Ctx, body: Node, value: &Const) -> Vec<Stmt> {
    let groups = named(body);
    let labelled = |ctx: &Ctx, group: Node, wanted: Option<&Const>| {
        named(group)
            .into_iter()
            .filter(|c| c.kind() == "switch_label")
            .any(|label| match wanted {
                Some(v) => named(label)
                    .into_iter()
                    .any(|e| constant(ctx, Some(e)).as_ref() == Some(v)),
                None => named(label).is_empty(),
            })
    };
    let start = groups
        .iter()
        .position(|g| labelled(ctx, *g, Some(value)))
        .or_else(|| groups.iter().position(|g| labelled(ctx, *g, None)));
    let mut out = Vec::new();
    for group in start.map(|i| &groups[i..]).unwrap_or_default() {
        let parts = named(*group);
        for c in &parts {
            if c.kind() != "switch_label" {
                stmts(ctx, *c, &mut out);
            }
        }
        if parts.iter().any(|c| {
            matches!(
                c.kind(),
                "break_statement" | "return_statement" | "throw_statement"
            )
        }) || group.kind() == "switch_rule"
        {
            break;
        }
    }
    out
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
            Param {
                name,
                ty,
                source,
                line: line(p),
            }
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
            if let Some(Const::Bool(taken)) = constant(ctx, n.child_by_field_name("condition")) {
                let side = if taken { "consequence" } else { "alternative" };
                out.extend(block(ctx, n.child_by_field_name(side)));
                ctx.leave();
                return;
            }
            if let Some(c) = n.child_by_field_name("condition") {
                out.push(Stmt::Expr(expr(ctx, c)));
            }
            let mut then = block(ctx, n.child_by_field_name("consequence"));
            if let Some(c) = n.child_by_field_name("condition") {
                then.splice(0..0, super::guard::checked(ctx.text(c)));
            }
            let alt = n.child_by_field_name("alternative");
            let exhaustive = alt.is_some();
            let mut branches = vec![then];
            if exhaustive {
                branches.push(block(ctx, alt));
            }
            out.push(branch(branches, exhaustive));
            if let (Some(c), Some(t)) = (
                n.child_by_field_name("condition"),
                n.child_by_field_name("consequence"),
            ) {
                out.extend(super::guard::guard(ctx.text(c), ctx.text(t)));
            }
        }
        "switch_expression" => {
            if let Some(c) = n.child_by_field_name("condition") {
                out.push(Stmt::Expr(expr(ctx, c)));
            }
            let mut branches = Vec::new();
            if let (Some(value), Some(body)) = (
                constant(ctx, n.child_by_field_name("condition")),
                n.child_by_field_name("body"),
            ) {
                out.extend(taken_cases(ctx, body, &value));
            } else if let Some(body) = n.child_by_field_name("body") {
                for group in named(body) {
                    branches.push(block(ctx, Some(group)));
                }
            }
            if !branches.is_empty() {
                out.push(branch(branches, false));
            }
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
        "ternary_expression" => {
            let side = match constant(ctx, n.child_by_field_name("condition")) {
                Some(Const::Bool(true)) => vec!["consequence"],
                Some(Const::Bool(false)) => vec!["alternative"],
                _ => vec!["consequence", "alternative"],
            };
            union(
                side.into_iter()
                    .filter_map(|f| n.child_by_field_name(f))
                    .map(|c| expr(ctx, c))
                    .collect(),
            )
        }
        "method_invocation" => {
            weak_algorithm(ctx, n);
            let object = n.child_by_field_name("object");
            let recv = object.map(|c| expr(ctx, c));
            let name = ctx.field_text(n, "name").unwrap_or_default();
            let target = (name == "invoke")
                .then(|| reflection(ctx, &ctx.reflect, object?))
                .flatten();
            let args = args(ctx, n);
            let direct = target.and_then(|(class, method)| {
                Some(Expr::Call(Box::new(Call {
                    recv: Some(Expr::Ident(class)),
                    name: method?,
                    args: args.iter().skip(1).cloned().collect(),
                    line: line(n),
                    is_new: false,
                })))
            });
            let call = Expr::Call(Box::new(Call {
                recv,
                name,
                args,
                line: line(n),
                is_new: false,
            }));
            match direct {
                Some(direct) => Expr::Union(vec![call, direct]),
                None => call,
            }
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
