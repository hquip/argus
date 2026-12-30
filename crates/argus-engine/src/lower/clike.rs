//! Shared lowering for PHP, C, C++, C#, Rust and Kotlin.
//!
//! Their grammars use mostly distinct node kind names, so one walker can serve all six.

use super::*;
use crate::ir::{Call, Func, Param};
use std::collections::HashMap;

const FUNCTIONS: &[&str] = &[
    "function_definition",
    "method_declaration",
    "constructor_declaration",
    "local_function_statement",
    "function_item",
    "function_declaration",
];
const CLASSES: &[&str] = &[
    "class_declaration",
    "class_specifier",
    "struct_specifier",
    "struct_item",
    "impl_item",
    "trait_item",
    "trait_declaration",
    "struct_declaration",
    "record_declaration",
    "object_declaration",
    "interface_declaration",
];
const CONTAINERS: &[&str] = &[
    "program",
    "translation_unit",
    "compilation_unit",
    "source_file",
    "namespace_definition",
    "namespace_declaration",
    "file_scoped_namespace_declaration",
    "declaration_list",
    "field_declaration_list",
    "class_body",
    "mod_item",
    "linkage_specification",
    "template_declaration",
    "preproc_if",
    "preproc_ifdef",
    "preproc_else",
];
/// Parameter attributes and extractor types that carry request data.
const BOUND: &[&str] = &[
    "FromQuery",
    "FromBody",
    "FromRoute",
    "FromForm",
    "FromHeader",
    "RequestParam",
    "PathVariable",
    "RequestBody",
    "RequestHeader",
    "CookieValue",
    "QueryParam",
    "PathParam",
];
const EXTRACTORS: &[&str] = &["Query", "Path", "Json", "Form"];
const SCALARS: &[&str] = &[
    "int", "long", "bool", "boolean", "float", "double", "decimal", "Int", "Long", "Boolean",
    "Float", "Double", "Guid", "UUID", "Uuid", "u8", "u16", "u32", "u64", "usize", "i8", "i16",
    "i32", "i64", "f32", "f64",
];

pub fn lower(ctx: &mut Ctx, root: Node) {
    let mut main = Vec::new();
    items(ctx, root, None, &mut main);
    if !main.is_empty() {
        ctx.module.funcs.push(Func {
            name: "<main>".into(),
            body: main,
            line: 1,
            ..Default::default()
        });
    }
}

fn items(ctx: &mut Ctx, n: Node, class: Option<&str>, main: &mut Vec<Stmt>) {
    if !ctx.enter() {
        ctx.leave();
        return;
    }
    for c in named(n) {
        let kind = c.kind();
        if FUNCTIONS.contains(&kind) {
            function(ctx, c, class);
        } else if CLASSES.contains(&kind) {
            class_item(ctx, c, main);
        } else if CONTAINERS.contains(&kind) {
            items(ctx, c, class, main);
        } else if kind == "namespace_use_declaration" {
            php_use(ctx, c);
        } else if kind == "use_declaration" {
            rust_use(ctx, c);
        } else if matches!(kind, "field_declaration" | "property_declaration") && class.is_some() {
            field(ctx, c, class.unwrap_or_default());
        } else if matches!(ctx.module.lang, Lang::Php) || kind == "global_statement" {
            stmts(ctx, c, main);
        }
    }
    ctx.leave();
}

/// Fields a constructor declares by promotion or by `$this->x = $typed`.
fn php_properties(ctx: &mut Ctx, n: Node, class: &str) {
    let Some(body) = n.child_by_field_name("body") else {
        return;
    };
    for method in named(body) {
        let name = ctx.field_text(method, "name").unwrap_or_default();
        if name != "__construct" {
            continue;
        }
        let mut typed = HashMap::new();
        let params = method.child_by_field_name("parameters");
        for p in params.map(named).unwrap_or_default() {
            let (Some(name), Some(ty)) = (ctx.field_text(p, "name"), ctx.field_text(p, "type"))
            else {
                continue;
            };
            let ty = base_type(&ty);
            if p.kind() == "property_promotion_parameter" {
                let field = name.trim_start_matches('$').to_string();
                ctx.module
                    .fields
                    .insert((class.to_string(), field), ty.clone());
            }
            typed.insert(name, ty);
        }
        let body = method.child_by_field_name("body");
        for statement in body.map(named).unwrap_or_default() {
            for a in named(statement) {
                if a.kind() != "assignment_expression" {
                    continue;
                }
                let left = ctx.field_text(a, "left").unwrap_or_default();
                let right = ctx.field_text(a, "right").unwrap_or_default();
                if let (Some(field), Some(ty)) = (left.strip_prefix("$this->"), typed.get(&right)) {
                    let key = (class.to_string(), field.to_string());
                    ctx.module.fields.insert(key, ty.clone());
                }
            }
        }
    }
}

/// `use a\B as C;` and `use a\{B, C};`.
fn php_use(ctx: &mut Ctx, n: Node) {
    let text = ctx
        .text(n)
        .trim_start_matches("use")
        .trim_end_matches(';')
        .trim();
    let (prefix, list) = match text.split_once('{') {
        Some((prefix, list)) => (prefix.trim(), list.trim_end_matches('}')),
        None => ("", text),
    };
    let clauses: Vec<(String, String)> = list
        .split(',')
        .filter_map(|clause| {
            let mut words = clause.split_whitespace();
            let path = format!("{prefix}{}", words.next()?);
            let path = path.trim_start_matches('\\').replace('\\', ".");
            let alias = match (words.next(), words.next()) {
                (Some(_), Some(alias)) => alias.to_string(),
                _ => path.rsplit('.').next()?.to_string(),
            };
            Some((alias, path))
        })
        .collect();
    ctx.module.imports.extend(clauses);
}

/// The class a name stands for after `use ... as ...`.
fn php_class(ctx: &Ctx, name: String) -> String {
    ctx.module
        .imports
        .get(&name)
        .filter(|_| ctx.module.lang == Lang::Php)
        .and_then(|path| path.rsplit('.').next())
        .map_or(name, str::to_string)
}

fn class_item(ctx: &mut Ctx, n: Node, main: &mut Vec<Stmt>) {
    let name = n
        .child_by_field_name("name")
        .or_else(|| n.child_by_field_name("type"))
        .map(|c| base_type(ctx.text(c)));
    let Some(name) = name else { return };
    let mut supers = Vec::new();
    for part in named(n) {
        match part.kind() {
            "base_clause"
            | "class_interface_clause"
            | "base_list"
            | "base_class_clause"
            | "delegation_specifiers" => {
                for s in named(part) {
                    if s.kind() != "access_specifier" {
                        supers.push(base_type(ctx.text(s)));
                    }
                }
            }
            "primary_constructor" => {
                for list in named(part) {
                    for p in named(list) {
                        field(ctx, p, &name);
                    }
                }
            }
            _ => {}
        }
    }
    if ctx.module.lang == Lang::Php {
        php_properties(ctx, n, &name);
    }
    if let Some(t) = n.child_by_field_name("trait") {
        supers.push(base_type(ctx.text(t)));
    }
    ctx.module
        .supertypes
        .entry(name.clone())
        .or_default()
        .extend(supers);
    for part in named(n) {
        if CONTAINERS.contains(&part.kind()) {
            items(ctx, part, Some(&name), main);
        }
    }
}

fn field(ctx: &mut Ctx, n: Node, class: &str) {
    let parts = named(n);
    // C# wraps the declarators, Kotlin wraps name and type
    let decl = parts
        .iter()
        .find(|c| c.kind() == "variable_declaration")
        .copied()
        .unwrap_or(n);
    let ty = decl
        .child_by_field_name("type")
        .or_else(|| named(decl).into_iter().find(|c| c.kind() == "user_type"))
        .map(|t| base_type(ctx.text(t)));
    let Some(ty) = ty else { return };
    let names: Vec<String> = if let Some(name) = decl
        .child_by_field_name("name")
        .or_else(|| decl.child_by_field_name("declarator"))
    {
        vec![declared_name(ctx, name)]
    } else {
        named(decl)
            .into_iter()
            .filter(|c| {
                matches!(
                    c.kind(),
                    "variable_declarator" | "property_element" | "identifier"
                )
            })
            .map(|c| match c.child_by_field_name("name") {
                Some(n) => declared_name(ctx, n),
                None => declared_name(ctx, c),
            })
            .collect()
    };
    for name in names {
        ctx.module
            .fields
            .insert((class.to_string(), name), ty.clone());
    }
}

fn rust_use(ctx: &mut Ctx, n: Node) {
    let text = ctx
        .text(n)
        .trim_start_matches("pub ")
        .trim_start_matches("use ")
        .trim_end_matches(';');
    let (prefix, list) = match text.split_once("::{") {
        Some((p, rest)) => (format!("{p}::"), rest.trim_end_matches('}')),
        None => (String::new(), text),
    };
    for item in list.split(',') {
        let item = item.trim();
        let (path, alias) = item.split_once(" as ").unwrap_or((item, ""));
        let full = format!("{prefix}{path}").replace("::", ".");
        let alias = if alias.is_empty() {
            full.rsplit('.').next().unwrap_or_default().to_string()
        } else {
            alias.to_string()
        };
        ctx.module.imports.insert(alias, full);
    }
}

/// `std::vector<int>*` -> `vector`.
fn base_type(t: &str) -> String {
    let t = t.split(['<', '(']).next().unwrap_or(t);
    let t = t.trim().trim_start_matches(['&', '*', '?', '\\']);
    let t = t
        .trim_start_matches("mut ")
        .trim_end_matches(['*', '&', '?', ' ']);
    t.rsplit(['.', ':', '\\']).next().unwrap_or(t).to_string()
}

/// The identifier inside a (possibly pointer, array or reference) declarator.
fn declared_name(ctx: &Ctx, mut n: Node) -> String {
    for _ in 0..16 {
        if matches!(n.kind(), "identifier" | "field_identifier" | "name") {
            break;
        }
        if n.kind() == "qualified_identifier" {
            if let Some(name) = n.child_by_field_name("name") {
                n = name;
                continue;
            }
        }
        let next = n
            .child_by_field_name("declarator")
            .or_else(|| n.child_by_field_name("name"))
            .or_else(|| named(n).into_iter().last());
        match next {
            Some(c) => n = c,
            None => break,
        }
    }
    ctx.text(n).trim_start_matches('$').to_string()
}

fn function(ctx: &mut Ctx, n: Node, class: Option<&str>) {
    let mut declarator = n.child_by_field_name("declarator");
    while let Some(d) = declarator {
        if d.kind() == "function_declarator" {
            break;
        }
        declarator = d.child_by_field_name("declarator");
    }
    let name_node = declarator
        .and_then(|d| d.child_by_field_name("declarator"))
        .or_else(|| n.child_by_field_name("name"));
    let name = name_node.map(|c| declared_name(ctx, c)).unwrap_or_default();
    // `void Server::run()` defines a method outside its class
    let scope = name_node
        .filter(|c| c.kind() == "qualified_identifier")
        .and_then(|c| c.child_by_field_name("scope"))
        .map(|s| base_type(ctx.text(s)));
    let params = params(ctx, declarator.unwrap_or(n), &name);
    let mut body = Vec::new();
    let block = n
        .child_by_field_name("body")
        .or_else(|| named(n).into_iter().find(|c| c.kind() == "function_body"));
    if let Some(b) = block {
        tail(ctx, b, &mut body);
    }
    let ret_type = n
        .child_by_field_name("return_type")
        .or_else(|| n.child_by_field_name("returns"))
        .map(|t| base_type(ctx.text(t)));
    ctx.module.funcs.push(Func {
        name,
        class: scope.or_else(|| class.map(str::to_string)),
        params,
        body,
        line: line(n),
        ret_type,
        entry: false,
    });
}

/// Lowers a function body, turning a Rust/Kotlin trailing expression into a return.
fn tail(ctx: &mut Ctx, body: Node, out: &mut Vec<Stmt>) {
    let mut block = body;
    if body.kind() == "function_body" {
        let Some(inner) = named(body).into_iter().next() else {
            return;
        };
        if inner.kind() != "block" {
            out.push(Stmt::Return(vec![expr(ctx, inner)], line(inner)));
            return;
        }
        block = inner;
    }
    let children = named(block);
    let last_is_value = ctx.module.lang == Lang::Rust
        && children.last().is_some_and(|c| {
            !matches!(
                c.kind(),
                "expression_statement" | "let_declaration" | "return_expression"
            ) && !ctx.text(*c).ends_with(';')
        });
    for (i, c) in children.iter().enumerate() {
        if last_is_value && i + 1 == children.len() {
            out.push(Stmt::Return(vec![expr(ctx, *c)], line(*c)));
        }
        stmts(ctx, *c, out);
    }
}

fn params(ctx: &mut Ctx, n: Node, func: &str) -> Vec<Param> {
    let list = n.child_by_field_name("parameters").or_else(|| {
        named(n)
            .into_iter()
            .find(|c| c.kind() == "function_value_parameters")
    });
    let Some(list) = list else { return vec![] };
    let mut out: Vec<Param> = Vec::new();
    let mut annotation = String::new();
    for p in named(list) {
        if p.kind() == "parameter_modifiers" {
            annotation = ctx.text(p).to_string();
            continue;
        }
        if p.kind() == "self_parameter" {
            continue;
        }
        let ty_node = p
            .child_by_field_name("type")
            .or_else(|| named(p).into_iter().find(|c| c.kind() == "user_type"));
        let full_type = ty_node.map(|t| ctx.text(t).to_string()).unwrap_or_default();
        let ty = ty_node.map(|t| base_type(ctx.text(t)));
        let name = p
            .child_by_field_name("name")
            .or_else(|| p.child_by_field_name("declarator"))
            .or_else(|| p.child_by_field_name("pattern"))
            .or_else(|| named(p).into_iter().find(|c| c.kind() == "identifier"))
            .map(|c| declared_name(ctx, c))
            .unwrap_or_default();
        for a in named(p)
            .into_iter()
            .filter(|c| c.kind() == "attribute_list")
        {
            annotation.push_str(ctx.text(a));
        }
        let scalar = |t: &str| SCALARS.contains(&t);
        let mut source = BOUND
            .iter()
            .find(|b| annotation.contains(*b))
            .filter(|_| !ty.as_deref().is_some_and(scalar))
            .map(|b| format!("@{b} {name}"));
        if ctx.module.lang == Lang::Rust
            && ty.as_deref().is_some_and(|t| EXTRACTORS.contains(&t))
            && full_type.contains('<')
        {
            let inner = full_type
                .split_once('<')
                .map(|(_, i)| i)
                .unwrap_or_default();
            if !scalar(&base_type(inner.trim_end_matches('>'))) {
                source = Some(format!("请求提取器 {name}"));
            }
        }
        let c_like = matches!(ctx.module.lang, Lang::C | Lang::Cpp);
        if c_like && func == "main" && out.len() == 1 {
            source = Some(format!("命令行参数 {name}"));
        }
        annotation.clear();
        out.push(Param {
            name,
            ty,
            source,
            line: line(p),
        });
    }
    out
}

fn assign(target: Expr, value: Vec<Expr>, augment: bool, ty: Option<String>, at: Node) -> Stmt {
    Stmt::Assign {
        targets: vec![target],
        values: value,
        augment,
        decl_type: ty,
        line: line(at),
    }
}

fn block(ctx: &mut Ctx, n: Node) -> Vec<Stmt> {
    let mut out = Vec::new();
    stmts(ctx, n, &mut out);
    out
}

fn stmts(ctx: &mut Ctx, n: Node, out: &mut Vec<Stmt>) {
    if !ctx.enter() {
        ctx.leave();
        return;
    }
    let kind = n.kind();
    match kind {
        "assignment_expression"
        | "augmented_assignment_expression"
        | "compound_assignment_expr"
        | "assignment" => {
            if let (Some(l), Some(r)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) {
                let augment = ctx.src[l.end_byte()..r.start_byte()].trim() != "=";
                let target = expr(ctx, l);
                let value = expr(ctx, r);
                out.push(assign(target, vec![value], augment, None, n));
            }
        }
        "declaration" => declaration(ctx, n, out),
        "variable_declaration" => {
            let ty = n
                .child_by_field_name("type")
                .map(|t| base_type(ctx.text(t)))
                .filter(|t| t != "var");
            for d in named(n) {
                if d.kind() != "variable_declarator" {
                    continue;
                }
                let name = d.child_by_field_name("name");
                let value = named(d).into_iter().find(|c| Some(*c) != name);
                if let Some(name) = name {
                    let target = Expr::Ident(declared_name(ctx, name));
                    let value = value.map(|v| vec![expr(ctx, v)]).unwrap_or_default();
                    out.push(assign(target, value, false, ty.clone(), d));
                }
            }
        }
        "let_declaration" | "let_condition" => {
            let ty = n
                .child_by_field_name("type")
                .map(|t| base_type(ctx.text(t)));
            if let Some(p) = n.child_by_field_name("pattern") {
                let target = Expr::Ident(declared_name(ctx, p));
                let value = n
                    .child_by_field_name("value")
                    .map(|v| vec![expr(ctx, v)])
                    .unwrap_or_default();
                out.push(assign(target, value, false, ty, n));
            }
        }
        "property_declaration" => {
            let parts = named(n);
            if let Some(decl) = parts.iter().find(|c| c.kind() == "variable_declaration") {
                let names = named(*decl);
                let ty = names
                    .iter()
                    .find(|c| c.kind() == "user_type")
                    .map(|t| base_type(ctx.text(*t)));
                if let Some(name) = names.first() {
                    let target = Expr::Ident(ctx.text(*name).to_string());
                    let value = parts
                        .last()
                        .filter(|v| *v != decl && v.kind() != "modifiers")
                        .map(|v| vec![expr(ctx, *v)])
                        .unwrap_or_default();
                    out.push(assign(target, value, false, ty, n));
                }
            }
        }
        "return_statement" | "return_expression" => {
            let values = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            out.push(Stmt::Return(values, line(n)));
        }
        "if_statement" | "if_expression" => {
            let condition = n.child_by_field_name("condition");
            if let Some(c) = condition {
                stmts(ctx, c, out);
            }
            let mut branches = Vec::new();
            let mut has_else = n.child_by_field_name("alternative").is_some();
            for c in named(n) {
                if Some(c) != condition {
                    has_else |= c.kind() == "else_clause";
                    branches.push(block(ctx, c));
                }
            }
            has_else |= branches.len() > 1;
            let text = condition.map(|c| ctx.text(c));
            match text.and_then(super::fold) {
                Some(true) => {
                    branches.truncate(1);
                    has_else = true;
                }
                Some(false) if !branches.is_empty() => branches[0].clear(),
                _ => {
                    if let Some(then) = branches.first_mut() {
                        then.splice(0..0, text.map(super::guard::checked).unwrap_or_default());
                    }
                }
            }
            out.push(branch(branches, has_else));
            // `if not check: bail` guards what follows
            if let (Some(c), Some(t)) = (
                condition,
                n.child_by_field_name("consequence")
                    .or_else(|| n.child_by_field_name("body")),
            ) {
                out.extend(super::guard::guard(ctx.text(c), ctx.text(t)));
            }
        }
        "switch_statement" | "switch_expression" | "match_expression" | "when_expression" => {
            let mut branches = Vec::new();
            for c in named(n) {
                match c.kind() {
                    "switch_body" | "match_block" | "switch_block" | "compound_statement" => {
                        branches.extend(named(c).into_iter().map(|case| block(ctx, case)));
                    }
                    "when_entry" | "switch_section" | "switch_expression_arm" => {
                        branches.push(block(ctx, c));
                    }
                    _ => out.push(Stmt::Expr(expr(ctx, c))),
                }
            }
            out.push(branch(branches, false));
        }
        "for_statement" | "while_statement" | "do_statement" | "for_expression"
        | "while_expression" | "loop_expression" | "for_range_loop" | "foreach_statement" => {
            let mut body = Vec::new();
            let parts = named(n);
            let each = match ctx.module.lang {
                Lang::Php if kind == "foreach_statement" => {
                    parts.get(1).copied().zip(parts.first().copied())
                }
                Lang::Kotlin if kind == "for_statement" => {
                    parts.first().copied().zip(parts.get(1).copied())
                }
                _ => n
                    .child_by_field_name("left")
                    .or_else(|| n.child_by_field_name("pattern"))
                    .or_else(|| n.child_by_field_name("declarator"))
                    .zip(
                        n.child_by_field_name("right")
                            .or_else(|| n.child_by_field_name("value")),
                    ),
            };
            if let Some((target, value)) = each {
                let target = Expr::Ident(declared_name(ctx, target));
                let value = expr(ctx, value);
                body.push(assign(target, vec![value], false, None, n));
            }
            for c in parts {
                if each.is_none_or(|(t, v)| c != t && c != v) {
                    stmts(ctx, c, &mut body);
                }
            }
            out.push(Stmt::Loop(body));
        }
        "echo_statement" | "print_intrinsic" => {
            let args = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            out.push(Stmt::Expr(call(None, "echo", args, n, false)));
        }
        // `std::cin >> name`
        "binary_expression"
            if ctx.module.lang == Lang::Cpp
                && ctx.text(n).trim_start_matches("std::").starts_with("cin")
                && ctx.text(n).contains(">>") =>
        {
            let mut node = n;
            while node.kind() == "binary_expression" {
                if let Some(r) = node.child_by_field_name("right") {
                    let target = expr(ctx, r);
                    let value = call(None, "cin", vec![], n, false);
                    out.push(assign(target, vec![value], false, None, n));
                }
                let Some(l) = node.child_by_field_name("left") else {
                    break;
                };
                node = l;
            }
        }
        // a comparison yields no data, but the calls inside it still run
        "binary_expression" | "parenthesized_expression" | "condition_clause" => {
            for c in named(n) {
                stmts(ctx, c, out);
            }
        }
        k if k.ends_with("_expression")
            || k.ends_with("_invocation")
            || k == "identifier"
            || k == "variable_name" =>
        {
            // Rust blocks and Kotlin lambdas appear where a statement is expected
            if matches!(k, "unsafe_block" | "async_block") {
                for c in named(n) {
                    stmts(ctx, c, out);
                }
            } else {
                out.push(Stmt::Expr(expr(ctx, n)));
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

/// C and C++ `type a = x, *b;` declarations.
fn declaration(ctx: &mut Ctx, n: Node, out: &mut Vec<Stmt>) {
    let ty = n
        .child_by_field_name("type")
        .map(|t| base_type(ctx.text(t)))
        .filter(|t| t != "auto");
    let mut cursor = n.walk();
    let declarators: Vec<_> = n
        .children_by_field_name("declarator", &mut cursor)
        .collect();
    for d in declarators {
        if d.kind() == "function_declarator" {
            continue;
        }
        let target = Expr::Ident(declared_name(
            ctx,
            d.child_by_field_name("declarator").unwrap_or(d),
        ));
        let value = match d.child_by_field_name("value") {
            // `std::ifstream in(path)` constructs from its arguments
            Some(v) if v.kind() == "argument_list" => {
                let args = arguments(ctx, v);
                vec![call(None, ty.as_deref().unwrap_or_default(), args, d, true)]
            }
            Some(v) => vec![expr(ctx, v)],
            None => vec![],
        };
        out.push(assign(target, value, false, ty.clone(), d));
    }
}

fn call(recv: Option<Expr>, name: &str, args: Vec<Expr>, at: Node, is_new: bool) -> Expr {
    Expr::Call(Box::new(Call {
        recv,
        name: name.to_string(),
        args,
        line: line(at),
        is_new,
    }))
}

fn arguments(ctx: &mut Ctx, list: Node) -> Vec<Expr> {
    named(list)
        .into_iter()
        .map(|a| match a.kind() {
            "argument" | "value_argument" => match named(a).last() {
                Some(v) => expr(ctx, *v),
                None => expr(ctx, a),
            },
            _ => expr(ctx, a),
        })
        .collect()
}

fn callee(ctx: &mut Ctx, f: Node) -> (Option<Expr>, String) {
    match f.kind() {
        "generic_function" => match f.child_by_field_name("function") {
            Some(inner) => callee(ctx, inner),
            None => (None, String::new()),
        },
        "generic_name" | "template_function" => (
            None,
            named(f)
                .first()
                .map(|c| ctx.text(*c).to_string())
                .unwrap_or_default(),
        ),
        _ => match expr(ctx, f) {
            Expr::Field(b, name) => (Some(*b), name),
            Expr::Ident(name) => (None, name),
            other => (Some(other), String::new()),
        },
    }
}

/// Variables referenced by a Rust macro's tokens, including `{name}` captures.
fn macro_args(ctx: &Ctx, n: Node, out: &mut Vec<Expr>, depth: usize) {
    for c in named(n) {
        match c.kind() {
            "identifier" => out.push(Expr::Ident(ctx.text(c).to_string())),
            "string_literal" => {
                for part in ctx.text(c).split('{').skip(1) {
                    let name: String = part
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() {
                        out.push(Expr::Ident(name));
                    }
                }
                out.push(Expr::Lit(ctx.text(c).to_string()));
            }
            "token_tree" if depth < 32 => macro_args(ctx, c, out, depth + 1),
            _ => {}
        }
    }
}

fn expr(ctx: &mut Ctx, n: Node) -> Expr {
    if !ctx.enter() {
        ctx.leave();
        return Expr::Lit(String::new());
    }
    let lit = || Expr::Lit(String::new());
    let field_of = |base: Expr, name: String| match &base {
        // `std::system` is the C library function
        Expr::Ident(b) if b == "std" => Expr::Ident(name),
        _ => Expr::Field(Box::new(base), name),
    };
    let e = match n.kind() {
        "identifier"
        | "name"
        | "this"
        | "self"
        | "field_identifier"
        | "this_expression"
        | "namespace_identifier"
        | "namespace_name"
        | "type_identifier"
        | "predefined_type" => Expr::Ident(ctx.text(n).to_string()),
        "variable_name" => Expr::Ident(ctx.text(n).trim_start_matches('$').to_string()),
        "field_expression"
        | "member_access_expression"
        | "nullsafe_member_access_expression"
        | "navigation_expression"
        | "scoped_identifier"
        | "qualified_identifier"
        | "class_constant_access_expression" => {
            let parts = named(n);
            let base = n
                .child_by_field_name("argument")
                .or_else(|| n.child_by_field_name("value"))
                .or_else(|| n.child_by_field_name("expression"))
                .or_else(|| n.child_by_field_name("object"))
                .or_else(|| n.child_by_field_name("path"))
                .or_else(|| n.child_by_field_name("scope"))
                .or_else(|| parts.first().copied());
            let name = n
                .child_by_field_name("field")
                .or_else(|| n.child_by_field_name("name"))
                .or_else(|| parts.last().copied())
                .map(|c| base_type(ctx.text(c)))
                .unwrap_or_default();
            match base {
                Some(b) => {
                    let b = expr(ctx, b);
                    field_of(b, name)
                }
                None => Expr::Ident(name),
            }
        }
        "subscript_expression" | "element_access_expression" | "index_expression" => {
            let parts = named(n);
            let base = n
                .child_by_field_name("expression")
                .or_else(|| n.child_by_field_name("argument"))
                .or_else(|| parts.first().copied())
                .map(|c| expr(ctx, c));
            let key = parts
                .get(1)
                .and_then(|k| super::key_of(ctx.text(*k).trim_matches(['[', ']'])));
            match (base, key) {
                (Some(b), Some(key)) => Expr::Field(Box::new(b), key),
                (b, _) => b.unwrap_or_else(lit),
            }
        }
        "call_expression"
        | "function_call_expression"
        | "invocation_expression"
        | "member_call_expression"
        | "nullsafe_member_call_expression"
        | "scoped_call_expression" => {
            let parts = named(n);
            let list = n.child_by_field_name("arguments").or_else(|| {
                parts
                    .iter()
                    .find(|c| c.kind() == "value_arguments")
                    .copied()
            });
            let mut args = list.map(|a| arguments(ctx, a)).unwrap_or_default();
            // Kotlin trailing lambdas
            for l in parts.iter().filter(|c| c.kind() == "annotated_lambda") {
                args.push(expr(ctx, *l));
            }
            let object = n
                .child_by_field_name("object")
                .or_else(|| n.child_by_field_name("scope"));
            let (recv, name) = match (object, n.child_by_field_name("name")) {
                (Some(o), Some(name)) => {
                    let mut recv = expr(ctx, o);
                    // facades keep their alias: sinks are named after them
                    if let (true, Expr::Ident(n)) =
                        (n.child_by_field_name("scope").is_some(), &recv)
                    {
                        let class = php_class(ctx, n.clone());
                        recv = Expr::Ident(class);
                    }
                    (Some(recv), ctx.text(name).to_string())
                }
                _ => match n
                    .child_by_field_name("function")
                    .or_else(|| parts.first().copied())
                {
                    Some(f) => callee(ctx, f),
                    None => (None, String::new()),
                },
            };
            call(recv, &name, args, n, false)
        }
        "object_creation_expression" | "new_expression" => {
            let parts = named(n);
            let ty = n
                .child_by_field_name("type")
                .or_else(|| parts.first().copied())
                .map(|t| base_type(ctx.text(t)))
                .unwrap_or_default();
            let ty = php_class(ctx, ty);
            let args = n
                .child_by_field_name("arguments")
                .or_else(|| parts.iter().find(|c| c.kind() == "arguments").copied())
                .map(|a| arguments(ctx, a))
                .unwrap_or_default();
            call(None, &ty, args, n, true)
        }
        "shell_command_expression" => {
            let args = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            call(None, "shell_exec", vec![union(args)], n, false)
        }
        "include_expression"
        | "include_once_expression"
        | "require_expression"
        | "require_once_expression" => {
            let args = named(n).into_iter().map(|c| expr(ctx, c)).collect();
            call(None, "include", args, n, false)
        }
        "macro_invocation" => {
            let mut args = Vec::new();
            macro_args(ctx, n, &mut args, 0);
            // the first identifier is the macro's own name
            if !args.is_empty() && n.child_by_field_name("macro").is_some() {
                args.remove(0);
            }
            Expr::Union(args)
        }
        "encapsed_string" | "heredoc" | "interpolated_string_expression" | "string_literal" => {
            let mut parts = vec![Expr::Lit(ctx.text(n).to_string())];
            let mut dollar = false;
            for c in named(n) {
                let kind = c.kind();
                if kind == "string_content" {
                    let text = ctx.text(c);
                    // the Kotlin grammar leaves `$name` as plain content
                    if ctx.module.lang == Lang::Kotlin && dollar {
                        let name: String = text
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        parts.push(Expr::Ident(name));
                    }
                    dollar = text == "$";
                } else if !kind.starts_with("string") && !kind.starts_with("interpolation_") {
                    parts.push(expr(ctx, c));
                }
            }
            union(parts)
        }
        "array_creation_expression" => {
            Expr::List(named(n).into_iter().map(|c| expr(ctx, c)).collect())
        }
        "binary_expression" => {
            let l = n.child_by_field_name("left");
            let r = n.child_by_field_name("right");
            let op = match (l, r) {
                (Some(l), Some(r)) => ctx.src[l.end_byte()..r.start_byte()].trim(),
                _ => "",
            };
            if matches!(op, "+" | "." | "<<" | "??" | "?:") {
                union(named(n).into_iter().map(|c| expr(ctx, c)).collect())
            } else {
                Expr::List(vec![])
            }
        }
        "unary_expression"
        | "pointer_expression"
        | "reference_expression"
        | "unary_op_expression" => {
            let operand = named(n).last().map(|c| expr(ctx, *c)).unwrap_or_else(lit);
            if ctx.text(n).starts_with('&') {
                Expr::Addr(Box::new(operand))
            } else {
                operand
            }
        }
        "cast_expression" => n
            .child_by_field_name("value")
            .or_else(|| named(n).last().copied())
            .map(|v| expr(ctx, v))
            .unwrap_or_else(lit),
        "lambda_expression"
        | "closure_expression"
        | "anonymous_function_creation_expression"
        | "anonymous_function"
        | "arrow_function"
        | "lambda_literal" => {
            let mut body = Vec::new();
            match n.child_by_field_name("body") {
                Some(b) => stmts(ctx, b, &mut body),
                None => {
                    for c in named(n) {
                        if c.kind() != "lambda_parameters" {
                            stmts(ctx, c, &mut body);
                        }
                    }
                }
            }
            Expr::Closure(Box::new(Func {
                body,
                line: line(n),
                ..Default::default()
            }))
        }
        k if k.ends_with("_literal") || matches!(k, "integer" | "float" | "boolean" | "null") => {
            Expr::Lit(ctx.text(n).to_string())
        }
        "string" => Expr::Lit(ctx.text(n).to_string()),
        _ => union(named(n).into_iter().map(|c| expr(ctx, c)).collect()),
    };
    ctx.leave();
    e
}
