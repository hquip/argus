//! Joins MyBatis XML statements to the mapper interfaces that run them: each
//! `${x}` becomes a SQL sink inside a method of the interface, located in the XML.

use crate::cache::Cache;
use crate::ir::{Call, Expr, Func, Lang, Module, Stmt};
use regex::Regex;
use std::collections::HashMap;

/// Every module of the program, with the text its line numbers refer to.
pub fn program<'a>(
    files: &'a [(String, String)],
    props: &HashMap<String, String>,
    cache: Option<&Cache>,
    reused: &mut usize,
) -> Vec<(Module, &'a str)> {
    // constants from `.properties` are folded into the IR
    let constants = cache.map(|_| {
        let mut entries: Vec<_> = props.iter().collect();
        entries.sort();
        crate::cache::digest(
            entries
                .iter()
                .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]),
        )
    });
    let mut modules: Vec<_> = files
        .iter()
        .filter_map(|(path, text)| {
            let module = lowered(path, text, props, &constants, cache, reused)?;
            Some((module, text.as_str()))
        })
        .collect();
    let mappers: Vec<_> = files
        .iter()
        .filter(|(path, text)| path.ends_with(".xml") && text.contains("<mapper"))
        .filter_map(|(path, text)| Some((bind(path, text, &modules)?, text.as_str())))
        .collect();
    modules.extend(mappers);
    modules
}

fn lowered(
    path: &str,
    text: &str,
    props: &HashMap<String, String>,
    constants: &Option<String>,
    cache: Option<&Cache>,
    reused: &mut usize,
) -> Option<Module> {
    let (Some(cache), Some(constants)) = (cache, constants) else {
        return super::lower(path, text, props);
    };
    super::language_of(path)?;
    let key = cache.key([path.as_bytes(), text.as_bytes(), constants.as_bytes()]);
    if let Some(module) = cache.get("ir", &key) {
        *reused += 1;
        return Some(module);
    }
    let module = super::lower(path, text, props)?;
    cache.put("ir", &key, &module);
    Some(module)
}

fn without_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let end = rest[start..]
            .find("-->")
            .map_or(rest.len(), |i| start + i + 3);
        out.extend(rest[start..end].chars().filter(|&c| c == '\n'));
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

struct Statement<'x> {
    tag: &'x str,
    id: &'x str,
    start: usize,
    body: &'x str,
    body_start: usize,
}

fn statements(xml: &str) -> Vec<Statement<'_>> {
    let open = Regex::new(
        r#"<(select|insert|update|delete|sql)\b[^>]*?\bid\s*=\s*["']([^"']+)["'][^>]*>"#,
    )
    .expect("statement pattern");
    open.captures_iter(xml)
        .filter_map(|c| {
            let whole = c.get(0)?;
            let tag = c.get(1)?.as_str();
            if whole.as_str().ends_with("/>") {
                return None;
            }
            let body_start = whole.end();
            let len = xml[body_start..].find(&format!("</{tag}>"))?;
            Some(Statement {
                tag,
                id: c.get(2)?.as_str(),
                start: whole.start(),
                body: &xml[body_start..body_start + len],
                body_start,
            })
        })
        .collect()
}

/// `(expression, offset)` of each `${}` a statement runs, included fragments too.
fn spliced<'x>(
    statement: &Statement<'x>,
    all: &[Statement<'x>],
    depth: usize,
    out: &mut Vec<(&'x str, usize)>,
) {
    let body = statement.body;
    for (at, _) in body.match_indices("${") {
        if let Some(end) = body[at + 2..].find('}') {
            out.push((body[at + 2..at + 2 + end].trim(), statement.body_start + at));
        }
    }
    if depth >= 3 {
        return;
    }
    for part in body.split("<include").skip(1) {
        let Some(id) = part
            .split_once("refid")
            .and_then(|(_, r)| r.split(['"', '\'']).nth(1))
        else {
            continue;
        };
        let id = id.rsplit('.').next().unwrap_or(id);
        if let Some(fragment) = all.iter().find(|s| s.tag == "sql" && s.id == id) {
            spliced(fragment, all, depth + 1, out);
        }
    }
}

fn bind(path: &str, text: &str, modules: &[(Module, &str)]) -> Option<Module> {
    let xml = without_comments(text);
    let namespace = Regex::new(r#"<mapper\b[^>]*?\bnamespace\s*=\s*["']([\w.$]+)["']"#)
        .expect("namespace pattern")
        .captures(&xml)?
        .get(1)?
        .as_str();
    let name = namespace.rsplit('.').next()?;
    let file = format!("{}.java", namespace.replace('.', "/"));
    let java = |m: &Module| m.lang == Lang::Java && m.supertypes.contains_key(name);
    let interface = modules
        .iter()
        .map(|(m, _)| m)
        .find(|m| java(m) && m.path.ends_with(&file))
        .or_else(|| modules.iter().map(|(m, _)| m).find(|m| java(m)))?;
    let all = statements(&xml);
    let line_of = |at: usize| xml[..at].matches('\n').count() + 1;
    let mut funcs = Vec::new();
    for statement in all.iter().filter(|s| s.tag != "sql") {
        let Some(method) = interface
            .declarations
            .iter()
            .find(|f| f.class.as_deref() == Some(name) && f.name == statement.id)
        else {
            continue;
        };
        let aliases = interface
            .sql_aliases
            .get(&(name.to_string(), method.name.clone()));
        let mut found = Vec::new();
        spliced(statement, &all, 0, &mut found);
        let body: Vec<Stmt> = found
            .into_iter()
            .filter_map(|(expression, at)| {
                Some(Stmt::Expr(Expr::Call(Box::new(Call {
                    recv: None,
                    name: "__mybatis_sql".into(),
                    args: vec![argument(expression, method, aliases)?],
                    line: line_of(at),
                    is_new: false,
                }))))
            })
            .collect();
        if body.is_empty() {
            continue;
        }
        funcs.push(Func {
            name: method.name.clone(),
            class: Some(name.to_string()),
            params: method.params.clone(),
            body,
            line: line_of(statement.start),
            ret_type: method.ret_type.clone(),
            entry: false,
        });
    }
    (!funcs.is_empty()).then(|| Module {
        path: path.to_string(),
        lang: Lang::Java,
        imports: Default::default(),
        funcs,
        declarations: Vec::new(),
        fields: Default::default(),
        supertypes: Default::default(),
        beans: Default::default(),
        providers: Default::default(),
        sql_aliases: Default::default(),
        weak: Vec::new(),
    })
}

/// The method argument that `${expression}` reads.
fn argument(
    expression: &str,
    method: &Func,
    aliases: Option<&Vec<(String, String)>>,
) -> Option<Expr> {
    let mut path = expression.split(['.', '[', ',']);
    let root = path.next().filter(|r| !r.starts_with('@'))?;
    let named = aliases
        .and_then(|a| a.iter().find(|(alias, _)| alias == root))
        .map(|(_, param)| param.as_str())
        .or_else(|| {
            method
                .params
                .iter()
                .find(|p| p.name == root)
                .map(|p| p.name.as_str())
        });
    let (mut value, rest) = match named {
        Some(param) => (Expr::Ident(param.to_string()), path.next()),
        // a single unnamed parameter is the object the properties are read from
        None => {
            let [only] = method.params.as_slice() else {
                return None;
            };
            let whole = matches!(only.ty.as_deref(), Some("String" | "Map") | None);
            (
                Expr::Ident(only.name.clone()),
                (!whole).then_some(root).filter(|r| *r != "_parameter"),
            )
        }
    };
    if let Some(field) = rest {
        value = Expr::Field(Box::new(value), field.to_string());
    }
    Some(value)
}
