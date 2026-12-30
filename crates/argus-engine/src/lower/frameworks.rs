//! Links between files that a framework or the language makes without naming
//! them: Go interface satisfaction, FastAPI providers and PHP class aliases.

use crate::ir::{Call, Expr, Lang, Module, Stmt};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub fn apply(modules: &mut [Module]) {
    go_interfaces(modules);
    providers(modules);
    php_aliases(modules);
    php_array_params(modules);
}

/// A Go type implements every interface whose methods it all has.
fn go_interfaces(modules: &mut [Module]) {
    let mut interfaces: BTreeMap<String, BTreeSet<(String, usize)>> = BTreeMap::new();
    let mut types: BTreeMap<String, BTreeSet<(String, usize)>> = BTreeMap::new();
    for module in modules.iter().filter(|m| m.lang == Lang::Go) {
        for (funcs, out) in [
            (&module.declarations, &mut interfaces),
            (&module.funcs, &mut types),
        ] {
            for f in funcs {
                if let Some(class) = &f.class {
                    out.entry(class.clone())
                        .or_default()
                        .insert((f.name.clone(), f.params.len()));
                }
            }
        }
    }
    for module in modules.iter_mut().filter(|m| m.lang == Lang::Go) {
        let classes: BTreeSet<String> = module
            .funcs
            .iter()
            .filter_map(|f| f.class.clone())
            .collect();
        for class in classes {
            let methods = &types[&class];
            let found = interfaces
                .iter()
                .filter(|(_, wanted)| wanted.is_subset(methods))
                .map(|(name, _)| name.clone());
            module
                .supertypes
                .entry(class.clone())
                .or_default()
                .extend(found);
        }
    }
}

/// The parameters of a provider are read from the request, as a handler's are.
fn providers(modules: &mut [Module]) {
    let wanted: HashSet<String> = modules
        .iter()
        .flat_map(|m| m.providers.iter().cloned())
        .collect();
    for module in modules.iter_mut().filter(|m| m.lang == Lang::Python) {
        for func in &mut module.funcs {
            if func.class.is_some() || !wanted.contains(&func.name) {
                continue;
            }
            for i in 0..func.params.len() {
                let param = &func.params[i];
                let provided = func.body.iter().any(|s| {
                    matches!(s, Stmt::Assign { targets, line, .. }
                        if *line == param.line && matches!(targets.first(), Some(Expr::Ident(n)) if *n == param.name))
                });
                // annotated with a class: a connection or settings object
                let object = param
                    .ty
                    .as_deref()
                    .is_some_and(|t| t.starts_with(char::is_uppercase) && t != "Optional");
                if !provided && !object && param.source.is_none() {
                    func.params[i].source = Some(format!("依赖参数 {}", func.params[i].name));
                }
            }
        }
    }
}

/// `use A\B as C` makes `C` another name for the class `B`.
fn php_aliases(modules: &mut [Module]) {
    for module in modules.iter_mut().filter(|m| m.lang == Lang::Php) {
        let aliases: Vec<(String, String)> = module
            .imports
            .iter()
            .filter_map(|(alias, path)| {
                let name = path.rsplit('.').next()?;
                (name != alias).then(|| (alias.clone(), name.to_string()))
            })
            .collect();
        for (alias, name) in aliases {
            for ty in module.fields.values_mut().filter(|t| **t == alias) {
                ty.clone_from(&name);
            }
            for params in module.funcs.iter_mut().map(|f| &mut f.params) {
                for p in params {
                    if p.ty.as_deref() == Some(alias.as_str()) {
                        p.ty = Some(name.clone());
                    }
                }
            }
        }
    }
}

/// Whether `name` is assigned an array, whole or by key, in these statements.
pub(crate) fn builds_array(stmts: &[Stmt], name: &str) -> bool {
    let is_name = |e: &Expr| matches!(e, Expr::Ident(n) if n == name);
    stmts.iter().any(|stmt| match stmt {
        Stmt::Assign {
            targets, values, ..
        } => targets.iter().any(|t| {
            matches!(t, Expr::Field(b, _) if is_name(b))
                || is_name(t) && matches!(values.first(), Some(Expr::List(_)))
        }),
        Stmt::Branch { branches, .. } => branches.iter().any(|b| builds_array(b, name)),
        Stmt::Loop(body) => builds_array(body, name),
        _ => false,
    })
}

/// A parameter every caller fills with an array is one.
fn php_array_params(modules: &mut [Module]) {
    // (method, position) -> whether all arguments seen there are arrays
    let mut passed: HashMap<(String, usize), bool> = HashMap::new();
    for module in modules.iter().filter(|m| m.lang == Lang::Php) {
        for func in &module.funcs {
            each_call(&func.body, &mut |call| {
                for (i, arg) in call.args.iter().enumerate() {
                    let array = match arg {
                        Expr::List(_) => true,
                        Expr::Ident(n) => builds_array(&func.body, n),
                        _ => false,
                    };
                    *passed.entry((call.name.clone(), i)).or_insert(true) &= array;
                }
            });
        }
    }
    for module in modules.iter_mut().filter(|m| m.lang == Lang::Php) {
        for func in &mut module.funcs {
            for (i, param) in func.params.iter_mut().enumerate() {
                if param.ty.is_none() && passed.get(&(func.name.clone(), i)) == Some(&true) {
                    param.ty = Some("array".into());
                }
            }
        }
    }
}

fn each_call(stmts: &[Stmt], found: &mut impl FnMut(&Call)) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { values, .. } | Stmt::Return(values, _) => {
                values.iter().for_each(|e| in_expr(e, found))
            }
            Stmt::Expr(e) => in_expr(e, found),
            Stmt::Branch { branches, .. } => branches.iter().for_each(|b| each_call(b, found)),
            Stmt::Loop(body) => each_call(body, found),
            Stmt::Guard { .. } => {}
        }
    }
}

fn in_expr(e: &Expr, found: &mut impl FnMut(&Call)) {
    match e {
        Expr::Call(call) => {
            found(call);
            call.recv
                .iter()
                .chain(&call.args)
                .for_each(|e| in_expr(e, found));
        }
        Expr::Field(inner, _) | Expr::Kw(_, inner) | Expr::Addr(inner) => in_expr(inner, found),
        Expr::Union(parts) | Expr::List(parts) => parts.iter().for_each(|e| in_expr(e, found)),
        Expr::Closure(func) => each_call(&func.body, found),
        Expr::Ident(_) | Expr::Lit(_) => {}
    }
}
