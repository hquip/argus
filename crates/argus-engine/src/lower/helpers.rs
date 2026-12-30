//! `validate(x)` as a statement: a project function that returns only for safe
//! arguments guards them for its caller too.

use crate::ir::{Expr, Module, Stmt};
use std::collections::HashMap;

/// (class, function, arity) -> (argument, what it is then cleared of).
type Guards = HashMap<(String, String, usize), Vec<(usize, u64)>>;

fn guards(modules: &[Module]) -> Guards {
    let mut out: Guards = HashMap::new();
    for f in modules.iter().flat_map(|m| &m.funcs) {
        let held: Vec<(usize, u64)> = f
            .body
            .iter()
            .filter_map(|s| match s {
                Stmt::Guard {
                    var,
                    mask,
                    needs_normalized: false,
                } => Some((f.params.iter().position(|p| p.name == *var)?, *mask)),
                _ => None,
            })
            .collect();
        let key = (
            f.class.clone().unwrap_or_default(),
            f.name.clone(),
            f.params.len(),
        );
        // overloads that disagree prove nothing
        out.entry(key)
            .and_modify(|g| g.retain(|x| held.contains(x)))
            .or_insert(held);
    }
    out.retain(|_, g| !g.is_empty());
    out
}

fn rewrite(stmts: &mut Vec<Stmt>, class: &str, guards: &Guards) {
    let mut i = 0;
    while i < stmts.len() {
        let mut added = Vec::new();
        match &mut stmts[i] {
            Stmt::Branch { branches, .. } => {
                for b in branches {
                    rewrite(b, class, guards);
                }
            }
            Stmt::Loop(body) => rewrite(body, class, guards),
            Stmt::Expr(Expr::Call(call)) => {
                let target = match &call.recv {
                    None => Some(class),
                    Some(Expr::Ident(name)) => Some(name.as_str()),
                    Some(_) => None,
                };
                let key = target.map(|c| (c.to_string(), call.name.clone(), call.args.len()));
                for &(at, mask) in key.and_then(|k| guards.get(&k)).into_iter().flatten() {
                    if let Expr::Ident(var) = &call.args[at] {
                        added.push(Stmt::Guard {
                            var: var.clone(),
                            mask,
                            needs_normalized: false,
                        });
                    }
                }
            }
            _ => {}
        }
        for guard in added {
            i += 1;
            stmts.insert(i, guard);
        }
        i += 1;
    }
}

pub fn apply(modules: &mut [Module]) {
    // twice, for a validator that calls another one
    for _ in 0..2 {
        let found = guards(modules);
        if found.is_empty() {
            return;
        }
        for f in modules.iter_mut().flat_map(|m| &mut m.funcs) {
            let class = f.class.clone().unwrap_or_default();
            rewrite(&mut f.body, &class, &found);
        }
    }
}
