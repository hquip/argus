//! Method-local constant folding, so that branches which cannot run are not analysed.

use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    Int(i64),
    Bool(bool),
    Char(char),
    Str(String),
}

/// Locals of `method` that are assigned exactly once, with a constant value.
pub fn locals(ctx: &Ctx, method: Node) -> HashMap<String, Const> {
    let mut reassigned = HashSet::new();
    let mut declarators = Vec::new();
    let mut queue = vec![method];
    while let Some(n) = queue.pop() {
        match n.kind() {
            "assignment_expression" => {
                reassigned.extend(ctx.field_text(n, "left"));
            }
            "update_expression" => {
                reassigned.extend(named(n).first().map(|c| ctx.text(*c).to_string()));
            }
            "variable_declarator" => declarators.push(n),
            _ => {}
        }
        queue.extend(named(n));
    }
    declarators.sort_by_key(Node::start_byte);
    let mut out = HashMap::new();
    let mut seen = HashSet::new();
    for d in declarators {
        let Some(name) = ctx.field_text(d, "name") else {
            continue;
        };
        // the same name declared in two blocks is not one constant
        if !seen.insert(name.clone()) {
            out.remove(&name);
            continue;
        }
        if reassigned.contains(&name) {
            continue;
        }
        if let Some(v) = d
            .child_by_field_name("value")
            .and_then(|v| eval(ctx, &out, v, 0))
        {
            out.insert(name, v);
        }
    }
    out
}

pub fn eval(ctx: &Ctx, consts: &HashMap<String, Const>, n: Node, depth: usize) -> Option<Const> {
    use Const::*;
    if depth > 32 {
        return None;
    }
    let sub = |c: Node| eval(ctx, consts, c, depth + 1);
    let unquote = |s: &str| s.get(1..s.len().checked_sub(1)?).map(str::to_string);
    match n.kind() {
        "decimal_integer_literal" => ctx.text(n).parse().ok().map(Int),
        "true" => Some(Bool(true)),
        "false" => Some(Bool(false)),
        "string_literal" => unquote(ctx.text(n)).map(Str),
        "character_literal" => unquote(ctx.text(n))?.chars().next().map(Char),
        "identifier" => consts.get(ctx.text(n)).cloned(),
        "parenthesized_expression" => sub(*named(n).first()?),
        "unary_expression" => match (
            ctx.field_text(n, "operator")?.as_str(),
            sub(n.child_by_field_name("operand")?)?,
        ) {
            ("!", Bool(b)) => Some(Bool(!b)),
            ("-", Int(i)) => i.checked_neg().map(Int),
            _ => None,
        },
        "binary_expression" => {
            let left = sub(n.child_by_field_name("left")?)?;
            let right = sub(n.child_by_field_name("right")?)?;
            let op = ctx.field_text(n, "operator")?;
            match (left, right) {
                (Int(a), Int(b)) => match op.as_str() {
                    "+" => a.checked_add(b).map(Int),
                    "-" => a.checked_sub(b).map(Int),
                    "*" => a.checked_mul(b).map(Int),
                    "/" => a.checked_div(b).map(Int),
                    "%" => a.checked_rem(b).map(Int),
                    ">" => Some(Bool(a > b)),
                    "<" => Some(Bool(a < b)),
                    ">=" => Some(Bool(a >= b)),
                    "<=" => Some(Bool(a <= b)),
                    "==" => Some(Bool(a == b)),
                    "!=" => Some(Bool(a != b)),
                    _ => None,
                },
                (Bool(a), Bool(b)) => match op.as_str() {
                    "&&" => Some(Bool(a && b)),
                    "||" => Some(Bool(a || b)),
                    _ => None,
                },
                _ => None,
            }
        }
        "method_invocation" => {
            let name = ctx.field_text(n, "name")?;
            let args = named(n.child_by_field_name("arguments")?);
            match (name.as_str(), args.as_slice()) {
                ("charAt", [i]) => match (sub(n.child_by_field_name("object")?)?, sub(*i)?) {
                    (Str(s), Int(i)) => s.chars().nth(usize::try_from(i).ok()?).map(Char),
                    _ => None,
                },
                // a setting read with a fallback, resolved from the project's .properties files
                ("getProperty", [key, fallback]) => match (sub(*key)?, sub(*fallback)?) {
                    (Str(key), fallback) => {
                        Some(ctx.props.get(&key).cloned().map_or(fallback, Str))
                    }
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}
