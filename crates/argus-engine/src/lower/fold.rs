//! Evaluates conditions made of literals only, so that dead branches are skipped.

use regex::Regex;
use std::sync::LazyLock;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\s*(\d+|[A-Za-z_]\w*|&&|\|\||===|!==|==|!=|<=|>=|[-+*<>!()]|\S)").unwrap()
});

#[derive(Clone, Copy, PartialEq)]
enum Value {
    Int(i64),
    Bool(bool),
    Unknown,
}

fn truth(v: Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(b),
        Value::Int(i) => Some(i != 0),
        Value::Unknown => None,
    }
}

/// Binary operators from loosest to tightest.
const LEVELS: [&[&str]; 5] = [
    &["||", "or"],
    &["&&", "and"],
    &["==", "!=", "===", "!==", "<", ">", "<=", ">="],
    &["+", "-"],
    &["*"],
];

struct Tokens<'a> {
    list: Vec<&'a str>,
    at: usize,
}

impl Tokens<'_> {
    fn binary(&mut self, level: usize) -> Option<Value> {
        let Some(operators) = LEVELS.get(level) else {
            return self.unary();
        };
        let mut left = self.binary(level + 1)?;
        while let Some(&op) = self.list.get(self.at).filter(|t| operators.contains(t)) {
            self.at += 1;
            let right = self.binary(level + 1)?;
            left = apply(op, left, right);
        }
        Some(left)
    }

    fn unary(&mut self) -> Option<Value> {
        let token = *self.list.get(self.at)?;
        self.at += 1;
        Some(match token {
            "!" | "not" => truth(self.unary()?).map_or(Value::Unknown, |b| Value::Bool(!b)),
            "(" => {
                let inner = self.binary(0)?;
                (self.list.get(self.at) == Some(&")")).then_some(())?;
                self.at += 1;
                inner
            }
            "true" | "True" => Value::Bool(true),
            "false" | "False" => Value::Bool(false),
            t if t.bytes().all(|b| b.is_ascii_digit()) => Value::Int(t.parse().ok()?),
            t if t.starts_with(|c: char| c.is_alphabetic() || c == '_') => Value::Unknown,
            // anything richer (calls, members, strings) is not folded
            _ => return None,
        })
    }
}

fn apply(op: &str, a: Value, b: Value) -> Value {
    use Value::*;
    match op {
        "||" | "or" => match (truth(a), truth(b)) {
            (Some(true), _) | (_, Some(true)) => Bool(true),
            (Some(false), Some(false)) => Bool(false),
            _ => Unknown,
        },
        "&&" | "and" => match (truth(a), truth(b)) {
            (Some(false), _) | (_, Some(false)) => Bool(false),
            (Some(true), Some(true)) => Bool(true),
            _ => Unknown,
        },
        _ => match (a, b) {
            (Int(a), Int(b)) => match op {
                "+" => a.checked_add(b).map_or(Unknown, Int),
                "-" => a.checked_sub(b).map_or(Unknown, Int),
                "*" => a.checked_mul(b).map_or(Unknown, Int),
                "==" | "===" => Bool(a == b),
                "!=" | "!==" => Bool(a != b),
                "<" => Bool(a < b),
                ">" => Bool(a > b),
                "<=" => Bool(a <= b),
                ">=" => Bool(a >= b),
                _ => Unknown,
            },
            _ => Unknown,
        },
    }
}

/// The value of a condition, when its literals alone decide it.
pub(crate) fn fold(condition: &str) -> Option<bool> {
    if condition.len() > 500 {
        return None;
    }
    let condition = condition.trim().trim_end_matches(':');
    let mut tokens = Tokens {
        list: TOKEN
            .captures_iter(condition)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str())
            .collect(),
        at: 0,
    };
    if tokens.list.len() > 100 {
        return None;
    }
    let value = tokens.binary(0)?;
    (tokens.at == tokens.list.len())
        .then(|| truth(value))
        .flatten()
}
