//! Recognises `if <check fails> { bail out }`, after which the checked value is safe.

use crate::ir::Stmt;
use crate::taint::catalog::Vuln;
use regex::Regex;
use std::sync::LazyLock;

static BAILS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(return|throw|raise|panic|abort|sendError|log\.Fatal\w*)\b").unwrap()
});

/// `!x.startsWith(base)`, `!strings.HasPrefix(x, base)`, `not x.startswith(base)`.
static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\(?\s*(?:!\s*|not\s+)(?:strings\.HasPrefix\(\s*(\w+)\s*,|(\w+)\.(?:startsWith|startswith)\()",
    )
    .unwrap()
});

/// Membership in a fixed set whose name says it is one.
static ALLOWLIST: LazyLock<Regex> = LazyLock::new(|| {
    let set = r"(?:[A-Z][A-Z0-9_]{2,}|\w*(?i:allow|white|permitted)\w*)";
    Regex::new(&format!(
        r"^\(?\s*(?:!\s*{set}(?:\.(?:contains|includes|has|containsKey)\(\s*(\w+)\s*\)|\[\s*(\w+)\s*\])|(\w+)\s+not\s+in\s+(?:self\.)?{set})\s*\)?\s*:?$"
    ))
    .unwrap()
});

pub fn guard(condition: &str, consequence: &str) -> Option<Stmt> {
    let condition = condition.trim();
    if !BAILS.is_match(consequence) {
        return None;
    }
    let group = |c: regex::Captures| {
        c.iter()
            .skip(1)
            .flatten()
            .next()
            .map(|m| m.as_str().to_string())
    };
    // `a && !b` bails only when both hold, so it proves nothing about `b`
    if condition.contains("&&") || condition.contains(" and ") {
        return None;
    }
    if let Some(var) = ALLOWLIST.captures(condition).and_then(group) {
        return Some(Stmt::Guard {
            var,
            mask: u64::MAX,
            needs_normalized: false,
        });
    }
    PREFIX
        .captures(condition)
        .and_then(group)
        .map(|var| Stmt::Guard {
            var,
            mask: Vuln::Path.bit(),
            needs_normalized: true,
        })
}
