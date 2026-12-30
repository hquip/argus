//! Recognises checks that make a value safe: `if <check fails> { bail out }`, after
//! which it is safe, and `if <check passes> { … }`, inside which it is.

use crate::ir::Stmt;
use crate::taint::catalog::Vuln;
use regex::Regex;
use std::sync::LazyLock;

static BAILS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(return|throw|raise|panic|abort|continue|break|sendError|exit|die|log\.Fatal\w*)\b",
    )
    .unwrap()
});

/// `x.startsWith(base)`, `strings.HasPrefix(x, base)`.
static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:strings\.HasPrefix\(\s*(\w+)\s*,|(\w+)\.(?:startsWith|startswith)\()[^()]*(?:\([^()]*\))?[^()]*\)$",
    )
    .unwrap()
});

/// A set of accepted values: a constant, a name that says so, or a literal list.
const SET: &str = r#"(?:(?:self\.|this\.)?(?:[A-Z][A-Z0-9_]{2,}|\w*(?i:allow|white|permitted)\w*)|[\[({]\s*(?:['"][^'"]*['"]|\d+)(?:\s*,\s*(?:['"][^'"]*['"]|\d+))*\s*,?\s*[\])}]|(?:List|Set|Arrays)\.(?:of|asList)\([^()]*\))"#;

/// Checks that hold only for values from a fixed set, or of a harmless shape.
static CHECKS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let var = r"\$?(\w+)";
    let validator = r"(?i:is_?valid|is_?safe|is_?allowed|is_?whitelisted|is_?permitted|is_?alphanumeric|is_?numeric|is_?digits?|is_?integer|validate_?\w*)\w*";
    [
        // set membership
        format!(r"^{SET}\.(?:contains|includes|has|containsKey|Contains|ContainsKey)\(\s*{var}\s*\)$"),
        format!(r"^{SET}\[\s*{var}\s*\]$"),
        format!(r"^{var}\s+in\s+{SET}$"),
        format!(r"^in_array\(\s*{var}\s*,\s*(?:{SET}|\$\w+)(?:\s*,\s*true)?\s*\)$"),
        format!(r"^Enum\.IsDefined\([^,]+,\s*{var}\s*\)$"),
        // validation helpers
        format!(r"^(?:[\w$]+(?:\.|::|->))?{validator}\(\s*{var}\s*\)$"),
        format!(r"^{var}\.(?:isdigit|isnumeric|isdecimal|isalnum|isalpha|isidentifier)\(\)$"),
        format!(r"^(?:ctype_digit|ctype_alnum|ctype_alpha|is_numeric|is_int)\(\s*{var}\s*\)$"),
        // a regular expression named as a validator
        format!(r"^\w*(?i:safe|valid|allow|white)\w*\.(?:test|match|fullmatch|MatchString|IsMatch)\(\s*{var}\s*\)$"),
        format!(r"^\w*(?i:safe|valid|allow|white)\w*\.matcher\(\s*{var}\s*\)\.matches\(\)$"),
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

/// Regular-expression checks written inline: (check, whether it matches whole input).
static INLINE: LazyLock<Vec<(Regex, bool)>> = LazyLock::new(|| {
    let re = r#"[rR@]?["'`/](?P<re>[^"'`]+?)["'`/][a-z]*"#;
    let var = r"\$?(?P<var>\w+)";
    [
        (format!(r"^{var}\.matches\(\s*{re}\s*\)$"), true),
        (format!(r"^re\.fullmatch\(\s*{re}\s*,\s*{var}\s*\)$"), true),
        (
            format!(r"^re\.(?:match|search)\(\s*{re}\s*,\s*{var}\s*\)$"),
            false,
        ),
        (
            format!(r"^regexp\.MatchString\(\s*{re}\s*,\s*{var}\s*\)$"),
            false,
        ),
        (format!(r"^preg_match\(\s*{re}\s*,\s*{var}\s*\)$"), false),
        (
            format!(r"^Regex\.IsMatch\(\s*{var}\s*,\s*{re}\s*\)$"),
            false,
        ),
        (format!(r"^{re}\.test\(\s*{var}\s*\)$"), false),
    ]
    .into_iter()
    .map(|(p, whole)| (Regex::new(&p).unwrap(), whole))
    .collect()
});

/// Only where a request may go is settled, not what else the value holds.
fn destination() -> u64 {
    Vuln::Ssrf.bit() | Vuln::Redirect.bit()
}

/// A URL's host, compared with accepted values.
static HOST: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let host = r"(?:(?:new\s+)?(?:URL|URI|urlparse|urlsplit)(?:\.create)?\(\s*)?\$?(?P<var>\w+)\)?(?:\.getHost\(\)|\.Hostname\(\)|\.hostname|\.Host\b)(?:\.(?:toLowerCase|lower)\([^()]*\))?";
    // a name that says the other side is trusted, or a literal
    let trusted = r#"(?:['"][^'"]+['"]|[\w.]*(?i:allow|trusted|white|permitted|expected|configured)[\w.]*(?:\(\))?)"#;
    [
        format!(r"^{SET}\.(?:contains|includes|has|containsKey|Contains)\(\s*{host}\s*\)$"),
        format!(r"^{SET}\[\s*{host}\s*\]$"),
        format!(r"^{host}\s+in\s+{SET}$"),
        format!(r"^{trusted}\.(?:equals|equalsIgnoreCase)\(\s*{host}\s*\)$"),
        format!(r"^{host}\.(?:equals|equalsIgnoreCase)\(\s*{trusted}\s*\)$"),
        format!(r"^{host}\s*===?\s*{trusted}$"),
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

/// Rejections of addresses inside the network: (variable, loopback, private).
static INTERNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\w+)\.(?:(isLoopbackAddress|IsLoopback|is_loopback)|(isSiteLocalAddress|IsPrivate|is_private))\b")
        .unwrap()
});

/// Variables that `a || b` rejects for both pointing at this host and at the LAN.
fn outside(condition: &str) -> Vec<String> {
    let mut seen: Vec<(&str, bool, bool)> = Vec::new();
    for c in INTERNAL.captures_iter(condition) {
        let (var, loopback) = (c.get(1).map_or("", |m| m.as_str()), c.get(2).is_some());
        // `is_private` in Python covers loopback as well
        let both = c.get(3).is_some_and(|m| m.as_str() == "is_private");
        match seen.iter_mut().find(|s| s.0 == var) {
            Some(s) => (s.1, s.2) = (s.1 || loopback || both, s.2 || !loopback),
            None => seen.push((var, loopback || both, !loopback)),
        }
    }
    seen.iter()
        .filter(|s| s.1 && s.2)
        .map(|s| s.0.to_string())
        .collect()
}

/// Variables that `a || b` rejects for holding a separator and for holding `..`,
/// which leaves a plain file name.
fn plain_names(condition: &str) -> Vec<String> {
    static SEPARATOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(\w+)\.(?:indexOf\(\s*['"]/['"]\s*\)\s*(?:>=\s*0|>\s*-1|!=\s*-1)|(?:contains|includes)\(\s*['"]/['"]\s*\))|['"]/['"]\s+in\s+(\w+)|strings\.Contains\(\s*(\w+)\s*,\s*"/"\s*\)|strings\.ContainsAny\(\s*(\w+)\s*,\s*[`"]/"#)
            .unwrap()
    });
    SEPARATOR
        .captures_iter(condition)
        .filter_map(|c| c.iter().skip(1).flatten().next())
        .map(|m| m.as_str().to_string())
        .filter(|v| {
            Regex::new(&format!(
                r#"\b{v}\.(?:contains|includes|equals)\(\s*['"]\.\.['"]|['"]\.\.['"]\s+in\s+{v}\b|['"]\.\.['"]\.equals\(\s*{v}\b|\b(?i:parent)\w*\.equals\(\s*{v}\b|strings\.Contains\(\s*{v}\s*,\s*"\.\."|\b{v}\s*===?\s*['"]\.\.['"]"#
            ))
            .is_ok_and(|r| r.is_match(condition))
        })
        .collect()
}

/// Whether matching this pattern leaves only harmless characters.
fn restrictive(pattern: &str, whole: bool) -> bool {
    let anchored = pattern.starts_with('^') && (pattern.ends_with('$') || pattern.ends_with(r"\z"));
    let open = [
        ".*", ".+", "[^", r"\S", r"\D", r"\W", "|", "'", "\"", ";", "<", " ",
    ];
    (whole || anchored)
        && !open.iter().any(|o| pattern.contains(o))
        && !pattern.replace(r"\.", "").contains('.')
}

/// What holds when `check` is true.
/// A prefix check on a path made canonical within the condition itself.
static CANONICAL_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\w+)(?:\.toAbsolutePath\(\))?\.(?:normalize|toRealPath|getCanonicalPath|getCanonicalFile)\(\)(?:\.\w+\(\))*\.startsWith\([^()]*(?:\([^()]*\))*[^()]*\)$")
        .unwrap()
});

fn holds(check: &str) -> Option<Stmt> {
    let check = strip(check);
    let proven = |var: &str, mask, needs_normalized| Stmt::Guard {
        var: var.to_string(),
        mask,
        needs_normalized,
    };
    if let Some(c) = PREFIX.captures(check) {
        let var = c.get(1).or_else(|| c.get(2))?.as_str();
        return Some(proven(var, Vuln::Path.bit(), true));
    }
    if let Some(c) = CANONICAL_PREFIX.captures(check) {
        return Some(proven(&c[1], Vuln::Path.bit(), false));
    }
    if let Some(c) = HOST.iter().find_map(|r| r.captures(check)) {
        return Some(proven(&c["var"], destination(), false));
    }
    if let Some(c) = CHECKS.iter().find_map(|r| r.captures(check)) {
        return Some(proven(c.get(1)?.as_str(), u64::MAX, false));
    }
    INLINE.iter().find_map(|(r, whole)| {
        let c = r.captures(check)?;
        // PHP writes its delimiters inside the string
        let pattern = c.name("re")?.as_str();
        let pattern = pattern.strip_prefix('/').unwrap_or(pattern);
        let pattern = pattern.strip_suffix('/').unwrap_or(pattern);
        restrictive(pattern, *whole).then(|| proven(&c["var"], u64::MAX, false))
    })
}

/// Without surrounding parentheses, a trailing colon or `== true`.
fn strip(check: &str) -> &str {
    let mut c = check.trim().trim_end_matches(':').trim();
    while let Some(inner) = c.strip_prefix('(').and_then(|c| c.strip_suffix(')')) {
        c = inner.trim();
    }
    c.trim_end_matches("== true")
        .trim_end_matches("=== true")
        .trim()
}

/// What holds when `condition` is false.
fn refuted(condition: &str) -> Option<Stmt> {
    let condition = strip(condition);
    if let Some(rest) = condition
        .strip_prefix('!')
        .or_else(|| condition.strip_prefix("not "))
    {
        return holds(rest);
    }
    // `x not in SET`
    if let Some((var, set)) = condition.split_once(" not in ") {
        return holds(&format!("{var} in {set}"));
    }
    condition
        .strip_suffix("== false")
        .or_else(|| condition.strip_suffix("=== false"))
        .or_else(|| condition.strip_suffix("== 0"))
        .and_then(holds)
        // `host != trusted` is false when they are equal
        .or_else(|| match condition.split_once("!=") {
            Some((a, b)) => holds(&format!("{} ==={b}", a.trim()))
                .filter(|s| matches!(s, Stmt::Guard { mask, .. } if *mask == destination())),
            None => None,
        })
}

fn compound(condition: &str) -> bool {
    condition.contains("&&") || condition.contains(" and ")
}

fn either(condition: &str) -> bool {
    condition.contains("||") || condition.contains(" or ")
}

/// Guards that apply after `if condition { consequence }`.
pub fn guard(condition: &str, consequence: &str) -> Vec<Stmt> {
    // `a && !b` bails only when both hold, so it proves nothing about `b`
    if !BAILS.is_match(consequence) || compound(condition) {
        return Vec::new();
    }
    // `a || b` bails when either holds, so afterwards both are false
    let proven = |var: String, mask| Stmt::Guard {
        var,
        mask,
        needs_normalized: false,
    };
    strip(condition)
        .split("||")
        .flat_map(|c| c.split(" or "))
        .filter_map(refuted)
        .chain(
            outside(condition)
                .into_iter()
                .map(|v| proven(v, destination())),
        )
        .chain(
            plain_names(condition)
                .into_iter()
                .map(|v| proven(v, Vuln::Path.bit())),
        )
        .collect()
}

/// Guards that apply inside `if condition { … }`.
pub fn checked(condition: &str) -> Vec<Stmt> {
    // one of `a || b` may be what let the value through
    if either(condition) {
        return Vec::new();
    }
    strip(condition)
        .split("&&")
        .flat_map(|c| c.split(" and "))
        .filter_map(holds)
        .collect()
}
