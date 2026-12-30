//! HTTP entry points and whether something guards them, read from the source
//! of the supported web frameworks.

mod annotated;
mod calls;
pub(crate) mod idor;
mod parse;
mod security;

use parse::Source;
use serde::Serialize;

pub const PROTECTED: &str = "protected";
pub const UNAUTHENTICATED: &str = "unauthenticated";
pub const UNKNOWN: &str = "unknown";

const MAX_ROUTES: usize = 2000;

#[derive(Debug, Serialize)]
pub struct Route {
    pub method: String,
    pub path: String,
    pub handler: String,
    pub framework: &'static str,
    /// Where the handler is written, `line..=end_line`.
    pub file: String,
    pub line: usize,
    pub end_line: usize,
    pub registered_file: String,
    pub registered_line: usize,
    pub auth: &'static str,
    /// The code the classification rests on.
    pub evidence: String,
    /// `public`, `authenticated`, `role-restricted` or `unknown`.
    pub access: &'static str,
    /// Where each thing deciding `access` is written.
    pub chain: Vec<Step>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Step {
    pub file: String,
    pub line: usize,
    pub text: String,
}

/// Something seen on a route that bears on who may call it.
#[derive(Clone, Debug)]
enum Mark {
    Guard(String),
    Anonymous(String),
    Unsure(String),
}

/// Marks in order of precedence: the closest (handler's own) first.
fn classify(levels: &[Vec<Mark>]) -> (&'static str, String) {
    for level in levels {
        for mark in level {
            if let Mark::Anonymous(why) = mark {
                return (UNAUTHENTICATED, why.clone());
            }
        }
        for mark in level {
            if let Mark::Guard(why) = mark {
                return (PROTECTED, why.clone());
            }
        }
    }
    for mark in levels.iter().flatten() {
        if let Mark::Unsure(why) = mark {
            return (UNKNOWN, why.clone());
        }
    }
    (UNAUTHENTICATED, String::new())
}

/// Whether the name of an annotation or middleware reads as access control.
fn is_auth(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace('_', "");
    if ["csrf", "ratelimit", "limiter", "author(", "authors"]
        .iter()
        .any(|w| name.contains(w))
    {
        return false;
    }
    [
        "auth",
        "jwt",
        "token",
        "login",
        "loggedin",
        "signin",
        "signed",
        "passport",
        "guard",
        "protect",
        "permission",
        "requiresrole",
        "requirerole",
        "hasrole",
        "requireuser",
        "currentuser",
        "requiresession",
        "checksession",
        "sessionrequired",
        "isadmin",
        "adminonly",
        "sanctum",
        "rbac",
        "staffmember",
        "userpassestest",
    ]
    .iter()
    .any(|w| name.contains(w))
}

/// Middleware that has nothing to do with who the caller is.
fn is_plumbing(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "valid",
        "upload",
        "multer",
        "parser",
        "json",
        "urlencoded",
        "limit",
        "throttle",
        "cors",
        "log",
        "cache",
        "csrf",
        "helmet",
        "static",
        "compress",
        "recover",
        "trace",
        "timeout",
        "metrics",
        "web",
    ]
    .iter()
    .any(|w| name.contains(w))
}

/// The mark left by a middleware or wrapper expression.
fn middleware(expr: &str) -> Option<Mark> {
    let expr = expr.trim();
    let name = expr.split('(').next().unwrap_or(expr);
    let why = parse::short(expr);
    if is_auth(name) || (name.contains("passport.") && expr.contains("authenticate")) {
        Some(Mark::Guard(why))
    } else if expr.is_empty() || is_plumbing(name) {
        None
    } else {
        Some(Mark::Unsure(why))
    }
}

pub fn routes(files: &[(String, String)]) -> Vec<Route> {
    let sources: Vec<Source> = files
        .iter()
        .filter_map(|(path, text)| Source::parse(path, text))
        .collect();
    declared(&sources)
}

fn declared(sources: &[Source]) -> Vec<Route> {
    let mut out = Vec::new();
    annotated::jvm_and_dotnet(sources, &mut out);
    annotated::python(sources, &mut out);
    calls::javascript(sources, &mut out);
    calls::go(sources, &mut out);
    calls::php(sources, &mut out);
    calls::rust(sources, &mut out);
    out.sort_by(|a, b| {
        (&a.path, &a.method, &a.file, a.line).cmp(&(&b.path, &b.method, &b.file, b.line))
    });
    out.dedup_by(|a, b| {
        (&a.path, &a.method, &a.file, a.line) == (&b.path, &b.method, &b.file, b.line)
    });
    out.truncate(MAX_ROUTES);
    security::resolve(sources, &mut out);
    out
}
