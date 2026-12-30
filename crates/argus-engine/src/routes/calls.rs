//! Frameworks that register routes with calls: Express, Fastify, Koa, Gin,
//! net/http, Laravel, ThinkPHP, Axum and Actix.

use super::parse::{find, join, literal, literals, short, Source};
use super::{classify, is_auth, middleware, Mark, Route};
use regex::Regex;
use std::collections::HashMap;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

/// Where a route is registered.
struct Site<'s, 'a> {
    sources: &'s [Source<'a>],
    source: &'s Source<'a>,
    offset: usize,
    open: usize,
    framework: &'static str,
}

impl Site<'_, '_> {
    /// Adds the route, locating `handler` when it names a function.
    fn push(
        &self,
        out: &mut Vec<Route>,
        method: &str,
        path: String,
        handler: &str,
        levels: &[Vec<Mark>],
    ) {
        let s = self.source;
        let registered_line = s.line_of(self.offset);
        let named = handler
            .chars()
            .all(|c| c.is_alphanumeric() || "_.:@\\$".contains(c));
        let target = named
            .then(|| find(self.sources, s, handler))
            .flatten()
            .filter(|_| !handler.is_empty());
        let mut levels = levels.to_vec();
        // a handler that reads credentials itself may be doing its own check
        let (file, line, end_line) = match target {
            Some((t, f)) => (t.path, f.line, f.end_line),
            None => {
                let end = s.close(self.open).unwrap_or(self.open);
                (s.path, registered_line, s.line_of(end))
            }
        };
        let body = self
            .sources
            .iter()
            .find(|t| t.path == file)
            .map(|t| {
                t.code
                    .lines()
                    .skip(line - 1)
                    .take(end_line + 1 - line)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        if ["authorization", "current_user", "req.user", "session."]
            .iter()
            .any(|w| body.contains(w))
        {
            levels.push(vec![Mark::Unsure("处理函数内读取了凭证或会话".to_string())]);
        }
        let (auth, evidence) = classify(&levels);
        out.push(Route {
            method: method.to_ascii_uppercase(),
            path,
            handler: match (target, named && !handler.is_empty()) {
                (Some(_), _) | (None, true) => handler.to_string(),
                _ => "匿名函数".to_string(),
            },
            framework: self.framework,
            file: file.to_string(),
            line,
            end_line,
            registered_file: s.path.to_string(),
            registered_line,
            auth,
            evidence,
            access: "",
            chain: Vec::new(),
        });
    }
}

/// What a router variable adds to the routes registered on it.
#[derive(Default, Clone)]
struct Scope {
    prefix: String,
    /// (position it takes effect from, path prefix it is limited to, mark)
    marks: Vec<(usize, String, Mark)>,
}

impl Scope {
    fn active(&self, at: usize, path: &str) -> Vec<Mark> {
        self.marks
            .iter()
            .filter(|(from, under, _)| *from <= at && path.starts_with(under.as_str()))
            .map(|m| m.2.clone())
            .collect()
    }
}

/// The local file a JavaScript variable was required or imported from.
fn imported<'s, 'a>(sources: &'s [Source<'a>], s: &Source, name: &str) -> Option<&'s Source<'a>> {
    let inline = re(r#"require\s*\(\s*["'](\.[^"']+)["']"#);
    let spec = match inline.captures(name) {
        Some(c) => c[1].to_string(),
        None => {
            let name = regex::escape(name);
            re(&format!(
                r#"(?:\b{name}\s*=\s*require\s*\(\s*|import\s+{name}\s+from\s+|import\s*\{{[^}}]*\b{name}\b[^}}]*\}}\s*from\s+)["'](\.[^"']+)["']"#
            ))
            .captures(&s.code)?[1]
                .to_string()
        }
    };
    let mut parts: Vec<&str> = s.path.split('/').collect();
    parts.pop();
    for part in spec.split('/') {
        match part {
            "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let wanted = parts.join("/");
    sources.iter().find(|t| {
        let bare = t.path.rsplit_once('.').map_or(t.path, |p| p.0);
        t.path == wanted || bare == wanted || bare == format!("{wanted}/index")
    })
}

pub fn javascript(sources: &[Source], out: &mut Vec<Route>) {
    let ext = ["js", "ts", "jsx", "tsx", "mjs", "cjs"];
    let declared = re(
        r"\b([\w$]+)\s*=\s*(?:await\s+)?(?:express(?:\.Router)?|Router|new\s+(?:Koa)?Router|[Ff]astify)\s*\(",
    );
    let verb = re(r"\b([\w$]+)\s*\.\s*(get|post|put|delete|patch|all|options|head)\s*\(");
    let used = re(r"\b([\w$]+)\s*\.\s*(use|addHook)\s*\(");
    let chained = re(r"\b([\w$]+)\s*\.\s*route\s*\(");
    let step = re(r"^\s*\.\s*(get|post|put|delete|patch|all)\s*\(");
    let conventional = re(r"^(app|router|routes|route|server|fastify|api)$|[Rr]outer$");
    let js = || sources.iter().filter(|s| s.ends(&ext));

    let mut mounted: HashMap<&str, Scope> = HashMap::new();
    let mut everywhere: Vec<(&str, Mark)> = Vec::new();
    for s in js() {
        for hit in used.captures_iter(&s.mask) {
            let args = s.args(hit.get(0).expect("match").end() - 1);
            let path = args.first().and_then(|a| literal(a));
            let rest = &args[usize::from(path.is_some())..];
            let Some((last, before)) = rest.split_last() else {
                continue;
            };
            if let Some(target) = imported(sources, s, last) {
                let scope = mounted.entry(target.path).or_default();
                scope.prefix = join(path.unwrap_or_default(), "");
                for m in before.iter().filter_map(|m| middleware(m)) {
                    scope.marks.push((0, String::new(), m));
                }
            }
        }
        // a guard on the application itself may reach routers in other files
        for hit in used.captures_iter(&s.mask) {
            if &hit[1] == "app" {
                let args = s.args(hit.get(0).expect("match").end() - 1);
                // one mounted under a path covers only that path
                let global = args.first().is_some_and(|a| literal(a).is_none());
                for arg in args.iter().filter(|_| global) {
                    if let Some(Mark::Guard(why)) = middleware(arg) {
                        everywhere.push((s.path, Mark::Unsure(format!("全局中间件 {why}"))));
                    }
                }
            }
        }
    }

    for s in js() {
        let framework = if s.code.contains("fastify") {
            "Fastify"
        } else if s.code.contains("koa") || s.code.contains("Koa") {
            "Koa"
        } else {
            "Express"
        };
        let routers: Vec<String> = declared
            .captures_iter(&s.mask)
            .map(|c| c[1].to_string())
            .collect();
        let is_router =
            |name: &str| routers.iter().any(|r| r == name) || conventional.is_match(name);
        let mount = mounted.get(s.path).cloned().unwrap_or_default();
        let mut scopes: HashMap<String, Scope> = HashMap::new();
        for hit in used.captures_iter(&s.mask) {
            let at = hit.get(0).expect("match").start();
            let args = s.args(hit.get(0).expect("match").end() - 1);
            let path = args.first().and_then(|a| literal(a));
            let hook = &hit[2] == "addHook";
            let under = if hook { None } else { path };
            let skip = usize::from(path.is_some());
            for arg in args.iter().skip(skip) {
                if imported(sources, s, arg).is_some() {
                    continue;
                }
                if let Some(mark @ Mark::Guard(_)) = middleware(arg) {
                    let under = under.map(|p| join(p, "")).unwrap_or_default();
                    scopes
                        .entry(hit[1].to_string())
                        .or_default()
                        .marks
                        .push((at, under, mark));
                }
            }
        }
        let levels = |receiver: &str, at: usize, path: &str, own: Vec<Mark>| {
            let shared = scopes
                .get(receiver)
                .map(|x| x.active(at, path))
                .unwrap_or_default();
            // on the application's own routes, registration order already decides
            let global = everywhere
                .iter()
                .filter(|(file, _)| receiver != "app" || *file != s.path)
                .map(|(_, mark)| mark.clone())
                .collect();
            vec![own, shared, mount.active(at, ""), global]
        };
        let register = |out: &mut Vec<Route>,
                        receiver: &str,
                        method: &str,
                        path: &str,
                        args: &[&str],
                        offset: usize,
                        open: usize| {
            let Some((handler, before)) = args.split_last() else {
                return;
            };
            let mut own = Vec::new();
            for arg in before {
                if arg.starts_with('{') {
                    if is_auth(arg) {
                        own.push(Mark::Guard(short(arg)));
                    }
                } else {
                    for one in arg.trim_matches(['[', ']']).split(", ") {
                        own.extend(middleware(one));
                    }
                }
            }
            let mut handler = *handler;
            if let Some((wrapper, inner)) = handler.split_once('(') {
                if !handler.contains("=>") && !wrapper.starts_with("function") {
                    own.extend(middleware(wrapper).filter(|m| matches!(m, Mark::Guard(_))));
                    handler = inner.trim_end_matches(')');
                }
            }
            let path = join(&mount.prefix, path);
            let levels = levels(receiver, offset, &path, own);
            Site {
                sources,
                source: s,
                offset,
                open,
                framework,
            }
            .push(out, method, path, handler, &levels);
        };
        for hit in verb.captures_iter(&s.mask) {
            let all = hit.get(0).expect("match");
            let args = s.args(all.end() - 1);
            let Some(path) = args.first().and_then(|a| literal(a)) else {
                continue;
            };
            if !is_router(&hit[1]) || args.len() < 2 || !path.starts_with(['/', '*']) {
                continue;
            }
            let method = if &hit[2] == "all" { "ANY" } else { &hit[2] };
            register(
                out,
                &hit[1],
                method,
                path,
                &args[1..],
                all.start(),
                all.end() - 1,
            );
        }
        for hit in chained.captures_iter(&s.mask) {
            let all = hit.get(0).expect("match");
            let open = all.end() - 1;
            let args = s.args(open);
            if !is_router(&hit[1]) {
                continue;
            }
            if let Some(options) = args.first().filter(|a| a.starts_with('{')) {
                let field = |name: &str| {
                    re(&format!(r"\b{name}\s*:\s*([^,}}]+)"))
                        .captures(options)
                        .map(|c| c[1].trim().to_string())
                };
                let (Some(method), Some(url)) = (field("method"), field("url")) else {
                    continue;
                };
                let handler = field("handler").unwrap_or_default();
                let mut own = Vec::new();
                for key in ["preHandler", "onRequest", "preValidation"] {
                    if let Some(value) = field(key) {
                        own.extend(middleware(value.trim_matches(['[', ']'])));
                    }
                }
                let path = join(&mount.prefix, literal(&url).unwrap_or_default());
                let levels = levels(&hit[1], all.start(), &path, own);
                Site {
                    sources,
                    source: s,
                    offset: all.start(),
                    open,
                    framework,
                }
                .push(
                    out,
                    literal(&method).unwrap_or("ANY"),
                    path,
                    &handler,
                    &levels,
                );
                continue;
            }
            let Some(path) = args.first().and_then(|a| literal(a)) else {
                continue;
            };
            let mut end = s.close(open).unwrap_or(open);
            while let Some(next) = step.captures(&s.mask[end + 1..]) {
                let open = end + next.get(0).expect("match").end();
                let args = s.args(open);
                register(out, &hit[1], &next[1], path, &args, open, open);
                end = s.close(open).unwrap_or(open);
            }
        }
    }
}

pub fn go(sources: &[Source], out: &mut Vec<Route>) {
    let call = re(
        r"\b([\w.]+)\.(Group|Use|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Get|Post|Put|Delete|Patch|Handle|HandleFunc)\s*\(",
    );
    let assigned = re(r"(\w+)\s*:?=\s*$");
    let methods = re(r#"^\s*\.\s*Methods\s*\(\s*"(\w+)""#);
    let served = re(r"ListenAndServe(?:TLS)?\s*\([^\n]*?\b(\w*[Aa]uth\w*)\s*\(");
    let go = || sources.iter().filter(|s| s.ends(&["go"]));
    let everywhere: Vec<Mark> = go()
        .find_map(|s| served.captures(&s.code))
        .map(|c| Mark::Unsure(format!("全局中间件 {}", &c[1])))
        .into_iter()
        .collect();
    for s in go() {
        let framework = if s.code.contains("gin-gonic") {
            "Gin"
        } else {
            "net/http"
        };
        let mut scopes: HashMap<String, Scope> = HashMap::new();
        for hit in call.captures_iter(&s.mask) {
            let all = hit.get(0).expect("match");
            let (at, open) = (all.start(), all.end() - 1);
            let receiver = hit[1].to_string();
            let args = s.args(open);
            let scope = scopes.get(&receiver).cloned().unwrap_or_default();
            let marks = |args: &[&str]| -> Vec<Mark> {
                args.iter().filter_map(|a| middleware(a)).collect()
            };
            match &hit[2] {
                "Group" => {
                    let Some(name) = assigned.captures(&s.mask[..at]) else {
                        continue;
                    };
                    let mut group = scope;
                    if let Some(prefix) = args.first().and_then(|a| literal(a)) {
                        group.prefix = join(&group.prefix, prefix);
                    }
                    let extra = marks(args.get(1..).unwrap_or_default());
                    group
                        .marks
                        .extend(extra.into_iter().map(|m| (at, String::new(), m)));
                    scopes.insert(name[1].to_string(), group);
                }
                "Use" => {
                    let extra = marks(&args);
                    scopes
                        .entry(receiver)
                        .or_default()
                        .marks
                        .extend(extra.into_iter().map(|m| (at, String::new(), m)));
                }
                verb => {
                    let mut args = &args[..];
                    let mut method = match verb {
                        "Handle" | "HandleFunc" | "Any" => "ANY".to_string(),
                        v => v.to_ascii_uppercase(),
                    };
                    if let Some(first) = args.first().and_then(|a| literal(a)) {
                        let upper =
                            !first.is_empty() && first.chars().all(|c| c.is_ascii_uppercase());
                        if verb == "Handle" && upper && args.len() >= 3 {
                            method = first.to_string();
                            args = &args[1..];
                        }
                    }
                    let Some(mut path) = args.first().and_then(|a| literal(a)) else {
                        continue;
                    };
                    if let Some((m, p)) = path.split_once(' ') {
                        method = m.to_string();
                        path = p.trim();
                    }
                    if !path.starts_with('/') || args.len() < 2 {
                        continue;
                    }
                    let end = s.close(open).unwrap_or(open);
                    if let Some(m) = methods.captures(&s.code[end + 1..]) {
                        method = m[1].to_string();
                    }
                    let (handler, before) = args[1..].split_last().expect("two arguments");
                    let mut own = marks(before);
                    let mut handler = *handler;
                    while let Some((wrapper, inner)) = handler.split_once('(') {
                        if wrapper.starts_with("func") {
                            break;
                        }
                        if wrapper != "http.HandlerFunc" {
                            own.extend(middleware(wrapper));
                        }
                        handler = inner.strip_suffix(')').unwrap_or(inner);
                    }
                    let path = join(&scope.prefix, path);
                    let levels = [own, scope.active(at, ""), everywhere.clone()];
                    Site {
                        sources,
                        source: s,
                        offset: at,
                        open,
                        framework,
                    }
                    .push(out, &method, path, handler, &levels);
                }
            }
        }
    }
}

/// A group of PHP routes: the span it covers and what it adds.
struct PhpGroup {
    from: usize,
    to: usize,
    prefix: String,
    marks: Vec<Mark>,
}

/// Marks from `middleware(...)` calls and `'middleware' => ...` options.
fn php_marks(text: &str) -> Vec<Mark> {
    let applied = re(r"(?:\bmiddleware\s*\(|'middleware'\s*=>)\s*(\[[^\]]*\]|[^)\],]+)");
    applied
        .captures_iter(text)
        .flat_map(|c| {
            c[1].trim_matches(['[', ']'])
                .split(',')
                .filter_map(|m| {
                    let m = m.trim().trim_matches(['\'', '"']);
                    let m = m.trim_end_matches("::class");
                    middleware(m.split(':').next().unwrap_or(m)).map(|mark| match mark {
                        Mark::Guard(_) => Mark::Guard(format!("middleware {m}")),
                        _ => Mark::Unsure(format!("middleware {m}")),
                    })
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

pub fn php(sources: &[Source], out: &mut Vec<Route>) {
    let route =
        re(r"\bRoute::(get|post|put|delete|patch|any|match|rule|resource|apiResource)\s*\(");
    let chained = re(r"->\s*(get|post|put|delete|patch|any|match|rule|resource|apiResource)\s*\(");
    let grouped = re(r"(?:\bRoute::|->\s*)group\s*\(");
    let prefixed = re(r#"(?:\bprefix\s*\(|'prefix'\s*=>)\s*['"]([^'"]*)['"]"#);
    let constructor = re(r"\$this->middleware\s*\(");
    for s in sources.iter().filter(|s| s.ends(&["php"])) {
        if !s.code.contains("Route::") {
            continue;
        }
        let framework = if s.code.contains("think\\") {
            "ThinkPHP"
        } else {
            "Laravel"
        };
        let mut groups = Vec::new();
        for hit in grouped.find_iter(&s.mask) {
            let open = hit.end() - 1;
            let (start, _) = s.statement(hit.start());
            let args = s.args(open);
            let body = args
                .iter()
                .position(|a| a.starts_with("function") || a.starts_with("fn"));
            let mut head = s.code[start..hit.start()].to_string();
            let mut prefix = String::new();
            for arg in &args[..body.unwrap_or(args.len())] {
                head.push_str(arg);
                if let Some(p) = literal(arg) {
                    prefix = p.to_string();
                }
            }
            if let Some(p) = prefixed.captures(&head) {
                prefix = p[1].to_string();
            }
            groups.push(PhpGroup {
                from: open,
                to: s.close(open).unwrap_or(open),
                prefix,
                marks: php_marks(&head),
            });
        }
        let direct = route.captures_iter(&s.mask);
        let after = chained.captures_iter(&s.mask).filter(|c| {
            let at = c.get(0).expect("match").start();
            s.code[s.statement(at).0..at]
                .trim_start()
                .starts_with("Route::")
        });
        for hit in direct.chain(after) {
            let all = hit.get(0).expect("match");
            let (at, open) = (all.start(), all.end() - 1);
            let verb = &hit[1];
            let mut args = s.args(open);
            let mut method = verb.to_string();
            if verb == "match" && !args.is_empty() {
                method = literals(args.remove(0)).join(",");
            }
            let Some(path) = args.first().and_then(|a| literal(a)) else {
                continue;
            };
            let Some(action) = args.get(1).copied() else {
                continue;
            };
            if verb == "rule" {
                method = args
                    .get(2)
                    .and_then(|a| literal(a))
                    .unwrap_or("ANY")
                    .to_string();
            }
            let inside = groups.iter().filter(|g| g.from < at && at < g.to);
            let mut prefix = String::new();
            let mut outer = Vec::new();
            for group in inside {
                prefix = join(&prefix, &group.prefix);
                outer.extend(group.marks.clone());
            }
            let (start, end) = s.statement(at);
            let chain = &s.code[start..end];
            if let Some(p) = prefixed.captures(chain) {
                prefix = join(&prefix, &p[1]);
            }
            let own = php_marks(chain);
            let handler = if action.starts_with("function") || action.starts_with("fn") {
                String::new()
            } else {
                let names: Vec<&str> = literals(action);
                match action.split_once("::class") {
                    Some((class, _)) => {
                        let class = class.trim_start_matches('[');
                        match names.first() {
                            Some(m) => format!("{class}@{m}"),
                            None => class.to_string(),
                        }
                    }
                    None => names
                        .first()
                        .map_or_else(String::new, |n| n.replace('/', "@")),
                }
            };
            let class = handler
                .split('@')
                .next()
                .and_then(|c| c.rsplit(['\\', '.']).next())
                .unwrap_or_default();
            let controller: Vec<Mark> = sources
                .iter()
                .filter(|t| t.ends(&["php"]) && !class.is_empty())
                .filter(|t| t.classes.iter().any(|c| c.name == class))
                .flat_map(|t| {
                    constructor.find_iter(&t.code).flat_map(|m| {
                        php_marks(&t.code[m.start() + "$this->".len()..t.statement(m.start()).1])
                    })
                })
                .collect();
            let method = if method == "any" || method == "resource" || method == "apiResource" {
                "ANY".to_string()
            } else {
                method
            };
            Site {
                sources,
                source: s,
                offset: at,
                open,
                framework,
            }
            .push(
                out,
                &method,
                join(&prefix, path),
                &handler,
                &[own, controller, outer],
            );
        }
    }
}

pub fn rust(sources: &[Source], out: &mut Vec<Route>) {
    let route = re(r"\.\s*(route|resource)\s*\(");
    let resource = re(r"web::resource\s*\(");
    let handler = re(r"\b(get|post|put|delete|patch|any|head)\s*\(\s*([A-Za-z_][\w:]*)\s*\)");
    let actix = re(r"web::(get|post|put|delete|patch|head)\s*\(\s*\)\s*\.\s*to\s*\(\s*([\w:]+)");
    let layered = re(r"\.\s*(layer|route_layer|wrap)\s*\(");
    let scoped = re(r#"web::scope\s*\(\s*"([^"]*)""#);
    let attribute = re(r#"^(?:[\w:]+::)?(get|post|put|delete|patch|head|route)\s*\(\s*"([^"]*)""#);
    let extractor =
        re(r":\s*(?:[\w:]+::)?(Auth\w*|Claims|BearerAuth|BasicAuth|Identity|CurrentUser)\b");
    let layer_mark = |text: &str| -> Option<Mark> {
        let why = short(text);
        if is_auth(text) || text.contains("Auth") {
            Some(Mark::Guard(why))
        } else {
            None
        }
    };
    let extracted = |header: &str| -> Vec<Mark> {
        extractor
            .captures(header)
            .map(|c| Mark::Guard(format!("提取器 {}", &c[1])))
            .into_iter()
            .collect()
    };
    for s in sources.iter().filter(|s| s.ends(&["rs"])) {
        for func in &s.funcs {
            for note in &func.notes {
                let Some(hit) = attribute.captures(note) else {
                    continue;
                };
                let mut own = extracted(&func.header);
                if let Some((_, wrap)) = note.split_once("wrap") {
                    own.extend(layer_mark(wrap));
                }
                let (auth, evidence) = classify(&[own]);
                let method = if &hit[1] == "route" {
                    note.split_once("method")
                        .and_then(|(_, m)| literals(m).first().copied())
                        .unwrap_or("ANY")
                        .to_string()
                } else {
                    hit[1].to_ascii_uppercase()
                };
                out.push(Route {
                    method,
                    path: join("", &hit[2]),
                    handler: func.name.clone(),
                    framework: "Actix",
                    file: s.path.to_string(),
                    line: func.line,
                    end_line: func.end_line,
                    registered_file: s.path.to_string(),
                    registered_line: func.line,
                    auth,
                    evidence,
                    access: "",
                    chain: Vec::new(),
                });
            }
        }
        let framework = if s.code.contains("actix") {
            "Actix"
        } else {
            "Axum"
        };
        // whether two positions belong to one method chain
        let chain = |a: usize, b: usize| {
            let mut depth = 0i32;
            for byte in s.mask[a..b].bytes() {
                match byte {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    b';' if depth <= 0 => return None,
                    _ => {}
                }
            }
            Some(depth)
        };
        let layers: Vec<(usize, &str, Mark)> = layered
            .captures_iter(&s.mask)
            .filter_map(|c| {
                let all = c.get(0).expect("match");
                let open = all.end() - 1;
                let text = &s.code[open + 1..s.close(open)?];
                let wrap = if &c[1] == "wrap" { "wrap" } else { "layer" };
                Some((all.start(), wrap, layer_mark(text)?))
            })
            .collect();
        for hit in route
            .captures_iter(&s.mask)
            .map(|c| c.get(0))
            .chain(resource.find_iter(&s.mask).map(Some))
        {
            let hit = hit.expect("match");
            let (at, open) = (hit.start(), hit.end() - 1);
            let args = s.args(open);
            let Some(path) = args.first().and_then(|a| literal(a)) else {
                continue;
            };
            let end = s.close(open).unwrap_or(open);
            // a resource names its handlers in the chain that follows it
            let text = if s.code[at..].starts_with("web::resource") {
                &s.code[end..s.statement(at).1]
            } else {
                args.get(1).copied().unwrap_or_default()
            };
            let marks: Vec<Mark> = layers
                .iter()
                .filter(|(layer, kind, _)| {
                    if *layer > at {
                        // still inside the chain, at the same or an outer level
                        chain(at, *layer).is_some_and(|d| d <= 0)
                    } else {
                        *kind == "wrap" && chain(*layer, at).is_some_and(|d| d >= 0)
                    }
                })
                .map(|l| l.2.clone())
                .collect();
            let prefix = scoped
                .captures_iter(&s.code[..at])
                .filter(|c| chain(c.get(0).expect("match").start(), at).is_some_and(|d| d >= 0))
                .fold(String::new(), |p, c| join(&p, &c[1]));
            let mut found: Vec<(String, String)> = actix
                .captures_iter(text)
                .map(|c| (c[1].to_string(), c[2].to_string()))
                .collect();
            if found.is_empty() {
                found = handler
                    .captures_iter(text)
                    .map(|c| (c[1].to_string(), c[2].to_string()))
                    .collect();
            }
            for (method, name) in found {
                let own = find(sources, s, &name)
                    .map(|(_, f)| extracted(&f.header))
                    .unwrap_or_default();
                let method = if method == "any" { "ANY" } else { &method };
                let full = join(&prefix, path);
                Site {
                    sources,
                    source: s,
                    offset: at,
                    open,
                    framework,
                }
                .push(out, method, full, &name, &[own, marks.clone()]);
            }
        }
    }
}
