//! Signed-in routes that hand a caller-chosen object id to data access without
//! anything on the way tying the object to who is asking.

use super::parse::{find, short, stem, Def, Source};
use super::{declared, security, Route};
use crate::cache::Cache;
use crate::{Category, Evidence, Finding, Severity, TraceStep};
use regex::Regex;
use std::collections::{BTreeSet, HashSet};

const RULE: &str = "authz/idor";
const MAX_DEPTH: usize = 4;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

struct Patterns {
    call: Regex,
    data: Regex,
    verb: Regex,
    by_id: Regex,
    principal: Regex,
    check: Regex,
    noise: Regex,
    assign: Regex,
    id_name: Regex,
    request: Regex,
}

impl Patterns {
    fn new() -> Self {
        Patterns {
            call: re(r"(?:\b([\w$]+(?:\.[\w$]+)*)\s*(?:\(\s*\))?\s*\.\s*)?\b([\w$]+)\s*\("),
            data: re(
                r"(?i)(repo|repository|mapper|dao|db|jdbc\w*|template|entitymanager|collection|prisma(\.\w+)?|objects|model|query)$",
            ),
            verb: re(
                r"(?i)^(find|select|get|load|read|fetch|delete|remove|destroy|update|modify|save|first|filter|query|exec\w*|where)",
            ),
            by_id: re(
                r"(?i)^(find|select|get|load|delete|remove|update)\w*(byid|byids|bypk|byprimarykey)(and\w+)?$|^get_object_or_404$|^findByIdAnd\w+$",
            ),
            principal: re(
                r"SecurityContextHolder|SecurityUtils\b|\bStpUtil\b|getAuthentication\(|getPrincipal\(|getLoginUser|getCurrentUser|currentUser|current_user|getUserId\(|getTenantId\(|getDeptId\(|[Tt]enant_?[Ii]d|TenantContext|UserContext|LoginHelper|getAttribute\(|session\.getAttribute|\breq(uest)?\.(user|auth|session)\b|\bg\.user|\bsession\[|\bsession\.get|ctx\.state\.user|res\.locals|\bclaims\b|c\.(Get|MustGet|GetString|GetInt|GetUint)\(\s*.?(user|uid|tenant)|r\.Context\(\)\.Value",
            ),
            check: re(
                r"(?i)\b\w*(check|verify|assert|validate|ensure|require)\w*(owner|permi|access|scope|belong|allowed|auth)\w*\s*\(|\b(is|can)(owner|access|view|edit|manage)\w*\s*\(|hasPermission|@DataScope|PostAuthorize|check_object_permissions|has_object_permission|authorize\s*\(",
            ),
            noise: re(
                r"(?i)^\s*(log|logger|logging|console)\.|^\s*(print|printf|System\.out)|set(Create|Update)(d)?By|(created|updated)_by|\b(log|logger)\.(debug|info|warn|error)",
            ),
            assign: re(
                r"^\s*(?:[\w<>\[\], ?]+\s+|const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\w+\s*)?(?::=|=)\s*([^=].*)$",
            ),
            id_name: re(r"^(id|ids|uid|pk|key)$|(Id|ID|Ids|_id|_ids)$"),
            request: re(
                r#"\breq\.(?:params|query|body)\.(\w+)|\breq\.(?:params|query|body)\[["'](\w+)["']\]|\brequest\.(?:args|form|GET|POST|json|data|query_params)(?:\.get\(|\[)\s*["'](\w+)["']|\bc\.(?:Param|Query|PostForm)\(\s*"(\w+)"|\br\.(?:PathValue|FormValue)\(\s*"(\w+)"|mux\.Vars\(r\)\["(\w+)"\]|URL\.Query\(\)\.Get\(\s*"(\w+)""#,
            ),
        }
    }
}

/// One function on the way from a route to the data.
struct Frame<'s, 'a> {
    source: &'s Source<'a>,
    def: &'s Def,
    tainted: BTreeSet<String>,
}

struct Trace<'p, 's, 'a> {
    patterns: &'p Patterns,
    sources: &'s [Source<'a>],
    seen: HashSet<(&'s str, usize)>,
    path: Vec<TraceStep>,
    /// Something on the way looks at who is asking.
    checked: bool,
}

fn lines<'a>(s: &'a Source, def: &Def) -> impl Iterator<Item = (usize, &'a str)> {
    s.code
        .lines()
        .enumerate()
        .skip(def.line - 1)
        .take(def.end_line + 1 - def.line)
        .map(|(i, l)| (i + 1, l))
}

fn mentions(text: &str, names: &BTreeSet<String>) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .any(|w| names.contains(w))
}

fn step(s: &Source, def: &Def, line: usize, kind: &str, note: String) -> TraceStep {
    let code = s.code.lines().nth(line - 1).unwrap_or_default().trim();
    let function = match def.class.as_str() {
        "" => def.name.clone(),
        class => format!("{class}.{}", def.name),
    };
    TraceStep {
        file: s.path.to_string(),
        line,
        code: short(code),
        kind: kind.into(),
        note,
        function,
    }
}

/// `(declared type, name)` of each parameter.
fn parameters(path: &str, def: &Def) -> Vec<(String, String)> {
    let header = &def.header;
    let from = header
        .find(&format!("{}(", def.name))
        .map(|i| i + def.name.len());
    let Some(from) = from.or_else(|| header.find('(')) else {
        return Vec::new();
    };
    let mut depth = 0i32;
    let mut parts = vec![String::new()];
    for c in header[from..].chars() {
        match c {
            '(' | '<' | '[' | '{' => depth += 1,
            ')' | '>' | ']' | '}' => depth -= 1,
            ',' if depth == 1 => {
                parts.push(String::new());
                continue;
            }
            _ => {}
        }
        if depth <= 0 && c == ')' {
            break;
        }
        parts.last_mut().expect("one part").push(c);
    }
    let annotation = re(r"@\w+(\s*\([^)]*\))?");
    let word = re(r"[A-Za-z_$][\w$]*");
    let typed_last = [".java", ".kt", ".cs"].iter().any(|e| path.ends_with(e));
    parts
        .iter()
        .map(|p| p.trim_start_matches('('))
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            let plain = annotation.replace_all(p, "");
            let words: Vec<&str> = word.find_iter(&plain).map(|m| m.as_str()).collect();
            let name = match typed_last {
                true => words.last(),
                false => words.first(),
            };
            let kind = match typed_last {
                true => words.len().checked_sub(2).map(|i| words[i]),
                false => words.get(1).copied(),
            };
            (
                kind.unwrap_or_default().to_string(),
                name.copied().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

impl<'s, 'a> Trace<'_, 's, 'a> {
    /// The project function a call goes to.
    fn callee(
        &self,
        from: &'s Source<'a>,
        receiver: &str,
        name: &str,
    ) -> Option<(&'s Source<'a>, &'s Def)> {
        if !from.ends(&["java", "kt", "cs"]) {
            let expr = match receiver {
                "" | "this" | "self" => name.to_string(),
                r => format!("{r}.{name}"),
            };
            return find(self.sources, from, &expr);
        }
        let var = receiver.rsplit('.').next().unwrap_or_default();
        let class = match var {
            "" | "this" => from.classes.first().map(|c| c.name.clone())?,
            var => re(&format!(
                r"\b([A-Z]\w*)(?:<[^;=()]*>)?\s+{}\s*[;=,):]",
                regex::escape(var)
            ))
            .captures(&from.code)
            .map_or_else(|| var.to_string(), |c| c[1].to_string()),
        };
        let implements = re(&format!(
            r"\b(implements|extends)\b[^{{]*\b{}\b",
            regex::escape(&class)
        ));
        self.sources
            .iter()
            .filter(|s| s.ends(&["java", "kt", "cs"]))
            .flat_map(|s| s.funcs.iter().map(move |f| (s, f)))
            .filter(|(s, f)| {
                f.name == name
                    && s.code
                        .lines()
                        .skip(f.line - 1)
                        .take(f.end_line + 1 - f.line)
                        .any(|l| l.contains('{'))
                    && (f.class == class
                        || s.classes
                            .iter()
                            .any(|c| c.name == f.class && implements.is_match(&c.header)))
            })
            .min_by_key(|(s, _)| stem(s.path) != format!("{class}Impl"))
    }

    /// Looks for data access that a tainted value selects. The deepest one on
    /// the way is left in `path`.
    fn follow(&mut self, mut frame: Frame<'s, 'a>, depth: usize) -> bool {
        let p = self.patterns;
        let (s, def) = (frame.source, frame.def);
        if !self.seen.insert((s.path, def.line)) {
            return false;
        }
        if def.notes.iter().any(|n| p.check.is_match(&format!("@{n}"))) {
            self.checked = true;
        }
        let mut principals: BTreeSet<String> = parameters(s.path, def)
            .into_iter()
            .filter(|(kind, _)| {
                matches!(
                    kind.as_str(),
                    "Principal" | "Authentication" | "LoginUser" | "UserDetails"
                )
            })
            .map(|(_, name)| name)
            .collect();
        for note in re(r"@AuthenticationPrincipal\s+[\w<>]+\s+(\w+)").captures_iter(&def.header) {
            principals.insert(note[1].to_string());
        }
        let mut found = false;
        for (number, line) in lines(s, def) {
            if number == def.line || p.noise.is_match(line) {
                continue;
            }
            let who = p.principal.is_match(line) || mentions(line, &principals);
            if let Some(a) = p.assign.captures(line) {
                if p.principal.is_match(&a[2]) || mentions(&a[2], &principals) {
                    principals.insert(a[1].to_string());
                    // a query made with it in the same statement is scoped by it
                    self.checked |= mentions(&a[2], &frame.tainted);
                    continue;
                }
                if mentions(&a[2], &frame.tainted)
                    || p.request.captures(&a[2]).is_some_and(|c| {
                        c.iter()
                            .skip(1)
                            .flatten()
                            .any(|m| p.id_name.is_match(m.as_str()))
                    })
                {
                    frame.tainted.insert(a[1].to_string());
                }
            }
            if who || p.check.is_match(line) {
                self.checked = true;
            }
            let direct = p.request.captures_iter(line).any(|c| {
                c.iter()
                    .skip(1)
                    .flatten()
                    .any(|m| p.id_name.is_match(m.as_str()))
            });
            for hit in p.call.captures_iter(line) {
                let receiver = hit.get(1).map_or("", |m| m.as_str());
                let name = &hit[2];
                let args = &line[hit.get(0).expect("match").end()..];
                // a call may continue on the following lines
                let args = match args.trim_end().ends_with([';', ')', '{']) {
                    true => args.to_string(),
                    false => s
                        .code
                        .lines()
                        .skip(number - 1)
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(" "),
                };
                let passes = mentions(&args, &frame.tainted) || direct;
                if !passes {
                    continue;
                }
                let target = (depth < MAX_DEPTH)
                    .then(|| self.callee(s, receiver, name))
                    .flatten()
                    .filter(|(t, f)| (t.path, f.line) != (s.path, def.line));
                if let Some((t, f)) = target {
                    let given: Vec<String> = split_arguments(&args);
                    let tainted = parameters(t.path, f)
                        .into_iter()
                        .filter(|(_, n)| n != "self")
                        .zip(&given)
                        .filter(|(_, a)| mentions(a, &frame.tainted))
                        .map(|((_, n), _)| n)
                        .collect::<BTreeSet<_>>();
                    if !tainted.is_empty() {
                        let mark = self.path.len();
                        self.path.push(step(
                            s,
                            def,
                            number,
                            "call",
                            format!("对象标识传入 {name}()"),
                        ));
                        let next = Frame {
                            source: t,
                            def: f,
                            tainted,
                        };
                        if self.follow(next, depth + 1) {
                            found = true;
                            continue;
                        }
                        self.path.truncate(mark);
                    }
                }
                let data = p.data.is_match(receiver) && p.verb.is_match(name);
                let model = !s.ends(&["java", "kt", "cs", "go"])
                    && receiver.starts_with(|c: char| c.is_ascii_uppercase())
                    && p.verb.is_match(name);
                let orm = s.ends(&["go"])
                    && p.data.is_match(receiver)
                    && matches!(name, "First" | "Find" | "Delete" | "Where" | "Take");
                if (data || model || orm || p.by_id.is_match(name)) && !found {
                    self.path.push(step(
                        s,
                        def,
                        number,
                        "sink",
                        format!("按调用方给出的标识访问数据：{name}()"),
                    ));
                    found = true;
                }
            }
        }
        found
    }
}

/// The top-level arguments at the start of `text`, which follows a `(`.
fn split_arguments(text: &str) -> Vec<String> {
    let mut depth = 0i32;
    let mut out = vec![String::new()];
    for c in text.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().expect("one argument").push(c);
    }
    out
}

/// Identifiers the request supplies through the handler's signature.
fn entry_values(p: &Patterns, route: &Route, path: &str, def: &Def) -> BTreeSet<String> {
    let bound = re(r"[{:<](?:\w+:)?(\w+)");
    let in_path: BTreeSet<&str> = bound
        .captures_iter(&route.path)
        .map(|c| c.get(1).expect("name").as_str())
        .collect();
    let mut out = BTreeSet::new();
    let java = path.ends_with(".java") || path.ends_with(".kt");
    for (kind, name) in parameters(path, def) {
        let named = p.id_name.is_match(&name);
        if java {
            let annotated = |a: &str| {
                re(&format!(r"@{a}\b[^,]*?\b{}\b", regex::escape(&name))).is_match(&def.header)
            };
            let body = annotated("RequestBody") || kind.ends_with("Form") || kind.ends_with("Dto");
            // a path segment such as a type code or slug does not name one object
            let key =
                named || matches!(kind.as_str(), "Long" | "long" | "Integer" | "int" | "UUID");
            if body || key && (annotated("PathVariable") || annotated("RequestParam")) {
                out.insert(name);
            }
        } else if path.ends_with(".py")
            && (named || in_path.contains(name.as_str()))
            && name != "request"
        {
            out.insert(name);
        }
    }
    out
}

pub fn scan(files: &[(String, String)], cache: Option<&Cache>) -> Vec<Finding> {
    let sources: Vec<Source> = files
        .iter()
        .filter_map(|(path, text)| Source::cached(path, text, cache))
        .collect();
    let p = Patterns::new();
    let mut out: Vec<Finding> = Vec::new();
    for route in declared(&sources) {
        if route.access != security::AUTHENTICATED
            || re(r"(?i)(^|/)admin(/|$)").is_match(&route.path)
            || route.handler.contains("Admin")
        {
            continue;
        }
        let Some(source) = sources.iter().find(|s| s.path == route.file) else {
            continue;
        };
        let inline;
        let def = match source.funcs.iter().find(|f| f.line == route.line) {
            Some(def) => def,
            None => {
                inline = Def {
                    name: route.handler.clone(),
                    class: String::new(),
                    notes: Vec::new(),
                    header: String::new(),
                    line: route.line.saturating_sub(1).max(1),
                    end_line: route.end_line,
                };
                &inline
            }
        };
        let tainted = entry_values(&p, &route, source.path, def);
        let entry = step(
            source,
            def,
            route.line,
            "source",
            format!("{} {} 接收调用方指定的对象标识", route.method, route.path),
        );
        let mut trace = Trace {
            patterns: &p,
            sources: &sources,
            seen: HashSet::new(),
            path: vec![entry],
            checked: false,
        };
        let frame = Frame {
            source,
            def,
            tainted,
        };
        if !trace.follow(frame, 0) || trace.checked {
            continue;
        }
        let Some(sink) = trace.path.last().cloned() else {
            continue;
        };
        if out
            .iter()
            .any(|f| f.file == sink.file && f.line == sink.line)
        {
            continue;
        }
        let writes = re(r"(?i)delete|remove|update|modify|save|destroy").is_match(&sink.note)
            || matches!(route.method.as_str(), "DELETE" | "PUT" | "PATCH");
        let evidence = route
            .chain
            .iter()
            .map(|c| Evidence {
                file: c.file.clone(),
                line: c.line,
                code: c.text.clone(),
                function: "鉴权链".into(),
            })
            .collect();
        out.push(Finding {
            fingerprint: String::new(),
            rule_id: RULE.into(),
            category: Category::Pattern,
            title: "越权访问：缺少对象归属校验（IDOR/BOLA）".into(),
            severity: if writes { Severity::High } else { Severity::Medium },
            cwe: "CWE-639".into(),
            owasp: "A01:2021".into(),
            file: sink.file.clone(),
            line: sink.line,
            message: format!(
                "{} {} 只要求登录，按请求中的对象标识访问数据，路径上未见与当前用户或租户的归属校验",
                route.method, route.path
            ),
            remediation: "在查询或更新条件中加入当前登录用户 / 租户（如 findByIdAndOwnerId），或在访问前校验对象归属并对不匹配返回 403/404。".into(),
            snippet: sink.code.clone(),
            trace: trace.path,
            reachability: None,
            evidence,
            call_chain: vec![],
            incremental: false,
            infeasible: None,
        });
    }
    out
}
