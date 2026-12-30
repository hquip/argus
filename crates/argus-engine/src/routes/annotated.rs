//! Frameworks that declare routes on the handler: Spring, ASP.NET, Flask,
//! FastAPI and Django.

use super::parse::{find, join, literal, literals, short, stem, Def, Source};
use super::{classify, is_auth, Mark, Route};
use regex::Regex;
use std::collections::HashMap;

fn note_name(note: &str) -> &str {
    let head = note.split('(').next().unwrap_or(note).trim();
    head.rsplit('.').next().unwrap_or(head)
}

fn note_args(note: &str) -> &str {
    note.split_once('(').map_or("", |(_, a)| a)
}

fn access_mark(note: &str) -> Option<Mark> {
    let name = note_name(note);
    let why = format!("@{}", short(note));
    match name {
        "PermitAll" | "AllowAnonymous" | "SaIgnore" | "AnonymousAccess" => {
            Some(Mark::Anonymous(why))
        }
        "PreAuthorize" if note.contains("permitAll") => Some(Mark::Anonymous(why)),
        "PreAuthorize"
        | "PostAuthorize"
        | "Secured"
        | "RolesAllowed"
        | "Authorize"
        | "DenyAll"
        | "RequiresPermissions"
        | "RequiresRoles"
        | "RequiresAuthentication"
        | "SaCheckLogin"
        | "SaCheckRole"
        | "SaCheckPermission" => Some(Mark::Guard(why)),
        _ if is_auth(name) => Some(Mark::Guard(why)),
        _ => None,
    }
}

fn marks(def: &Def) -> Vec<Mark> {
    def.notes.iter().filter_map(|n| access_mark(n)).collect()
}

/// (method, path, framework) for each mapping annotation.
fn mappings(note: &str) -> Vec<(String, String, &'static str)> {
    let name = note_name(note);
    let args = note_args(note);
    let (method, framework) = match name {
        "GetMapping" => ("GET", "Spring"),
        "PostMapping" => ("POST", "Spring"),
        "PutMapping" => ("PUT", "Spring"),
        "DeleteMapping" => ("DELETE", "Spring"),
        "PatchMapping" => ("PATCH", "Spring"),
        "RequestMapping" => ("ANY", "Spring"),
        "HttpGet" => ("GET", "ASP.NET"),
        "HttpPost" => ("POST", "ASP.NET"),
        "HttpPut" => ("PUT", "ASP.NET"),
        "HttpDelete" => ("DELETE", "ASP.NET"),
        "HttpPatch" => ("PATCH", "ASP.NET"),
        "Route" => ("ANY", "ASP.NET"),
        _ => return Vec::new(),
    };
    let mut methods: Vec<String> = args
        .split("RequestMethod.")
        .skip(1)
        .map(|m| m.chars().take_while(char::is_ascii_uppercase).collect())
        .collect();
    if methods.is_empty() {
        methods.push(method.to_string());
    }
    // `produces = "..."` and the like are not paths
    let named = Regex::new(r#"\b(produces|consumes|params|headers|name|Name)\s*=\s*"[^"]*""#)
        .expect("valid regex");
    let args = named.replace_all(args, "");
    let mut paths = literals(&args);
    if paths.is_empty() {
        paths.push("");
    }
    methods
        .iter()
        .flat_map(|m| {
            paths
                .iter()
                .map(move |p| (m.clone(), p.to_string(), framework))
        })
        .collect()
}

pub fn jvm_and_dotnet(sources: &[Source], out: &mut Vec<Route>) {
    let any = |ext: &[&str], words: &[&str]| {
        sources
            .iter()
            .filter(|s| s.ends(ext))
            .find_map(|s| words.iter().find(|w| s.code.contains(*w)))
            .map(|w| Mark::Unsure(format!("项目级鉴权配置 {w}")))
    };
    let jvm_global = any(
        &["java", "kt"],
        &[
            "SecurityFilterChain",
            "WebSecurityConfigurerAdapter",
            "@EnableWebSecurity",
            "addInterceptors",
            "ShiroFilterFactoryBean",
        ],
    );
    let net_global = any(&["cs"], &["FallbackPolicy", "AuthorizeFilter"]);
    for s in sources.iter().filter(|s| s.ends(&["java", "kt", "cs"])) {
        let csharp = s.ends(&["cs"]);
        let global = if csharp { &net_global } else { &jvm_global };
        let global: Vec<Mark> = global.iter().cloned().collect();
        for func in &s.funcs {
            let class = s.classes.iter().find(|c| c.name == func.class);
            if class.is_some_and(|c| c.notes.iter().any(|n| note_name(n) == "FeignClient")) {
                continue;
            }
            let prefix = class
                .into_iter()
                .flat_map(|c| &c.notes)
                .filter(|n| matches!(note_name(n), "RequestMapping" | "Route"))
                .find_map(|n| literals(note_args(n)).first().copied())
                .unwrap_or_default();
            let mut found: Vec<_> = func.notes.iter().flat_map(|n| mappings(n)).collect();
            // ASP.NET puts the verb and the template in separate attributes
            if let Some(template) = found
                .iter()
                .find(|f| f.0 == "ANY" && f.2 == "ASP.NET")
                .map(|f| f.1.clone())
            {
                if found.iter().any(|f| f.0 != "ANY") {
                    found.retain(|f| f.0 != "ANY");
                    for f in &mut found {
                        if f.1.is_empty() {
                            f.1.clone_from(&template);
                        }
                    }
                }
            }
            if found.is_empty() {
                continue;
            }
            let mut own = marks(func);
            if func.header.contains("@AuthenticationPrincipal") {
                own.push(Mark::Guard("@AuthenticationPrincipal".to_string()));
            }
            let levels = [own, class.map(marks).unwrap_or_default(), global.clone()];
            let (auth, evidence) = classify(&levels);
            for (method, path, framework) in found {
                let mut full = if path.starts_with("~/") {
                    join("", path.trim_start_matches('~'))
                } else {
                    join(prefix, &path)
                };
                if csharp {
                    let controller = func.class.trim_end_matches("Controller");
                    full = full
                        .replace("[controller]", controller)
                        .replace("[action]", &func.name);
                }
                out.push(Route {
                    method,
                    path: full,
                    handler: format!("{}.{}", func.class, func.name),
                    framework,
                    file: s.path.to_string(),
                    line: func.line,
                    end_line: func.end_line,
                    registered_file: s.path.to_string(),
                    registered_line: func.line,
                    auth,
                    evidence: evidence.clone(),
                    access: "",
                    chain: Vec::new(),
                });
            }
        }
        if csharp {
            minimal_api(sources, s, &global, out);
        }
    }
}

fn minimal_api(sources: &[Source], s: &Source, global: &[Mark], out: &mut Vec<Route>) {
    let map = Regex::new(r"\.Map(Get|Post|Put|Delete|Patch)\s*\(").expect("valid regex");
    for hit in map.captures_iter(&s.mask) {
        let all = hit.get(0).expect("match");
        let args = s.args(all.end() - 1);
        let (Some(path), Some(handler)) = (args.first().and_then(|a| literal(a)), args.get(1))
        else {
            continue;
        };
        let (start, end) = s.statement(all.start());
        let chain = &s.code[start..end];
        let mut own = Vec::new();
        if chain.contains("AllowAnonymous") {
            own.push(Mark::Anonymous("AllowAnonymous".to_string()));
        } else if chain.contains("RequireAuthorization") {
            own.push(Mark::Guard("RequireAuthorization".to_string()));
        } else if handler.contains("[Authorize") {
            own.push(Mark::Guard("[Authorize]".to_string()));
        }
        let (auth, evidence) = classify(&[own, global.to_vec()]);
        let line = s.line_of(all.start());
        let target = find(sources, s, handler).filter(|_| !handler.contains("=>"));
        out.push(Route {
            method: hit[1].to_ascii_uppercase(),
            path: join("", path),
            handler: target.map_or_else(|| "匿名函数".to_string(), |(_, f)| f.name.clone()),
            framework: "ASP.NET",
            file: target.map_or(s.path, |(t, _)| t.path).to_string(),
            line: target.map_or(line, |(_, f)| f.line),
            end_line: target.map_or_else(|| s.line_of(end), |(_, f)| f.end_line),
            registered_file: s.path.to_string(),
            registered_line: line,
            auth,
            evidence,
            access: "",
            chain: Vec::new(),
        });
    }
}

/// What a Python decorator or dependency list says about access.
fn python_marks(text: &str) -> Vec<Mark> {
    let why = || short(text);
    let mut out = Vec::new();
    let name = note_name(text);
    if name == "permission_classes" {
        out.push(if text.contains("AllowAny") {
            Mark::Anonymous(why())
        } else {
            Mark::Guard(why())
        });
    } else if is_auth(name) {
        out.push(Mark::Guard(format!("@{}", why())));
    }
    let depends = Regex::new(r"\b(?:Depends|Security)\s*\(\s*([\w.]+)").expect("valid regex");
    for dependency in depends.captures_iter(text) {
        if is_auth(&dependency[1]) || dependency[1].contains("_user") {
            out.push(Mark::Guard(format!("Depends({})", &dependency[1])));
        }
    }
    out
}

#[derive(Default, Clone)]
struct Mount {
    prefix: String,
    marks: Vec<Mark>,
}

/// Prefixes and dependencies that routers and blueprints are created or
/// mounted with, by (file stem, variable).
fn python_mounts(sources: &[Source]) -> HashMap<(String, String), Mount> {
    let created =
        Regex::new(r"(?m)^\s*(\w+)\s*=\s*(?:\w+\.)?(APIRouter|Blueprint|FastAPI|Flask)\s*\(")
            .expect("valid regex");
    let mounted = Regex::new(r"\b(?:include_router|register_blueprint|add_namespace)\s*\(")
        .expect("valid regex");
    let prefix = Regex::new(r#"\b(?:url_prefix|prefix)\s*=\s*["']([^"']*)["']"#).expect("regex");
    let python = || sources.iter().filter(|s| s.ends(&["py"]));
    let mut mounts: HashMap<(String, String), Mount> = HashMap::new();
    for s in python() {
        for hit in created.captures_iter(&s.mask) {
            let open = hit.get(0).expect("match").end() - 1;
            let text = &s.code[open..s.close(open).unwrap_or(open)];
            let mount = mounts
                .entry((stem(s.path).to_string(), hit[1].to_string()))
                .or_default();
            if let Some(p) = prefix.captures(text) {
                mount.prefix = p[1].to_string();
            }
            if text.contains("dependencies") {
                mount.marks.extend(python_marks(text));
            }
        }
    }
    for s in python() {
        for hit in mounted.find_iter(&s.mask) {
            let args = s.args(hit.end() - 1);
            let Some(target) = args.first() else {
                continue;
            };
            let (module, var) = match target.rsplit_once('.') {
                Some((m, v)) => (m.rsplit('.').next().unwrap_or(m).to_string(), v),
                None => {
                    let from = Regex::new(&format!(
                        r"from\s+[\w.]*?(\w+)\s+import\s+[^\n]*\b{}\b",
                        regex::escape(target)
                    ))
                    .expect("valid regex");
                    let module = from
                        .captures(&s.code)
                        .map_or_else(|| stem(s.path).to_string(), |c| c[1].to_string());
                    (module, *target)
                }
            };
            let rest = args[1..].join(", ");
            let mount = mounts.entry((module, var.to_string())).or_default();
            if let Some(p) = prefix.captures(&rest) {
                mount.prefix = join(&p[1], &mount.prefix);
            }
            if rest.contains("dependencies") {
                mount.marks.extend(python_marks(&rest));
            }
        }
    }
    mounts
}

pub fn python(sources: &[Source], out: &mut Vec<Route>) {
    let mounts = python_mounts(sources);
    let route =
        Regex::new(r"^([\w.]+)\.(route|api_route|get|post|put|delete|patch|websocket)\s*\(")
            .expect("valid regex");
    let global = sources.iter().filter(|s| s.ends(&["py"])).find_map(|s| {
        ["LoginRequiredMiddleware", "DEFAULT_PERMISSION_CLASSES"]
            .iter()
            .find(|w| s.code.contains(*w))
            .map(|w| Mark::Unsure(format!("项目级鉴权配置 {w}")))
    });
    let global: Vec<Mark> = global.into_iter().collect();
    for s in sources.iter().filter(|s| s.ends(&["py"])) {
        for func in &s.funcs {
            for note in &func.notes {
                let Some(hit) = route.captures(note) else {
                    continue;
                };
                let args = note_args(note);
                let Some(path) = literals(args).first().copied() else {
                    continue;
                };
                let receiver = hit[1].rsplit('.').next().unwrap_or_default().to_string();
                let mount = mounts
                    .get(&(stem(s.path).to_string(), receiver.clone()))
                    .cloned()
                    .unwrap_or_default();
                let fastapi = s.code.contains("fastapi");
                let methods: Vec<String> = match &hit[2] {
                    "route" | "api_route" => args
                        .split_once("methods")
                        .map(|(_, m)| {
                            literals(m.split(']').next().unwrap_or(m))
                                .iter()
                                .map(|m| m.to_ascii_uppercase())
                                .collect()
                        })
                        .unwrap_or_else(|| vec!["GET".to_string()]),
                    "websocket" => vec!["WS".to_string()],
                    verb => vec![verb.to_ascii_uppercase()],
                };
                let mut own: Vec<Mark> = func.notes.iter().flat_map(|n| python_marks(n)).collect();
                own.extend(
                    python_marks(&func.header)
                        .into_iter()
                        .filter(|m| matches!(m, Mark::Guard(why) if why.starts_with("Depends"))),
                );
                let mut shared = mount.marks.clone();
                let hook = s.funcs.iter().any(|f| {
                    f.notes.iter().any(|n| {
                        n.starts_with(&format!("{receiver}.before_request"))
                            || n.starts_with(&format!("{receiver}.middleware"))
                    })
                });
                if hook {
                    shared.push(Mark::Unsure(format!("{receiver} 上注册了全局请求钩子")));
                }
                let (auth, evidence) = classify(&[own, shared, global.clone()]);
                for method in methods {
                    out.push(Route {
                        method,
                        path: join(&mount.prefix, path),
                        handler: func.name.clone(),
                        framework: if fastapi { "FastAPI" } else { "Flask" },
                        file: s.path.to_string(),
                        line: func.line,
                        end_line: func.end_line,
                        registered_file: s.path.to_string(),
                        registered_line: func.line,
                        auth,
                        evidence: evidence.clone(),
                        access: "",
                        chain: Vec::new(),
                    });
                }
            }
        }
    }
    django(sources, &global, out);
}

fn django(sources: &[Source], global: &[Mark], out: &mut Vec<Route>) {
    let entry = Regex::new(r"(?:^|[^\w.])(path|re_path|url)\s*\(").expect("valid regex");
    let urls: Vec<&Source> = sources
        .iter()
        .filter(|s| s.ends(&["py"]) && s.code.contains("urlpatterns"))
        .collect();
    let module = |path: &str| path.trim_end_matches(".py").replace('/', ".");
    let mut prefixes: HashMap<&str, String> = HashMap::new();
    // nested includes settle after as many passes as they are deep
    for _ in 0..4 {
        for s in &urls {
            let base = prefixes.get(s.path).cloned().unwrap_or_default();
            for hit in entry.captures_iter(&s.mask) {
                let args = s.args(hit.get(0).expect("match").end() - 1);
                let (Some(path), Some(view)) = (args.first().and_then(|a| literal(a)), args.get(1))
                else {
                    continue;
                };
                let Some(included) = view.strip_prefix("include(") else {
                    continue;
                };
                let Some(name) = literals(included).first().copied() else {
                    continue;
                };
                for target in &urls {
                    let m = module(target.path);
                    if m == name || m.ends_with(&format!(".{name}")) {
                        prefixes.insert(target.path, join(&base, path));
                    }
                }
            }
        }
    }
    for s in &urls {
        let base = prefixes.get(s.path).cloned().unwrap_or_default();
        for hit in entry.captures_iter(&s.mask) {
            let all = hit.get(0).expect("match");
            let args = s.args(all.end() - 1);
            let (Some(path), Some(view)) = (args.first().and_then(|a| literal(a)), args.get(1))
            else {
                continue;
            };
            if view.starts_with("include(") {
                continue;
            }
            let mut wrappers = Vec::new();
            let mut view = *view;
            while let Some((outer, inner)) = view.split_once('(') {
                if outer.ends_with(".as_view") {
                    view = outer.trim_end_matches(".as_view");
                    break;
                }
                wrappers.extend(python_marks(outer));
                view = inner.trim_end_matches(')').trim();
            }
            let name = view.rsplit('.').next().unwrap_or(view);
            let qualifier = view.rsplit('.').nth(1).unwrap_or_default();
            let class = sources
                .iter()
                .filter(|t| t.ends(&["py"]))
                .flat_map(|t| t.classes.iter().map(move |c| (t, c)))
                .filter(|(_, c)| c.name == name)
                .min_by_key(|(t, _)| stem(t.path) != qualifier);
            let target = class.or_else(|| find(sources, s, view));
            let line = s.line_of(all.end());
            let mut own = Vec::new();
            let mut methods = vec!["ANY".to_string()];
            if let Some((t, def)) = target {
                own.extend(def.notes.iter().flat_map(|n| python_marks(n)));
                for note in &def.notes {
                    match note_name(note) {
                        "api_view" | "require_http_methods" => {
                            methods = literals(note).iter().map(|m| m.to_string()).collect();
                        }
                        "require_GET" => methods = vec!["GET".to_string()],
                        "require_POST" => methods = vec!["POST".to_string()],
                        _ => {}
                    }
                }
                if class.is_some() {
                    for mixin in ["LoginRequiredMixin", "PermissionRequiredMixin"] {
                        if def.header.contains(mixin) {
                            own.push(Mark::Guard(mixin.to_string()));
                        }
                    }
                    let body: Vec<&str> = t
                        .code
                        .lines()
                        .skip(def.line - 1)
                        .take(def.end_line + 1 - def.line)
                        .collect();
                    if let Some(l) = body.iter().find(|l| l.contains("permission_classes")) {
                        own.extend(python_marks(&l.trim().replace(" = ", "(")));
                    }
                }
            }
            own.extend(wrappers);
            let (auth, evidence) = classify(&[own, global.to_vec()]);
            for method in methods {
                out.push(Route {
                    method,
                    path: join(&base, path.trim_start_matches('^').trim_end_matches('$')),
                    handler: view.to_string(),
                    framework: "Django",
                    file: target.map_or(s.path, |(t, _)| t.path).to_string(),
                    line: target.map_or(line, |(_, f)| f.line),
                    end_line: target.map_or(line, |(_, f)| f.end_line),
                    registered_file: s.path.to_string(),
                    registered_line: line,
                    auth,
                    evidence: evidence.clone(),
                    access: "",
                    chain: Vec::new(),
                });
            }
        }
    }
}
