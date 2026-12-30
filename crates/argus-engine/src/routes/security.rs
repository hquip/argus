//! What actually applies to a route once security configuration, filters,
//! interceptors and project-wide middleware are read, and where each is written.

use super::parse::{literals, short, Def, Source};
use super::{is_auth, Route, Step, PROTECTED, UNAUTHENTICATED, UNKNOWN};
use regex::Regex;

pub const PUBLIC: &str = "public";
pub const AUTHENTICATED: &str = "authenticated";
pub const ROLE: &str = "role-restricted";

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

/// Whether a guard's text asks for more than being signed in.
fn asks_for_role(text: &str) -> bool {
    re(r"(?i)hasrole|hasanyrole|hasauthority|hasanyauthority|haspermi|hasanypermi|requiresroles|requirespermissions|rolesallowed|secured|sacheckrole|sacheckpermission|require_?(role|admin|permission)|permission_?required|isadminuser|staff_member|is_?admin|adminonly|roles\s*=|policy\s*=|denyall|role\(")
        .is_match(text)
}

#[derive(Clone, Copy, PartialEq)]
enum Decision {
    Permit,
    Authenticated,
    Role,
    Other,
}

struct Rule {
    /// Empty covers every method.
    method: String,
    /// `None` is `anyRequest()`.
    patterns: Option<Vec<String>>,
    decision: Decision,
    step: Step,
}

struct FilterChain {
    order: i64,
    scope: Vec<String>,
    rules: Vec<Rule>,
    /// A permit-all whose paths cannot be read from the source.
    open_ended: Option<Step>,
}

/// Spring's Ant patterns; `{id}` in the route is an ordinary segment.
fn ant(pattern: &str, path: &str) -> bool {
    fn segments(s: &str) -> Vec<&str> {
        s.split('/').filter(|p| !p.is_empty()).collect()
    }
    fn walk(p: &[&str], s: &[&str]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((&"**", rest)) => (0..=s.len()).any(|i| walk(rest, &s[i..])),
            Some((first, rest)) => s.split_first().is_some_and(|(head, tail)| {
                let one = if first.starts_with('{') {
                    true
                } else {
                    let glob = regex::escape(first)
                        .replace(r"\*", ".*")
                        .replace(r"\?", ".");
                    re(&format!("^{glob}$")).is_match(head)
                };
                one && walk(rest, tail)
            }),
        }
    }
    walk(&segments(pattern), &segments(path))
}

fn step(s: &Source, line: usize, text: &str) -> Step {
    Step {
        file: s.path.to_string(),
        line,
        text: short(text),
    }
}

fn body(s: &Source, f: &Def) -> String {
    s.code
        .lines()
        .skip(f.line - 1)
        .take(f.end_line + 1 - f.line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The strings a matcher argument names, if the source spells them out.
fn paths_of(s: &Source, arg: &str) -> Option<Vec<String>> {
    let found: Vec<String> = literals(arg).iter().map(|l| l.to_string()).collect();
    if !found.is_empty() {
        return Some(found);
    }
    let name = arg.rsplit('.').next().unwrap_or(arg);
    if !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let constant = re(&format!(
        r#"\bfinal\s+String(?:\s*\[\s*\])?\s+{name}\s*(?:\[\s*\])?\s*=\s*([^;]+);"#
    ));
    let value = constant.captures(&s.code)?;
    Some(literals(&value[1]).iter().map(|l| l.to_string()).collect())
}

fn filter_chains(sources: &[Source]) -> (Vec<FilterChain>, Vec<Rule>) {
    let matcher =
        re(r"\b(requestMatchers|antMatchers|mvcMatchers|pathMatchers|anyRequest|anyExchange)\s*\(");
    let next = re(r"^\s*\.\s*(\w+)\s*\(");
    let scoped = re(r"\b(?:securityMatcher|antMatcher|requestMatcher)\s*\(");
    let order = re(r"^Order\s*\(\s*(-?\d+)");
    // handlers opted out by annotation are already public, however the
    // configuration collects their paths
    let by_annotation = sources.iter().any(|s| {
        re(r"(?:findAnnotation|getAnnotation|isAnnotationPresent)\s*\([^;]*(?:Anonymous|PermitAll|IgnoreAuth)\w*(?:\.class|::class)")
            .is_match(&s.code)
    });
    let mut chains = Vec::new();
    let mut ignored = Vec::new();
    for s in sources.iter().filter(|s| s.ends(&["java", "kt"])) {
        if !s.code.contains("HttpSecurity") && !s.code.contains("WebSecurity") {
            continue;
        }
        for f in &s.funcs {
            let start: usize = s
                .code
                .split_inclusive('\n')
                .take(f.line - 1)
                .map(str::len)
                .sum();
            let end: usize = s
                .code
                .split_inclusive('\n')
                .take(f.end_line)
                .map(str::len)
                .sum();
            let text = &s.mask[start..end];
            let mut chain = FilterChain {
                order: f
                    .notes
                    .iter()
                    .chain(
                        s.classes
                            .iter()
                            .filter(|c| c.name == f.class)
                            .flat_map(|c| &c.notes),
                    )
                    .find_map(|n| order.captures(n)?[1].parse().ok())
                    .unwrap_or(i64::MAX),
                scope: Vec::new(),
                rules: Vec::new(),
                open_ended: None,
            };
            for hit in scoped.find_iter(text) {
                for arg in s.args(start + hit.end() - 1) {
                    chain.scope.extend(paths_of(s, arg).unwrap_or_default());
                }
            }
            for hit in matcher.captures_iter(text) {
                let all = hit.get(0).expect("match");
                let open = start + all.end() - 1;
                let Some(close) = s.close(open) else {
                    continue;
                };
                let line = s.line_of(start + all.start());
                let args = s.args(open);
                let ignoring = s.mask[s.statement(start + all.start()).0..start + all.start()]
                    .contains("ignoring");
                let decided = next.captures(&s.mask[close + 1..]);
                let decision = match decided.as_ref().map(|c| c.get(1).expect("name").as_str()) {
                    _ if ignoring => Decision::Permit,
                    Some("permitAll" | "anonymous") => Decision::Permit,
                    Some("authenticated" | "fullyAuthenticated" | "rememberMe") => {
                        Decision::Authenticated
                    }
                    Some(
                        "hasRole" | "hasAnyRole" | "hasAuthority" | "hasAnyAuthority" | "denyAll",
                    ) => Decision::Role,
                    Some("access") => Decision::Other,
                    _ => continue,
                };
                let until = decided.map_or(close, |c| {
                    let open = close + c.get(0).expect("match").end();
                    s.close(open).unwrap_or(open)
                });
                let written = step(s, line, &s.code[start + all.start()..=until]);
                let mut method = String::new();
                let mut patterns = Vec::new();
                let mut unreadable = false;
                for arg in &args {
                    match arg.split_once("HttpMethod.") {
                        Some((_, m)) => method = m.trim().to_string(),
                        None => match paths_of(s, arg) {
                            Some(found) => patterns.extend(found),
                            None => unreadable = true,
                        },
                    }
                }
                let any = hit[1].starts_with("any");
                if unreadable && decision == Decision::Permit && !by_annotation {
                    chain.open_ended.get_or_insert(written.clone());
                }
                let patterns = (!any).then_some(patterns);
                // a method alone matches every path
                let patterns =
                    patterns.filter(|p| !p.is_empty() || method.is_empty() || unreadable);
                let rule = Rule {
                    method,
                    patterns,
                    decision,
                    step: written,
                };
                if ignoring {
                    ignored.push(rule);
                } else {
                    chain.rules.push(rule);
                }
            }
            if !chain.rules.is_empty() {
                chains.push(chain);
            }
        }
    }
    chains.extend(shiro_chains(sources));
    chains.sort_by_key(|c| c.order);
    (chains, ignored)
}

/// Shiro's ordered `path -> filters` map.
fn shiro_chains(sources: &[Source]) -> Option<FilterChain> {
    let entry = re(r#"\.put\s*\(\s*"(/[^"]*)"\s*,\s*([^;]+?)\)\s*;"#);
    let mut rules = Vec::new();
    for s in sources.iter().filter(|s| s.ends(&["java", "kt"])) {
        if !s.code.contains("ShiroFilterFactoryBean") {
            continue;
        }
        for hit in entry.captures_iter(&s.code) {
            let all = hit.get(0).expect("match");
            let filters: Vec<&str> = literals(&hit[2])
                .iter()
                .flat_map(|l| l.split(','))
                .map(str::trim)
                .collect();
            let decision = if filters.iter().any(|f| f.starts_with("anon")) {
                Decision::Permit
            } else if filters
                .iter()
                .any(|f| f.starts_with("roles") || f.starts_with("perms"))
            {
                Decision::Role
            } else if filters
                .iter()
                .any(|f| f.starts_with("authc") || *f == "user")
            {
                Decision::Authenticated
            } else {
                continue;
            };
            rules.push(Rule {
                method: String::new(),
                patterns: Some(vec![hit[1].to_string()]),
                decision,
                step: step(
                    s,
                    s.line_of(all.start()),
                    all.as_str().trim_start_matches('.'),
                ),
            });
        }
    }
    (!rules.is_empty()).then(|| FilterChain {
        order: i64::MAX,
        scope: Vec::new(),
        rules,
        open_ended: None,
    })
}

fn covers(rule: &Rule, route: &Route) -> bool {
    (rule.method.is_empty() || route.method == "ANY" || rule.method == route.method)
        && rule
            .patterns
            .as_ref()
            .is_none_or(|p| p.iter().any(|p| ant(p, &route.path)))
}

/// A servlet filter or Spring interceptor that rejects callers.
struct Gate {
    include: Vec<String>,
    exclude: Vec<String>,
    /// It chooses by path in its own code, which is not evaluated.
    selective: bool,
    step: Step,
}

/// The class's text when it looks like it turns unauthenticated callers away.
fn rejecting(sources: &[Source], class: &str) -> Option<String> {
    let (s, c) = sources
        .iter()
        .filter(|s| s.ends(&["java", "kt"]))
        .find_map(|s| Some((s, s.classes.iter().find(|c| c.name == class)?)))?;
    let text = body(s, c);
    let refuses =
        re(r"\b40[13]\b|SC_UNAUTHORIZED|SC_FORBIDDEN|UNAUTHORIZED|FORBIDDEN|Unauthorized|NotLogin");
    (refuses.is_match(&text)
        && (is_auth(class) || re(r"Authorization|[Tt]oken|getSession|LoginUser").is_match(&text)))
    .then_some(text)
}

fn gates(sources: &[Source]) -> Vec<Gate> {
    let interceptor = re(r"\baddInterceptor\s*\(");
    let registered = re(r"\b(?:setFilter|new\s+FilterRegistrationBean(?:<[^>]*>)?)\s*\(");
    let created = re(r"^new\s+(\w+)");
    let listed = |s: &Source, text: &str, call: &str| -> Vec<String> {
        re(&format!(r"\b{call}\s*\(([^)]*)\)"))
            .captures_iter(text)
            .flat_map(|c| {
                c[1].split(',')
                    .filter_map(|a| paths_of(s, a.trim()))
                    .flatten()
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let type_of = |s: &Source, expr: &str| match created.captures(expr) {
        Some(c) => Some(c[1].to_string()),
        None => {
            let name = expr.split('(').next().unwrap_or(expr);
            re(&format!(
                r"\b([A-Z]\w*)\s+{}\s*[;=,()]",
                regex::escape(name)
            ))
            .captures(&s.code)
            .map(|c| c[1].to_string())
        }
    };
    let selective = |text: &str| re(r"getRequestURI|getServletPath|getRequestURL").is_match(text);
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| s.ends(&["java", "kt"])) {
        for hit in interceptor.find_iter(&s.mask) {
            let args = s.args(hit.end() - 1);
            let Some(class) = args.first().and_then(|a| type_of(s, a)) else {
                continue;
            };
            let Some(text) = rejecting(sources, &class) else {
                continue;
            };
            let (from, to) = s.statement(hit.start());
            let chain = &s.code[from..to];
            out.push(Gate {
                include: listed(s, chain, "addPathPatterns"),
                exclude: listed(s, chain, "excludePathPatterns"),
                selective: selective(&text),
                step: step(s, s.line_of(hit.start()), &format!("拦截器 {class}")),
            });
        }
        for f in &s.funcs {
            let text = body(s, f);
            if !text.contains("FilterRegistrationBean") {
                continue;
            }
            let class = registered.find_iter(&text).find_map(|hit| {
                let rest = text[hit.end()..].trim_start();
                type_of(s, rest.split(')').next().unwrap_or(rest))
            });
            let Some((class, found)) = class.and_then(|c| rejecting(sources, &c).map(|t| (c, t)))
            else {
                continue;
            };
            out.push(Gate {
                include: listed(s, &text, "(?:addUrlPatterns|setUrlPatterns)"),
                exclude: Vec::new(),
                selective: selective(&found),
                step: step(s, f.line, &format!("过滤器 {class}")),
            });
        }
        for c in &s.classes {
            let Some(note) = c.notes.iter().find(|n| n.starts_with("WebFilter")) else {
                continue;
            };
            let Some(text) = rejecting(sources, &c.name) else {
                continue;
            };
            out.push(Gate {
                include: literals(note)
                    .iter()
                    .filter(|l| l.starts_with('/'))
                    .map(|l| l.to_string())
                    .collect(),
                exclude: Vec::new(),
                selective: selective(&text),
                step: step(s, c.line, &format!("过滤器 {} @{}", c.name, short(note))),
            });
        }
    }
    // a servlet `/api/*` covers everything below it
    for gate in &mut out {
        for p in &mut gate.include {
            if let Some(base) = p.strip_suffix("/*") {
                if gate.step.text.starts_with("过滤器") {
                    *p = format!("{base}/**");
                }
            }
        }
    }
    out
}

/// Python guards that are set up once for the whole project.
fn python_global(sources: &[Source], route: &Route) -> Option<(&'static str, Step)> {
    let python = || sources.iter().filter(|s| s.ends(&["py"]));
    let found = |pattern: &str| {
        let pattern = re(pattern);
        python().find_map(|s| {
            let hit = pattern.find(&s.code)?;
            Some(step(s, s.line_of(hit.start()), hit.as_str()))
        })
    };
    let own = sources.iter().find(|s| s.path == route.file)?;
    let def = own
        .funcs
        .iter()
        .chain(&own.classes)
        .find(|f| f.line == route.line)?;
    let text = body(own, def);
    match route.framework {
        "Django" => {
            if let Some(at) = found(r"[\w.]*LoginRequiredMiddleware") {
                let opted_out = def
                    .notes
                    .iter()
                    .any(|n| n.starts_with("login_not_required"));
                return (!opted_out).then_some((PROTECTED, at));
            }
            let api = def.notes.iter().any(|n| n.starts_with("api_view"))
                || def.header.contains("APIView")
                || def.header.contains("ViewSet");
            let at =
                found(r#"DEFAULT_PERMISSION_CLASSES["']\s*:\s*[\[(][^\])]*IsAuthenticated\b"#)?;
            (api && !text.contains("permission_classes")).then_some((PROTECTED, at))
        }
        "Flask" => {
            let hook = own.funcs.iter().find(|f| {
                f.notes
                    .iter()
                    .any(|n| n.ends_with(".before_request") || n.contains(".before_app_request"))
            })?;
            let hooked = body(own, hook);
            let rejects = re(r#"abort\s*\(\s*40[13]|redirect\s*\([^\n]*login|,\s*40[13]\b"#);
            let chooses = re(r"request\.(path|endpoint|url)");
            (rejects.is_match(&hooked) && !chooses.is_match(&hooked)).then(|| {
                (
                    PROTECTED,
                    step(own, hook.line, &format!("before_request {}", hook.name)),
                )
            })
        }
        _ => None,
    }
}

/// Where the text behind an annotation or middleware classification stands.
fn written(sources: &[Source], route: &Route) -> Option<Step> {
    let evidence = route.evidence.trim_end_matches('…');
    let needle = evidence
        .rsplit(' ')
        .next()
        .filter(|_| evidence.starts_with("全局中间件"))
        .unwrap_or(evidence);
    let needle = needle
        .strip_prefix("@")
        .unwrap_or(needle)
        .split('(')
        .next()?
        .trim();
    if needle.is_empty() {
        return None;
    }
    let near = |path: &str, line: usize| {
        let s = sources.iter().find(|s| s.path == path)?;
        let lines: Vec<&str> = s.code.lines().collect();
        let at = (0..line.min(lines.len()))
            .rev()
            .find(|i| lines[*i].contains(needle))
            .or_else(|| {
                (line..route.end_line.min(lines.len())).find(|i| lines[*i].contains(needle))
            })?;
        Some(step(s, at + 1, lines[at].trim()))
    };
    near(&route.file, route.line)
        .or_else(|| near(&route.registered_file, route.registered_line))
        .or_else(|| {
            sources.iter().find_map(|s| {
                let (i, l) = s
                    .code
                    .lines()
                    .enumerate()
                    .find(|(_, l)| l.contains(needle))?;
                Some(step(s, i + 1, l.trim()))
            })
        })
}

pub fn resolve(sources: &[Source], routes: &mut [Route]) {
    let (chains, ignored) = filter_chains(sources);
    let gates = gates(sources);
    let security = sources.iter().any(|s| {
        s.ends(&["java", "kt"])
            && [
                "SecurityFilterChain",
                "WebSecurityConfigurerAdapter",
                "@EnableWebSecurity",
                "ShiroFilterFactoryBean",
            ]
            .iter()
            .any(|w| s.code.contains(w))
    });
    for route in routes {
        let mut steps: Vec<Step> = written(sources, route).into_iter().collect();
        let mut role = route.auth == PROTECTED && asks_for_role(&route.evidence);
        let unresolved = route.auth == UNKNOWN && route.evidence.starts_with("项目级鉴权配置");
        if route.framework == "Spring" {
            // annotations of the project's own make opt a path out of the URL rules
            let opted_out = route.auth == UNAUTHENTICATED
                && ["@Anonymous", "@SaIgnore", "@IgnoreAuth"]
                    .iter()
                    .any(|a| route.evidence.starts_with(a));
            if opted_out {
            } else if let Some(rule) = ignored.iter().find(|r| covers(r, route)) {
                (route.auth, role) = (UNAUTHENTICATED, false);
                steps = vec![rule.step.clone()];
            } else if let Some(chain) = chains
                .iter()
                .find(|c| c.scope.is_empty() || c.scope.iter().any(|p| ant(p, &route.path)))
            {
                let annotated = route.auth == PROTECTED;
                match chain.rules.iter().find(|r| covers(r, route)) {
                    Some(rule) => {
                        steps.push(rule.step.clone());
                        match rule.decision {
                            Decision::Permit if annotated => {}
                            Decision::Permit => route.auth = UNAUTHENTICATED,
                            Decision::Authenticated | Decision::Role => {
                                route.auth = PROTECTED;
                                role |= rule.decision == Decision::Role;
                                // a rule written for anyone else may open this path
                                if let Some(open) = chain.open_ended.as_ref().filter(|_| !annotated)
                                {
                                    route.auth = UNKNOWN;
                                    steps.push(open.clone());
                                }
                            }
                            Decision::Other if annotated => {}
                            Decision::Other => route.auth = UNKNOWN,
                        }
                    }
                    None if !annotated => route.auth = UNKNOWN,
                    None => {}
                }
            }
            let open = route.auth != PROTECTED && !opted_out;
            let gate = gates.iter().find(|g| {
                (g.include.is_empty() || g.include.iter().any(|p| ant(p, &route.path)))
                    && !g.exclude.iter().any(|p| ant(p, &route.path))
            });
            match gate {
                Some(g) if open => {
                    route.auth = if g.selective { UNKNOWN } else { PROTECTED };
                    steps.push(g.step.clone());
                }
                Some(g) => steps.push(g.step.clone()),
                // only interceptors stood in the way, and none of them covers this
                None if unresolved && !security && chains.is_empty() && route.auth == UNKNOWN => {
                    route.auth = UNAUTHENTICATED;
                }
                None => {}
            }
        } else if route.auth != PROTECTED {
            if let Some((auth, at)) = python_global(sources, route) {
                route.auth = auth;
                steps.push(at);
            }
        }
        route.access = match route.auth {
            UNAUTHENTICATED => PUBLIC,
            PROTECTED if role => ROLE,
            PROTECTED => AUTHENTICATED,
            _ => UNKNOWN,
        };
        if let Some(last) = steps.last() {
            if route.evidence.is_empty() || route.evidence.starts_with("项目级鉴权配置") {
                route.evidence = last.text.clone();
            }
        }
        route.chain = steps;
    }
}
