//! A small Joern-like query language over the graph, e.g.
//! `cpg.call.name("exec").argument.reachableBy(cpg.parameter)`.

use super::{Cpg, Kind};
use crate::taint;
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const MAX_MATCHES: usize = 300;
const MAX_STEPS: usize = 16;
const MAX_STATES: usize = 20_000;
const MAX_HOPS: usize = 30;

#[derive(Debug, Serialize)]
pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    pub query: &'static str,
}

pub const PRESETS: [Preset; 5] = [
    Preset {
        id: "sqli",
        label: "SQL 注入",
        query: r#"cpg.call.name("(?i)(query|queryRow|execute|executeQuery|executeUpdate|raw|prepare|prepareStatement|createQuery|createNativeQuery|whereRaw|mysqli_query)").argument.reachableBy(cpg.source)"#,
    },
    Preset {
        id: "cmdi",
        label: "命令注入",
        query: r#"cpg.call.name("(exec|execSync|system|popen|Popen|Command|CommandContext|shell_exec|passthru|spawn|ProcessBuilder|check_output)").argument.reachableBy(cpg.source)"#,
    },
    Preset {
        id: "unauth",
        label: "未鉴权接口 / IDOR",
        query: "cpg.route.unauthenticated",
    },
    Preset {
        id: "deserialization",
        label: "反序列化",
        query: r#"cpg.call.name("(readObject|readUnshared|parseObject|loads|load_all|unsafe_load|unserialize|Deserialize|fromXML|enableDefaultTyping)")"#,
    },
    Preset {
        id: "ssrf",
        label: "SSRF",
        query: r#"cpg.call.name("(?i)(urlopen|openConnection|openStream|fetch|curl_init|file_get_contents|getForObject|getForEntity|exchange|NewRequest|get|post|request)").argument.reachableBy(cpg.source)"#,
    },
];

#[derive(Debug, Serialize)]
pub struct Matched {
    pub id: usize,
    pub kind: Kind,
    pub name: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub method: String,
    /// Authentication of a route.
    pub detail: String,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub kind: &'static str,
    pub label: String,
}

#[derive(Debug, Serialize)]
pub struct QueryResult {
    pub matches: Vec<Matched>,
    /// Data-flow paths, source first, as vertex ids.
    pub paths: Vec<Vec<usize>>,
    /// The vertices on those paths.
    pub nodes: Vec<Matched>,
    pub edges: Vec<Edge>,
    pub total: usize,
    pub truncated: bool,
}

/// A vertex, or one argument of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Item {
    node: usize,
    arg: Option<usize>,
}

fn item(node: usize) -> Item {
    Item { node, arg: None }
}

struct Step<'a> {
    name: &'a str,
    argument: Option<&'a str>,
}

fn steps(query: &str) -> Result<Vec<Step<'_>>, String> {
    let query = query.trim();
    let mut rest = query.strip_prefix("cpg").ok_or("查询应以 cpg 开头")?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        rest = rest
            .trim_start()
            .strip_prefix('.')
            .ok_or_else(|| format!("无法解析：{rest}"))?
            .trim_start();
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(end);
        rest = after.trim_start();
        let mut argument = None;
        if rest.starts_with('(') {
            // the matching parenthesis, skipping quoted text
            let (mut depth, mut quote, mut escaped, mut close) = (0, None, false, None);
            for (i, c) in rest.char_indices() {
                match quote {
                    Some(q) => {
                        if c == q && !escaped {
                            quote = None;
                        }
                        escaped = c == '\\' && !escaped;
                    }
                    None if c == '"' || c == '\'' => quote = Some(c),
                    None if c == '(' => depth += 1,
                    None if c == ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(i);
                            break;
                        }
                    }
                    None => {}
                }
            }
            let close = close.ok_or("括号不匹配")?;
            argument = Some(rest[1..close].trim()).filter(|a| !a.is_empty());
            rest = &rest[close + 1..];
        }
        if name.is_empty() || out.len() == MAX_STEPS {
            return Err("查询为空或过长".into());
        }
        out.push(Step { name, argument });
        rest = rest.trim_end();
    }
    if out.is_empty() {
        return Err("请在 cpg 后指定节点类型，例如 cpg.call".into());
    }
    Ok(out)
}

fn pattern(argument: Option<&str>, whole: bool) -> Result<Regex, String> {
    let text = argument
        .and_then(|a| {
            a.strip_prefix('"')
                .and_then(|a| a.strip_suffix('"'))
                .or_else(|| a.strip_prefix('\'').and_then(|a| a.strip_suffix('\'')))
        })
        .ok_or("此步骤需要一个带引号的正则表达式参数")?;
    let text = text.replace("\\\"", "\"");
    let text = if whole { format!("^(?:{text})$") } else { text };
    RegexBuilder::new(&text)
        .size_limit(1 << 20)
        .build()
        .map_err(|_| "正则表达式无效或过于复杂".to_string())
}

struct Search {
    paths: Vec<Vec<usize>>,
    edges: BTreeSet<Edge>,
}

impl Cpg {
    fn all(&self, kind: Kind) -> Vec<Item> {
        (0..self.nodes.len())
            .filter(|&i| self.nodes[i].kind == kind && self.nodes[i].name != "<module>")
            .map(item)
            .collect()
    }

    fn descendants(&self, root: usize, kind: Kind) -> Vec<usize> {
        let mut stack = vec![root];
        let mut out = Vec::new();
        while let Some(n) = stack.pop() {
            for &c in &self.children[n] {
                if self.nodes[c].kind == kind {
                    out.push(c);
                }
                stack.push(c);
            }
        }
        out.sort_unstable();
        out
    }

    fn argument_of(&self, i: Item) -> Option<&(String, BTreeSet<String>)> {
        self.args.get(&i.node)?.get(i.arg?)
    }

    fn code(&self, i: Item) -> &str {
        match self.argument_of(i) {
            Some(a) => &a.0,
            None => &self.nodes[i.node].code,
        }
    }

    fn run(&self, query: &str, search: &mut Search, depth: usize) -> Result<Vec<Item>, String> {
        let steps = steps(query)?;
        let first = &steps[0];
        let mut set = match first.name {
            "method" => self.all(Kind::Method),
            "call" => self.all(Kind::Call),
            "parameter" => self.all(Kind::Parameter),
            "literal" => self.all(Kind::Literal),
            "identifier" => self.all(Kind::Identifier),
            "route" => self.all(Kind::Route),
            "file" => self.all(Kind::File),
            "ret" | "returns" => self.all(Kind::Return),
            "control" => self.all(Kind::Control),
            "source" => self.sources.iter().copied().map(item).collect(),
            other => return Err(format!("未知节点类型：{other}")),
        };
        for step in &steps[1..] {
            let node = |i: &Item| &self.nodes[i.node];
            set = match step.name {
                "name" => {
                    let re = pattern(step.argument, true)?;
                    set.into_iter()
                        .filter(|i| re.is_match(&node(i).name))
                        .collect()
                }
                "code" | "regex" => {
                    let re = pattern(step.argument, false)?;
                    set.into_iter()
                        .filter(|&i| {
                            re.is_match(if step.name == "regex" && node(&i).kind == Kind::Literal {
                                &node(&i).name
                            } else {
                                self.code(i)
                            })
                        })
                        .collect()
                }
                "inFile" | "path" => {
                    let re = pattern(step.argument, false)?;
                    set.into_iter()
                        .filter(|i| re.is_match(&self.files[node(i).file]))
                        .collect()
                }
                "unauthenticated" | "authenticated" | "unknownAuth" => {
                    let wanted = match step.name {
                        "unauthenticated" => crate::routes::UNAUTHENTICATED,
                        "authenticated" => crate::routes::PROTECTED,
                        _ => crate::routes::UNKNOWN,
                    };
                    set.into_iter()
                        .filter(|i| self.routes.get(&i.node).is_some_and(|r| r.0 == wanted))
                        .collect()
                }
                "method" => set
                    .iter()
                    .map(|i| match self.routes.get(&i.node) {
                        Some((_, handler)) => handler.unwrap_or(i.node),
                        None => node(i).method,
                    })
                    .map(item)
                    .collect(),
                "caller" => {
                    let wanted: BTreeSet<usize> = set.iter().map(|i| node(i).method).collect();
                    self.calls
                        .iter()
                        .filter(|(_, m)| wanted.contains(m))
                        .map(|&(c, _)| item(self.nodes[c].method))
                        .collect()
                }
                "callSite" | "callIn" => {
                    let wanted: BTreeSet<usize> = set.iter().map(|i| node(i).method).collect();
                    self.calls
                        .iter()
                        .filter(|(_, m)| wanted.contains(m))
                        .map(|&(c, _)| item(c))
                        .collect()
                }
                "callee" => {
                    let wanted: BTreeSet<usize> = set.iter().map(|i| i.node).collect();
                    self.calls
                        .iter()
                        .filter(|&&(c, _)| {
                            wanted.contains(&c) || wanted.contains(&self.nodes[c].method)
                        })
                        .map(|&(_, m)| item(m))
                        .collect()
                }
                "call" | "literal" | "identifier" => {
                    let kind = match step.name {
                        "call" => Kind::Call,
                        "literal" => Kind::Literal,
                        _ => Kind::Identifier,
                    };
                    set.iter()
                        .flat_map(|i| self.descendants(i.node, kind))
                        .map(item)
                        .collect()
                }
                "parameter" => set
                    .iter()
                    .flat_map(|i| self.params.get(&node(i).method).into_iter().flatten())
                    .copied()
                    .map(item)
                    .collect(),
                "argument" => {
                    let index = step
                        .argument
                        .map(|a| a.parse::<usize>().map_err(|_| "argument(n) 的 n 从 1 开始"))
                        .transpose()?;
                    set.iter()
                        .flat_map(|&i| {
                            let count = self.args.get(&i.node).map_or(0, Vec::len);
                            (0..count)
                                .filter(move |a| index.is_none_or(|n| n == a + 1))
                                .map(move |a| Item {
                                    node: i.node,
                                    arg: Some(a),
                                })
                        })
                        .collect()
                }
                "controlledBy" => {
                    let wanted: BTreeSet<usize> = set.iter().map(|i| node(i).stmt).collect();
                    self.controls
                        .iter()
                        .filter(|(_, s)| wanted.contains(s))
                        .map(|&(c, _)| item(c))
                        .collect()
                }
                "reachableBy" => {
                    if depth > 0 {
                        return Err("reachableBy 不能嵌套".into());
                    }
                    let inner = step.argument.ok_or("reachableBy 需要一个 cpg 子查询")?;
                    let sources = self.run(inner, search, depth + 1)?;
                    self.reachable(&sources, &set, search)
                }
                "l" | "toList" | "dedup" => set,
                other => return Err(format!("未知步骤：{other}")),
            };
            set.sort_unstable();
            set.dedup();
        }
        Ok(set)
    }

    /// Flows into calls are answered by the taint engine, so that fields,
    /// instances, sanitizers and guards prune as they do in a scan. Other
    /// kinds of source or sink are followed over the graph.
    fn reachable(&self, sources: &[Item], sinks: &[Item], search: &mut Search) -> Vec<Item> {
        match self.question(sources, sinks) {
            Some(question) => self.tainted(&question, sources, sinks, search),
            None => self.traverse(sources, sinks, search),
        }
    }

    fn question(&self, sources: &[Item], sinks: &[Item]) -> Option<taint::Query> {
        let mut q = taint::Query::default();
        for &source in sources {
            let n = &self.nodes[source.node];
            let request = self.sources.contains(&source.node);
            match n.kind {
                _ if source.arg.is_some() => return None,
                Kind::Parameter => {
                    q.params.insert((n.file, n.line, n.name.clone()));
                }
                Kind::Call => {
                    q.calls.insert((n.file, n.line, n.name.clone()));
                }
                _ if request => {}
                _ => return None,
            }
            if request && n.kind != Kind::Parameter {
                q.reads.insert((n.file, n.line));
                q.reads.insert((n.file, self.nodes[n.stmt].line));
            }
        }
        for &sink in sinks {
            let n = &self.nodes[sink.node];
            if n.kind != Kind::Call {
                return None;
            }
            let wanted = q.sinks.entry((n.file, n.line, n.name.clone())).or_default();
            wanted.extend(sink.arg);
        }
        Some(q)
    }

    fn tainted(
        &self,
        question: &taint::Query,
        sources: &[Item],
        sinks: &[Item],
        search: &mut Search,
    ) -> Vec<Item> {
        let mut on_line: HashMap<(usize, usize), usize> = HashMap::new();
        for (i, n) in self.nodes.iter().enumerate() {
            if matches!(n.kind, Kind::Statement | Kind::Return | Kind::Control) {
                on_line.entry((n.file, n.line)).or_insert(i);
            }
        }
        for (i, n) in self.nodes.iter().enumerate() {
            on_line.entry((n.file, n.line)).or_insert(i);
        }
        let mut found: BTreeSet<Item> = BTreeSet::new();
        for flow in taint::trace(&self.modules, question) {
            let (Some(first), Some(last)) = (flow.trace.first(), flow.trace.last()) else {
                continue;
            };
            let reached: Vec<Item> = sinks
                .iter()
                .copied()
                .filter(|i| {
                    let n = &self.nodes[i.node];
                    (n.file, n.line) == (last.loc.module, last.loc.line)
                        && last.note.contains(&n.name)
                })
                .collect();
            let Some(&sink) = reached.first() else {
                continue;
            };
            let at = |loc: taint::Loc| on_line.get(&(loc.module, loc.line)).copied();
            let start = sources.iter().map(|s| s.node).find(|&s| {
                let n = &self.nodes[s];
                (n.file, n.line) == (first.loc.module, first.loc.line)
            });
            let mut ids = Vec::new();
            let mut previous: Option<(usize, &taint::Step)> = None;
            for (i, step) in flow.trace.iter().enumerate() {
                let node = match i {
                    0 => start.or_else(|| at(step.loc.clone())),
                    _ if i + 1 == flow.trace.len() => Some(sink.node),
                    _ => at(step.loc.clone()),
                };
                let Some(node) = node else { continue };
                if let Some((from, before)) = previous {
                    // several steps on one line are one vertex of the path
                    if (before.loc.module, before.loc.line) == (step.loc.module, step.loc.line) {
                        previous = Some((from, step));
                        continue;
                    }
                    search.edges.insert(Edge {
                        from,
                        to: node,
                        kind: if before.kind == taint::StepKind::Call {
                            "call"
                        } else {
                            "ddg"
                        },
                        label: before.note.chars().take(40).collect(),
                    });
                }
                ids.push(node);
                previous = Some((node, step));
            }
            if search.paths.len() < MAX_MATCHES {
                search.paths.push(ids);
            }
            found.extend(reached);
        }
        found.into_iter().collect()
    }

    fn traverse(&self, sources: &[Item], sinks: &[Item], search: &mut Search) -> Vec<Item> {
        let mut by_stmt: HashMap<usize, Vec<Item>> = HashMap::new();
        for &s in sinks {
            by_stmt.entry(self.nodes[s.node].stmt).or_default().push(s);
        }
        let mut uses: HashMap<usize, Vec<(usize, &BTreeSet<String>)>> = HashMap::new();
        for (&(from, to), vars) in &self.reaches {
            uses.entry(from).or_default().push((to, vars));
        }
        let mut calls_in: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
        let mut callers: HashMap<usize, Vec<usize>> = HashMap::new();
        for &(call, method) in &self.calls {
            calls_in
                .entry(self.nodes[call].stmt)
                .or_default()
                .push((call, method));
            callers.entry(method).or_default().push(call);
        }

        // a state is a statement and the variable that carries the data out of it
        type State = (usize, String);
        let mut from: HashMap<State, Option<(State, &'static str)>> = HashMap::new();
        let mut queue: VecDeque<(State, usize)> = VecDeque::new();
        let mut found: BTreeMap<Item, Vec<(State, &'static str)>> = BTreeMap::new();
        let path = |from: &HashMap<State, Option<(State, &'static str)>>, end: &State| {
            let mut out = vec![(end.clone(), "")];
            let mut at = end;
            while let Some(Some((previous, kind))) = from.get(at) {
                out.push((previous.clone(), *kind));
                at = previous;
            }
            out.reverse();
            out
        };
        for &source in sources {
            let n = &self.nodes[source.node];
            let start = n.stmt;
            // a request read written inside the sink's own statement
            if n.kind != Kind::Parameter {
                for &sink in by_stmt.get(&start).into_iter().flatten() {
                    let text = self.code(sink);
                    if sink.node == source.node || text.contains(n.code.as_str()) {
                        found
                            .entry(sink)
                            .or_insert_with(|| vec![((start, String::new()), "")]);
                    }
                }
            }
            let vars: Vec<String> = if n.kind == Kind::Parameter {
                vec![n.name.clone()]
            } else {
                self.defs
                    .get(&start)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect()
            };
            for v in vars {
                let state = (start, v);
                if from.insert(state.clone(), None).is_none() {
                    queue.push_back((state, 0));
                }
            }
            if n.kind == Kind::Parameter {
                continue;
            }
            // a read passed straight to a callee, or returned to the caller
            let mut next: Vec<(State, &'static str)> = Vec::new();
            for &(call, method) in calls_in.get(&start).into_iter().flatten() {
                let params = self.params.get(&method);
                for (i, a) in self.args.get(&call).into_iter().flatten().enumerate() {
                    if let Some(&p) = params
                        .and_then(|p| p.get(i))
                        .filter(|_| a.0.contains(n.code.as_str()))
                    {
                        next.push(((p, self.nodes[p].name.clone()), "call"));
                    }
                }
            }
            if self.nodes[start].kind == Kind::Return {
                for &call in callers.get(&n.method).into_iter().flatten() {
                    let stmt = self.nodes[call].stmt;
                    for d in self.defs.get(&stmt).into_iter().flatten() {
                        next.push(((stmt, d.clone()), "return"));
                    }
                }
            }
            for (state, kind) in next {
                let previous = (start, String::new());
                from.entry(previous.clone()).or_insert(None);
                if !from.contains_key(&state) {
                    from.insert(state.clone(), Some((previous, kind)));
                    queue.push_back((state, 1));
                }
            }
        }
        while let Some((state, hops)) = queue.pop_front() {
            if from.len() > MAX_STATES || hops > MAX_HOPS {
                break;
            }
            let (at, var) = (&state.0, &state.1);
            for &(to, vars) in uses.get(at).into_iter().flatten() {
                if !vars.contains(var) {
                    continue;
                }
                for &sink in by_stmt.get(&to).into_iter().flatten() {
                    let carries = match self.argument_of(sink) {
                        Some(a) => a.1.contains(var),
                        None => true,
                    };
                    if carries && !found.contains_key(&sink) {
                        let mut p = path(&from, &state);
                        if let Some(last) = p.last_mut() {
                            last.1 = "ddg";
                        }
                        p.push(((to, var.clone()), ""));
                        found.insert(sink, p);
                    }
                }
                let through = (to, var.clone());
                let mut next: Vec<(State, &'static str)> = self
                    .defs
                    .get(&to)
                    .into_iter()
                    .flatten()
                    .map(|d| ((to, d.clone()), "ddg"))
                    .collect();
                for &(call, method) in calls_in.get(&to).into_iter().flatten() {
                    let params = self.params.get(&method);
                    for (i, a) in self.args.get(&call).into_iter().flatten().enumerate() {
                        if let Some(&p) =
                            params.and_then(|p| p.get(i)).filter(|_| a.1.contains(var))
                        {
                            next.push(((p, self.nodes[p].name.clone()), "call"));
                        }
                    }
                }
                if self.nodes[to].kind == Kind::Return {
                    for &call in callers.get(&self.nodes[to].method).into_iter().flatten() {
                        let stmt = self.nodes[call].stmt;
                        for d in self.defs.get(&stmt).into_iter().flatten() {
                            next.push(((stmt, d.clone()), "return"));
                        }
                    }
                }
                for (state_to, kind) in next {
                    // calls and returns leave through the statement that makes them
                    let previous = if kind == "ddg" {
                        state.clone()
                    } else {
                        from.entry(through.clone())
                            .or_insert_with(|| Some((state.clone(), "ddg")));
                        through.clone()
                    };
                    if !from.contains_key(&state_to) {
                        from.insert(state_to.clone(), Some((previous, kind)));
                        queue.push_back((state_to, hops + 1));
                    }
                }
            }
        }
        for p in found.values().take(MAX_MATCHES) {
            let ids: Vec<usize> = p.iter().map(|(s, _)| s.0).collect();
            for pair in p.windows(2) {
                let ((a, var), kind) = (&pair[0].0, pair[0].1);
                let b = pair[1].0 .0;
                if *a != b {
                    search.edges.insert(Edge {
                        from: *a,
                        to: b,
                        kind: if kind.is_empty() { "ddg" } else { kind },
                        label: var.clone(),
                    });
                }
            }
            let mut ids = ids;
            ids.dedup();
            search.paths.push(ids);
        }
        found.into_keys().collect()
    }

    fn matched(&self, i: Item) -> Matched {
        let n = &self.nodes[i.node];
        let method = &self.nodes[n.method];
        Matched {
            id: i.node,
            kind: n.kind,
            name: match self.argument_of(i) {
                Some(a) => format!("{} 参数 {}: {}", n.name, i.arg.unwrap_or(0) + 1, a.0),
                None => n.name.clone(),
            },
            file: self.files[n.file].clone(),
            line: n.line,
            snippet: self.lines[n.file]
                .get(n.line - 1)
                .map(|l| l.trim().chars().take(240).collect())
                .unwrap_or_default(),
            method: if method.name == "<module>" {
                String::new()
            } else {
                method.name.clone()
            },
            detail: self
                .routes
                .get(&i.node)
                .map(|r| r.0.to_string())
                .unwrap_or_default(),
        }
    }

    pub fn query(&self, query: &str) -> Result<QueryResult, String> {
        if query.len() > 2000 {
            return Err("查询过长".into());
        }
        let mut search = Search {
            paths: Vec::new(),
            edges: BTreeSet::new(),
        };
        let set = self.run(query, &mut search, 0)?;
        let total = set.len();
        let on_paths: BTreeSet<usize> = search.paths.iter().flatten().copied().collect();
        Ok(QueryResult {
            matches: set
                .into_iter()
                .take(MAX_MATCHES)
                .map(|i| self.matched(i))
                .collect(),
            nodes: on_paths
                .into_iter()
                .map(|i| self.matched(item(i)))
                .collect(),
            paths: search.paths,
            edges: search.edges.into_iter().collect(),
            total,
            truncated: total > MAX_MATCHES || self.truncated,
        })
    }
}
