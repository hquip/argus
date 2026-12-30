//! Flow-sensitive, interprocedural taint analysis over the IR.
//!
//! Each function is summarised (which parameters reach which sinks or its return
//! value) and summaries are re-applied at call sites until they stop changing.

pub mod catalog;
mod record;
pub(crate) use record::record;

use crate::ir::{Call, Expr, Func, Lang, Module, Stmt};
use catalog::{Args, Matcher, Sink, Vuln};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_ROUNDS: usize = 6;
const MAX_TRACE: usize = 24;
const MAX_TAINTS: usize = 8;
/// Field accesses followed from a parameter.
const MAX_PATH: usize = 4;
/// The parameter index standing for `this`; its path is the field read.
const THIS: usize = usize::MAX;

#[derive(Clone, Debug, PartialEq)]
pub struct Loc {
    pub module: usize,
    pub line: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum StepKind {
    Source,
    Propagate,
    Call,
    Sink,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub loc: Loc,
    pub kind: StepKind,
    pub note: String,
    /// `Class.method` enclosing the step; empty at file level.
    pub func: String,
}

#[derive(Clone, Debug, PartialEq)]
enum Origin {
    Source(usize, usize),
    Param(usize),
}

#[derive(Clone, Debug)]
struct Taint {
    origin: Origin,
    /// For a parameter: the fields read from it, `\0`-separated.
    path: String,
    /// Vulnerability classes already neutralised along this path.
    cleared: u64,
    trace: Vec<Step>,
}

type Val = Vec<Taint>;

fn merge(into: &mut Val, other: Val) {
    for t in other {
        // field placeholders never crowd out real taint
        let this = t.origin == Origin::Param(THIS);
        let room = into
            .iter()
            .filter(|x| (x.origin == Origin::Param(THIS)) == this)
            .count()
            < MAX_TAINTS;
        match into
            .iter_mut()
            .find(|x| x.origin == t.origin && x.path == t.path)
        {
            Some(x) => {
                // a path on which less was sanitised wins
                if x.cleared & !t.cleared != 0 {
                    x.cleared &= t.cleared;
                    x.trace = t.trace;
                }
            }
            None if room => into.push(t),
            None => {}
        }
    }
}

/// Set on a path that has been canonicalized, so that a prefix check holds.
const NORMALIZED: u64 = 1 << 15;

/// `a.b.c` as its variable and the members read from it.
fn access_path(e: &Expr) -> Option<(&str, Vec<&str>)> {
    match e {
        Expr::Ident(n) => Some((n, Vec::new())),
        Expr::Field(base, name) => {
            let (root, mut parts) = access_path(base)?;
            parts.push(name);
            Some((root, parts))
        }
        _ => None,
    }
}

/// The value an object literal gives the first member of `path`.
fn literal_member<'e>(e: &'e Expr, path: &str) -> Option<&'e Expr> {
    let member = path.split('\0').next().filter(|m| !m.is_empty())?;
    let (Expr::Union(parts) | Expr::List(parts)) = e else {
        return None;
    };
    let mut found = None;
    for part in parts {
        let Expr::Kw(key, value) = part else {
            return None;
        };
        if key.trim_matches(['"', '\'']) == member {
            found = Some(&**value);
        }
    }
    found
}

/// Key of the slot holding one member of a variable.
fn slot(root: &str, parts: &[&str]) -> String {
    parts
        .iter()
        .fold(root.to_string(), |key, part| key + "\0." + part)
}

/// The value of `key`, or of the nearest object it is a member of.
fn inherited(vars: &HashMap<String, Val>, mut key: &str) -> Val {
    loop {
        if let Some(v) = vars.get(key) {
            return v.clone();
        }
        match key.rsplit_once('\0') {
            Some((parent, _)) => key = parent,
            None => return Val::new(),
        }
    }
}

/// Shortens an over-long trace without losing where it ends.
fn cap(trace: &mut Vec<Step>) {
    if trace.len() > MAX_TRACE {
        trace.drain(MAX_TRACE - 1..trace.len() - 1);
    }
}

/// Stands for a field of the current object until the caller is known.
fn placeholder(field: &str) -> Val {
    vec![Taint {
        origin: Origin::Param(THIS),
        path: field.to_string(),
        cleared: 0,
        trace: vec![],
    }]
}

fn qualified(func: &Func) -> String {
    match &func.class {
        _ if func.name == "<module>" => String::new(),
        Some(class) => format!("{class}.{}", func.name),
        None => func.name.clone(),
    }
}

fn step(mut t: Taint, loc: Loc, func: &Func, kind: StepKind, note: String) -> Taint {
    let repeat = t.trace.last().is_some_and(|s| s.loc == loc);
    if !repeat && t.trace.len() < MAX_TRACE {
        let func = qualified(func);
        t.trace.push(Step {
            loc,
            kind,
            note,
            func,
        });
    }
    t
}

#[derive(Clone)]
struct SinkHit {
    param: usize,
    path: String,
    vuln: Vuln,
    cleared: u64,
    trace: Vec<Step>,
}

#[derive(Default, Clone)]
struct Summary {
    ret: Val,
    sinks: Vec<SinkHit>,
    /// Parameters this function stores into object fields.
    writes: Vec<(usize, FieldKey, Taint)>,
}

impl Summary {
    fn shape(&self) -> (Vec<(Origin2, u64, &str)>, usize) {
        let ret = self
            .ret
            .iter()
            .map(|t| {
                let o = match t.origin {
                    Origin::Source(m, l) => (0, m, l),
                    Origin::Param(i) => (1, i, 0),
                };
                (o, t.cleared, t.path.as_str())
            })
            .collect();
        (ret, self.sinks.len() + (self.writes.len() << 16))
    }
}

type Origin2 = (u8, usize, usize);
pub type FuncId = (usize, usize);
/// (language, class, field)
type FieldKey = (Lang, String, String);

/// Who calls whom, for reachability analysis.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct CallGraph {
    /// caller -> (callee, call line)
    #[serde(with = "crate::cache::pairs")]
    pub edges: BTreeMap<FuncId, BTreeSet<(FuncId, usize)>>,
    /// Edges to callbacks matched by name alone: (caller, callee, line).
    pub guessed: BTreeSet<(FuncId, FuncId, usize)>,
    /// Calls that leave the project: (caller, imported path, line).
    pub external: BTreeSet<(FuncId, String, usize)>,
}

pub struct Analysis {
    pub flows: Vec<Flow>,
    pub graph: CallGraph,
}

pub struct Flow {
    pub vuln: Vuln,
    pub trace: Vec<Step>,
}

#[derive(Default, Clone)]
struct State {
    vars: HashMap<String, Val>,
    types: HashMap<String, String>,
    /// Variables holding an object that came from an imported package.
    packages: HashMap<String, String>,
    /// Lists built in this function, element by element.
    lists: HashMap<String, Vec<Val>>,
    /// Objects constructed here that nothing else has seen: their fields are
    /// their own.
    instances: HashSet<String>,
}

impl State {
    /// Replaces a variable, members included.
    fn set(&mut self, name: &str, val: Val) {
        let prefix = format!("{name}\0");
        self.vars.retain(|k, _| !k.starts_with(&prefix));
        self.vars.insert(name.to_string(), val);
    }

    /// Adds to a variable and every member of it: which one changed is unknown.
    fn spread(&mut self, name: &str, val: Val) {
        let prefix = format!("{name}\0");
        for (k, v) in &mut self.vars {
            if k.starts_with(&prefix) {
                merge(v, val.clone());
            }
        }
        merge(self.vars.entry(name.to_string()).or_default(), val);
    }

    fn join(&mut self, mut other: State) {
        self.instances
            .retain(|n| other.instances.contains(n) || !other.vars.contains_key(n));
        for n in &other.instances {
            if !self.vars.contains_key(n) {
                self.instances.insert(n.clone());
            }
        }
        // a member written on one path keeps its object's value on the other
        let members: BTreeSet<String> = self
            .vars
            .keys()
            .chain(other.vars.keys())
            .filter(|k| k.contains("\0."))
            .cloned()
            .collect();
        for k in members {
            let mine = inherited(&self.vars, &k);
            let theirs = inherited(&other.vars, &k);
            self.vars.insert(k.clone(), mine);
            other.vars.insert(k, theirs);
        }
        for (k, v) in other.vars {
            merge(self.vars.entry(k).or_default(), v);
        }
        for (k, v) in other.types {
            self.types.entry(k).or_insert(v);
        }
        for (k, v) in other.packages {
            self.packages.entry(k).or_insert(v);
        }
        // a list that differs between paths has no knowable order
        let names: Vec<String> = self.lists.keys().cloned().collect();
        for name in names {
            let same = other.lists.get(&name).is_some_and(|o| {
                let mine = &self.lists[&name];
                o.len() == mine.len()
                    && o.iter()
                        .zip(mine)
                        .all(|(a, b)| a.is_empty() == b.is_empty())
            });
            if !same {
                for item in self.lists.remove(&name).into_iter().flatten() {
                    merge(self.vars.entry(name.clone()).or_default(), item);
                }
                for item in other.lists.get(&name).cloned().into_iter().flatten() {
                    merge(self.vars.entry(name.clone()).or_default(), item);
                }
            }
        }
    }
}

struct Engine<'a> {
    modules: &'a [Module],
    sinks: Vec<Sink>,
    sanitizers: Vec<(Lang, String, u64)>,
    by_name: HashMap<(Lang, &'a str), Vec<FuncId>>,
    ancestors: HashMap<(Lang, &'a str), HashSet<&'a str>>,
    beans: HashSet<(Lang, &'a str)>,
    summaries: HashMap<FuncId, Summary>,
    findings: BTreeMap<(Vuln, usize, usize), Flow>,
    /// Externally-controlled values stored in object fields, by class.
    heap: HashMap<FieldKey, Val>,
    /// The part of the heap a class writes itself, seen by every instance.
    shared: HashMap<FieldKey, Val>,
    query: Option<&'a Query>,
    graph: CallGraph,
    classes: HashSet<(Lang, &'a str)>,
    recorder: Option<record::Recorder>,
}

struct Frame<'a> {
    id: FuncId,
    module: usize,
    func: &'a Func,
    line: usize,
    summary: Summary,
    /// The variable being assigned a new object, and what its constructor
    /// stored in it.
    constructing: Option<String>,
    built: Vec<(String, Val)>,
    /// A variable computed from another to be checked in its place:
    /// (source, what a check of it may say about the source).
    derived: HashMap<String, (String, u64)>,
}

/// A data-flow question asked in place of the built-in sources and sinks.
#[derive(Default)]
pub struct Query {
    /// Request-data reads to treat as sources: (module, line).
    pub reads: HashSet<(usize, usize)>,
    /// Parameters to treat as sources: (module, line, name).
    pub params: HashSet<(usize, usize, String)>,
    /// Calls whose result is a source: (module, line, callee).
    pub calls: HashSet<(usize, usize, String)>,
    /// (module, line, callee) -> the arguments asked about; all when empty.
    pub sinks: HashMap<(usize, usize, String), BTreeSet<usize>>,
}

/// Sinks and sanitizers contributed by user-defined rules.
#[derive(Default)]
pub struct Extra {
    pub sinks: Vec<Sink>,
    pub sanitizers: Vec<(Lang, String, u64)>,
}

pub fn analyze(modules: &[Module], extra: Extra) -> Analysis {
    let engine = solve(modules, extra, None);
    Analysis {
        flows: engine.findings.into_values().collect(),
        graph: engine.graph,
    }
}

/// The flows from the sources to the sinks of `query`, sanitizers, guards and
/// fields applying as they do in a scan.
pub fn trace(modules: &[Module], query: &Query) -> Vec<Flow> {
    let engine = solve(modules, Extra::default(), Some(query));
    engine.findings.into_values().collect()
}

fn solve<'a>(modules: &'a [Module], extra: Extra, query: Option<&'a Query>) -> Engine<'a> {
    let mut by_name: HashMap<(Lang, &str), Vec<FuncId>> = HashMap::new();
    for (m, module) in modules.iter().enumerate() {
        for (f, func) in module.funcs.iter().enumerate() {
            by_name
                .entry((module.lang, func.name.as_str()))
                .or_default()
                .push((m, f));
        }
    }
    let mut engine = Engine {
        modules,
        sinks: catalog::sinks().into_iter().chain(extra.sinks).collect(),
        sanitizers: extra.sanitizers,
        by_name,
        ancestors: ancestors(modules),
        beans: modules
            .iter()
            .flat_map(|m| m.beans.iter().map(move |b| (m.lang, b.as_str())))
            .collect(),
        summaries: HashMap::new(),
        findings: BTreeMap::new(),
        heap: HashMap::new(),
        shared: HashMap::new(),
        query,
        graph: CallGraph::default(),
        classes: modules
            .iter()
            .flat_map(|m| {
                m.funcs
                    .iter()
                    .filter_map(move |f| Some((m.lang, f.class.as_deref()?)))
            })
            .collect(),
        recorder: None,
    };
    for _ in 0..MAX_ROUNDS {
        let mut changed = false;
        let stored: usize = engine.heap.values().map(Vec::len).sum();
        for (m, module) in modules.iter().enumerate() {
            for (f, func) in module.funcs.iter().enumerate() {
                let summary = engine.run((m, f), func);
                let old = engine.summaries.entry((m, f)).or_default();
                changed |= old.shape() != summary.shape();
                *old = summary;
            }
        }
        changed |= stored != engine.heap.values().map(Vec::len).sum::<usize>();
        if !changed {
            break;
        }
    }
    engine
}

/// Every class or interface each class extends or implements, however indirectly.
fn ancestors(modules: &[Module]) -> HashMap<(Lang, &str), HashSet<&str>> {
    let mut direct: HashMap<(Lang, &str), Vec<&str>> = HashMap::new();
    for m in modules {
        for (class, supers) in &m.supertypes {
            direct
                .entry((m.lang, class.as_str()))
                .or_default()
                .extend(supers.iter().map(String::as_str));
        }
    }
    direct
        .keys()
        .map(|&(lang, class)| {
            let mut seen = HashSet::new();
            let mut queue = vec![class];
            while let Some(c) = queue.pop() {
                for &s in direct.get(&(lang, c)).into_iter().flatten() {
                    if seen.insert(s) {
                        queue.push(s);
                    }
                }
            }
            ((lang, class), seen)
        })
        .collect()
}

/// Last path segment of a type, without pointer or slice markers.
fn base_name(ty: &str) -> &str {
    let t = ty.trim_start_matches(['*', '&', '[', ']']);
    t.rsplit('.').next().unwrap_or(t)
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn stem_of(path: &str) -> &str {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.split('.').next().unwrap_or(file);
    if stem == "index" || stem == "__init__" {
        dir_of(path).rsplit('/').next().unwrap_or(stem)
    } else {
        stem
    }
}

impl<'a> Engine<'a> {
    /// A Java number or flag, which cannot carry an injection. Explicit CPG
    /// queries still follow it.
    fn scalar(&self, module: usize, ty: Option<&str>) -> bool {
        self.query.is_none()
            && self.modules[module].lang == Lang::Java
            && ty.is_some_and(catalog::is_scalar)
    }

    fn run(&mut self, id: FuncId, func: &'a Func) -> Summary {
        let module = id.0;
        let mut frame = Frame {
            id,
            module,
            func,
            line: func.line,
            summary: Summary::default(),
            constructing: None,
            built: Vec::new(),
            derived: HashMap::new(),
        };
        let mut state = State::default();
        for (i, p) in func.params.iter().enumerate() {
            if let Some(ty) = &p.ty {
                state.types.insert(p.name.clone(), ty.clone());
            }
            let loc = Loc {
                module,
                line: p.line,
            };
            let bound = match self.query {
                Some(q) if q.params.contains(&(module, p.line, p.name.clone())) => {
                    Some(p.name.clone())
                }
                Some(_) => None,
                None => p.source.clone(),
            };
            // a number or flag cannot carry an injection
            if self.scalar(module, p.ty.as_deref()) {
                continue;
            }
            let taint = match &bound {
                Some(desc) => Taint {
                    origin: Origin::Source(module, p.line),
                    path: String::new(),
                    cleared: 0,
                    trace: vec![Step {
                        loc,
                        kind: StepKind::Source,
                        note: format!("外部输入：{desc}"),
                        func: qualified(func),
                    }],
                },
                None => Taint {
                    origin: Origin::Param(i),
                    path: String::new(),
                    cleared: 0,
                    trace: vec![],
                },
            };
            state.vars.insert(p.name.clone(), vec![taint]);
        }
        self.block(&mut frame, &mut state, &func.body);
        frame.summary
    }

    fn block(&mut self, frame: &mut Frame<'a>, state: &mut State, stmts: &[Stmt]) {
        for s in stmts {
            self.stmt(frame, state, s);
        }
    }

    fn stmt(&mut self, frame: &mut Frame<'a>, state: &mut State, stmt: &Stmt) {
        if self.recorder.is_some() {
            self.pause(frame, state, stmt);
            self.execute(frame, state, stmt);
            self.resume(frame, state, stmt);
        } else {
            self.execute(frame, state, stmt);
        }
    }

    fn execute(&mut self, frame: &mut Frame<'a>, state: &mut State, stmt: &Stmt) {
        match stmt {
            Stmt::Guard {
                var,
                mask,
                needs_normalized,
            } => {
                let (mut name, mut mask) = (var.as_str(), *mask);
                let mut normalized = false;
                // bounded, since `x = clean(x)` points at itself
                for _ in 0..4 {
                    if let Some(val) = state.vars.get_mut(name) {
                        for t in val {
                            if !needs_normalized || normalized || t.cleared & NORMALIZED != 0 {
                                t.cleared |= mask;
                            }
                        }
                    }
                    let Some((source, limit)) = frame.derived.get(name).filter(|d| d.0 != name)
                    else {
                        break;
                    };
                    // a canonical form passes the check on to what it was made from
                    normalized |= *limit == u64::MAX;
                    (name, mask) = (source, mask & limit);
                }
            }
            Stmt::Expr(e) => {
                self.eval(frame, state, e);
            }
            Stmt::Return(values, line) => {
                frame.line = *line;
                for v in values {
                    self.escape(frame, state, v);
                    let val = self.eval(frame, state, v);
                    if !self.scalar(frame.module, frame.func.ret_type.as_deref()) {
                        merge(&mut frame.summary.ret, val);
                    }
                }
            }
            Stmt::Assign {
                targets,
                values,
                augment,
                decl_type,
                line,
            } => {
                frame.line = *line;
                for v in values {
                    self.escape(frame, state, v);
                }
                let fresh = match (targets.as_slice(), values.as_slice()) {
                    ([Expr::Ident(name)], [Expr::Call(c)]) if !*augment => {
                        self.constructs(frame, c).then(|| name.clone())
                    }
                    _ => None,
                };
                // Go returns the error beside the value
                if let ([Expr::Ident(name), ..], [value]) = (targets.as_slice(), values.as_slice())
                {
                    match derivation(value) {
                        Some(from) => frame.derived.insert(name.clone(), from),
                        None => frame.derived.remove(name),
                    };
                }
                frame.constructing = fresh.clone();
                frame.built.clear();
                let vals: Vec<Val> = values.iter().map(|v| self.eval(frame, state, v)).collect();
                frame.constructing = None;
                let built = std::mem::take(&mut frame.built);
                let inferred = match values.first() {
                    Some(v) if !targets.is_empty() => self.type_of(frame, state, v),
                    _ => None,
                };
                for (i, target) in targets.iter().enumerate() {
                    let mut val = if vals.len() == targets.len() {
                        vals[i].clone()
                    } else {
                        let mut all = Val::new();
                        for v in &vals {
                            merge(&mut all, v.clone());
                        }
                        all
                    };
                    if self.scalar(frame.module, decl_type.as_deref()) {
                        val.clear();
                    }
                    let loc = Loc {
                        module: frame.module,
                        line: *line,
                    };
                    let name = match target {
                        Expr::Ident(n) => n.clone(),
                        _ => String::new(),
                    };
                    val = val
                        .into_iter()
                        .map(|t| {
                            let note = if name.is_empty() {
                                "污点写入字段".to_string()
                            } else {
                                format!("污点传递到变量 {name}")
                            };
                            step(t, loc.clone(), frame.func, StepKind::Propagate, note)
                        })
                        .collect();
                    let package = values
                        .first()
                        .and_then(|v| self.package_of(frame, state, v));
                    let members = match values.first() {
                        Some(v) if values.len() == 1 && targets.len() == 1 => {
                            self.members(frame, state, v)
                        }
                        _ => Vec::new(),
                    };
                    match target {
                        Expr::Ident(name) if name != "_" => {
                            state.lists.remove(name);
                            state.instances.remove(name);
                            if i == 0 {
                                match package.or_else(|| {
                                    let ty = decl_type.as_ref()?;
                                    self.modules[frame.module].imports.get(ty).cloned()
                                }) {
                                    Some(p) => state.packages.insert(name.clone(), p),
                                    None => state.packages.remove(name),
                                };
                                if matches!(
                                    values.first(),
                                    Some(Expr::Call(c)) if c.is_new && c.args.is_empty()
                                        && matches!(c.name.as_str(), "ArrayList" | "LinkedList")
                                ) {
                                    state.lists.insert(name.clone(), Vec::new());
                                }
                                let prefix = format!("{name}\0");
                                state.vars.retain(|k, _| !k.starts_with(&prefix));
                            }
                            // a bare name can be a field of the enclosing class
                            if decl_type.is_none() {
                                if let Some(key) = self.own_field(frame, state, name) {
                                    self.share(&key, &val);
                                    self.write_field(frame, key, &val);
                                }
                            }
                            if let Some(ty) = decl_type.clone().or_else(|| inferred.clone()) {
                                if i == 0 || decl_type.is_some() {
                                    state.types.insert(name.clone(), ty);
                                }
                            }
                            if fresh.is_some() && members.is_empty() {
                                state.instances.insert(name.clone());
                            }
                            if *augment {
                                merge(state.vars.entry(name.clone()).or_default(), val);
                            } else if members.is_empty() {
                                state.vars.insert(name.clone(), val);
                            } else {
                                // an object built or copied member by member
                                state.vars.insert(name.clone(), Val::new());
                                for (member, v) in members {
                                    let v = v
                                        .into_iter()
                                        .map(|t| {
                                            let note = format!("污点传递到变量 {name}");
                                            step(
                                                t,
                                                loc.clone(),
                                                frame.func,
                                                StepKind::Propagate,
                                                note,
                                            )
                                        })
                                        .collect();
                                    state.vars.insert(format!("{name}{member}"), v);
                                }
                            }
                            for (field, v) in &built {
                                merge(
                                    state.vars.entry(format!("{name}\0.{field}")).or_default(),
                                    v.clone(),
                                );
                            }
                        }
                        Expr::Ident(_) => {}
                        other => {
                            if let Expr::Field(_, field) = other {
                                if self.modules[frame.module].lang == Lang::JavaScript
                                    && matches!(field.as_str(), "innerHTML" | "outerHTML")
                                {
                                    let what = format!("赋值给 {field}");
                                    self.report(frame, Vuln::Xss, &val, &what);
                                }
                            }
                            if let Expr::Field(base, field) = other {
                                if self.modules[frame.module].lang == Lang::JavaScript
                                    && field == "body"
                                    && matches!(&**base, Expr::Ident(n) if n == "ctx")
                                {
                                    self.report(frame, Vuln::Xss, &val, "赋值给 ctx.body");
                                }
                                let local = matches!(&**base, Expr::Ident(n) if state.instances.contains(n));
                                if let Some(class) =
                                    self.type_of(frame, state, base).filter(|_| !local)
                                {
                                    let lang = self.modules[frame.module].lang;
                                    let class = base_name(&class).to_string();
                                    if self.classes.contains(&(lang, class.as_str())) {
                                        let key = (lang, class, field.clone());
                                        if matches!(&**base, Expr::Ident(n) if n == "this" || n == "self")
                                        {
                                            self.share(&key, &val);
                                        }
                                        self.write_field(frame, key, &val);
                                        continue;
                                    }
                                }
                            }
                            match access_path(other) {
                                Some((root, parts))
                                    if state.vars.contains_key(root)
                                        || self.own_field(frame, state, root).is_none() =>
                                {
                                    state.vars.entry(root.to_string()).or_default();
                                    let key = slot(root, &parts);
                                    let mut val = val;
                                    if *augment {
                                        merge(&mut val, inherited(&state.vars, &key));
                                    }
                                    state.set(&key, val);
                                }
                                _ => {
                                    if let Some(root) = root_ident(other) {
                                        state.spread(root, val);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Stmt::Branch {
                branches,
                exhaustive,
            } => {
                let base = state.clone();
                let mut joined: Option<State> = (!exhaustive).then(|| base.clone());
                for b in branches {
                    let mut s = base.clone();
                    self.in_branch(1);
                    self.block(frame, &mut s, b);
                    self.in_branch(-1);
                    // a branch that returns does not flow into what follows
                    if matches!(b.last(), Some(Stmt::Return(..))) {
                        continue;
                    }
                    match &mut joined {
                        Some(j) => j.join(s),
                        None => joined = Some(s),
                    }
                }
                *state = joined.unwrap_or(base);
            }
            Stmt::Loop(body) => {
                // twice, so that values carried between iterations are seen
                let mut recorder = None;
                for pass in 0..2 {
                    if pass == 1 {
                        recorder = self.recorder.take();
                    }
                    let mut s = state.clone();
                    self.block(frame, &mut s, body);
                    state.join(s);
                }
                if recorder.is_some() {
                    self.recorder = recorder;
                }
            }
        }
    }

    /// Canonical dotted path of an expression, with import aliases expanded.
    fn path_of(&self, module: usize, e: &Expr) -> String {
        match e {
            Expr::Ident(n) => self.modules[module]
                .imports
                .get(n)
                .cloned()
                .unwrap_or_else(|| n.clone()),
            Expr::Field(b, f) => format!("{}.{f}", self.path_of(module, b)),
            Expr::Call(c) => match &c.recv {
                Some(r) => format!("{}.{}()", self.path_of(module, r), c.name),
                None => format!("{}()", c.name),
            },
            _ => String::new(),
        }
    }

    fn type_of(&self, frame: &Frame<'a>, state: &State, e: &Expr) -> Option<String> {
        match e {
            Expr::Ident(n) if n == "this" || n == "self" => frame.func.class.clone(),
            Expr::Ident(n) => state.types.get(n).cloned().or_else(|| {
                let module = &self.modules[frame.module];
                let fields = |class: String| module.fields.get(&(class, n.clone())).cloned();
                match module.lang {
                    // an instance held by the module itself
                    Lang::Python | Lang::JavaScript => frame
                        .func
                        .class
                        .clone()
                        .filter(|_| module.lang == Lang::Python)
                        .and_then(fields)
                        .or_else(|| fields(String::new())),
                    _ => frame.func.class.clone().and_then(fields),
                }
            }),
            Expr::Field(b, f) => {
                let owner = self.type_of(frame, state, b)?;
                let key = (base_name(&owner).to_string(), f.clone());
                let lang = self.modules[frame.module].lang;
                self.modules
                    .iter()
                    .filter(|m| m.lang == lang)
                    .find_map(|m| m.fields.get(&key).cloned())
            }
            Expr::Addr(inner) => self.type_of(frame, state, inner),
            Expr::Call(c) if c.is_new => Some(c.name.clone()),
            // `UserRepo()` constructs where there is no `new`
            Expr::Call(c)
                if c.recv.is_none()
                    && self
                        .classes
                        .contains(&(self.modules[frame.module].lang, c.name.as_str()))
                    && matches!(self.modules[frame.module].lang, Lang::Python | Lang::Kotlin) =>
            {
                Some(c.name.clone())
            }
            Expr::Call(c)
                if c.recv.is_none()
                    && c.name == "model"
                    && self.modules[frame.module].lang == Lang::Php =>
            {
                match c.args.first() {
                    Some(Expr::Lit(name)) => Some(name.trim_matches(['"', '\'']).to_string()),
                    _ => None,
                }
            }
            Expr::Call(c) => {
                let ids = self.resolve(frame, state, c);
                let (m, f) = *ids.first()?;
                self.modules[m].funcs[f].ret_type.clone()
            }
            _ => None,
        }
    }

    fn resolve(&self, frame: &Frame<'a>, state: &State, call: &Call) -> Vec<FuncId> {
        let mut found = self.resolve_name(frame, state, call);
        // Java picks the overload that takes this many arguments
        if self.modules[frame.module].lang == Lang::Java {
            let fits = |id: &FuncId| self.modules[id.0].funcs[id.1].params.len() == call.args.len();
            if found.iter().any(fits) {
                found.retain(fits);
            }
        }
        found
    }

    fn resolve_name(&self, frame: &Frame<'a>, state: &State, call: &Call) -> Vec<FuncId> {
        let module = &self.modules[frame.module];
        let lang = module.lang;
        let func = |id: FuncId| &self.modules[id.0].funcs[id.1];
        // a constructor is named after its class only in some languages
        let constructs = match lang {
            Lang::Python if call.recv.is_none() => Some("__init__"),
            Lang::JavaScript if call.is_new => Some("constructor"),
            _ => None,
        };
        if let Some(ctor) = constructs {
            if self.classes.contains(&(lang, call.name.as_str())) {
                return self
                    .by_name
                    .get(&(lang, ctor))
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|&id| func(id).class.as_deref() == Some(call.name.as_str()))
                    .take(4)
                    .collect();
            }
        }
        let Some(cands) = self.by_name.get(&(lang, call.name.as_str())) else {
            return vec![];
        };
        let filter = |pred: &dyn Fn(FuncId) -> bool| -> Vec<FuncId> {
            cands
                .iter()
                .copied()
                .filter(|&id| pred(id))
                .take(4)
                .collect()
        };
        if call.is_new {
            // several classes may share a simple name: the one declared here, or in
            // the file named after it, shadows nested classes elsewhere
            let is_class = |id: FuncId| func(id).class.as_deref() == Some(call.name.as_str());
            let local = filter(&|id| is_class(id) && id.0 == frame.module);
            if !local.is_empty() {
                return local;
            }
            let named =
                filter(&|id| is_class(id) && stem_of(&self.modules[id.0].path) == call.name);
            return if named.is_empty() {
                filter(&is_class)
            } else {
                named
            };
        }
        let own_class = frame.func.class.as_deref();
        let in_imported = |id: FuncId, target: &str| {
            let path = &self.modules[id.0].path;
            match lang {
                Lang::Go => {
                    let dir = dir_of(path);
                    !dir.is_empty() && (target == dir || target.ends_with(&format!("/{dir}")))
                }
                _ => {
                    let last = target.rsplit(['/', '.']).next().unwrap_or(target);
                    stem_of(path) == last
                }
            }
        };
        match &call.recv {
            None => {
                let local = filter(&|id| {
                    let f = func(id);
                    match lang {
                        Lang::Java | Lang::CSharp | Lang::Kotlin => {
                            f.class.as_deref() == own_class && id.0 == frame.module
                        }
                        _ => id.0 == frame.module && f.class.is_none(),
                    }
                });
                if !local.is_empty() {
                    return local;
                }
                // C, C++ and PHP functions share one global namespace
                if matches!(lang, Lang::C | Lang::Cpp | Lang::Php) {
                    return filter(&|id| func(id).class.is_none());
                }
                if lang == Lang::Go {
                    let dir = dir_of(&module.path);
                    return filter(&|id| {
                        func(id).class.is_none() && dir_of(&self.modules[id.0].path) == dir
                    });
                }
                match module.imports.get(&call.name) {
                    Some(target) => {
                        let owner = target.rsplit_once('.').map(|(m, _)| m).unwrap_or(target);
                        filter(&|id| in_imported(id, owner))
                    }
                    None => vec![],
                }
            }
            Some(recv) => {
                if let Some(ty) = self.type_of(frame, state, recv) {
                    return self.dispatch(lang, base_name(&ty), cands);
                }
                if let Expr::Ident(n) = recv {
                    let statics = filter(&|id| func(id).class.as_deref() == Some(n.as_str()));
                    if !statics.is_empty() {
                        return statics;
                    }
                    if let Some(target) = module.imports.get(n) {
                        return filter(&|id| func(id).class.is_none() && in_imported(id, target));
                    }
                }
                // unknown receiver: only follow an unambiguous method name
                let methods = filter(&|id| func(id).class.is_some());
                if methods.len() == 1 && call.name.len() > 4 {
                    methods
                } else {
                    vec![]
                }
            }
        }
    }

    /// Class hierarchy analysis: what a call on a value declared as `ty` may run.
    fn dispatch(&self, lang: Lang, ty: &str, cands: &[FuncId]) -> Vec<FuncId> {
        let class = |id: FuncId| self.modules[id.0].funcs[id.1].class.as_deref();
        let extends = |sub: &str, sup: &str| {
            self.ancestors
                .get(&(lang, sub))
                .is_some_and(|s| s.contains(sup))
        };
        let mut found: Vec<FuncId> = cands
            .iter()
            .copied()
            .filter(|&id| class(id).is_some_and(|c| c == ty || extends(c, ty)))
            .collect();
        // inherited from a base class or a default method; accessors stay
        // external, as following them spreads one object's field to all of them
        let accessor = cands.first().is_some_and(|&id| {
            let name = &self.modules[id.0].funcs[id.1].name;
            ["get", "set", "is"].iter().any(|p| name.starts_with(p))
        });
        if found.is_empty() && !accessor {
            found = cands
                .iter()
                .copied()
                .filter(|&id| class(id).is_some_and(|c| extends(ty, c)))
                .collect();
        }
        // what a container injects is one of its beans
        let bean =
            |id: FuncId| class(id).is_some_and(|c| c != ty && self.beans.contains(&(lang, c)));
        if found.iter().any(|&id| bean(id)) {
            found.retain(|&id| bean(id));
        }
        found.truncate(4);
        found
    }

    /// `name` used bare inside a method, when it is a field of that class.
    fn own_field(&self, frame: &Frame<'a>, state: &State, name: &str) -> Option<FieldKey> {
        let module = &self.modules[frame.module];
        if !matches!(module.lang, Lang::Java | Lang::CSharp | Lang::Kotlin)
            || state.types.contains_key(name)
            || frame.func.params.iter().any(|p| p.name == name)
        {
            return None;
        }
        let class = frame.func.class.clone()?;
        module
            .fields
            .contains_key(&(class.clone(), name.to_string()))
            .then(|| (module.lang, class, name.to_string()))
    }

    fn share(&mut self, key: &FieldKey, val: &Val) {
        for t in val {
            if matches!(t.origin, Origin::Source(..)) {
                merge(self.shared.entry(key.clone()).or_default(), vec![t.clone()]);
            }
        }
    }

    /// Does this call create an object of a class of the project?
    fn constructs(&self, frame: &Frame<'a>, call: &Call) -> bool {
        let lang = self.modules[frame.module].lang;
        (call.is_new || (call.recv.is_none() && matches!(lang, Lang::Python | Lang::Kotlin)))
            && self.classes.contains(&(lang, call.name.as_str()))
    }

    /// An object handed to other code stops being private to this function.
    fn escape(&mut self, frame: &mut Frame<'a>, state: &mut State, e: &Expr) {
        let Expr::Ident(name) = e else { return };
        if !state.instances.remove(name) {
            return;
        }
        let Some(class) = state.types.get(name) else {
            return;
        };
        let lang = self.modules[frame.module].lang;
        let class = base_name(class).to_string();
        let prefix = format!("{name}\0.");
        let fields: Vec<(String, Val)> = state
            .vars
            .iter()
            .filter_map(|(k, v)| Some((k.strip_prefix(&prefix)?.to_string(), v.clone())))
            .collect();
        for (field, val) in fields {
            self.write_field(frame, (lang, class.clone(), field), &val);
        }
    }

    /// What a method reads from `this.path`, seen from the call.
    fn receiver(
        &mut self,
        frame: &mut Frame<'a>,
        state: &mut State,
        call: &Call,
        path: &str,
    ) -> Val {
        match &call.recv {
            Some(Expr::Ident(n)) if state.instances.contains(n) => {
                let e = path.split('\0').fold(Expr::Ident(n.clone()), |base, part| {
                    Expr::Field(Box::new(base), part.to_string())
                });
                self.member(frame, state, &e)
            }
            Some(Expr::Ident(n)) if n == "this" || n == "self" => placeholder(path),
            None if !call.is_new && frame.func.class.is_some() => placeholder(path),
            _ => Val::new(),
        }
    }

    fn write_field(&mut self, frame: &mut Frame<'a>, key: FieldKey, val: &Val) {
        for t in val {
            match t.origin {
                Origin::Source(..) => {
                    merge(self.heap.entry(key.clone()).or_default(), vec![t.clone()])
                }
                Origin::Param(i) => {
                    let writes = &mut frame.summary.writes;
                    if !writes
                        .iter()
                        .any(|w| w.0 == i && w.1 == key && w.2.path == t.path)
                    {
                        writes.push((i, key.clone(), t.clone()));
                    }
                }
            }
        }
    }

    /// The members of an object literal or of a copied object, as slot suffixes.
    fn members(
        &mut self,
        frame: &mut Frame<'a>,
        state: &mut State,
        e: &Expr,
    ) -> Vec<(String, Val)> {
        let parts = match e {
            Expr::Kw(..) => std::slice::from_ref(e),
            Expr::Union(parts) | Expr::List(parts) => parts,
            Expr::Ident(source) => {
                let prefix = format!("{source}\0.");
                if !state.vars.keys().any(|k| k.starts_with(&prefix)) {
                    return Vec::new();
                }
                return state
                    .vars
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, v)| (k[source.len()..].to_string(), v.clone()))
                    .collect();
            }
            _ => return Vec::new(),
        };
        if parts.is_empty() || !parts.iter().all(|p| matches!(p, Expr::Kw(..))) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for part in parts {
            if let Expr::Kw(key, value) = part {
                let key = key.trim_matches(['"', '\'']);
                let val = self.eval(frame, state, value);
                out.push((format!("\0.{key}"), val.clone()));
                out.push((format!("\0.[{key}]"), val));
            }
        }
        out
    }

    /// Reads `base.name`, keeping members of one object apart.
    fn member(&mut self, frame: &mut Frame<'a>, state: &mut State, e: &Expr) -> Val {
        let Expr::Field(base, name) = e else {
            return self.eval(frame, state, e);
        };
        let local = access_path(e).filter(|(root, _)| state.vars.contains_key(*root));
        let precise = local.as_ref().is_some_and(|(root, _)| {
            let prefix = format!("{root}\0.");
            state.vars.keys().any(|k| k.starts_with(&prefix))
        });
        let mut out = match &local {
            Some((root, parts)) if precise => {
                let key = slot(root, parts);
                let value = inherited(&state.vars, &key);
                self.whole(state, &key, value)
            }
            _ => self.eval(frame, state, base),
        };
        if let Some((_, parts)) = &local {
            // a parameter's member: the caller knows which part of the argument it is
            for t in &mut out {
                if matches!(t.origin, Origin::Param(_)) && !precise {
                    let depth = t.path.split('\0').filter(|p| !p.is_empty()).count();
                    if let Some(last) = parts.last().filter(|_| depth < MAX_PATH) {
                        if !t.path.is_empty() {
                            t.path.push('\0');
                        }
                        t.path.push_str(last);
                    }
                }
            }
        }
        if let Some(class) = self.type_of(frame, state, base) {
            let lang = self.modules[frame.module].lang;
            let key = (lang, base_name(&class).to_string(), name.clone());
            let local = matches!(&**base, Expr::Ident(n) if state.instances.contains(n));
            let heap = if local { &self.shared } else { &self.heap };
            if matches!(&**base, Expr::Ident(n) if n == "this" || n == "self") {
                merge(&mut out, placeholder(name));
            }
            if let Some(stored) = heap.get(&key) {
                merge(&mut out, stored.clone());
            }
        }
        out
    }

    /// The part of an argument a callee reads through its parameter.
    fn argument(
        &mut self,
        frame: &mut Frame<'a>,
        state: &mut State,
        call: &Call,
        args: &[Val],
        (param, path): (usize, &str),
    ) -> Val {
        if param == THIS {
            return self.receiver(frame, state, call, path);
        }
        let Some(whole) = args.get(param) else {
            return Val::new();
        };
        let arg = call.args.get(param);
        match arg.and_then(access_path) {
            Some((root, parts)) if !path.is_empty() && state.vars.contains_key(root) => {
                let e = parts
                    .into_iter()
                    .chain(path.split('\0'))
                    .fold(Expr::Ident(root.to_string()), |base, part| {
                        Expr::Field(Box::new(base), part.to_string())
                    });
                self.member(frame, state, &e)
            }
            _ => match arg.and_then(|a| literal_member(a, path)) {
                Some(value) => self.eval(frame, state, value),
                None => whole.clone(),
            },
        }
    }

    /// A variable's own taint plus whatever it holds under individual keys.
    fn whole(&self, state: &State, name: &str, mut val: Val) -> Val {
        let prefix = format!("{name}\0");
        let mut members: Vec<_> = state
            .vars
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .collect();
        // the order decides which trace is reported
        members.sort_unstable_by_key(|m| m.0);
        for (_, v) in members {
            merge(&mut val, v.clone());
        }
        for item in state.lists.get(name).into_iter().flatten() {
            merge(&mut val, item.clone());
        }
        val
    }

    /// Element-precise `put`/`get` on maps and `add`/`get`/`remove` on local lists.
    fn container(&mut self, frame: &mut Frame<'a>, state: &mut State, call: &Call) -> Option<Val> {
        let Some(Expr::Ident(name)) = &call.recv else {
            return None;
        };
        let index = |e: &Expr| match e {
            Expr::Lit(l) => l.parse::<usize>().ok(),
            _ => None,
        };
        if let Some(len) = state.lists.get(name).map(Vec::len) {
            match (call.name.as_str(), call.args.as_slice()) {
                ("add", [value]) => {
                    let val = self.eval(frame, state, value);
                    state.lists.get_mut(name)?.push(val);
                    return Some(vec![]);
                }
                ("get", [i]) if index(i).is_some_and(|i| i < len) => {
                    return Some(state.lists[name][index(i)?].clone());
                }
                ("remove", [i]) if index(i).is_some_and(|i| i < len) => {
                    return Some(state.lists.get_mut(name)?.remove(index(i)?));
                }
                ("size" | "isEmpty", _) => return Some(vec![]),
                _ => {
                    for item in state.lists.remove(name).into_iter().flatten() {
                        merge(state.vars.entry(name.clone()).or_default(), item);
                    }
                    return None;
                }
            }
        }
        let map = state.types.get(name).is_some_and(|t| {
            let t = base_name(t);
            t.ends_with("Map") || t == "Properties"
        });
        if !map {
            return None;
        }
        let Some(Expr::Lit(key)) = call.args.first() else {
            return None;
        };
        let slot = format!("{name}\0{key}");
        match (call.name.as_str(), call.args.len()) {
            ("put", 2) => {
                let val = self.eval(frame, state, &call.args[1]);
                state.vars.insert(slot, val);
                Some(vec![])
            }
            ("get", 1) => {
                let mut val = state.vars.get(name).cloned().unwrap_or_default();
                if let Some(v) = state.vars.get(&slot) {
                    merge(&mut val, v.clone());
                }
                Some(val)
            }
            _ => None,
        }
    }

    /// The imported path an expression's value comes from, if any.
    fn package_of(&self, frame: &Frame<'a>, state: &State, e: &Expr) -> Option<String> {
        let module = &self.modules[frame.module];
        match e {
            Expr::Ident(n) => state
                .packages
                .get(n)
                .or_else(|| module.imports.get(n))
                .cloned()
                .or_else(|| {
                    let ty = self.type_of(frame, state, e)?;
                    module.imports.get(base_name(&ty)).cloned()
                }),
            Expr::Field(b, f) => self
                .package_of(frame, state, b)
                .map(|p| format!("{p}.{f}"))
                .or_else(|| {
                    let ty = self.type_of(frame, state, e)?;
                    module.imports.get(base_name(&ty)).cloned()
                }),
            Expr::Addr(inner) => self.package_of(frame, state, inner),
            Expr::Call(c) => match &c.recv {
                Some(r) => self
                    .package_of(frame, state, r)
                    .map(|p| format!("{p}.{}", c.name)),
                None => module.imports.get(&c.name).cloned(),
            },
            _ => None,
        }
    }

    /// Records the call, and functions handed over as callbacks, in the call graph.
    fn link(&mut self, frame: &Frame<'a>, state: &State, call: &Call, targets: &[FuncId]) {
        for &id in targets {
            let edges = self.graph.edges.entry(frame.id).or_default();
            edges.insert((id, call.line));
        }
        for arg in &call.args {
            let (recv, name) = match arg {
                Expr::Ident(n) if !state.vars.contains_key(n) => (None, n.clone()),
                Expr::Field(b, f) => (Some(&**b), f.clone()),
                _ => continue,
            };
            let lang = self.modules[frame.module].lang;
            let Some(cands) = self.by_name.get(&(lang, name.as_str())) else {
                continue;
            };
            let owner = recv.and_then(|r| self.type_of(frame, state, r));
            for &id in cands.iter().take(4) {
                let class = self.modules[id.0].funcs[id.1].class.as_deref();
                let fits = match &owner {
                    Some(ty) => class == Some(base_name(ty)),
                    None => true,
                };
                if fits {
                    let edges = self.graph.edges.entry(frame.id).or_default();
                    if edges.insert((id, call.line)) && owner.is_none() {
                        self.graph.guessed.insert((frame.id, id, call.line));
                    }
                }
            }
        }
        if targets.is_empty() {
            let package = match &call.recv {
                Some(r) => self
                    .package_of(frame, state, r)
                    .map(|p| format!("{p}.{}", call.name)),
                None => self.modules[frame.module].imports.get(&call.name).cloned(),
            };
            // report the imported path itself, not the members reached through it
            let imported = package.and_then(|p| {
                self.modules[frame.module]
                    .imports
                    .values()
                    .filter(|v| {
                        p == **v
                            || p.strip_prefix(v.as_str())
                                .is_some_and(|r| r.starts_with('.'))
                    })
                    .max_by_key(|v| v.len())
                    .cloned()
            });
            if let Some(target) = imported {
                self.graph.external.insert((frame.id, target, call.line));
            }
        }
    }

    fn source(&self, frame: &Frame<'a>, desc: &str) -> Val {
        if self
            .query
            .is_some_and(|q| !q.reads.contains(&(frame.module, frame.line)))
        {
            return Val::new();
        }
        self.seed(frame, desc)
    }

    fn seed(&self, frame: &Frame<'a>, desc: &str) -> Val {
        vec![Taint {
            origin: Origin::Source(frame.module, frame.line),
            path: String::new(),
            cleared: 0,
            trace: vec![Step {
                loc: Loc {
                    module: frame.module,
                    line: frame.line,
                },
                kind: StepKind::Source,
                note: format!("外部输入：{desc}"),
                func: qualified(frame.func),
            }],
        }]
    }

    fn is_request(&self, frame: &Frame<'a>, state: &State, e: &Expr) -> bool {
        let lang = self.modules[frame.module].lang;
        match lang {
            // `request()` and the `$this->request` of a base controller
            Lang::Php
                if matches!(e, Expr::Call(c) if c.recv.is_none() && c.name == "request")
                    || matches!(e, Expr::Field(b, f) if f == "request"
                        && matches!(&**b, Expr::Ident(n) if n == "this")) =>
            {
                true
            }
            Lang::CSharp
                if matches!(
                    self.path_of(frame.module, e).as_str(),
                    "Request" | "HttpContext.Request"
                ) =>
            {
                true
            }
            Lang::Go | Lang::Java | Lang::Php | Lang::CSharp | Lang::Rust | Lang::Kotlin => self
                .type_of(frame, state, e)
                .is_some_and(|t| catalog::is_request_type(lang, &t)),
            Lang::C | Lang::Cpp => false,
            Lang::Python => {
                let path = self.path_of(frame.module, e);
                path == "flask.request" || matches!(e, Expr::Ident(n) if n == "request")
            }
            Lang::JavaScript => {
                matches!(e, Expr::Ident(n) if n == "req" || n == "request")
                    && !self.modules[frame.module]
                        .imports
                        .contains_key(root_ident(e).unwrap_or_default())
            }
        }
    }

    /// Reading member `name` of `base`: is it client-controlled request data?
    fn request_member(&self, frame: &Frame<'a>, state: &State, base: &Expr, name: &str) -> bool {
        if self.modules[frame.module].lang == Lang::JavaScript
            && matches!(base, Expr::Ident(n) if n == "ctx")
        {
            return matches!(name, "query" | "params" | "request");
        }
        if self.modules[frame.module].lang == Lang::Kotlin
            && matches!(base, Expr::Ident(n) if n == "call")
        {
            return matches!(
                name,
                "parameters" | "receive" | "receiveText" | "receiveParameters"
            );
        }
        !catalog::is_safe_request_member(name) && self.is_request(frame, state, base)
    }

    fn eval(&mut self, frame: &mut Frame<'a>, state: &mut State, e: &Expr) -> Val {
        match e {
            Expr::Ident(n) => match state.vars.get(n) {
                Some(v) => self.whole(state, n, v.clone()),
                None if state.lists.contains_key(n) => self.whole(state, n, Val::new()),
                None if self.modules[frame.module].lang == Lang::Php
                    && matches!(
                        n.as_str(),
                        "_GET" | "_POST" | "_REQUEST" | "_COOKIE" | "_FILES"
                    ) =>
                {
                    self.source(frame, &format!("${n}"))
                }
                None => match self.own_field(frame, state, n) {
                    Some(key) => {
                        let mut out = self.heap.get(&key).cloned().unwrap_or_default();
                        merge(&mut out, placeholder(n));
                        out
                    }
                    None => self.whole(state, n, Val::new()),
                },
            },
            Expr::Field(base, name) => {
                if self.request_member(frame, state, base, name) {
                    let desc = format!("{}.{name}", self.path_of(frame.module, base));
                    return self.source(frame, &desc);
                }
                self.member(frame, state, e)
            }
            Expr::Lit(_) => vec![],
            Expr::Kw(_, v) => self.eval(frame, state, v),
            Expr::Addr(v) => self.eval(frame, state, v),
            Expr::Union(parts) | Expr::List(parts) => {
                let mut out = Val::new();
                for (i, p) in parts.iter().enumerate() {
                    let mut v = self.eval(frame, state, p);
                    // a request path starts with `/`, so appended to something
                    // it cannot choose the host; nor can what follows one
                    if (i > 0 && is_request_path(p)) || parts[..i].iter().any(fixes_host) {
                        for t in &mut v {
                            t.cleared |= Vuln::Ssrf.bit() | Vuln::Redirect.bit();
                        }
                    }
                    merge(&mut out, v);
                }
                out
            }
            Expr::Closure(f) => {
                let mut inner = state.clone();
                for p in &f.params {
                    inner.vars.remove(&p.name);
                    inner.types.remove(&p.name);
                    if let Some(ty) = &p.ty {
                        inner.types.insert(p.name.clone(), ty.clone());
                    }
                }
                let outer_ret = std::mem::take(&mut frame.summary.ret);
                self.block(frame, &mut inner, &f.body);
                frame.summary.ret = outer_ret;
                vec![]
            }
            Expr::Call(call) => self.call(frame, state, call),
        }
    }

    fn call(&mut self, frame: &mut Frame<'a>, state: &mut State, call: &Call) -> Val {
        let lang = self.modules[frame.module].lang;
        let constructing = frame.constructing.take();
        for a in &call.args {
            self.escape(frame, state, a);
        }
        if let Some(out) = self.container(frame, state, call) {
            return out;
        }
        let recv_val = match &call.recv {
            Some(r) => self.eval(frame, state, r),
            None => vec![],
        };
        frame.line = call.line;
        let args: Vec<Val> = call
            .args
            .iter()
            .map(|a| self.eval(frame, state, a))
            .collect();
        frame.line = call.line;

        let path = match &call.recv {
            Some(r) => format!("{}.{}", self.path_of(frame.module, r), call.name),
            None => self.modules[frame.module]
                .imports
                .get(&call.name)
                .cloned()
                .unwrap_or_else(|| call.name.clone()),
        };
        let io_sink = self.check_sinks(frame, state, call, &path, &args);
        if self.query.is_some_and(|q| {
            q.calls
                .contains(&(frame.module, call.line, call.name.clone()))
        }) {
            return self.seed(frame, &format!("{path}()"));
        }

        let mut cleared = self
            .sanitizers
            .iter()
            .filter(|(l, name, _)| *l == lang && names(&path, &call.name, name))
            .fold(catalog::sanitizer(lang, &path), |mask, s| mask | s.2);
        if catalog::normalizes_path(lang, &path, &call.name) {
            cleared |= NORMALIZED;
        }
        if let Some(input) = catalog::input_function(lang, &path) {
            let source = self.source(frame, &format!("{path}()"));
            match input {
                catalog::Input::Returns => return source,
                catalog::Input::Writes(from, to) => {
                    for a in call.args.iter().take(to).skip(from) {
                        if let Some(root) = root_ident(a) {
                            state.set(root, source.clone());
                        }
                    }
                    return source;
                }
            }
        }
        if catalog::copies_into_first(lang, &path) {
            if let Some(root) = call.args.first().and_then(root_ident) {
                let loc = Loc {
                    module: frame.module,
                    line: call.line,
                };
                for t in args.iter().skip(1).flatten() {
                    let note = format!("污点写入缓冲区 {root}");
                    let t = step(
                        t.clone(),
                        loc.clone(),
                        frame.func,
                        StepKind::Propagate,
                        note,
                    );
                    state.spread(root, vec![t]);
                }
            }
        }
        let targets = self.resolve(frame, state, call);
        self.link(frame, state, call, &targets);
        let mut out = Val::new();

        // Methods of a request object yield client data.
        if let Some(recv) = &call.recv {
            if self.request_member(frame, state, recv, &call.name) {
                let desc = format!("{path}()");
                let source = self.source(frame, &desc);
                // `c.ShouldBindJSON(&dto)` fills its argument
                for a in &call.args {
                    if let Expr::Addr(inner) = a {
                        if let Some(root) = root_ident(inner) {
                            state.set(root, source.clone());
                        }
                    }
                }
                return source;
            }
        }

        if targets.is_empty() {
            // What a query, command, file or request returns is not the input that named it.
            if io_sink {
                return vec![];
            }
            merge(&mut out, recv_val.clone());
            for a in &args {
                merge(&mut out, a.clone());
            }
            // out-parameters and builder-style mutation
            for a in &call.args {
                if let Expr::Addr(inner) = a {
                    if let Some(root) = root_ident(inner) {
                        state.spread(root, out.clone());
                    }
                }
            }
            if matches!(
                call.name.as_str(),
                "append" | "add" | "addAll" | "put" | "push" | "insert" | "WriteString" | "extend"
            ) {
                if let Some(root) = call.recv.as_ref().and_then(root_ident) {
                    state.spread(root, out.clone());
                }
            }
        } else {
            let loc = Loc {
                module: frame.module,
                line: call.line,
            };
            let note = format!("传入函数 {}()", call.name);
            self.enter(frame, call, targets[0], &args);
            for id in targets {
                let class = self.modules[id.0].funcs[id.1].class.clone();
                let Some(summary) = self.summaries.get(&id).cloned() else {
                    continue;
                };
                for (param, key, stored) in summary.writes {
                    for t in self.argument(frame, state, call, &args, (param, &stored.path)) {
                        let mut t = step(t, loc.clone(), frame.func, StepKind::Call, note.clone());
                        t.trace.extend(stored.trace.iter().cloned());
                        cap(&mut t.trace);
                        t.cleared |= stored.cleared;
                        // a private object keeps what its own methods store
                        let own = class.as_ref() == Some(&key.1);
                        match &call.recv {
                            _ if own && constructing.is_some() => {
                                frame.built.push((key.2.clone(), vec![t]));
                            }
                            Some(Expr::Ident(n)) if own && state.instances.contains(n) => {
                                let slot = format!("{n}\0.{}", key.2);
                                merge(state.vars.entry(slot).or_default(), vec![t]);
                            }
                            _ => self.write_field(frame, key.clone(), &vec![t]),
                        }
                    }
                }
                for hit in summary.sinks {
                    for t in self.argument(frame, state, call, &args, (hit.param, &hit.path)) {
                        if (t.cleared | hit.cleared) & hit.vuln.bit() != 0 {
                            continue;
                        }
                        let mut t = step(t, loc.clone(), frame.func, StepKind::Call, note.clone());
                        t.trace.extend(hit.trace.iter().cloned());
                        cap(&mut t.trace);
                        self.record(frame, hit.vuln, t);
                    }
                }
                for r in summary.ret {
                    match r.origin {
                        Origin::Source(..) => {
                            let note = format!("{}() 返回外部数据", call.name);
                            let t = step(r, loc.clone(), frame.func, StepKind::Call, note);
                            merge(&mut out, vec![t]);
                        }
                        Origin::Param(i) => {
                            for t in self.argument(frame, state, call, &args, (i, &r.path)) {
                                let mut t =
                                    step(t, loc.clone(), frame.func, StepKind::Call, note.clone());
                                t.trace.extend(r.trace.iter().cloned());
                                cap(&mut t.trace);
                                t.cleared |= r.cleared;
                                merge(&mut out, vec![t]);
                            }
                        }
                    }
                }
            }
            merge(&mut out, recv_val);
        }
        for t in &mut out {
            t.cleared |= cleared;
        }
        out
    }

    fn check_sinks(
        &mut self,
        frame: &mut Frame<'a>,
        state: &State,
        call: &Call,
        path: &str,
        args: &[Val],
    ) -> bool {
        let mut io_sink = false;
        let lang = self.modules[frame.module].lang;
        let mut hits: Vec<(Vuln, Val)> = Vec::new();
        for sink in self.sinks.iter().filter(|s| s.lang == lang) {
            let matched = self.matches(frame, state, sink, call, path);
            if !matched || !self.sink_applies(frame, state, sink.vuln, call, path) {
                continue;
            }
            io_sink |= matches!(
                sink.vuln,
                Vuln::Sql | Vuln::Command | Vuln::Path | Vuln::Ssrf
            ) && !call.is_new;
            let mut val = Val::new();
            match sink.args {
                Args::At(i) => {
                    if let Some(a) = args.get(i) {
                        merge(&mut val, a.clone());
                    }
                }
                Args::From(i) => {
                    for (j, a) in args.iter().enumerate().skip(i) {
                        // values bound to placeholders
                        let bound = matches!(call.args.get(j), Some(Expr::Kw(k, _))
                            if lang == Lang::Python && (k == "params" || k == "select_params"));
                        if !bound {
                            merge(&mut val, a.clone());
                        }
                    }
                }
            }
            if !val.is_empty() {
                hits.push((sink.vuln, val));
            }
        }
        if let Some(q) = self.query {
            hits.clear();
            let key = (frame.module, call.line, call.name.clone());
            if let Some(wanted) = q.sinks.get(&key) {
                // a known sink only counts the arguments it interprets
                let mut val = Val::new();
                let mut vuln = Vuln::Custom(catalog::MAX_CUSTOM as u16 - 1);
                let mut known = None::<BTreeSet<usize>>;
                for sink in self.sinks.iter().filter(|s| s.lang == lang) {
                    if self.matches(frame, state, sink, call, path)
                        && self.sink_applies(frame, state, sink.vuln, call, path)
                    {
                        vuln = sink.vuln;
                        let read = known.get_or_insert_with(BTreeSet::new);
                        match sink.args {
                            Args::At(i) => read.extend([i]),
                            Args::From(i) => read.extend(i..args.len()),
                        }
                    }
                }
                for (i, a) in args.iter().enumerate() {
                    if (wanted.is_empty() || wanted.contains(&i))
                        && known.as_ref().is_none_or(|k| k.contains(&i))
                    {
                        merge(&mut val, a.clone());
                    }
                }
                hits.push((vuln, val));
            }
        }
        for (vuln, val) in hits {
            self.report(frame, vuln, &val, &format!("{path}()"));
        }
        io_sink
    }

    fn matches(
        &self,
        frame: &Frame<'a>,
        state: &State,
        sink: &Sink,
        call: &Call,
        path: &str,
    ) -> bool {
        match &sink.matcher {
            Matcher::Func(f) => {
                path == *f || (path.ends_with(f) && path[..path.len() - f.len()].ends_with('.'))
            }
            Matcher::Builtin(name) => call.recv.is_none() && !call.is_new && path == *name,
            Matcher::New(name) => call.is_new && call.name == *name,
            Matcher::Callee(name) => names(path, &call.name, name),
            Matcher::Method(name, types, hints) => {
                call.name == *name
                    && call
                        .recv
                        .as_ref()
                        .is_some_and(|r| self.receiver_matches(frame, state, r, types, hints))
            }
        }
    }

    fn receiver_matches(
        &self,
        frame: &Frame<'a>,
        state: &State,
        recv: &Expr,
        types: &[&str],
        hints: &[&str],
    ) -> bool {
        if types.is_empty() && hints.is_empty() {
            return true;
        }
        if let Some(t) = self.type_of(frame, state, recv) {
            if types.contains(&base_name(&t)) {
                return true;
            }
            if !types.is_empty() {
                return false;
            }
        }
        let text = self.path_of(frame.module, recv).to_lowercase();
        let root = root_ident(recv).unwrap_or_default();
        hints.iter().any(|h| match h.strip_prefix('=') {
            Some(exact) => root.eq_ignore_ascii_case(exact),
            None => text.contains(h),
        })
    }

    /// Call-shape conditions that decide whether a matched sink is dangerous.
    fn sink_applies(
        &self,
        frame: &Frame<'a>,
        state: &State,
        vuln: Vuln,
        call: &Call,
        path: &str,
    ) -> bool {
        let lang = self.modules[frame.module].lang;
        match (lang, vuln) {
            (Lang::Go, Vuln::Xss) if path.starts_with("fmt.") || path.starts_with("io.") => call
                .args
                .first()
                .and_then(|a| self.type_of(frame, state, a))
                .is_some_and(|t| base_name(&t) == "ResponseWriter"),
            // only a `Location:` header is a redirect
            (Lang::Php, Vuln::Redirect) if path == "header" => call
                .args
                .first()
                .is_some_and(|a| mentions_literal(a, "location:")),
            (Lang::Python, Vuln::Command) if path.starts_with("subprocess.") => {
                let shell = call.args.iter().any(|a| {
                    matches!(a, Expr::Kw(k, v) if k == "shell" && matches!(&**v, Expr::Lit(l) if l == "True"))
                });
                shell || !matches!(call.args.first(), Some(Expr::List(_)))
            }
            (Lang::Python, Vuln::Deserialization) if path == "yaml.load" => !call.args.iter().any(
                |a| matches!(a, Expr::Kw(_, v) if self.path_of(frame.module, v).contains("SafeLoader")),
            ),
            (Lang::Java, Vuln::Deserialization) if call.name == "load" => !matches!(
                &call.recv,
                Some(Expr::Call(yaml)) if yaml.args.iter().any(
                    |a| matches!(a, Expr::Call(c) if c.name == "SafeConstructor"),
                )
            ),
            // an object literal is serialised as JSON, not rendered as HTML
            (Lang::JavaScript, Vuln::Xss) => match call.args.first() {
                Some(Expr::Kw(..)) => false,
                Some(Expr::Union(parts)) => !parts.iter().any(|p| matches!(p, Expr::Kw(..))),
                _ => true,
            },
            (Lang::Php, Vuln::Sql) if call.name == "where" => {
                let think = self.modules[frame.module]
                    .imports
                    .values()
                    .any(|v| v.starts_with("think."));
                // arrays and closures are bound by the query builder
                let array = matches!(call.args.first(), Some(Expr::Ident(n))
                    if state.lists.contains_key(n)
                        || crate::lower::frameworks::builds_array(&frame.func.body, n)
                        || frame.func.params.iter().any(|p| {
                            p.name == *n && p.ty.as_deref() == Some("array")
                        }));
                think
                    && !array
                    && call.args.len() == 1
                    && !matches!(
                        call.args.first(),
                        Some(Expr::Kw(..) | Expr::List(_) | Expr::Closure(_))
                    )
            }
            // GORM binds the values of a map or struct condition
            (Lang::Go, Vuln::Sql) if matches!(call.name.as_str(), "Where" | "Order") => {
                call.args.first().is_none_or(|a| match a {
                    Expr::Kw(..) | Expr::Addr(_) => false,
                    Expr::Call(c) if c.is_new => false,
                    a => self
                        .type_of(frame, state, a)
                        .is_none_or(|t| t == "string" || t == "any"),
                })
            }
            _ => true,
        }
    }

    fn report(&mut self, frame: &mut Frame<'a>, vuln: Vuln, val: &Val, what: &str) {
        let loc = Loc {
            module: frame.module,
            line: frame.line,
        };
        for t in val {
            if t.cleared & vuln.bit() != 0 {
                continue;
            }
            self.reached(vuln, t);
            let mut t = t.clone();
            let note = match what {
                "__mybatis_sql()" => "到达危险操作 MyBatis ${} 拼接".to_string(),
                _ => format!("到达危险操作 {what}"),
            };
            match t.trace.last_mut() {
                Some(last) if last.loc == loc && last.kind != StepKind::Source => {
                    last.kind = StepKind::Sink;
                    last.note = note;
                }
                _ => t.trace.push(Step {
                    loc: loc.clone(),
                    kind: StepKind::Sink,
                    note,
                    func: qualified(frame.func),
                }),
            }
            self.record(frame, vuln, t);
        }
    }

    /// A tainted value reaches a sink: a finding if it came from outside,
    /// otherwise part of this function's summary.
    fn record(&mut self, frame: &mut Frame<'a>, vuln: Vuln, t: Taint) {
        match t.origin {
            Origin::Source(..) => {
                let Some(sink) = t.trace.last() else { return };
                let key = (vuln, sink.loc.module, sink.loc.line);
                self.findings.entry(key).or_insert(Flow {
                    vuln,
                    trace: t.trace,
                });
            }
            Origin::Param(param) => {
                let end = t.trace.last().map(|s| s.loc.clone());
                let dup = frame.summary.sinks.iter().any(|h| {
                    h.param == param
                        && h.path == t.path
                        && h.vuln == vuln
                        && h.trace.last().map(|s| s.loc.clone()) == end
                });
                if !dup {
                    frame.summary.sinks.push(SinkHit {
                        param,
                        path: t.path,
                        vuln,
                        cleared: t.cleared,
                        trace: t.trace,
                    });
                }
            }
        }
    }
}

/// Does a user-written name (`run` or `Db.run`) refer to this call?
/// The variable a canonical path or a URL's host is computed from.
fn derivation(value: &Expr) -> Option<(String, u64)> {
    let Expr::Call(call) = value else {
        return None;
    };
    let limit = match call.name.as_str() {
        "normalize" | "getCanonicalPath" | "getCanonicalFile" | "toRealPath" | "toAbsolutePath"
        | "realpath" | "abspath" | "Clean" => u64::MAX,
        "getHost" | "Hostname" | "urlparse" | "urlsplit" | "URL" | "URI" | "create" | "Parse"
        | "getByName" | "gethostbyname" | "ip_address" | "ParseIP" => {
            Vuln::Ssrf.bit() | Vuln::Redirect.bit()
        }
        _ => return None,
    };
    fn root(e: &Expr) -> Option<&str> {
        match e {
            Expr::Ident(name) => Some(name),
            Expr::Field(base, _) => root(base),
            Expr::Call(c) => c
                .args
                .first()
                .and_then(root)
                .or_else(|| c.recv.as_ref().and_then(root)),
            _ => None,
        }
    }
    // `path.normalize(x)` names a package first, `x.normalize()` the value
    let from = call
        .args
        .first()
        .and_then(root)
        .or_else(|| call.recv.as_ref().and_then(root))?;
    Some((from.to_string(), limit))
}

/// Literal text after which a URL's host is already decided.
fn fixes_host(e: &Expr) -> bool {
    match e {
        Expr::Lit(text) => {
            let text = text.trim_matches(['"', '\'', '`']);
            text.ends_with('?')
                || text
                    .split_once("://")
                    .is_some_and(|(_, rest)| rest.len() > 1 && rest.contains('/'))
        }
        Expr::Union(parts) => parts.iter().any(fixes_host),
        _ => false,
    }
}

fn is_request_path(e: &Expr) -> bool {
    match e {
        Expr::Call(c) => matches!(
            c.name.as_str(),
            "getRequestURI" | "getServletPath" | "getPathInfo" | "getQueryString"
        ),
        // a call can be lowered together with what it reads directly
        Expr::Union(parts) => parts.first().is_some_and(is_request_path),
        _ => false,
    }
}

fn names(path: &str, callee: &str, name: &str) -> bool {
    callee == name || path == name || path.ends_with(&format!(".{name}"))
}

fn mentions_literal(e: &Expr, needle: &str) -> bool {
    match e {
        Expr::Lit(l) => l.to_lowercase().contains(needle),
        Expr::Union(parts) => parts.iter().any(|p| mentions_literal(p, needle)),
        _ => false,
    }
}

fn root_ident(e: &Expr) -> Option<&str> {
    match e {
        Expr::Ident(n) => Some(n),
        Expr::Field(b, _) => root_ident(b),
        Expr::Addr(b) => root_ident(b),
        Expr::Union(parts) => parts.first().and_then(root_ident),
        Expr::Call(c) => c.recv.as_ref().and_then(root_ident),
        _ => None,
    }
}
