//! Replays one function, and what it calls, a statement at a time.

use super::*;
use crate::debug::Override;

const MAX_EVENTS: usize = 5000;
const MAX_DEPTH: usize = 8;

pub(crate) struct RecordedVar {
    pub name: String,
    /// Where the value came from; `None` when nothing external reached it.
    pub origin: Option<Loc>,
    pub cleared: u64,
}

pub(crate) struct Record {
    pub entry: bool,
    /// Outermost first: the function and the line it is stopped at.
    pub stack: Vec<(usize, String, usize)>,
    pub vars: Vec<RecordedVar>,
    /// Variables the statement reads.
    pub uses: Vec<String>,
    pub in_branch: bool,
    pub sink: Option<Vuln>,
}

pub(super) struct Recorder {
    events: Vec<Record>,
    /// (module, override)
    overrides: Vec<(usize, Override)>,
    stack: Vec<(usize, String, usize)>,
    /// Event of each frame's running statement, so sinks are marked on it.
    current: Vec<usize>,
    branch: i32,
    active: Vec<FuncId>,
}

fn title(func: &Func) -> String {
    let name = qualified(func);
    if name.is_empty() {
        "<module>".into()
    } else {
        name
    }
}

pub(crate) fn record(
    modules: &[Module],
    extra: Extra,
    entry: (usize, usize),
    overrides: Vec<(usize, Override)>,
) -> Vec<Record> {
    let mut engine = solve(modules, extra, None);
    engine.recorder = Some(Recorder {
        events: Vec::new(),
        overrides,
        stack: Vec::new(),
        current: Vec::new(),
        branch: 0,
        active: Vec::new(),
    });
    let func = &modules[entry.0].funcs[entry.1];
    let mut state = State::default();
    for (i, p) in func.params.iter().enumerate() {
        if let Some(ty) = &p.ty {
            state.types.insert(p.name.clone(), ty.clone());
        }
        let taint = match &p.source {
            Some(desc) => Taint {
                origin: Origin::Source(entry.0, p.line),
                path: String::new(),
                cleared: 0,
                trace: vec![Step {
                    loc: Loc {
                        module: entry.0,
                        line: p.line,
                    },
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
    engine.walk(entry, func, state);
    engine.recorder.map(|r| r.events).unwrap_or_default()
}

fn idents(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Ident(n) => out.push(n.clone()),
        Expr::Field(base, name) => {
            if let Expr::Ident(n) = &**base {
                out.push(format!("{n}.{name}"));
            }
            idents(base, out);
        }
        Expr::Call(c) => {
            c.recv.iter().for_each(|r| idents(r, out));
            c.args.iter().for_each(|a| idents(a, out));
        }
        Expr::Kw(_, v) | Expr::Addr(v) => idents(v, out),
        Expr::Union(parts) | Expr::List(parts) => parts.iter().for_each(|p| idents(p, out)),
        Expr::Lit(_) | Expr::Closure(_) => {}
    }
}

fn call_line(e: &Expr) -> Option<usize> {
    match e {
        Expr::Call(c) => Some(c.line),
        Expr::Field(v, _) | Expr::Kw(_, v) | Expr::Addr(v) => call_line(v),
        Expr::Union(parts) | Expr::List(parts) => parts.iter().find_map(call_line),
        _ => None,
    }
}

/// The line of a simple statement; blocks have none of their own.
fn stmt_line(stmt: &Stmt) -> Option<usize> {
    match stmt {
        Stmt::Assign { line, .. } | Stmt::Return(_, line) => Some(*line),
        Stmt::Expr(e) => call_line(e),
        _ => None,
    }
}

impl<'a> Engine<'a> {
    fn walk(&mut self, id: FuncId, func: &'a Func, mut state: State) {
        let mut frame = Frame {
            id,
            module: id.0,
            func,
            line: func.line,
            summary: Summary::default(),
            constructing: None,
            built: Vec::new(),
            derived: Default::default(),
        };
        if let Some(r) = &mut self.recorder {
            r.stack.push((id.0, title(func), func.line));
            r.active.push(id);
            r.current.push(r.events.len());
        }
        self.apply(&frame, &mut state, func.line, &[], true);
        let mut uses: Vec<String> = func.params.iter().map(|p| p.name.clone()).collect();
        uses.dedup();
        self.push(&state, uses, true);
        self.block(&mut frame, &mut state, &func.body);
        if let Some(r) = &mut self.recorder {
            r.stack.pop();
            r.active.pop();
            r.current.pop();
        }
    }

    /// Descends into a callee with the taint of its arguments.
    pub(super) fn enter(&mut self, caller: &Frame<'a>, call: &Call, target: FuncId, args: &[Val]) {
        let Some(r) = &self.recorder else { return };
        if r.active.len() >= MAX_DEPTH || r.events.len() >= MAX_EVENTS || r.active.contains(&target)
        {
            return;
        }
        let modules = self.modules;
        let func = &modules[target.0].funcs[target.1];
        let mut state = State::default();
        for (i, p) in func.params.iter().enumerate() {
            if let Some(ty) = &p.ty {
                state.types.insert(p.name.clone(), ty.clone());
            }
            let note = format!("传入函数 {}()", call.name);
            let loc = Loc {
                module: caller.module,
                line: call.line,
            };
            let val = args
                .get(i)
                .into_iter()
                .flatten()
                .map(|t| {
                    step(
                        t.clone(),
                        loc.clone(),
                        caller.func,
                        StepKind::Call,
                        note.clone(),
                    )
                })
                .collect();
            state.vars.insert(p.name.clone(), val);
        }
        self.walk(target, func, state);
    }

    pub(super) fn pause(&mut self, frame: &Frame<'a>, state: &mut State, stmt: &Stmt) {
        let Some(line) = stmt_line(stmt) else { return };
        if let Some(r) = &mut self.recorder {
            if let Some(top) = r.stack.last_mut() {
                top.2 = line;
            }
            if let Some(current) = r.current.last_mut() {
                *current = r.events.len();
            }
        }
        self.apply(frame, state, line, &[], false);
        let mut uses = Vec::new();
        match stmt {
            Stmt::Assign { values, .. } | Stmt::Return(values, _) => {
                values.iter().for_each(|v| idents(v, &mut uses))
            }
            Stmt::Expr(e) => idents(e, &mut uses),
            _ => {}
        }
        uses.sort();
        uses.dedup();
        self.push(state, uses, false);
    }

    /// Overrides hold after the line too, or an assignment would undo them.
    pub(super) fn resume(&mut self, frame: &Frame<'a>, state: &mut State, stmt: &Stmt) {
        let Some(line) = stmt_line(stmt) else { return };
        let targets: Vec<String> = match stmt {
            Stmt::Assign { targets, .. } => targets
                .iter()
                .filter_map(|t| root_ident(t).map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        self.apply(frame, state, line, &targets, false);
    }

    fn apply(
        &mut self,
        frame: &Frame<'a>,
        state: &mut State,
        line: usize,
        targets: &[String],
        entry: bool,
    ) {
        let Some(r) = &self.recorder else { return };
        for (module, o) in &r.overrides {
            if *module != frame.module || o.line != line {
                continue;
            }
            let names: Vec<String> = match &o.variable {
                Some(name) => vec![name.replace('.', "\0")],
                None if !targets.is_empty() => targets.to_vec(),
                None if !o.tainted => state.vars.keys().cloned().collect(),
                None if entry => frame.func.params.iter().map(|p| p.name.clone()).collect(),
                None => Vec::new(),
            };
            for name in names {
                let val = state.vars.entry(name).or_default();
                if !o.tainted {
                    val.iter_mut().for_each(|t| t.cleared = u64::MAX);
                    continue;
                }
                *val = vec![Taint {
                    path: String::new(),
                    origin: Origin::Source(*module, line),
                    cleared: 0,
                    trace: vec![Step {
                        loc: Loc {
                            module: *module,
                            line,
                        },
                        kind: StepKind::Source,
                        note: "手动标记为污点".into(),
                        func: qualified(frame.func),
                    }],
                }];
            }
        }
    }

    fn push(&mut self, state: &State, uses: Vec<String>, entry: bool) {
        let Some(r) = &mut self.recorder else { return };
        if r.events.len() >= MAX_EVENTS {
            return;
        }
        let mut vars: Vec<RecordedVar> = state
            .vars
            .iter()
            .map(|(name, val)| {
                let external = val.iter().filter_map(|t| match t.origin {
                    Origin::Source(module, line) => Some((Loc { module, line }, t.cleared)),
                    Origin::Param(_) => None,
                });
                // the least sanitised path decides
                let worst = external.min_by_key(|(_, cleared)| cleared.count_ones());
                RecordedVar {
                    name: name.replace('\0', "."),
                    origin: worst.as_ref().map(|(loc, _)| loc.clone()),
                    cleared: worst.map_or(0, |(_, cleared)| cleared),
                }
            })
            .collect();
        vars.sort_by(|a, b| a.name.cmp(&b.name));
        r.events.push(Record {
            entry,
            stack: r.stack.clone(),
            vars,
            uses,
            in_branch: r.branch > 0,
            sink: None,
        });
    }

    pub(super) fn in_branch(&mut self, delta: i32) {
        if let Some(r) = &mut self.recorder {
            r.branch += delta;
        }
    }

    pub(super) fn reached(&mut self, vuln: Vuln, t: &Taint) {
        if let (Some(r), Origin::Source(..)) = (&mut self.recorder, &t.origin) {
            if let Some(e) = r.current.last().and_then(|i| r.events.get_mut(*i)) {
                e.sink = Some(vuln);
            }
        }
    }
}
