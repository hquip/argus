//! An interactive, zero-execution debugger over the taint engine: the
//! statements reachable from one function, with the taint state at each.

use crate::rules::{self, RuleSet};
use crate::taint::catalog::Vuln;
use crate::{lower, taint};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A manual change to a variable's taint when a line is reached.
#[derive(Clone, Debug)]
pub struct Override {
    pub file: String,
    pub line: usize,
    /// `None` means whatever the line assigns.
    pub variable: Option<String>,
    pub tainted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreakpointKind {
    Source,
    Watch,
    Sink,
    Sanitizer,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Breakpoint {
    pub id: u32,
    pub file: String,
    pub line: usize,
    pub kind: BreakpointKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable: Option<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Frame {
    pub file: String,
    pub line: usize,
    pub function: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Variable {
    pub name: String,
    /// `tainted`, `partial`, `sanitized` or `clean`.
    pub status: &'static str,
    /// `file:line` the external value entered at.
    pub origin: String,
    /// What has been neutralised along the path.
    pub guard: String,
    /// Read by the current statement.
    pub used: bool,
}

/// Still dangerous for at least one vulnerability class.
fn live(v: &Variable) -> bool {
    matches!(v.status, "tainted" | "partial")
}

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub file: String,
    pub line: usize,
    pub function: String,
    /// `entry` or `statement`.
    pub kind: &'static str,
    /// Outermost frame first.
    pub stack: Vec<Frame>,
    pub variables: Vec<Variable>,
    /// Inside a conditional branch that might not run.
    pub in_branch: bool,
    /// Vulnerability an external value reaches on this line.
    pub sink: Option<String>,
}

impl Event {
    fn depth(&self) -> usize {
        self.stack.len()
    }

    /// Whether unsanitised external data is read here.
    fn touches_taint(&self) -> bool {
        self.variables.iter().any(|v| v.used && live(v))
    }

    pub fn hits(&self, b: &Breakpoint) -> bool {
        if !b.enabled || b.line != self.line || b.file != self.file {
            return false;
        }
        match (b.kind, &b.variable) {
            (BreakpointKind::Watch, Some(name)) => {
                self.variables.iter().any(|v| &v.name == name && live(v))
            }
            (BreakpointKind::Watch, None) => self.sink.is_some() || self.touches_taint(),
            _ => true,
        }
    }

    /// Why a `sink` breakpoint or a built-in sink deserves attention.
    pub fn alert(&self, breakpoints: &[Breakpoint]) -> Option<String> {
        if let Some(vuln) = &self.sink {
            return Some(format!("污点到达危险操作：{vuln}"));
        }
        let custom = breakpoints
            .iter()
            .any(|b| b.kind == BreakpointKind::Sink && self.hits(b));
        (custom && self.touches_taint()).then(|| "污点到达自定义汇点".into())
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Continue,
    StepOver,
    StepInto,
    StepOut,
    StepBack,
    Restart,
}

/// A replay with breakpoints and a position in it.
pub struct Debugger {
    program: std::sync::Arc<Program>,
    pub file: String,
    pub line: usize,
    events: Vec<Event>,
    at: usize,
    history: Vec<usize>,
    breakpoints: Vec<Breakpoint>,
    hits: HashMap<u32, u32>,
    /// Variables toggled by hand, to try out a fix.
    toggles: Vec<Override>,
    next_id: u32,
}

impl Debugger {
    /// Starts at the entry of the function around `file:line`; `None` if the
    /// file is not one the taint engine can read.
    pub fn new(program: std::sync::Arc<Program>, file: &str, line: usize) -> Option<Debugger> {
        let events = program.trace(file, line, &[]);
        (!events.is_empty()).then(|| Debugger {
            program,
            file: file.into(),
            line,
            events,
            at: 0,
            history: Vec::new(),
            breakpoints: Vec::new(),
            hits: HashMap::new(),
            toggles: Vec::new(),
            next_id: 1,
        })
    }

    pub fn current(&self) -> &Event {
        &self.events[self.at]
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn position(&self) -> usize {
        self.at
    }

    pub fn history(&self) -> impl Iterator<Item = &Event> {
        self.history.iter().map(|&i| &self.events[i])
    }

    pub fn breakpoints(&self) -> &[Breakpoint] {
        &self.breakpoints
    }

    pub fn hits(&self, id: u32) -> u32 {
        self.hits.get(&id).copied().unwrap_or_default()
    }

    /// Whether the replay ever gets to the breakpoint's line.
    pub fn reachable(&self, b: &Breakpoint) -> bool {
        self.events
            .iter()
            .any(|e| e.file == b.file && e.line == b.line)
    }

    pub fn alert(&self) -> Option<String> {
        self.current().alert(&self.breakpoints)
    }

    pub fn add(
        &mut self,
        file: String,
        line: usize,
        kind: BreakpointKind,
        variable: Option<String>,
    ) {
        let same = self
            .breakpoints
            .iter()
            .any(|b| b.file == file && b.line == line && b.kind == kind && b.variable == variable);
        if !same {
            self.breakpoints.push(Breakpoint {
                id: self.next_id,
                file,
                line,
                kind,
                variable,
                enabled: true,
            });
            self.next_id += 1;
            self.replay();
        }
    }

    pub fn remove(&mut self, id: u32) -> bool {
        let before = self.breakpoints.len();
        self.breakpoints.retain(|b| b.id != id);
        self.hits.remove(&id);
        self.replay();
        before != self.breakpoints.len()
    }

    pub fn toggle(&mut self, id: u32) -> bool {
        let found = self.breakpoints.iter_mut().find(|b| b.id == id);
        let found = found.map(|b| b.enabled = !b.enabled).is_some();
        self.replay();
        found
    }

    /// Taints or sanitises a variable from the current line on.
    pub fn set_variable(&mut self, name: &str, tainted: bool) {
        let e = self.current();
        let change = Override {
            file: e.file.clone(),
            line: e.line,
            variable: Some(name.into()),
            tainted,
        };
        self.toggles.retain(|o| {
            o.file != change.file || o.line != change.line || o.variable != change.variable
        });
        self.toggles.push(change);
        self.replay();
    }

    fn replay(&mut self) {
        let mut overrides: Vec<Override> = self
            .breakpoints
            .iter()
            .filter(|b| b.enabled)
            .filter_map(|b| {
                let tainted = match b.kind {
                    BreakpointKind::Source => true,
                    BreakpointKind::Sanitizer => false,
                    BreakpointKind::Watch | BreakpointKind::Sink => return None,
                };
                Some(Override {
                    file: b.file.clone(),
                    line: b.line,
                    variable: b.variable.clone(),
                    tainted,
                })
            })
            .collect();
        overrides.extend(self.toggles.iter().cloned());
        let events = self.program.trace(&self.file, self.line, &overrides);
        // taint does not change which statements run, so positions still hold
        if !events.is_empty() {
            self.events = events;
            self.at = self.at.min(self.events.len() - 1);
        }
    }

    pub fn act(&mut self, action: Action) {
        let last = self.events.len() - 1;
        let depth = self.current().depth();
        let forward = |wanted: &dyn Fn(&Event) -> bool| {
            (self.at + 1..=last)
                .find(|&i| {
                    let e = &self.events[i];
                    wanted(e) || self.breakpoints.iter().any(|b| e.hits(b))
                })
                .unwrap_or(last)
        };
        let next = match action {
            Action::Restart => {
                self.history.clear();
                self.hits.clear();
                self.at = 0;
                self.count();
                return;
            }
            Action::StepBack => {
                if let Some(previous) = self.history.pop() {
                    self.at = previous;
                }
                return;
            }
            Action::StepInto => forward(&|_| true),
            Action::StepOver => forward(&|e| e.depth() <= depth),
            Action::StepOut => forward(&|e| e.depth() < depth),
            Action::Continue => forward(&|_| false),
        };
        if next != self.at {
            self.history.push(self.at);
            self.at = next;
            self.count();
        }
    }

    fn count(&mut self) {
        let e = &self.events[self.at];
        for b in self.breakpoints.iter().filter(|b| e.hits(b)) {
            *self.hits.entry(b.id).or_default() += 1;
        }
    }
}

/// Which vulnerability classes a `cleared` mask neutralises.
fn sanitized(cleared: u64, custom: &[&rules::RuleSpec]) -> (&'static str, String) {
    if cleared == u64::MAX {
        return ("sanitized", "全部类型".into());
    }
    let builtin = Vuln::BUILTIN.iter().copied();
    let all: Vec<Vuln> = builtin
        .chain((0..custom.len()).map(|i| Vuln::Custom(i as u16)))
        .collect();
    let titles: Vec<String> = all
        .iter()
        .filter(|v| cleared & v.bit() != 0)
        .map(|v| title(*v, custom))
        .collect();
    let status = match titles.len() {
        0 => "tainted",
        n if n == all.len() => "sanitized",
        _ => "partial",
    };
    (status, titles.join("、"))
}

fn title(vuln: Vuln, custom: &[&rules::RuleSpec]) -> String {
    match vuln {
        Vuln::Custom(i) => custom
            .get(i as usize)
            .map(|c| c.title.clone())
            .unwrap_or_default(),
        _ => vuln.info().title.into(),
    }
}

/// Source files prepared for debugging.
pub struct Program {
    modules: Vec<crate::ir::Module>,
    rules: RuleSet,
}

impl Program {
    pub fn new(files: &[(String, String)], rules: RuleSet) -> Program {
        let props = crate::properties(files);
        let mut modules: Vec<_> = files
            .iter()
            .filter_map(|(path, text)| lower::lower(path, text, &props))
            .collect();
        crate::local_go_imports(&mut modules, files);
        Program { modules, rules }
    }

    /// The innermost function starting at or above `file:line`.
    fn function_at(&self, file: &str, line: usize) -> Option<(usize, usize)> {
        let m = self.modules.iter().position(|m| m.path == file)?;
        let funcs = &self.modules[m].funcs;
        let named = (0..funcs.len())
            .filter(|&f| funcs[f].name != "<module>" && funcs[f].line <= line)
            .max_by_key(|&f| funcs[f].line);
        named
            .or_else(|| funcs.iter().position(|f| f.name == "<module>"))
            .map(|f| (m, f))
    }

    /// Replays the function around `file:line` and everything it calls.
    pub fn trace(&self, file: &str, line: usize, overrides: &[Override]) -> Vec<Event> {
        let Some(entry) = self.function_at(file, line) else {
            return Vec::new();
        };
        let overrides = overrides
            .iter()
            .filter_map(|o| {
                let m = self.modules.iter().position(|m| m.path == o.file)?;
                Some((m, o.clone()))
            })
            .collect();
        let (extra, custom) = rules::taint_extra(&self.rules);
        let path = |m: usize| self.modules[m].path.clone();
        taint::record(&self.modules, extra, entry, overrides)
            .into_iter()
            .filter_map(|r| {
                let stack: Vec<Frame> = r
                    .stack
                    .into_iter()
                    .map(|(m, function, line)| Frame {
                        file: path(m),
                        line,
                        function,
                    })
                    .collect();
                let top = stack.last()?.clone();
                let variables = r
                    .vars
                    .into_iter()
                    .filter(|v| v.name != "_")
                    .map(|v| {
                        let (status, guard) = match &v.origin {
                            None => ("clean", String::new()),
                            Some(_) => sanitized(v.cleared, &custom),
                        };
                        Variable {
                            used: r.uses.contains(&v.name),
                            origin: v
                                .origin
                                .map(|o| format!("{}:{}", path(o.module), o.line))
                                .unwrap_or_default(),
                            name: v.name,
                            status,
                            guard,
                        }
                    })
                    .collect();
                Some(Event {
                    file: top.file,
                    line: top.line,
                    function: top.function,
                    kind: if r.entry { "entry" } else { "statement" },
                    stack,
                    variables,
                    in_branch: r.in_branch,
                    sink: r.sink.map(|v| title(v, &custom)),
                })
            })
            .collect()
    }
}
