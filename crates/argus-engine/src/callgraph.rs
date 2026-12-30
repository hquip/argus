//! Calls between functions, as resolved by the taint engine through types,
//! imports and receivers.

use crate::{lower, taint};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_NODES: usize = 200;

#[derive(Debug)]
struct Func {
    name: String,
    class: String,
    file: String,
    line: usize,
}

pub struct Graph {
    funcs: Vec<Func>,
    /// (caller, callee, line of the call)
    edges: BTreeSet<(usize, usize, usize)>,
    /// The edges that rest on a name alone.
    guessed: BTreeSet<(usize, usize, usize)>,
}

#[derive(Debug, Serialize)]
pub struct Node {
    pub name: String,
    pub container: String,
    pub file: String,
    pub line: usize,
    /// Where the call connecting this node to its parent is written.
    pub call_file: String,
    pub call_line: usize,
    pub children: Vec<Node>,
}

#[derive(Debug, Serialize)]
pub struct Root {
    pub name: String,
    pub container: String,
    pub file: String,
    pub line: usize,
    pub callers: Vec<Node>,
    pub callees: Vec<Node>,
}

#[derive(Debug, Serialize)]
pub struct Chain {
    pub roots: Vec<Root>,
    pub truncated: bool,
}

impl Graph {
    pub fn new(files: &[(String, String)]) -> Graph {
        let props = crate::properties(files);
        let modules: Vec<_> = lower::mybatis::program(files, &props, None, &mut 0)
            .into_iter()
            .map(|(module, _)| module)
            .collect();
        let graph = taint::analyze(&modules, taint::Extra::default()).graph;
        let mut ids = Vec::new();
        let mut funcs = Vec::new();
        for (m, module) in modules.iter().enumerate() {
            for (f, func) in module.funcs.iter().enumerate() {
                ids.push((m, f));
                funcs.push(Func {
                    name: func.name.clone(),
                    class: func.class.clone().unwrap_or_default(),
                    file: module.path.clone(),
                    line: func.line,
                });
            }
        }
        let index = |id| ids.binary_search(&id).ok();
        // of the callbacks a name could mean, keep those nearest the caller
        let shared = |a: usize, b: usize| {
            let (a, b) = (&modules[a].path, &modules[b].path);
            a.split('/')
                .zip(b.split('/'))
                .take_while(|(a, b)| a == b)
                .count()
        };
        let mut nearest = BTreeMap::new();
        for &(from, to, line) in &graph.guessed {
            let name = &modules[to.0].funcs[to.1].name;
            let best = nearest.entry((from, line, name)).or_insert(0);
            *best = shared(from.0, to.0).max(*best);
        }
        let mut edges = BTreeSet::new();
        let mut guessed = BTreeSet::new();
        for (&from, to) in &graph.edges {
            for &(to, line) in to {
                let (Some(a), Some(b)) = (index(from), index(to)) else {
                    continue;
                };
                if graph.guessed.contains(&(from, to, line)) {
                    let name = &modules[to.0].funcs[to.1].name;
                    if shared(from.0, to.0) < nearest[&(from, line, name)] {
                        continue;
                    }
                    guessed.insert((a, b, line));
                }
                edges.insert((a, b, line));
            }
        }
        Graph {
            funcs,
            edges,
            guessed,
        }
    }

    /// Every resolved call: (file, line of the call, callee file, callee line).
    pub(crate) fn links(&self) -> impl Iterator<Item = (&str, usize, &str, usize)> {
        self.edges.iter().map(|&(from, to, at)| {
            let (from, to) = (&self.funcs[from], &self.funcs[to]);
            (from.file.as_str(), at, to.file.as_str(), to.line)
        })
    }

    /// Functions called `name` that the call on `file:line` resolves to, as
    /// (file, line) of their definitions.
    pub fn targets(&self, file: &str, line: usize, name: &str) -> Vec<(&str, usize)> {
        self.called(file, line, name)
            .into_iter()
            .filter(|&to| {
                !self
                    .guessed
                    .iter()
                    .any(|&(from, t, at)| t == to && at == line && self.funcs[from].file == file)
            })
            .map(|i| (self.funcs[i].file.as_str(), self.funcs[i].line))
            .collect()
    }

    fn called(&self, file: &str, line: usize, name: &str) -> BTreeSet<usize> {
        self.edges
            .iter()
            .filter(|&&(from, to, at)| {
                at == line && self.funcs[from].file == file && self.named(to, name)
            })
            .map(|e| e.1)
            .collect()
    }

    /// A constructor answers to the name of its class.
    fn named(&self, i: usize, name: &str) -> bool {
        let f = &self.funcs[i];
        f.name == name || (f.class == name && matches!(&*f.name, "__init__" | "constructor"))
    }

    /// The functions meant by `symbol` as written on `file:line`: what the call
    /// there resolves to, else the definition there, else the function
    /// containing the line.
    fn roots(&self, file: &str, line: usize, symbol: &str) -> Vec<usize> {
        let here = |i: &usize| self.funcs[*i].file == file;
        if !symbol.is_empty() {
            let called = self.called(file, line, symbol);
            if !called.is_empty() {
                return called.into_iter().collect();
            }
            let all: Vec<usize> = (0..self.funcs.len())
                .filter(|&i| self.named(i, symbol))
                .collect();
            let at: Vec<usize> = all
                .iter()
                .copied()
                .filter(|i| {
                    here(i) && (line.saturating_sub(10)..=line).contains(&self.funcs[*i].line)
                })
                .max_by_key(|&i| self.funcs[i].line)
                .into_iter()
                .collect();
            return if at.is_empty() {
                all.into_iter().take(8).collect()
            } else {
                at
            };
        }
        (0..self.funcs.len())
            .filter(|i| here(i) && self.funcs[*i].line <= line && !self.funcs[*i].name.is_empty())
            .max_by_key(|&i| self.funcs[i].line)
            .into_iter()
            .collect()
    }

    fn walk(
        &self,
        at: usize,
        up: bool,
        depth: usize,
        seen: &mut HashSet<usize>,
        left: &mut usize,
    ) -> Vec<Node> {
        if depth == 0 {
            return Vec::new();
        }
        let mut next: Vec<(usize, usize)> = self
            .edges
            .iter()
            .filter(|&&(from, to, _)| at == if up { to } else { from })
            .map(|&(from, to, line)| (if up { from } else { to }, line))
            .collect();
        next.sort_by_key(|&(i, line)| (line, &self.funcs[i].file));
        let mut out = Vec::new();
        for (i, call_line) in next {
            if *left == 0 {
                break;
            }
            *left -= 1;
            // a function already shown is listed again but not expanded
            let children = if seen.insert(i) {
                self.walk(i, up, depth - 1, seen, left)
            } else {
                Vec::new()
            };
            let f = &self.funcs[i];
            out.push(Node {
                name: f.name.clone(),
                container: f.class.clone(),
                file: f.file.clone(),
                line: f.line,
                call_file: self.funcs[if up { i } else { at }].file.clone(),
                call_line,
                children,
            });
        }
        out
    }

    pub fn chain(&self, file: &str, line: usize, symbol: &str, depth: usize) -> Chain {
        let mut left = MAX_NODES;
        let roots = self
            .roots(file, line, symbol)
            .into_iter()
            .map(|i| {
                let f = &self.funcs[i];
                Root {
                    name: f.name.clone(),
                    container: f.class.clone(),
                    file: f.file.clone(),
                    line: f.line,
                    callers: self.walk(i, true, depth, &mut HashSet::from([i]), &mut left),
                    callees: self.walk(i, false, depth, &mut HashSet::from([i]), &mut left),
                }
            })
            .collect();
        Chain {
            roots,
            truncated: left == 0,
        }
    }
}
