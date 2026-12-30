//! What a Git diff changed, and which part of a scan that affects.

use crate::{reach, Category, Finding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

/// Changed files relative to the scan root, with the changed line ranges (inclusive).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Changes {
    pub base: String,
    /// Empty when the working tree is compared.
    pub head: String,
    pub files: Ranges,
    pub deleted: Vec<String>,
}

impl Changes {
    fn touches(&self, file: &str, line: usize) -> bool {
        self.files
            .get(file)
            .is_some_and(|r| r.iter().any(|&(a, b)| a <= line && line <= b))
    }
}

/// What an incremental scan looked at.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Incremental {
    pub base: String,
    pub head: String,
    pub changed_files: Vec<String>,
    pub deleted_files: Vec<String>,
    /// Unchanged files that call, directly or indirectly, into changed ones.
    pub dependent_files: Vec<String>,
    pub diff_only: bool,
}

impl Incremental {
    pub fn covers(&self, file: &str) -> bool {
        self.changed_files
            .iter()
            .chain(&self.deleted_files)
            .chain(&self.dependent_files)
            .any(|f| f == file)
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// A ref or commit that cannot be mistaken for an option or a revision range.
pub fn valid_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && !value.starts_with('-')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~^".contains(&b))
}

/// The repository belongs to whoever is being audited, so nothing in it may run commands.
fn git(root: &Path, overrides: &[String]) -> Command {
    let mut command = Command::new("git");
    command.arg("-C").arg(root).args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.quotePath=false",
    ]);
    for o in overrides {
        command.args(["-c", o]);
    }
    command
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    command
}

fn output(mut command: Command) -> io::Result<String> {
    let out = command.output()?;
    if !out.status.success() {
        let message = String::from_utf8_lossy(&out.stderr);
        return Err(invalid(format!("git 失败：{}", message.trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Blanks every content filter the repository configures.
fn disabled_filters(root: &Path) -> Vec<String> {
    let mut command = git(root, &[]);
    command.args(["config", "--name-only", "--get-regexp", "^filter\\."]);
    let names: BTreeSet<String> = output(command)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("filter.")?.rsplit_once('.'))
        .map(|(name, _)| name.to_string())
        .collect();
    names
        .iter()
        .flat_map(|n| {
            [
                format!("filter.{n}.clean="),
                format!("filter.{n}.process="),
                format!("filter.{n}.required=false"),
            ]
        })
        .collect()
}

fn resolve(root: &Path, reference: &str) -> io::Result<String> {
    if !valid_ref(reference) {
        return Err(invalid("无效的 Git 引用"));
    }
    for candidate in [reference.to_string(), format!("origin/{reference}")] {
        let mut command = git(root, &[]);
        command.args(["rev-parse", "--verify", "--quiet", "--end-of-options"]);
        command.arg(format!("{candidate}^{{commit}}"));
        if let Ok(commit) = output(command) {
            return Ok(commit.trim().to_string());
        }
    }
    Err(invalid(format!("找不到 Git 引用：{reference}")))
}

type Ranges = BTreeMap<String, Vec<(usize, usize)>>;

fn ranges(patch: &str) -> (Ranges, Vec<String>) {
    let mut files = Ranges::new();
    let mut deleted = Vec::new();
    let (mut old, mut current) = (String::new(), None::<String>);
    let mut header = false;
    for line in patch.lines() {
        if line.starts_with("diff --git ") {
            header = true;
            current = None;
        } else if header && line.starts_with("--- ") {
            old = line[4..].trim_end().trim_start_matches("a/").to_string();
        } else if header && line.starts_with("+++ ") {
            match line[4..].trim_end().strip_prefix("b/") {
                Some(path) => {
                    files.entry(path.to_string()).or_default();
                    current = Some(path.to_string());
                }
                None => deleted.push(old.clone()),
            }
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            header = false;
            let added = hunk.split(' ').find_map(|p| p.strip_prefix('+'));
            if let (Some(file), Some(added)) = (&current, added) {
                let (start, count) = added.split_once(',').unwrap_or((added, "1"));
                let start: usize = start.parse().unwrap_or(0);
                let count: usize = count.parse().unwrap_or(0);
                // a pure removal marks the lines on both sides of it
                let range = match count {
                    0 => (start, start + 1),
                    n => (start, start + n - 1),
                };
                files.entry(file.clone()).or_default().push(range);
            }
        }
    }
    (files, deleted)
}

/// Compares `base` with `head`, or with the working tree (untracked files included).
/// The comparison starts at the merge base, as a pull request does.
pub fn git_changes(root: &Path, base: &str, head: Option<&str>) -> io::Result<Changes> {
    let mut command = git(root, &[]);
    command.args(["rev-parse", "--is-inside-work-tree"]);
    if output(command).is_err() {
        return Err(invalid("增量扫描需要 Git 仓库"));
    }
    let base_commit = resolve(root, base)?;
    let head_commit = head.map(|h| resolve(root, h)).transpose()?;
    let mut command = git(root, &[]);
    command.args(["merge-base", &base_commit]);
    command.arg(head_commit.as_deref().unwrap_or("HEAD"));
    let from = output(command).map_or(base_commit, |s| s.trim().to_string());

    let overrides = disabled_filters(root);
    let mut command = git(root, &overrides);
    command.args([
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--ignore-submodules=all",
        "--unified=0",
        "--relative",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        &from,
    ]);
    command.args(head_commit.as_deref()).arg("--");
    let (mut files, deleted) = ranges(&output(command)?);
    if head_commit.is_none() {
        let mut command = git(root, &overrides);
        command.args(["ls-files", "-z", "--others", "--exclude-standard"]);
        for path in output(command)?.split('\0').filter(|p| !p.is_empty()) {
            files.insert(path.to_string(), vec![(1, usize::MAX)]);
        }
    }
    Ok(Changes {
        base: base.to_string(),
        head: head.unwrap_or_default().to_string(),
        files,
        deleted,
    })
}

/// The changed files and everything that calls into them.
pub(crate) fn scope(changes: &Changes, program: &reach::Program) -> Incremental {
    let path = |f: &(usize, usize)| program.modules[f.0].path.as_str();
    let mut affected: BTreeSet<_> = program
        .graph
        .edges
        .keys()
        .chain(program.graph.edges.values().flatten().map(|(f, _)| f))
        .filter(|f| changes.files.contains_key(path(f)))
        .copied()
        .collect();
    loop {
        let callers: Vec<_> = program
            .graph
            .edges
            .iter()
            .filter(|(from, to)| {
                !affected.contains(*from) && to.iter().any(|(f, _)| affected.contains(f))
            })
            .map(|(from, _)| *from)
            .collect();
        if callers.is_empty() {
            break;
        }
        affected.extend(callers);
    }
    let dependents: BTreeSet<&str> = affected
        .iter()
        .map(path)
        .filter(|p| !changes.files.contains_key(*p))
        .collect();
    Incremental {
        base: changes.base.clone(),
        head: changes.head.clone(),
        changed_files: changes.files.keys().cloned().collect(),
        deleted_files: changes.deleted.clone(),
        dependent_files: dependents.into_iter().map(str::to_string).collect(),
        diff_only: false,
    }
}

/// Keeps the findings an incremental scan is responsible for and tags those the diff touches.
pub(crate) fn select(findings: &mut Vec<Finding>, changes: &Changes, scope: &Incremental) {
    findings.retain_mut(|f| {
        let places = || {
            std::iter::once((f.file.as_str(), f.line))
                .chain(f.trace.iter().map(|s| (s.file.as_str(), s.line)))
        };
        let touched = places().any(|(file, line)| changes.touches(file, line));
        let used = || f.evidence.iter().chain(&f.call_chain);
        let (keep, incremental) = match f.category {
            // a flow through changed code or its callers may be new even on old lines
            Category::Taint => {
                let through = places().any(|(file, _)| scope.covers(file));
                (through, through)
            }
            Category::Dependency => (
                changes.files.contains_key(&f.file) || used().any(|e| scope.covers(&e.file)),
                touched || used().any(|e| changes.touches(&e.file, e.line)),
            ),
            _ => (scope.covers(&f.file), touched),
        };
        f.incremental = incremental;
        keep && (incremental || !scope.diff_only)
    });
}
