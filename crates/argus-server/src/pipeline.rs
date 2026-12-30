//! Turning a submission into a scan result, in process or on a worker.

use crate::intake;
use crate::objects::{self, Objects};
use argus_engine::{Changes, Options, RuleSet, ScanResult};
use std::io;
use std::path::{Path, PathBuf};

pub enum Input {
    /// URL, and the ref or commit to check out instead of the default branch.
    Git(String, Option<String>),
    Path(PathBuf),
    Archive(String, Vec<u8>),
    Demo,
}

#[derive(Default)]
pub struct Incremental {
    pub base: Option<String>,
    pub diff_only: bool,
    /// Already computed, when the repository is not where the scan runs.
    pub changes: Option<Changes>,
}

pub struct Task<'a> {
    pub data_dir: &'a Path,
    pub id: &'a str,
    pub tenant: &'a str,
    pub rules: RuleSet,
    pub online: bool,
    pub osv_db: Option<std::path::PathBuf>,
    pub incremental: Incremental,
}

/// Scans the input and archives a redacted snapshot of what was read.
/// Returns the result and, for Git, the commit that was scanned.
pub fn run(
    task: Task,
    input: Input,
    objects: &Objects,
    stage: &dyn Fn(&str),
) -> io::Result<(ScanResult, Option<String>)> {
    stage("获取源码");
    let work = intake::Workdir::create(task.data_dir, task.id)?;
    let mut incremental = task.incremental;
    let mut commit = None;
    let root = match input {
        Input::Git(url, reference) => {
            // a diff needs history, a plain scan only the latest commit
            let full = incremental.base.is_some();
            intake::clone(&url, &work.0, full)?;
            if let Some(reference) = reference {
                intake::checkout(&url, &work.0, &reference, full)?;
            }
            let repo = work.0.join("repo");
            commit = intake::head_commit(&repo);
            if let Some(base) = &incremental.base {
                incremental.changes = Some(argus_engine::git_changes(&repo, base, Some("HEAD"))?);
            }
            repo
        }
        Input::Path(path) => {
            commit = intake::head_commit(&path);
            if let (Some(base), None) = (&incremental.base, &incremental.changes) {
                incremental.changes = Some(argus_engine::git_changes(&path, base, None)?);
            }
            path
        }
        Input::Archive(name, data) => {
            intake::unpack(&name, &data, &work.0)?;
            work.0.clone()
        }
        Input::Demo => {
            intake::demo(&work.0)?;
            work.0.clone()
        }
    };
    stage("分析代码");
    let options = Options {
        online: task.online,
        osv_db: task.osv_db,
        rules: task.rules,
        changes: incremental.changes,
        diff_only: incremental.diff_only,
        snapshot: true,
        cache: argus_engine::cache::default_dir(),
        all_code: std::env::var("ARGUS_ALL_CODE").is_ok_and(|v| v == "1"),
        prune_infeasible: std::env::var("ARGUS_PRUNE_INFEASIBLE")
            .is_ok_and(|v| v == "1" || v == "true"),
    };
    let mut result = argus_engine::scan(&root, options)?;
    stage("保存结果");
    let snapshot = std::mem::take(&mut result.snapshot);
    let stored = objects::pack(&snapshot)
        .and_then(|data| objects.put(&objects::snapshot_key(task.tenant, task.id), &data));
    if let Err(e) = stored {
        eprintln!("error: cannot archive the source of scan {}: {e}", task.id);
        result.warnings.push("源码快照归档失败".into());
    }
    Ok((result, commit))
}
