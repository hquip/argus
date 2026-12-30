//! Argus analysis engine: taint tracking, pattern rules, secret detection and SCA.

pub mod airgap;
pub mod bench;
pub mod cache;
pub mod callgraph;
pub mod cpg;
pub mod debug;
mod deser;
mod diff;
mod iac;
mod ir;
pub mod jvm;
pub use jvm::gadgets::{Chain, ChainStep};
pub use jvm::{class_path, decompile_class, VIRTUAL};

/// Suffix of a snapshot entry holding the bytecode behind a virtual source file.
pub const BYTECODE: &str = ".class.hex";
mod lower;
pub mod nav;
mod noise;
pub mod osvdb;
mod patterns;
mod reach;
pub mod routes;
mod rules;
pub mod sarif;
pub mod sbom;
mod sca;
mod secrets;
pub mod semgrep;
pub mod symbolic;
mod taint;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

pub use diff::{git_changes, valid_ref, Changes, Incremental};
pub use rules::{
    builtin as builtin_rules, dry_run, dry_run_builtin, parse_rule, RuleInfo, RuleKind, RuleSet,
    RuleSpec,
};
pub use sca::{Dependency, Evidence, Reachability};
pub use taint::catalog::MAX_CUSTOM as MAX_CUSTOM_TAINT;

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_FILES: usize = 20_000;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".venv",
    "venv",
    ".gradle",
    ".idea",
];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Taint,
    Pattern,
    Secret,
    Dependency,
    Iac,
    /// Recorded by an auditor rather than found by the engine.
    Manual,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceStep {
    pub file: String,
    pub line: usize,
    pub code: String,
    /// `source`, `propagate`, `call` or `sink`.
    pub kind: String,
    pub note: String,
    /// `Class.method` containing the step.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub function: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    /// Stable across rescans while the offending code is unchanged.
    pub fingerprint: String,
    pub rule_id: String,
    pub category: Category,
    pub title: String,
    pub severity: Severity,
    pub cwe: String,
    pub owasp: String,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub remediation: String,
    pub snippet: String,
    #[serde(default)]
    pub trace: Vec<TraceStep>,
    /// Dependency findings only: whether project code uses the package.
    #[serde(default)]
    pub reachability: Option<Reachability>,
    /// Where it is imported or referenced.
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_chain: Vec<Evidence>,
    /// Incremental scans only: the diff introduced or affects this finding.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incremental: bool,
    /// Why the recorded path cannot run, when symbolic analysis proves it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub infeasible: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Stats {
    pub files: usize,
    pub lines: usize,
    /// Lines of analysed source per language.
    pub languages: BTreeMap<String, usize>,
    pub skipped: usize,
    /// Files whose lowered code came from the cache.
    #[serde(default)]
    pub cached_files: usize,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub dependencies: Vec<Dependency>,
    pub stats: Stats,
    pub warnings: Vec<String>,
    /// Redacted contents of files that findings point into.
    pub files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental: Option<Incremental>,
    /// Classes read from bytecode, and what turned them into source.
    #[serde(default)]
    pub decompiled_classes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompiler_used: Option<String>,
    /// Deserialization call chains found in the bytecode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gadgets: Vec<Chain>,
    /// Redacted contents of every file read, when a snapshot was asked for.
    #[serde(skip)]
    pub snapshot: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Query api.osv.dev with dependency names and versions.
    pub online: bool,
    /// Match dependencies against this offline bundle and stay off the network.
    pub osv_db: Option<std::path::PathBuf>,
    pub rules: RuleSet,
    /// Report only what these changes can affect.
    pub changes: Option<Changes>,
    /// With `changes`: drop findings the diff does not introduce or affect.
    pub diff_only: bool,
    /// Return redacted copies of all files in [`ScanResult::snapshot`].
    pub snapshot: bool,
    /// Drop taint findings whose sink symbolic analysis proves unreachable.
    pub prune_infeasible: bool,
    /// Also report findings in test code and copied front-end libraries.
    pub all_code: bool,
    /// Reuse results for unchanged files across scans, kept in this directory.
    pub cache: Option<std::path::PathBuf>,
}

/// The files a scan of `root` would read.
pub fn source_files(root: &Path) -> Vec<(String, String)> {
    let (mut files, decompiled) = collect(root, &mut Stats::default(), &mut Vec::new());
    if let Some(meta) = decompiled.and_then(|d| serde_json::to_string(&d).ok()) {
        files.push((jvm::MARKER.into(), meta));
    }
    files
}

/// Reads scannable text files under `root`. Symlinks are never followed.
/// Bytecode and archives are turned into Java sources, described by the second value.
fn collect(
    root: &Path,
    stats: &mut Stats,
    warnings: &mut Vec<String>,
) -> (Vec<(String, String)>, Option<jvm::Decompiled>) {
    let mut out = Vec::new();
    let mut total = 0;
    let mut importer = jvm::Importer::default();
    let mut binaries = Vec::new();
    let mut shipped = None;
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !(e.file_type().is_dir()
                    && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        });
    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if jvm::is_binary(&name) || (rel.is_empty() && jvm::accepts(root)) {
            binaries.push((rel, name.into_owned(), entry.into_path()));
            continue;
        }
        let lock = matches!(name.as_ref(), "package-lock.json" | "Cargo.lock");
        let limit = if lock || rel == jvm::MARKER {
            MAX_FILE_BYTES * 16
        } else {
            MAX_FILE_BYTES
        };
        if entry.metadata().map(|m| m.len()).unwrap_or(u64::MAX) > limit {
            stats.skipped += 1;
            continue;
        }
        if out.len() >= MAX_FILES || total >= MAX_TOTAL_BYTES {
            warnings.push("仓库超过扫描上限（20000 个文件 / 256 MB），其余文件未扫描".into());
            break;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            stats.skipped += 1;
            continue;
        };
        let minified = !lock && text.lines().any(|l| l.len() > 5000);
        if text.contains('\0') || minified || name.ends_with(".min.js") {
            stats.skipped += 1;
            continue;
        }
        if rel == jvm::MARKER {
            shipped = serde_json::from_str(&text).ok();
            continue;
        }
        total += text.len() as u64;
        out.push((rel, text));
    }
    let sources = out
        .iter()
        .any(|(p, _)| p.ends_with(".java") || p.ends_with(".kt"));
    // bytecode is analysed even when sources make decompiling it unnecessary,
    // dependencies included: that is where most callbacks come from
    let mut hierarchy = jvm::gadgets::Hierarchy::default();
    for (rel, name, path) in &binaries {
        if std::fs::metadata(path).is_ok_and(|m| m.len() <= MAX_TOTAL_BYTES) {
            if let Ok(data) = std::fs::read(path) {
                hierarchy.add(if rel.is_empty() { name } else { rel }, &data);
            }
        }
    }
    let (chains, bytecode) = jvm::analyse(&hierarchy, &out);
    if hierarchy.truncated {
        warnings.push("字节码超过调用链分析上限，结果不完整".into());
    }
    drop(hierarchy);
    if sources && !root.is_file() && !binaries.is_empty() {
        warnings.push(format!(
            "目录中已有 Java/Kotlin 源码，未反编译其中 {} 个 jar/war/class",
            binaries.len()
        ));
        binaries.clear();
    }
    let library = |rel: &str| rel.split('/').any(|p| p == "lib" || p == "libs");
    let own = binaries.iter().any(|(rel, ..)| !library(rel));
    for (rel, name, path) in binaries {
        if own && library(&rel) {
            importer.skip_library();
            continue;
        }
        let small = std::fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_TOTAL_BYTES);
        match std::fs::read(&path).ok().filter(|_| small) {
            Some(data) => importer.add(&rel, &name, data),
            None => stats.skipped += 1,
        }
    }
    for (path, data) in std::mem::take(&mut importer.resources) {
        match String::from_utf8(data) {
            Ok(text) if !text.contains('\0') && !text.lines().any(|l| l.len() > 5000) => {
                out.push((path, text))
            }
            _ => stats.skipped += 1,
        }
    }
    let (sources, decompiled) = importer.decompile(warnings);
    out.extend(sources);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    let mut decompiled = decompiled.or(shipped);
    if !chains.is_empty() {
        let decompiled = decompiled.get_or_insert_default();
        decompiled.gadgets = chains;
        decompiled.bytecode = bytecode;
    }
    (out, decompiled)
}

/// Masks anything in `text` that looks like a credential.
pub fn redact(text: &str) -> String {
    let (_, redactions) = secrets::scan(&[("value.txt".into(), text.into())]);
    let mut text = text.to_string();
    redactions.apply(&mut text);
    text
}

fn code_line(lines: &[&str], line: usize) -> String {
    let text = lines
        .get(line.saturating_sub(1))
        .map(|l| l.trim())
        .unwrap_or_default();
    text.chars().take(300).collect()
}

/// `key=value` lines from every `.properties` file.
fn properties(files: &[(String, String)]) -> HashMap<String, String> {
    files
        .iter()
        .filter(|(path, _)| path.ends_with(".properties"))
        .flat_map(|(_, text)| text.lines())
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Rewrites imports of a Go module's own packages to their directories in the repository.
fn local_go_imports(modules: &mut [crate::ir::Module], files: &[(String, String)]) {
    for (path, text) in files {
        let Some(dir) = path.strip_suffix("go.mod") else {
            continue;
        };
        if !dir.ends_with('/') {
            continue;
        }
        let Some(name) = text.lines().find_map(|l| l.trim().strip_prefix("module ")) else {
            continue;
        };
        let prefix = format!("{}/", name.trim());
        for module in modules.iter_mut().filter(|m| m.path.starts_with(dir)) {
            for target in module.imports.values_mut() {
                if let Some(rest) = target.strip_prefix(&prefix) {
                    *target = format!("{dir}{rest}");
                }
            }
        }
    }
}

/// The cache and the key for what the cross-file analyses depend on: every
/// file, in order, and the rules.
type Project<'a> = Option<(&'a cache::Cache, String)>;

fn project<'a>(
    cache: Option<&'a cache::Cache>,
    files: &[(String, String)],
    rules: &RuleSet,
) -> Project<'a> {
    let cache = cache?;
    let mut disabled: Vec<&String> = rules.disabled.iter().collect();
    disabled.sort();
    let rules = serde_json::to_string(&(&rules.custom, disabled)).ok()?;
    let parts = files.iter().flat_map(|(p, t)| [p.as_bytes(), t.as_bytes()]);
    let key = cache.key(std::iter::once(rules.as_bytes()).chain(parts));
    Some((cache, key))
}

fn taint_findings(
    files: &[(String, String)],
    rules: &RuleSet,
    cache: Option<&cache::Cache>,
    project: &Project,
    reused: &mut usize,
) -> (Vec<Finding>, reach::Program) {
    let props = properties(files);
    let modules = lower::mybatis::program(files, &props, cache, reused);
    let lines: Vec<Vec<&str>> = modules.iter().map(|(_, t)| t.lines().collect()).collect();
    let mut modules: Vec<_> = modules.into_iter().map(|(m, _)| m).collect();
    local_go_imports(&mut modules, files);
    lower::helpers::apply(&mut modules);
    lower::frameworks::apply(&mut modules);
    if let Some((findings, graph)) = project.as_ref().and_then(|(c, k)| c.get("taint", k)) {
        return (findings, reach::Program { modules, graph });
    }
    let (extra, custom) = rules::taint_extra(rules);
    let analysis = taint::analyze(&modules, extra);
    let findings = analysis
        .flows
        .into_iter()
        .filter_map(|flow| {
            let info = flow.vuln.info();
            let spec = match flow.vuln {
                taint::catalog::Vuln::Custom(i) => custom.get(i as usize),
                _ => None,
            };
            let trace: Vec<TraceStep> = flow
                .trace
                .iter()
                .map(|s| TraceStep {
                    file: modules[s.loc.module].path.clone(),
                    line: s.loc.line,
                    code: code_line(&lines[s.loc.module], s.loc.line),
                    kind: format!("{:?}", s.kind).to_lowercase(),
                    note: s.note.clone(),
                    function: s.func.clone(),
                })
                .collect();
            let sink = trace.last()?.clone();
            let source = trace.first()?.clone();
            let mut finding = Finding {
                fingerprint: String::new(),
                rule_id: info.id.into(),
                category: Category::Taint,
                title: info.title.into(),
                severity: info.severity,
                cwe: info.cwe.into(),
                owasp: info.owasp.into(),
                message: format!(
                    "来自 {}:{} 的外部输入未经有效净化即{}。",
                    source.file, source.line, sink.note
                ),
                file: sink.file,
                line: sink.line,
                remediation: info.remediation.into(),
                snippet: sink.code,
                trace,
                reachability: None,
                evidence: vec![],
                call_chain: vec![],
                incremental: false,
                infeasible: None,
            };
            if let Some(spec) = spec {
                finding.rule_id = spec.id.clone();
                finding.title = spec.title.clone();
                finding.severity = spec.severity;
                finding.cwe = spec.cwe.clone();
                finding.owasp = spec.owasp.clone();
                finding.remediation = spec.remediation.clone();
                if !spec.message.is_empty() {
                    finding.message = spec.message.clone();
                }
            }
            Some(finding)
        })
        .collect::<Vec<_>>();
    if let Some((cache, key)) = project {
        cache.put("taint", key, &(&findings, &analysis.graph));
    }
    let program = reach::Program {
        modules,
        graph: analysis.graph,
    };
    (findings, program)
}

fn idor_findings(
    files: &[(String, String)],
    cache: Option<&cache::Cache>,
    project: &Project,
) -> Vec<Finding> {
    if let Some(found) = project.as_ref().and_then(|(c, k)| c.get("idor", k)) {
        return found;
    }
    let found = routes::idor::scan(files, cache);
    if let Some((cache, key)) = project {
        cache.put("idor", key, &found);
    }
    found
}

/// Weak algorithms named through a constant, which the line patterns cannot see.
fn constant_findings(
    program: &reach::Program,
    files: &[(String, String)],
    found: &[Finding],
) -> Vec<Finding> {
    let mut out = Vec::new();
    for module in &program.modules {
        let text = files.iter().find(|f| f.0 == module.path);
        let lines: Vec<&str> = text.map(|f| f.1.lines().collect()).unwrap_or_default();
        for &(line, id) in &module.weak {
            let known = found
                .iter()
                .any(|f| f.rule_id == id && f.line == line && f.file == module.path);
            let Some(rule) = patterns::builtin().iter().find(|r| r.id == id && !known) else {
                continue;
            };
            out.push(Finding {
                fingerprint: String::new(),
                rule_id: rule.id.clone(),
                category: Category::Pattern,
                title: rule.title.clone(),
                severity: rule.severity,
                cwe: rule.cwe.clone(),
                owasp: rule.owasp.clone(),
                file: module.path.clone(),
                line,
                message: format!("匹配规则：{}（算法名由常量或配置解析得出）", rule.title),
                remediation: rule.remediation.clone(),
                snippet: code_line(&lines, line),
                trace: vec![],
                reachability: None,
                evidence: vec![],
                call_chain: vec![],
                incremental: false,
                infeasible: None,
            });
        }
    }
    out
}

fn fingerprint(findings: &mut [Finding]) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    for f in findings {
        let source = f.trace.first().map(|s| s.code.as_str()).unwrap_or_default();
        let key = format!(
            "{}\n{}\n{}\n{}\n{}",
            f.rule_id,
            f.file,
            f.snippet,
            source,
            if f.category == Category::Dependency {
                f.message.as_str()
            } else {
                ""
            }
        );
        let n = seen.entry(key.clone()).or_default();
        let digest = Sha256::digest(format!("{key}\n{n}").as_bytes());
        *n += 1;
        f.fingerprint = digest.iter().take(12).map(|b| format!("{b:02x}")).collect();
    }
}

pub fn scan(root: &Path, options: Options) -> std::io::Result<ScanResult> {
    if !root.is_dir() && !(root.is_file() && jvm::accepts(root)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "扫描目标不是目录或 jar/war/class/zip 文件",
        ));
    }
    let started = Instant::now();
    let mut result = ScanResult::default();
    let (files, decompiled) = collect(root, &mut result.stats, &mut result.warnings);
    let mut bytecode = std::collections::BTreeMap::new();
    if let Some(d) = decompiled {
        result.decompiled_classes = d.classes;
        result.decompiler_used = Some(d.decompiler).filter(|d| !d.is_empty());
        result.gadgets = d.gadgets;
        if options.snapshot {
            bytecode = d.bytecode;
        }
    }
    result.stats.files = files.len();
    for (path, text) in &files {
        let lines = text.lines().count();
        result.stats.lines += lines;
        if let Some(lang) = lower::language_of(path) {
            *result
                .stats
                .languages
                .entry(lang.name().into())
                .or_default() += lines;
        }
    }

    let rules = &options.rules;
    let cache = options.cache.as_deref().and_then(|dir| {
        let cache = cache::Cache::open(dir);
        if cache.is_none() {
            result
                .warnings
                .push(format!("无法使用缓存目录 {}", dir.display()));
        }
        cache
    });
    let cache = cache.as_ref();
    let project = project(cache, &files, rules);
    let reused = &mut result.stats.cached_files;
    let (mut findings, program) = taint_findings(&files, rules, cache, &project, reused);
    findings.extend(patterns::scan(&files, &rules.custom, cache));
    findings.extend(idor_findings(&files, cache, &project));
    findings.extend(constant_findings(&program, &files, &findings));
    let (secret_findings, mut redacted) = secrets::scan(&files);
    let (iac_findings, literals) = iac::scan(&files);
    literals.into_iter().for_each(|v| redacted.insert(v));
    findings.extend(iac_findings);
    findings.extend(secret_findings);
    let (dependencies, dependency_findings) = sca::scan(
        &files,
        options.online && !airgap::enabled(),
        options.osv_db.as_deref(),
        &mut result.warnings,
        &program,
        &project,
    );
    result.dependencies = dependencies;
    findings.extend(dependency_findings);
    deser::apply(&files, &mut findings);
    findings.retain(|f| !rules.disabled.contains(&f.rule_id));
    // a traced flow says more than a line pattern for the same weakness
    let class = |cwe: &str| match cwe {
        "CWE-95" => "CWE-94".to_string(),
        "CWE-98" => "CWE-22".to_string(),
        other => other.to_string(),
    };
    let traced: HashSet<(String, usize, String)> = findings
        .iter()
        .filter(|f| f.rule_id.starts_with("taint/"))
        .map(|f| (f.file.clone(), f.line, class(&f.cwe)))
        .collect();
    findings.retain(|f| {
        !f.rule_id.starts_with("pattern/")
            || !traced.contains(&(f.file.clone(), f.line, class(&f.cwe)))
    });
    // one finding per credential: the configuration check is the more specific one
    let config_credentials: HashSet<(String, usize)> = findings
        .iter()
        .filter(|f| f.category == Category::Iac && f.cwe == "CWE-798")
        .map(|f| (f.file.clone(), f.line))
        .collect();
    findings.retain(|f| {
        !matches!(
            f.rule_id.as_str(),
            "secret/hardcoded-credential" | "secret/config-credential"
        ) || !config_credentials.contains(&(f.file.clone(), f.line))
    });

    noise::drop_non_html_writes(&files, &mut findings);
    if !options.all_code {
        let (tests, libraries) = noise::out_of_scope(&files, &mut findings);
        if tests + libraries > 0 {
            result.warnings.push(format!(
                "未列出测试代码中的 {tests} 条、第三方前端库中的 {libraries} 条问题"
            ));
        }
    }

    symbolic::annotate(&files, &mut findings, options.prune_infeasible);

    // Secrets must not leak through snippets of other findings.
    for f in &mut findings {
        redacted.apply(&mut f.snippet);
        if let Some(why) = &mut f.infeasible {
            redacted.apply(why);
        }
        for step in &mut f.trace {
            redacted.apply(&mut step.code);
        }
        for e in f.evidence.iter_mut().chain(&mut f.call_chain) {
            redacted.apply(&mut e.code);
        }
    }
    findings.sort_by(|a, b| (a.severity, &a.file, a.line).cmp(&(b.severity, &b.file, b.line)));
    fingerprint(&mut findings);
    // after fingerprinting, so that identities match those of a full scan
    if let Some(changes) = &options.changes {
        let mut scope = diff::scope(changes, &program);
        scope.diff_only = options.diff_only;
        diff::select(&mut findings, changes, &scope);
        result.incremental = Some(scope);
    }

    let wanted: BTreeSet<&str> = findings
        .iter()
        .flat_map(|f| {
            std::iter::once(f.file.as_str())
                .chain(f.trace.iter().map(|s| s.file.as_str()))
                .chain(
                    f.evidence
                        .iter()
                        .chain(&f.call_chain)
                        .map(|e| e.file.as_str()),
                )
        })
        .chain(
            result
                .dependencies
                .iter()
                .flat_map(|d| d.evidence.iter().chain(&d.call_chain))
                .map(|e| e.file.as_str()),
        )
        .collect();
    for (path, text) in &files {
        if wanted.contains(path.as_str()) {
            let mut text = text.clone();
            redacted.apply(&mut text);
            result.files.insert(path.clone(), text);
        }
    }
    if options.snapshot {
        result.snapshot = files.clone();
        for (_, text) in &mut result.snapshot {
            redacted.apply(text);
        }
        result
            .snapshot
            .extend(bytecode.into_iter().map(|(path, hex)| {
                let path = path.strip_suffix(".java").unwrap_or(&path);
                (format!("{path}{BYTECODE}"), hex)
            }));
    }
    for d in &mut result.dependencies {
        for e in d.evidence.iter_mut().chain(&mut d.call_chain) {
            redacted.apply(&mut e.code);
        }
    }
    result.findings = findings;
    result.stats.duration_ms = started.elapsed().as_millis() as u64;
    Ok(result)
}
