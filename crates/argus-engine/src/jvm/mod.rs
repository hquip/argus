//! Turning `.class`, `.jar`, `.war` and `.zip` input into Java sources in
//! memory, so that the rest of the engine sees an ordinary source tree.

mod classfile;
mod decompile;
mod entry;
pub mod gadgets;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Carries the metadata along when sources are shipped to a worker.
pub(crate) const MARKER: &str = ".argus-decompiled.json";
const BUILTIN: &str = "内置反编译器";
const MAX_CLASS: u64 = 4 * 1024 * 1024;
const MAX_CLASSES: usize = 20_000;
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(300);
const RESOURCES: &[&str] = &[
    "java",
    "kt",
    "jsp",
    "jspx",
    "xml",
    "properties",
    "yml",
    "yaml",
    "json",
    "conf",
    "sql",
    "js",
    "ftl",
    "html",
    "txt",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decompiled {
    pub classes: usize,
    pub decompiler: String,
    /// Deserialization call chains found in the bytecode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gadgets: Vec<gadgets::Chain>,
    /// Hex class files the chains name, keyed by [`class_path`], so that one
    /// can be decompiled when it is opened.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bytecode: BTreeMap<String, String>,
}

/// Directory of the classes kept for opening from a chain.
pub const VIRTUAL: &str = "反编译/";
const MAX_KEPT: usize = 4 * 1024 * 1024;

/// The path under which the source of a chain's class is shown.
pub fn class_path(origin: &str, class: &str) -> String {
    let origin = origin.trim_end_matches(".class").replace("!/", "/");
    let file = class.replace('.', "/");
    match is_binary(&origin) {
        true => format!("{VIRTUAL}{origin}/{file}.java"),
        false => format!("{VIRTUAL}{file}.java"),
    }
}

/// Java source for one stored class: an installed decompiler, else the
/// built-in one, else `javap`. Nothing is loaded or run from the class.
pub fn decompile_class(hex: &str) -> Option<String> {
    let data = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    let class = Class {
        root: String::new(),
        name: classfile::parse(&data)?.name,
        data,
    };
    External::find(&mut Vec::new())
        .and_then(|tool| tool.run(&[&class]).ok()?.remove(&class.name))
        .or_else(|| decompile::source(&class.data).filter(|t| !t.is_empty()))
        .or_else(|| javap(&class.data))
}

/// Chains of both kinds, and the classes they name.
pub(crate) fn analyse(
    hierarchy: &gadgets::Hierarchy,
    sources: &[(String, String)],
) -> (Vec<gadgets::Chain>, BTreeMap<String, String>) {
    if hierarchy.is_empty() {
        return Default::default();
    }
    let mut chains = hierarchy.source_chains(entry::exits(sources, hierarchy));
    chains.extend(hierarchy.chains());
    let mut kept = BTreeMap::new();
    let mut size = 0;
    for step in chains.iter().flat_map(|c| &c.steps) {
        if step.line.is_some() {
            continue;
        }
        let Some((origin, data)) = hierarchy.class_bytes(&step.class) else {
            continue;
        };
        let path = class_path(origin, &step.class);
        if !kept.contains_key(&path) && size + data.len() <= MAX_KEPT {
            size += data.len();
            let hex = data.iter().map(|b| format!("{b:02x}")).collect();
            kept.insert(path, hex);
        }
    }
    (chains, kept)
}

fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Whether the file is bytecode or an archive that may hold some.
pub(crate) fn is_binary(name: &str) -> bool {
    matches!(extension(name).as_str(), "jar" | "war" | "class")
        && !["gradle-wrapper.jar", "maven-wrapper.jar"]
            .iter()
            .any(|w| name.ends_with(w))
}

/// Whether a single file can be given to a scan in place of a directory.
pub fn accepts(path: &Path) -> bool {
    let name = path.to_string_lossy();
    is_binary(&name) || extension(&name) == "zip"
}

struct Class {
    /// Directory of the class tree within the scanned source, ending in `/`.
    root: String,
    /// Path within that tree, without `.class`.
    name: String,
    data: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Importer {
    classes: Vec<Class>,
    /// Text files found inside archives.
    pub resources: Vec<(String, Vec<u8>)>,
    bytes: u64,
    libraries: usize,
    truncated: bool,
    unreadable: usize,
}

impl Importer {
    /// Takes in a file found at `rel` (empty for the scan target itself).
    pub fn add(&mut self, rel: &str, name: &str, data: Vec<u8>) {
        if extension(name) == "class" {
            let path = if rel.is_empty() { name } else { rel };
            let path = path.trim_end_matches(".class").to_string();
            self.class(String::new(), path, data);
        } else {
            let prefix = match rel {
                "" => String::new(),
                rel => format!("{rel}/"),
            };
            self.archive(&prefix, data, 0, extension(name) == "zip");
        }
    }

    fn class(&mut self, root: String, name: String, data: Vec<u8>) {
        if self.classes.len() >= MAX_CLASSES {
            self.truncated = true;
            return;
        }
        self.classes.push(Class { root, name, data });
    }

    /// Counts a dependency JAR that is left alone.
    pub fn skip_library(&mut self) {
        self.libraries += 1;
    }

    /// Of a jar or war only the text a Java application ships is kept; of a
    /// `.zip`, which may be a whole project, everything.
    fn archive(&mut self, prefix: &str, data: Vec<u8>, depth: usize, all: bool) {
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else {
            self.unreadable += 1;
            return;
        };
        for i in 0..zip.len() {
            let Ok(mut entry) = zip.by_index(i) else {
                self.unreadable += 1;
                continue;
            };
            let name = entry.name().to_string();
            let safe = !name.starts_with('/')
                && !name.contains('\\')
                && name.split('/').all(|p| p != "..");
            if entry.is_dir() || !safe {
                continue;
            }
            let ext = extension(&name);
            let nested = matches!(ext.as_str(), "jar" | "war");
            // dependencies are third-party code; SCA covers them, not SAST
            if nested && (name.split('/').any(|p| p == "lib") || depth > 0) {
                self.libraries += 1;
                continue;
            }
            if !(all || nested || ext == "class" || RESOURCES.contains(&ext.as_str())) {
                continue;
            }
            let limit = match ext.as_str() {
                "class" => MAX_CLASS,
                "jar" | "war" => MAX_BYTES,
                _ => crate::MAX_FILE_BYTES,
            };
            let mut body = Vec::new();
            if (&mut entry).take(limit + 1).read_to_end(&mut body).is_err() {
                self.unreadable += 1;
                continue;
            }
            self.bytes += body.len() as u64;
            if body.len() as u64 > limit || self.bytes > MAX_BYTES {
                self.truncated = true;
                continue;
            }
            if nested {
                self.archive(&format!("{prefix}{name}/"), body, depth + 1, false);
            } else if ext == "class" {
                let root = ["WEB-INF/classes/", "BOOT-INF/classes/"]
                    .iter()
                    .find(|r| name.starts_with(**r))
                    .copied()
                    .unwrap_or_default();
                let inner = name[root.len()..name.len() - ".class".len()].to_string();
                self.class(format!("{prefix}{root}"), inner, body);
            } else {
                self.resources.push((format!("{prefix}{name}"), body));
            }
        }
    }

    /// Java sources for every class taken in, as (path, text).
    pub fn decompile(
        self,
        warnings: &mut Vec<String>,
    ) -> (Vec<(String, String)>, Option<Decompiled>) {
        if self.libraries > 0 {
            warnings.push(format!("未反编译 {} 个依赖库 JAR", self.libraries));
        }
        if self.truncated {
            warnings.push("归档内容超过上限，部分文件未导入".into());
        }
        if self.unreadable > 0 {
            warnings.push(format!("{} 个归档或条目无法读取", self.unreadable));
        }
        if self.classes.is_empty() {
            return (Vec::new(), None);
        }
        let external = External::find(warnings);
        let mut trees: BTreeMap<&str, Vec<&Class>> = BTreeMap::new();
        for class in &self.classes {
            trees.entry(&class.root).or_default().push(class);
        }
        let mut files = Vec::new();
        let mut used = BTreeSet::new();
        let (mut done, mut failed) = (0, 0);
        for (root, classes) in trees {
            let mut outputs = match &external {
                Some(tool) => tool.run(&classes).unwrap_or_else(|e| {
                    warnings.push(format!("{} 运行失败，改用内置反编译器：{e}", tool.name));
                    BTreeMap::new()
                }),
                None => BTreeMap::new(),
            };
            let produced: BTreeSet<String> = outputs.keys().cloned().collect();
            for class in &classes {
                // an inner class is part of the file its outer class produced
                let outer = class.name.split('$').next().unwrap_or(&class.name);
                let text = if let Some(text) = outputs.remove(&class.name) {
                    used.extend(external.as_ref().map(|t| t.name));
                    text
                } else if outer != class.name && produced.contains(outer) {
                    done += 1;
                    continue;
                } else if let Some(text) = decompile::source(&class.data) {
                    used.insert(BUILTIN);
                    text
                } else if let Some(listing) = javap(&class.data) {
                    used.insert("javap");
                    files.push((format!("{root}{}.javap.txt", class.name), listing));
                    done += 1;
                    continue;
                } else {
                    failed += 1;
                    continue;
                };
                done += 1;
                if !text.is_empty() {
                    files.push((format!("{root}{}.java", class.name), text));
                }
            }
        }
        if failed > 0 {
            warnings.push(format!("{failed} 个 class 文件无法解析"));
        }
        let decompiled = Decompiled {
            classes: done,
            decompiler: used.into_iter().collect::<Vec<_>>().join(" + "),
            ..Default::default()
        };
        (files, (done > 0).then_some(decompiled))
    }
}

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Scratch> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("argus-jvm-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir)?;
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn finish(command: &mut Command) -> io::Result<()> {
    let mut child = command.stdin(Stdio::null()).spawn()?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return match status.success() {
                true => Ok(()),
                false => Err(io::Error::other(format!("退出状态 {status}"))),
            };
        }
        if started.elapsed() > TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("超时"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn javap(data: &[u8]) -> Option<String> {
    let scratch = Scratch::new().ok()?;
    let class = scratch.0.join("Input.class");
    std::fs::write(&class, data).ok()?;
    let out = scratch.0.join("out.txt");
    let file = std::fs::File::create(&out).ok()?;
    finish(
        Command::new("javap")
            .args(["-c", "-p"])
            .arg(&class)
            .stdout(file)
            .stderr(Stdio::null()),
    )
    .ok()?;
    std::fs::read_to_string(out).ok()
}

/// A source-level decompiler installed on this machine.
struct External {
    name: &'static str,
    program: PathBuf,
    jar: Option<PathBuf>,
}

impl External {
    /// `ARGUS_DECOMPILER_JAR`, else CFR or Vineflower if installed.
    fn find(warnings: &mut Vec<String>) -> Option<External> {
        let name_of = |path: &Path| {
            let file = path.file_name().map(|n| n.to_string_lossy().to_lowercase());
            match file.is_some_and(|f| f.contains("cfr")) {
                true => "CFR",
                false => "Vineflower",
            }
        };
        let jar = |path: PathBuf| External {
            name: name_of(&path),
            program: "java".into(),
            jar: Some(path),
        };
        if let Some(path) = std::env::var_os("ARGUS_DECOMPILER_JAR").filter(|v| !v.is_empty()) {
            let path = PathBuf::from(path);
            if path.is_file() {
                return Some(jar(path));
            }
            warnings.push("ARGUS_DECOMPILER_JAR 指向的文件不存在".into());
        }
        let dirs = std::env::var_os("PATH").unwrap_or_default();
        for command in ["cfr", "cfr-decompiler", "vineflower"] {
            let found = std::env::split_paths(&dirs)
                .map(|d| d.join(command))
                .find(|p| p.is_file());
            if let Some(program) = found {
                return Some(External {
                    name: name_of(&program),
                    program,
                    jar: None,
                });
            }
        }
        ["/usr/share/java/cfr.jar", "/usr/share/java/vineflower.jar"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .map(jar)
    }

    /// Sources by class path; classes it did not write are left out.
    fn run(&self, classes: &[&Class]) -> io::Result<BTreeMap<String, String>> {
        let scratch = Scratch::new()?;
        let input = scratch.0.join("input.jar");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&input)?);
        for class in classes {
            zip.start_file(
                format!("{}.class", class.name),
                zip::write::SimpleFileOptions::default(),
            )?;
            zip.write_all(&class.data)?;
        }
        zip.finish()?;
        let out = scratch.0.join("out");
        std::fs::create_dir(&out)?;
        let mut command = Command::new(&self.program);
        if let Some(jar) = &self.jar {
            command.arg("-jar").arg(jar);
        }
        command.arg(&input);
        if self.name == "CFR" {
            command.arg("--outputdir");
        }
        command.arg(&out).current_dir(&scratch.0);
        finish(command.stdout(Stdio::null()).stderr(Stdio::null()))?;

        let mut sources = BTreeMap::new();
        for entry in walkdir::WalkDir::new(&out)
            .into_iter()
            .filter_map(Result::ok)
        {
            let path = entry.path();
            let rel = path.strip_prefix(&out).unwrap_or(path).to_string_lossy();
            let rel = rel.replace('\\', "/");
            if let Some(name) = rel.strip_suffix(".java") {
                sources.insert(name.to_string(), std::fs::read_to_string(path)?);
            } else if entry.file_type().is_file() && is_binary(&rel) {
                // Vineflower may answer with an archive of sources
                let mut zip = zip::ZipArchive::new(std::fs::File::open(path)?)?;
                for i in 0..zip.len() {
                    let mut file = zip.by_index(i)?;
                    if let Some(name) = file.name().strip_suffix(".java").map(str::to_string) {
                        let mut text = String::new();
                        (&mut file).take(MAX_CLASS).read_to_string(&mut text)?;
                        sources.insert(name, text);
                    }
                }
            }
        }
        Ok(sources)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn javap_lists_what_the_builtin_cannot() {
        let dir = std::env::temp_dir().join(format!("argus-javap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("A.java"),
            "class A { String f() { return \"x\"; } }",
        )
        .unwrap();
        let compiled = std::process::Command::new("javac")
            .arg("A.java")
            .current_dir(&dir)
            .status()
            .is_ok_and(|s| s.success());
        if compiled {
            let data = std::fs::read(dir.join("A.class")).unwrap();
            assert!(super::javap(&data)
                .unwrap()
                .contains("java.lang.String f();"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hostile_class_files_do_not_panic() {
        let mut data = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0xff, 0xff];
        assert!(super::decompile::source(&data).is_none());
        for seed in 0..2000u32 {
            data.truncate(10);
            data.extend((0..seed % 97).map(|i| (seed.wrapping_mul(2654435761) >> (i % 24)) as u8));
            let _ = super::decompile::source(&data);
        }
    }
}
