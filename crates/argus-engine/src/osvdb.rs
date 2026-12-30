//! Offline OSV database: a gzip stream with a JSON header line followed by
//! `ecosystem \t package \t advisory` lines. A query parses only the lines of
//! the packages it asks about.

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ECOSYSTEMS: &[&str] = &[
    "npm",
    "PyPI",
    "Go",
    "Maven",
    "crates.io",
    "Packagist",
    "NuGet",
];
pub const DUMP_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com";
const FORMAT: &str = "argus-osv";
const MAX_RECORD: u64 = 8 * 1024 * 1024;
const MAX_DOWNLOAD: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Meta {
    pub format: String,
    pub version: u32,
    /// Seconds since the epoch.
    pub created_at: u64,
    pub advisories: usize,
    pub ecosystems: Vec<String>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn key_name(ecosystem: &str, name: &str) -> String {
    match ecosystem {
        "PyPI" => name.to_lowercase().replace(['_', '.'], "-"),
        "NuGet" | "Packagist" => name.to_lowercase(),
        _ => name.to_string(),
    }
}

/// Keeps what matching and reporting read.
fn trim(v: &Value) -> Value {
    let summary = v["summary"]
        .as_str()
        .or_else(|| v["details"].as_str())
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(240)
        .collect::<String>();
    let affected: Vec<Value> = v["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            json!({
                "package": a["package"],
                "ranges": a["ranges"],
                "versions": a["versions"],
            })
        })
        .collect();
    json!({
        "id": v["id"],
        "aliases": v["aliases"],
        "summary": summary,
        "database_specific": {
            "severity": v["database_specific"]["severity"],
            "cwe_ids": v["database_specific"]["cwe_ids"],
        },
        "affected": affected,
    })
}

struct Builder {
    wanted: Vec<String>,
    lines: Vec<String>,
    ids: HashSet<String>,
    ecosystems: BTreeSet<String>,
}

impl Builder {
    fn new(ecosystems: &[String]) -> Self {
        Builder {
            wanted: ecosystems.to_vec(),
            lines: Vec::new(),
            ids: HashSet::new(),
            ecosystems: BTreeSet::new(),
        }
    }

    fn add(&mut self, record: &Value) {
        let Some(id) = record["id"].as_str() else {
            return;
        };
        if record["withdrawn"].is_string() || self.ids.contains(id) {
            return;
        }
        let mut keys = BTreeSet::new();
        for a in record["affected"].as_array().into_iter().flatten() {
            let full = a["package"]["ecosystem"].as_str().unwrap_or_default();
            let ecosystem = full.split(':').next().unwrap_or_default();
            let Some(name) = a["package"]["name"].as_str() else {
                continue;
            };
            if !ECOSYSTEMS.contains(&ecosystem)
                || (!self.wanted.is_empty() && !self.wanted.iter().any(|w| w == ecosystem))
                || name.contains(['\t', '\n'])
            {
                continue;
            }
            keys.insert((ecosystem.to_string(), key_name(ecosystem, name)));
        }
        if keys.is_empty() {
            return;
        }
        self.ids.insert(id.to_string());
        let body = trim(record).to_string();
        for (ecosystem, name) in keys {
            self.lines.push(format!("{ecosystem}\t{name}\t{body}"));
            self.ecosystems.insert(ecosystem);
        }
    }

    fn add_json(&mut self, bytes: &[u8]) {
        match serde_json::from_slice::<Value>(bytes) {
            Ok(Value::Array(list)) => list.iter().for_each(|r| self.add(r)),
            Ok(record) => self.add(&record),
            Err(_) => {}
        }
    }

    fn add_zip(&mut self, path: &Path) -> io::Result<()> {
        let mut zip = zip::ZipArchive::new(BufReader::new(File::open(path)?))
            .map_err(|e| invalid(format!("无法读取 ZIP：{e}")))?;
        for i in 0..zip.len() {
            let entry = zip.by_index(i).map_err(|e| invalid(e.to_string()))?;
            if !entry.name().ends_with(".json") {
                continue;
            }
            let mut bytes = Vec::new();
            entry.take(MAX_RECORD).read_to_end(&mut bytes)?;
            self.add_json(&bytes);
        }
        Ok(())
    }

    fn add_path(&mut self, path: &Path, depth: usize) -> io::Result<()> {
        if path.is_dir() {
            if depth > 8 {
                return Ok(());
            }
            for entry in std::fs::read_dir(path)? {
                self.add_path(&entry?.path(), depth + 1)?;
            }
        } else if path.extension().is_some_and(|e| e == "zip") {
            self.add_zip(path)?;
        } else if path.extension().is_some_and(|e| e == "json") {
            let mut bytes = Vec::new();
            File::open(path)?.take(MAX_RECORD).read_to_end(&mut bytes)?;
            self.add_json(&bytes);
        }
        Ok(())
    }

    fn write(mut self, output: &Path) -> io::Result<Meta> {
        if self.ids.is_empty() {
            return Err(invalid("没有找到可导入的 OSV 公告"));
        }
        self.lines.sort();
        let meta = Meta {
            format: FORMAT.into(),
            version: 1,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            advisories: self.ids.len(),
            ecosystems: self.ecosystems.into_iter().collect(),
        };
        let partial = sibling(output, "partial");
        let mut out = GzEncoder::new(
            BufWriter::new(File::create(&partial)?),
            Compression::default(),
        );
        writeln!(out, "{}", serde_json::to_string(&meta)?)?;
        for line in &self.lines {
            writeln!(out, "{line}")?;
        }
        out.finish()?.flush()?;
        std::fs::rename(partial, output)?;
        Ok(meta)
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.{suffix}", std::process::id()));
    name.into()
}

/// Builds a bundle from an OSV zip dump, a JSON file or a directory of them.
pub fn import(from: &Path, output: &Path, ecosystems: &[String]) -> io::Result<Meta> {
    let mut builder = Builder::new(ecosystems);
    if !from.exists() {
        return Err(invalid(format!("路径不存在：{}", from.display())));
    }
    if from.is_file() && from.extension().is_none_or(|e| e != "json") {
        builder.add_zip(from)?;
    } else {
        builder.add_path(from, 0)?;
    }
    builder.write(output)
}

/// Downloads the per-ecosystem dumps published by OSV and bundles them.
pub fn sync(base_url: &str, output: &Path, ecosystems: &[String]) -> io::Result<Meta> {
    crate::airgap::check_url(base_url)?;
    let agent = crate::airgap::agent()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(120))
        .build();
    let wanted: Vec<String> = if ecosystems.is_empty() {
        ECOSYSTEMS.iter().map(|e| e.to_string()).collect()
    } else {
        ecosystems.to_vec()
    };
    let mut builder = Builder::new(&wanted);
    let download = sibling(output, "zip");
    for ecosystem in &wanted {
        if !ECOSYSTEMS.contains(&ecosystem.as_str()) {
            return Err(invalid(format!("不支持的生态：{ecosystem}")));
        }
        let url = format!("{}/{ecosystem}/all.zip", base_url.trim_end_matches('/'));
        let result = agent
            .get(&url)
            .call()
            .map_err(|e| io::Error::other(format!("下载 {url} 失败：{e}")))
            .and_then(|r| {
                let mut file = File::create(&download)?;
                io::copy(&mut r.into_reader().take(MAX_DOWNLOAD), &mut file)?;
                builder.add_zip(&download)
            });
        let _ = std::fs::remove_file(&download);
        result?;
    }
    builder.write(output)
}

fn open(path: &Path) -> io::Result<(Meta, BufReader<MultiGzDecoder<File>>)> {
    let mut reader = BufReader::new(MultiGzDecoder::new(File::open(path)?));
    let mut header = String::new();
    (&mut reader).take(64 * 1024).read_line(&mut header)?;
    let meta: Meta =
        serde_json::from_str(&header).map_err(|_| invalid("不是 Argus 离线漏洞库文件"))?;
    if meta.format != FORMAT || meta.version != 1 {
        return Err(invalid("离线漏洞库版本不受支持"));
    }
    Ok((meta, reader))
}

pub fn status(path: &Path) -> io::Result<Meta> {
    Ok(open(path)?.0)
}

/// Reads the whole bundle, so a truncated or damaged file is rejected.
pub fn verify(path: &Path) -> io::Result<Meta> {
    let (meta, reader) = open(path)?;
    let mut ids = HashSet::new();
    for line in reader.lines() {
        let line = line?;
        let record = line.splitn(3, '\t').nth(2).unwrap_or_default();
        let record: Value =
            serde_json::from_str(record).map_err(|_| invalid("离线漏洞库已损坏"))?;
        ids.insert(record["id"].as_str().unwrap_or_default().to_string());
    }
    if ids.len() != meta.advisories {
        return Err(invalid("离线漏洞库不完整"));
    }
    Ok(meta)
}

/// A record, and the version that fixes it.
pub(crate) type Affecting = (Value, Option<String>);

/// The affecting records for each `(ecosystem, name, version)`, with the
/// version that fixes each one.
pub(crate) fn query(
    path: &Path,
    packages: &[(&str, &str, &str)],
) -> io::Result<Vec<Vec<Affecting>>> {
    let mut wanted: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, (ecosystem, name, _)) in packages.iter().enumerate() {
        let key = format!("{ecosystem}\t{}", key_name(ecosystem, name));
        wanted.entry(key).or_default().push(i);
    }
    let mut found: Vec<Vec<(Value, Option<String>)>> = vec![Vec::new(); packages.len()];
    for line in open(path)?.1.lines() {
        let line = line?;
        let Some((split, _)) = line.match_indices('\t').nth(1) else {
            continue;
        };
        let Some(indices) = wanted.get(&line[..split]) else {
            continue;
        };
        let record: Value = serde_json::from_str(&line[split + 1..])?;
        for &i in indices {
            let (ecosystem, name, version) = packages[i];
            if let Some(fixed) = affected(&record, ecosystem, name, version) {
                found[i].push((record.clone(), fixed));
            }
        }
    }
    Ok(found)
}

/// `Some(fixed)` when the record affects this version.
fn affected(record: &Value, ecosystem: &str, name: &str, version: &str) -> Option<Option<String>> {
    let name = key_name(ecosystem, name);
    let mut hit = false;
    let mut fixes: Vec<&str> = Vec::new();
    for a in record["affected"].as_array().into_iter().flatten() {
        let full = a["package"]["ecosystem"].as_str().unwrap_or_default();
        if full.split(':').next() != Some(ecosystem)
            || a["package"]["name"]
                .as_str()
                .is_none_or(|n| key_name(ecosystem, n) != name)
        {
            continue;
        }
        hit |= a["versions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| v.as_str().is_some_and(|v| compare(v, version).is_eq()));
        for range in a["ranges"].as_array().into_iter().flatten() {
            if range["type"] == "GIT" {
                continue;
            }
            let mut events: Vec<(&str, &str)> = range["events"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e.as_object()?.iter().next())
                .filter_map(|(kind, v)| Some((kind.as_str(), v.as_str()?)))
                .collect();
            events.sort_by(|a, b| match (a.1, b.1) {
                ("0", "0") => Ordering::Equal,
                ("0", _) => Ordering::Less,
                (_, "0") => Ordering::Greater,
                (x, y) => compare(x, y),
            });
            let mut inside = false;
            for (kind, at) in &events {
                match *kind {
                    "introduced" if *at == "0" || compare(version, at).is_ge() => inside = true,
                    "fixed" if compare(version, at).is_ge() => inside = false,
                    "last_affected" if compare(version, at).is_gt() => inside = false,
                    _ => {}
                }
            }
            if inside {
                hit = true;
                fixes.extend(
                    events
                        .iter()
                        .find(|(k, at)| *k == "fixed" && compare(at, version).is_gt())
                        .map(|(_, at)| *at),
                );
            }
        }
    }
    hit.then(|| {
        fixes
            .into_iter()
            .max_by(|a, b| compare(a, b))
            .map(str::to_string)
    })
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// Pre-release markers sort before the release, post-releases after it.
    Before(u8, String),
    End,
    After(String),
    Number(u64),
}

/// The leading numbers, then whatever qualifies them.
fn parts(version: &str) -> (Vec<u64>, Vec<Part>) {
    let version = version.trim().trim_start_matches(['v', 'V']);
    let version = version.split('+').next().unwrap_or_default().to_lowercase();
    let mut release = Vec::new();
    let mut suffix = Vec::new();
    let mut rest = version.as_str();
    while let Some(c) = rest.chars().next() {
        if !c.is_ascii_alphanumeric() {
            rest = &rest[c.len_utf8()..];
            // Go pseudo-versions precede the release they are named after
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if c == '-' && suffix.is_empty() && (digits == 14 || rest.starts_with("0.")) {
                suffix.push(Part::Before(0, String::new()));
            }
            continue;
        }
        let digit = c.is_ascii_digit();
        let end = rest
            .find(|x: char| !x.is_ascii_alphanumeric() || x.is_ascii_digit() != digit)
            .unwrap_or(rest.len());
        let (token, tail) = rest.split_at(end);
        rest = tail;
        if digit {
            let number = token.parse().unwrap_or(u64::MAX);
            if suffix.is_empty() {
                release.push(number);
            } else {
                suffix.push(Part::Number(number));
            }
            continue;
        }
        suffix.push(match token {
            "final" | "ga" | "release" => continue,
            "sp" | "post" | "patch" | "jre" | "android" => Part::After(token.into()),
            "dev" => Part::Before(0, String::new()),
            "alpha" | "a" => Part::Before(1, String::new()),
            "beta" | "b" => Part::Before(2, String::new()),
            "milestone" | "m" => Part::Before(3, String::new()),
            "rc" | "cr" | "c" | "pre" | "preview" => Part::Before(4, String::new()),
            "snapshot" => Part::Before(5, String::new()),
            other => Part::Before(3, other.into()),
        });
    }
    (release, suffix)
}

fn padded<T: Ord + Clone>(a: &[T], b: &[T], fill: T) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| a.get(i).unwrap_or(&fill).cmp(b.get(i).unwrap_or(&fill)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

pub(crate) fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parts(a), parts(b));
    padded(&a.0, &b.0, 0).then_with(|| padded(&a.1, &b.1, Part::End))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_ordered() {
        let ascending = [
            "0.9",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0-rc1",
            "1.0.0",
            "1.0.0.post1",
            "1.0.1",
            "1.2",
            "1.10.0",
            "2.0.0",
        ];
        for pair in ascending.windows(2) {
            assert_eq!(compare(pair[0], pair[1]), Ordering::Less, "{pair:?}");
        }
        assert_eq!(compare("v2.1", "2.1.0+build5"), Ordering::Equal);
        let pseudo = "v1.2.4-0.20220101000000-abcdefabcdef";
        assert_eq!(compare(pseudo, "1.2.4"), Ordering::Less);
        assert_eq!(compare(pseudo, "1.2.3"), Ordering::Greater);
        assert_eq!(compare("5.3.0.RELEASE", "5.3.0"), Ordering::Equal);
    }
}
