//! Dependency manifests and known-vulnerability lookup (OSV, with a small offline list).

use crate::osvdb;
use crate::reach;
use crate::{Category, Finding, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration;

const MAX_DEPENDENCIES: usize = 1000;
const MAX_ADVISORIES: usize = 200;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Reachability {
    /// Project source imports or references the package.
    Reachable,
    /// A direct dependency that no source file refers to.
    Unreachable,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Evidence {
    pub file: String,
    pub line: usize,
    pub code: String,
    /// Enclosing function, for call-chain steps.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub function: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Dependency {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub manifest: String,
    pub line: usize,
    #[serde(default)]
    pub reachability: Reachability,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    /// Entry point to library call, for reachable dependencies.
    #[serde(default)]
    pub call_chain: Vec<Evidence>,
    /// SPDX expression declared by the lock file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default)]
    pub advisories: Vec<String>,
}

fn dep(ecosystem: &str, name: &str, version: &str, manifest: &str, line: usize) -> Dependency {
    Dependency {
        ecosystem: ecosystem.into(),
        name: name.into(),
        version: version.into(),
        manifest: manifest.into(),
        line,
        reachability: Reachability::Unknown,
        evidence: vec![],
        call_chain: vec![],
        license: None,
        advisories: vec![],
    }
}

fn line_of(text: &str, needle: &str) -> usize {
    text.find(needle)
        .map(|i| text[..i].matches('\n').count() + 1)
        .unwrap_or(1)
}

fn go_mod(path: &str, text: &str) -> Vec<Dependency> {
    let re = Regex::new(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+(?:/[\w.\-~]+)*)\s+v([\w.\-+]+)")
        .unwrap();
    let mut out = Vec::new();
    let mut skip = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("replace (") || t.starts_with("exclude (") || t.starts_with("retract (") {
            skip = true;
        } else if t == ")" {
            skip = false;
        }
        if skip || t.starts_with("replace") || t.starts_with("exclude") {
            continue;
        }
        if let Some(c) = re.captures(line) {
            out.push(dep("Go", &c[1], &c[2], path, i + 1));
        }
    }
    out
}

fn pom(path: &str, text: &str) -> Vec<Dependency> {
    // blank out comments while keeping line numbers
    let comments = Regex::new(r"(?s)<!--.*?-->").unwrap();
    let text = comments.replace_all(text, |c: &regex::Captures| {
        "\n".repeat(c[0].matches('\n').count())
    });
    let props_block = Regex::new(r"(?s)<properties>(.*?)</properties>").unwrap();
    let prop = Regex::new(r"<([\w.\-]+)>\s*([^<]*?)\s*</").unwrap();
    let mut props = HashMap::new();
    for block in props_block.captures_iter(&text) {
        for p in prop.captures_iter(&block[1]) {
            props.insert(p[1].to_string(), p[2].to_string());
        }
    }
    let dependency = Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap();
    let tag = |block: &str, name: &str| {
        Regex::new(&format!(r"<{name}>\s*([^<]*?)\s*</{name}>"))
            .unwrap()
            .captures(block)
            .map(|c| c[1].to_string())
    };
    let mut out = Vec::new();
    for c in dependency.captures_iter(&text) {
        let block = &c[1];
        let (Some(group), Some(artifact), Some(mut version)) = (
            tag(block, "groupId"),
            tag(block, "artifactId"),
            tag(block, "version"),
        ) else {
            continue;
        };
        if let Some(key) = version.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
            match props.get(key) {
                Some(v) => version = v.clone(),
                None => continue,
            }
        }
        let start = c.get(0).map(|m| m.start()).unwrap_or(0);
        let line = text[..start].matches('\n').count() + 1;
        out.push(dep(
            "Maven",
            &format!("{group}:{artifact}"),
            &version,
            path,
            line,
        ));
    }
    out
}

fn gradle(path: &str, text: &str) -> Vec<Dependency> {
    let re = Regex::new(r#"(?:implementation|api|compile|runtimeOnly|compileOnly|testImplementation)\b[\s(]*["']([\w.\-]+):([\w.\-]+):([\w.\-]+)["']"#).unwrap();
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = re.captures(l)?;
            Some(dep(
                "Maven",
                &format!("{}:{}", &c[1], &c[2]),
                &c[3],
                path,
                i + 1,
            ))
        })
        .collect()
}

fn package_lock(path: &str, text: &str) -> Vec<Dependency> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return vec![];
    };
    let mut out = Vec::new();
    for (key, info) in v["packages"].as_object().into_iter().flatten() {
        let Some((_, name)) = key.rsplit_once("node_modules/") else {
            continue;
        };
        if let Some(version) = info["version"].as_str() {
            let line = line_of(text, &format!("\"{key}\""));
            out.push(dep("npm", name, version, path, line));
        }
    }
    out
}

fn requirements(path: &str, text: &str) -> Vec<Dependency> {
    let re = Regex::new(r"^\s*([A-Za-z0-9._\-]+)(?:\[[^\]]*\])?\s*==\s*([\w.\-+]+)").unwrap();
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = re.captures(l)?;
            Some(dep("PyPI", &c[1].to_lowercase(), &c[2], path, i + 1))
        })
        .collect()
}

fn cargo_lock(path: &str, text: &str) -> Vec<Dependency> {
    let re = Regex::new(
        r#"(?m)^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry"#,
    )
    .unwrap();
    re.captures_iter(text)
        .map(|c| {
            let line = text[..c.get(0).map(|m| m.start()).unwrap_or(0)]
                .matches('\n')
                .count()
                + 2;
            dep("crates.io", &c[1], &c[2], path, line)
        })
        .collect()
}

fn composer_lock(path: &str, text: &str) -> Vec<Dependency> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return vec![];
    };
    ["packages", "packages-dev"]
        .iter()
        .flat_map(|k| v[*k].as_array().into_iter().flatten())
        .filter_map(|p| {
            let name = p["name"].as_str()?;
            let version = p["version"].as_str()?.trim_start_matches('v');
            let line = line_of(text, &format!("\"{name}\""));
            Some(dep("Packagist", name, version, path, line))
        })
        .collect()
}

fn csproj(path: &str, text: &str) -> Vec<Dependency> {
    let re =
        Regex::new(r#"<PackageReference\s+Include="([^"]+)"\s+Version="([\d][\w.\-+]*)""#).unwrap();
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = re.captures(l)?;
            Some(dep("NuGet", &c[1], &c[2], path, i + 1))
        })
        .collect()
}

fn parse(files: &[(String, String)]) -> Vec<Dependency> {
    let mut out = Vec::new();
    for (path, text) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        out.extend(match name {
            "go.mod" => go_mod(path, text),
            "pom.xml" => pom(path, text),
            "build.gradle" | "build.gradle.kts" => gradle(path, text),
            "package-lock.json" => package_lock(path, text),
            "requirements.txt" => requirements(path, text),
            "Cargo.lock" => cargo_lock(path, text),
            "composer.lock" => composer_lock(path, text),
            _ if name.ends_with(".csproj") => csproj(path, text),
            _ => vec![],
        });
    }
    let mut seen = BTreeSet::new();
    out.retain(|d| {
        seen.insert((
            d.ecosystem.clone(),
            d.name.clone(),
            d.version.clone(),
            d.manifest.clone(),
        ))
    });
    out
}

#[derive(Clone)]
struct Advisory {
    id: String,
    aliases: Vec<String>,
    summary: String,
    severity: Severity,
    cwe: String,
    fixed: Option<String>,
}

fn version_key(v: &str) -> Vec<u64> {
    let mut key: Vec<u64> = v
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    key.resize(4, 0);
    key
}

/// (ecosystem, package, introduced, fixed, id, severity, summary)
const OFFLINE: &[(&str, &str, &str, &str, &str, Severity, &str)] = &[
    (
        "Maven",
        "org.apache.logging.log4j:log4j-core",
        "2.0",
        "2.15.0",
        "CVE-2021-44228",
        Severity::Critical,
        "Log4Shell：JNDI 查找导致远程代码执行",
    ),
    (
        "Maven",
        "org.apache.commons:commons-text",
        "1.5",
        "1.10.0",
        "CVE-2022-42889",
        Severity::Critical,
        "Text4Shell：字符串插值导致代码执行",
    ),
    (
        "Maven",
        "com.alibaba:fastjson",
        "0",
        "1.2.83",
        "CVE-2022-25845",
        Severity::Critical,
        "fastjson autoType 反序列化",
    ),
    (
        "Maven",
        "org.springframework:spring-beans",
        "5.3.0",
        "5.3.18",
        "CVE-2022-22965",
        Severity::Critical,
        "Spring4Shell 远程代码执行",
    ),
    (
        "Go",
        "golang.org/x/text",
        "0",
        "0.3.8",
        "CVE-2022-32149",
        Severity::High,
        "Accept-Language 解析拒绝服务",
    ),
    (
        "Go",
        "golang.org/x/net",
        "0",
        "0.17.0",
        "CVE-2023-39325",
        Severity::High,
        "HTTP/2 rapid reset 拒绝服务",
    ),
    (
        "Go",
        "github.com/gin-gonic/gin",
        "0",
        "1.9.1",
        "CVE-2023-29401",
        Severity::Medium,
        "文件名头注入",
    ),
    (
        "npm",
        "lodash",
        "0",
        "4.17.21",
        "CVE-2021-23337",
        Severity::High,
        "template 函数命令注入",
    ),
    (
        "PyPI",
        "pyyaml",
        "0",
        "5.4",
        "CVE-2020-14343",
        Severity::Critical,
        "yaml.load 任意代码执行",
    ),
];

fn offline(d: &Dependency) -> Vec<Advisory> {
    OFFLINE
        .iter()
        .filter(|a| {
            a.0 == d.ecosystem
                && a.1 == d.name
                && version_key(&d.version) >= version_key(a.2)
                && version_key(&d.version) < version_key(a.3)
        })
        .map(|a| Advisory {
            id: a.4.into(),
            aliases: vec![],
            summary: a.6.into(),
            severity: a.5,
            cwe: "CWE-1395".into(),
            fixed: Some(a.3.into()),
        })
        .collect()
}

fn advisory(v: &Value, d: &Dependency) -> Advisory {
    let id = v["id"].as_str().unwrap_or_default().to_string();
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    };
    let severity = match v["database_specific"]["severity"].as_str() {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("LOW") => Severity::Low,
        _ => Severity::Medium,
    };
    // the smallest fix above the version in use
    let current = version_key(&d.version);
    let fixed = v["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| {
            a["package"]["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(&d.name))
        })
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .filter(|r| r["type"].as_str() != Some("GIT"))
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .filter(|f| version_key(f) > current)
        .min_by_key(|f| version_key(f))
        .map(str::to_string);
    let summary = v["summary"]
        .as_str()
        .or_else(|| v["details"].as_str())
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(240)
        .collect();
    Advisory {
        aliases: strings(&v["aliases"]),
        cwe: strings(&v["database_specific"]["cwe_ids"])
            .into_iter()
            .next()
            .unwrap_or_else(|| "CWE-1395".into()),
        id,
        summary,
        severity,
        fixed,
    }
}

fn osv(deps: &[Dependency]) -> Result<Vec<Vec<Advisory>>, String> {
    let agent = crate::airgap::agent()
        .timeout(Duration::from_secs(20))
        .build();
    let queries: Vec<Value> = deps
        .iter()
        .map(|d| json!({"package": {"ecosystem": d.ecosystem, "name": d.name}, "version": d.version}))
        .collect();
    let response: Value = agent
        .post("https://api.osv.dev/v1/querybatch")
        .send_json(json!({ "queries": queries }))
        .map_err(|e| e.to_string())?
        .into_json()
        .map_err(|e| e.to_string())?;
    let ids: Vec<Vec<String>> = (0..deps.len())
        .map(|i| {
            response["results"][i]["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["id"].as_str().map(str::to_string))
                .collect()
        })
        .collect();
    let unique: Vec<&String> = ids
        .iter()
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_ADVISORIES)
        .collect();
    let mut details: BTreeMap<String, Value> = BTreeMap::new();
    for chunk in unique.chunks(8) {
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|id| {
                    let agent = &agent;
                    s.spawn(move || {
                        let v: Value = agent
                            .get(&format!("https://api.osv.dev/v1/vulns/{id}"))
                            .call()
                            .ok()?
                            .into_json()
                            .ok()?;
                        Some(((*id).clone(), v))
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect()
        });
        details.extend(results);
    }
    Ok(deps
        .iter()
        .zip(ids)
        .map(|(d, ids)| {
            ids.iter()
                .map(|id| match details.get(id) {
                    Some(v) => advisory(v, d),
                    None => advisory(&json!({ "id": id }), d),
                })
                .collect()
        })
        .collect())
}

fn local(db: &Path, deps: &[Dependency]) -> std::io::Result<Vec<Vec<Advisory>>> {
    let packages: Vec<(&str, &str, &str)> = deps
        .iter()
        .map(|d| (d.ecosystem.as_str(), d.name.as_str(), d.version.as_str()))
        .collect();
    Ok(osvdb::query(db, &packages)?
        .into_iter()
        .zip(deps)
        .map(|(records, d)| {
            records
                .into_iter()
                .map(|(record, fixed)| Advisory {
                    fixed,
                    ..advisory(&record, d)
                })
                .collect()
        })
        .collect())
}

/// Licences as recorded by npm and Composer lock files.
fn licenses(deps: &mut [Dependency], files: &[(String, String)]) {
    let mut found: HashMap<(&str, String, String), String> = HashMap::new();
    for (path, text) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        if !matches!(name, "package-lock.json" | "composer.lock") {
            continue;
        }
        let Ok(lock) = serde_json::from_str::<serde_json::Value>(text) else {
            continue;
        };
        for (key, p) in lock["packages"].as_object().into_iter().flatten() {
            let name = key.rsplit("node_modules/").next().unwrap_or(key);
            if let (Some(v), Some(l)) = (p["version"].as_str(), p["license"].as_str()) {
                found.insert(("npm", name.into(), v.into()), l.into());
            }
        }
        for key in ["packages", "packages-dev"] {
            for p in lock[key].as_array().into_iter().flatten() {
                let (Some(n), Some(v)) = (p["name"].as_str(), p["version"].as_str()) else {
                    continue;
                };
                let all: Vec<&str> = p["license"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|l| l.as_str())
                    .collect();
                if !all.is_empty() {
                    let v = v.trim_start_matches('v').to_string();
                    found.insert(("Packagist", n.into(), v), all.join(" OR "));
                }
            }
        }
    }
    for d in deps {
        let key = (d.ecosystem.as_str(), d.name.clone(), d.version.clone());
        d.license = found.get(&key).cloned();
    }
}

pub fn scan(
    files: &[(String, String)],
    online: bool,
    osv_db: Option<&Path>,
    warnings: &mut Vec<String>,
    program: &reach::Program,
    project: &crate::Project,
) -> (Vec<Dependency>, Vec<Finding>) {
    let mut deps = parse(files);
    if deps.len() > MAX_DEPENDENCIES {
        warnings.push(format!(
            "依赖超过 {MAX_DEPENDENCIES} 个，仅检查前 {MAX_DEPENDENCIES} 个"
        ));
        deps.truncate(MAX_DEPENDENCIES);
    }
    match project.as_ref().and_then(|(c, k)| c.get("reach", k)) {
        Some(analyzed) => deps = analyzed,
        None => {
            reach::analyze(&mut deps, files, program);
            if let Some((cache, key)) = project {
                cache.put("reach", key, &deps);
            }
        }
    }
    licenses(&mut deps, files);
    if deps.is_empty() {
        return (deps, vec![]);
    }
    let looked_up = if let Some(db) = osv_db {
        local(db, &deps)
            .inspect(|_| {
                if let Ok(meta) = osvdb::status(db) {
                    let missing: BTreeSet<&str> = deps
                        .iter()
                        .map(|d| d.ecosystem.as_str())
                        .filter(|e| !meta.ecosystems.iter().any(|m| m == e))
                        .collect();
                    if !missing.is_empty() {
                        let missing: Vec<&str> = missing.into_iter().collect();
                        warnings.push(format!(
                            "离线漏洞库不含以下生态，对应依赖未做漏洞比对：{}",
                            missing.join(", ")
                        ));
                    }
                }
            })
            .map_err(|e| {
                warnings.push(format!(
                    "本地离线漏洞库读取失败，已回退到内置漏洞库（覆盖有限）：{e}"
                ))
            })
            .ok()
    } else if online {
        osv(&deps)
            .map_err(|e| {
                warnings.push(format!(
                    "OSV 查询失败，已回退到内置离线漏洞库（覆盖有限）：{e}"
                ))
            })
            .ok()
    } else {
        warnings.push("离线模式：依赖仅对照内置漏洞库（覆盖有限）".into());
        None
    };
    let advisories = looked_up.unwrap_or_else(|| deps.iter().map(offline).collect());

    let mut findings = Vec::new();
    for (d, list) in deps.iter_mut().zip(advisories) {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        // prefer GHSA records, which carry a severity rating
        let mut list = list;
        list.sort_by_key(|a| !a.id.starts_with("GHSA"));
        for a in list {
            if seen.contains(&a.id) || a.aliases.iter().any(|x| seen.contains(x)) {
                continue;
            }
            seen.insert(a.id.clone());
            seen.extend(a.aliases.iter().cloned());
            let cve = a
                .aliases
                .iter()
                .find(|x| x.starts_with("CVE-"))
                .unwrap_or(&a.id);
            d.advisories.push(cve.clone());
            let reach = match d.reachability {
                Reachability::Reachable => "存在从项目入口到该依赖的调用链",
                Reachability::Unreachable => "直接依赖，项目代码中未发现对它的调用",
                Reachability::Unknown => "无法判断项目代码是否用到该依赖",
            };
            let fix = a
                .fixed
                .as_ref()
                .map(|f| format!("升级 {} 到 {f} 或更高版本。", d.name))
                .unwrap_or_else(|| "暂无修复版本，评估替代方案。".into());
            findings.push(Finding {
                fingerprint: String::new(),
                rule_id: format!("sca/{cve}"),
                category: Category::Dependency,
                title: format!("{} {} 存在已知漏洞 {cve}", d.name, d.version),
                severity: a.severity,
                cwe: a.cwe,
                owasp: "A06:2021".into(),
                file: d.manifest.clone(),
                line: d.line,
                message: format!("{}。{reach}。", a.summary.trim_end_matches(['.', '。'])),
                remediation: fix,
                snippet: format!("{} {}", d.name, d.version),
                trace: vec![],
                reachability: Some(d.reachability),
                evidence: d.evidence.clone(),
                call_chain: d.call_chain.clone(),
                incremental: false,
                infeasible: None,
            });
        }
    }
    (deps, findings)
}
