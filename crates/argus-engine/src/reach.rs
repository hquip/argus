//! Which dependencies does the project's own code refer to?
//!
//! A package is only called unreachable when it is a direct dependency, the names it is
//! imported by are known, and there is source code that could have imported it.

use crate::patterns::is_comment;
use crate::sca::{Dependency, Evidence, Reachability};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;

const MAX_EVIDENCE: usize = 3;

/// PyPI distributions whose import names are known.
const PYTHON_MODULES: &[(&str, &str)] = &[
    ("beautifulsoup4", "bs4"),
    ("django", "django"),
    ("flask", "flask"),
    ("jinja2", "jinja2"),
    ("numpy", "numpy"),
    ("opencv-python", "cv2"),
    ("pillow", "PIL"),
    ("pycryptodome", "Crypto"),
    ("pyjwt", "jwt"),
    ("pyyaml", "yaml"),
    ("python-dateutil", "dateutil"),
    ("requests", "requests"),
    ("scikit-learn", "sklearn"),
];

/// Maven artifacts that are normally used by importing them, and their packages.
const JAVA_PACKAGES: &[(&str, &str)] = &[
    ("com.alibaba:fastjson", "com.alibaba.fastjson"),
    ("org.apache.commons:commons-text", "org.apache.commons.text"),
    (
        "org.apache.logging.log4j:log4j-core",
        "org.apache.logging.log4j",
    ),
];

/// What to look for, and whether finding nothing means something.
struct Probe {
    extensions: &'static [&'static str],
    pattern: String,
    conclusive: bool,
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn sibling<'a>(files: &'a [(String, String)], manifest: &str, name: &str) -> Option<&'a str> {
    files
        .iter()
        .find(|(p, _)| parent(p) == parent(manifest) && p.rsplit('/').next() == Some(name))
        .map(|(_, t)| t.as_str())
}

/// Names listed under the given keys of a JSON object.
fn keys(v: &Value, sections: &[&str]) -> HashSet<String> {
    sections
        .iter()
        .filter_map(|s| v[*s].as_object())
        .flat_map(|o| o.keys().cloned())
        .collect()
}

/// Dependencies declared by any Cargo.toml, minus renamed ones.
fn cargo_direct(files: &[(String, String)]) -> HashSet<String> {
    let header =
        Regex::new(r"^\[(?:.*\.)?(?:dev-|build-)?dependencies(?:\.([\w\-]+))?\]").expect("regex");
    let entry = Regex::new(r"^([\w\-]+)(?:\.\w+)?\s*=").expect("regex");
    let mut out = HashSet::new();
    let mut renamed = HashSet::new();
    for (path, text) in files {
        if path.rsplit('/').next() != Some("Cargo.toml") {
            continue;
        }
        let mut inside = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                let found = header.captures(line);
                if let Some(name) = found.as_ref().and_then(|c| c.get(1)) {
                    out.insert(name.as_str().to_string());
                }
                inside = found.is_some_and(|c| c.get(1).is_none());
            } else if inside {
                if let Some(c) = entry.captures(line) {
                    out.insert(c[1].to_string());
                    if line.contains("package") {
                        renamed.insert(c[1].to_string());
                    }
                }
            }
        }
    }
    out.retain(|n| !renamed.contains(n));
    out
}

fn probe(d: &Dependency, files: &[(String, String)], cargo: &HashSet<String>) -> Option<Probe> {
    let name = regex::escape(&d.name);
    let probe = |extensions, pattern, conclusive| {
        Some(Probe {
            extensions,
            pattern,
            conclusive,
        })
    };
    match d.ecosystem.as_str() {
        "Go" => {
            let indirect = sibling(files, &d.manifest, "go.mod")
                .and_then(|t| t.lines().nth(d.line.saturating_sub(1)))
                .is_some_and(|l| l.contains("// indirect"));
            probe(
                &["go"],
                format!(r#"^\s*(?:import\s+)?(?:[\w.]+\s+)?"{name}(?:/[^"]*)?""#),
                !indirect,
            )
        }
        "npm" => {
            let json = |file| {
                sibling(files, &d.manifest, file)
                    .and_then(|t| serde_json::from_str::<Value>(t).ok())
            };
            const SECTIONS: &[&str] = &["dependencies", "devDependencies", "optionalDependencies"];
            let mut direct = json("package.json").map_or_else(HashSet::new, |v| keys(&v, SECTIONS));
            if let Some(lock) = json("package-lock.json") {
                direct.extend(keys(&lock["packages"][""], SECTIONS));
            }
            probe(
                &["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue"],
                format!(
                    r#"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']{name}(?:/[^"']*)?["']"#
                ),
                direct.contains(&d.name),
            )
        }
        "PyPI" => {
            let known = PYTHON_MODULES.iter().find(|m| m.0 == d.name);
            let module = known.map_or_else(|| d.name.replace('-', "_"), |m| m.1.to_string());
            let module = regex::escape(&module);
            probe(
                &["py"],
                format!(
                    r"^\s*(?:import\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*{module}\b|from\s+{module}[\s.])"
                ),
                known.is_some(),
            )
        }
        "Maven" => {
            let known = JAVA_PACKAGES.iter().find(|m| m.0 == d.name);
            let group = d.name.split(':').next().unwrap_or_default();
            let package = regex::escape(known.map_or(group, |m| m.1));
            probe(
                &["java", "kt", "kts", "scala"],
                format!(r"^\s*import\s+(?:static\s+)?{package}\.|\b{package}\.(?:\w+\.)*[A-Z]\w*"),
                known.is_some(),
            )
        }
        "crates.io" => {
            let krate = regex::escape(&d.name.replace('-', "_"));
            probe(
                &["rs"],
                format!(r"(?:\b(?:use|extern\s+crate)\s+(?:::)?{krate}\b|(?:^|[^\w:]){krate}::)"),
                cargo.contains(&d.name),
            )
        }
        "Packagist" => {
            let lock: Value =
                serde_json::from_str(sibling(files, &d.manifest, "composer.lock")?).ok()?;
            let namespaces: Vec<String> = ["packages", "packages-dev"]
                .iter()
                .flat_map(|k| lock[*k].as_array().into_iter().flatten())
                .filter(|p| p["name"].as_str() == Some(&d.name))
                .flat_map(|p| keys(&p["autoload"], &["psr-4", "psr-0"]))
                .map(|ns| regex::escape(ns.trim_end_matches('\\')))
                .filter(|ns| !ns.is_empty())
                .collect();
            if namespaces.is_empty() {
                return None;
            }
            let direct = sibling(files, &d.manifest, "composer.json")
                .and_then(|t| serde_json::from_str::<Value>(t).ok())
                .is_some_and(|v| keys(&v, &["require", "require-dev"]).contains(&d.name));
            let any = namespaces.join("|");
            probe(
                &["php"],
                format!(r"(?:\buse\s+\\?|\\)(?:{any})\\|\buse\s+\\?(?:{any})\b"),
                direct,
            )
        }
        "NuGet" => probe(
            &["cs"],
            format!(r"^\s*(?:global\s+)?using\s+(?:static\s+)?(?:\w+\s*=\s*)?{name}[.;]"),
            d.name == "Newtonsoft.Json",
        ),
        _ => None,
    }
}

pub fn analyze(deps: &mut [Dependency], files: &[(String, String)]) {
    let cargo = cargo_direct(files);
    for d in deps {
        let Some(probe) = probe(d, files, &cargo) else {
            continue;
        };
        let Ok(pattern) = Regex::new(&probe.pattern) else {
            continue;
        };
        // only code belonging to the manifest's project counts
        let root = parent(&d.manifest);
        let mut searched = false;
        for (path, text) in files {
            let inside = root.is_empty()
                || path
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'));
            let source = path
                .rsplit_once('.')
                .is_some_and(|(_, e)| probe.extensions.contains(&e));
            if !inside || !source {
                continue;
            }
            searched = true;
            let found = text
                .lines()
                .enumerate()
                .filter(|(_, l)| !is_comment(path, l) && pattern.is_match(l))
                .map(|(i, l)| Evidence {
                    file: path.clone(),
                    line: i + 1,
                    code: l.trim().chars().take(300).collect(),
                });
            let room = MAX_EVIDENCE - d.evidence.len();
            d.evidence.extend(found.take(room));
            if d.evidence.len() == MAX_EVIDENCE {
                break;
            }
        }
        d.reachability = if !d.evidence.is_empty() {
            Reachability::Reachable
        } else if searched && probe.conclusive {
            Reachability::Unreachable
        } else {
            Reachability::Unknown
        };
    }
}
