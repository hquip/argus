//! CycloneDX 1.5 and SPDX 2.3 exports of the dependency inventory.

use crate::{Category, Dependency, Finding, Reachability, Severity};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub struct Subject<'a> {
    pub name: &'a str,
    /// RFC 3339.
    pub timestamp: &'a str,
}

pub fn rfc3339(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's civil-from-days, for dates after 1970
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn purl(d: &Dependency) -> String {
    let kind = match d.ecosystem.as_str() {
        "Go" => "golang",
        "npm" => "npm",
        "PyPI" => "pypi",
        "Maven" => "maven",
        "crates.io" => "cargo",
        "Packagist" => "composer",
        "NuGet" => "nuget",
        _ => "generic",
    };
    let separator = if d.ecosystem == "Maven" { ':' } else { '/' };
    let name: Vec<String> = d.name.split(separator).map(encode).collect();
    let mut name = name.join("/");
    if d.ecosystem == "PyPI" {
        name = name.to_lowercase().replace('_', "-");
    }
    let mut out = format!("pkg:{kind}/{name}");
    if !d.version.is_empty() {
        let v = if d.ecosystem == "Go" {
            format!("v{}", d.version)
        } else {
            d.version.clone()
        };
        out.push_str(&format!("@{}", encode(&v)));
    }
    out
}

fn reachability(r: Reachability) -> &'static str {
    match r {
        Reachability::Reachable => "reachable",
        Reachability::Unreachable => "unreachable",
        Reachability::Unknown => "unknown",
    }
}

/// One component per package URL; a package listed by two manifests appears once.
fn components(deps: &[Dependency]) -> BTreeMap<String, Vec<&Dependency>> {
    let mut out: BTreeMap<String, Vec<&Dependency>> = BTreeMap::new();
    for d in deps {
        out.entry(purl(d)).or_default().push(d);
    }
    out
}

/// The most exposed state among a component's occurrences.
fn overall(found: &[&Dependency]) -> Reachability {
    [Reachability::Reachable, Reachability::Unknown]
        .into_iter()
        .find(|r| found.iter().any(|d| d.reachability == *r))
        .unwrap_or(Reachability::Unreachable)
}

fn advisories<'a>(findings: &'a [Finding], d: &Dependency) -> impl Iterator<Item = &'a Finding> {
    let (manifest, line) = (d.manifest.clone(), d.line);
    let ids = d.advisories.clone();
    findings.iter().filter(move |f| {
        f.category == Category::Dependency
            && f.file == manifest
            && f.line == line
            && f.rule_id
                .strip_prefix("sca/")
                .is_some_and(|id| ids.iter().any(|a| a == id))
    })
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// Stable for the same subject and inventory.
fn uuid(subject: &Subject, deps: &[Dependency]) -> String {
    let mut hash = Sha256::new();
    hash.update(subject.name);
    hash.update(subject.timestamp);
    deps.iter().for_each(|d| hash.update(purl(d)));
    let mut b = hash.finalize();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b[..16].iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

pub fn cyclonedx(subject: &Subject, deps: &[Dependency], findings: &[Finding]) -> Value {
    let mut list = Vec::new();
    let mut vulnerabilities: BTreeMap<String, Value> = BTreeMap::new();
    for (purl, found) in components(deps) {
        let d = found[0];
        let mut properties =
            vec![json!({"name": "argus:reachability", "value": reachability(overall(&found))})];
        for d in &found {
            properties.push(
                json!({"name": "argus:manifest", "value": format!("{}:{}", d.manifest, d.line)}),
            );
            for s in &d.call_chain {
                properties.push(json!({
                    "name": "argus:callChain",
                    "value": format!("{}:{} {}", s.file, s.line, s.function),
                }));
            }
        }
        let mut component = json!({
            "type": "library",
            "bom-ref": purl,
            "name": d.name,
            "version": d.version,
            "purl": purl,
            "properties": properties,
        });
        if let Some(license) = &d.license {
            // a free-form declaration is carried as a name, which needs no SPDX validation
            component["licenses"] = json!([{"license": {"name": license}}]);
        }
        list.push(component);
        for f in found.iter().flat_map(|d| advisories(findings, d)) {
            let id = f.rule_id.trim_start_matches("sca/").to_string();
            let entry = vulnerabilities.entry(id.clone()).or_insert_with(|| {
                json!({
                    "bom-ref": format!("vuln-{id}"),
                    "id": id,
                    "ratings": [{"severity": severity(f.severity)}],
                    "description": f.message,
                    "recommendation": f.remediation,
                    "affects": [],
                    "properties": [{
                        "name": "argus:reachability",
                        "value": reachability(overall(&found)),
                    }],
                })
            });
            if let Some(affects) = entry["affects"].as_array_mut() {
                let reference = json!({"ref": purl});
                if !affects.contains(&reference) {
                    affects.push(reference);
                }
            }
        }
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid(subject, deps)),
        "version": 1,
        "metadata": {
            "timestamp": subject.timestamp,
            "tools": {"components": [{
                "type": "application", "name": "Argus", "version": env!("CARGO_PKG_VERSION"),
            }]},
            "component": {"type": "application", "bom-ref": "root", "name": subject.name},
        },
        "components": list,
        "vulnerabilities": vulnerabilities.into_values().collect::<Vec<_>>(),
    })
}

pub fn spdx(subject: &Subject, deps: &[Dependency], findings: &[Finding]) -> Value {
    let mut packages = vec![json!({
        "SPDXID": "SPDXRef-root",
        "name": subject.name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
    })];
    let mut relationships = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-root",
    })];
    for (i, (purl, found)) in components(deps).into_iter().enumerate() {
        let d = found[0];
        let id = format!("SPDXRef-Package-{i}");
        let mut refs = vec![json!({
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        })];
        for f in found.iter().flat_map(|d| advisories(findings, d)) {
            let advisory = f.rule_id.trim_start_matches("sca/");
            let reference = json!({
                "referenceCategory": "SECURITY",
                "referenceType": "advisory",
                "referenceLocator": format!("https://osv.dev/vulnerability/{}", encode(advisory)),
                "comment": format!("severity: {}", severity(f.severity)),
            });
            if !refs.contains(&reference) {
                refs.push(reference);
            }
        }
        // lock files hold whatever the author typed, which SPDX would reject if malformed
        let license = d.license.as_deref().filter(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-.+".contains(c))
        });
        packages.push(json!({
            "SPDXID": id,
            "name": d.name,
            "versionInfo": d.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseDeclared": license.unwrap_or("NOASSERTION"),
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": format!("argus:reachability={}", reachability(overall(&found))),
            "externalRefs": refs,
        }));
        relationships.push(json!({
            "spdxElementId": "SPDXRef-root",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": id,
        }));
    }
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": subject.name,
        "documentNamespace": format!("https://argus.local/spdx/{}", uuid(subject, deps)),
        "creationInfo": {
            "created": subject.timestamp,
            "creators": [format!("Tool: Argus-{}", env!("CARGO_PKG_VERSION"))],
        },
        "packages": packages,
        "relationships": relationships,
    })
}
