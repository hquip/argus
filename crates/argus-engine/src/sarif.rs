//! SARIF 2.1.0 serialisation.

use crate::{Finding, Severity};
use serde_json::{json, Value};
use std::collections::HashMap;

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// GitHub code scanning ranks results by this property.
fn score(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "2.0",
    }
}

fn uri(path: &str) -> String {
    path.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn location(file: &str, line: usize, snippet: &str) -> Value {
    json!({
        "physicalLocation": {
            "artifactLocation": { "uri": uri(file), "uriBaseId": "SRCROOT" },
            "region": { "startLine": line.max(1), "snippet": { "text": snippet } }
        }
    })
}

/// `dismissed` maps a fingerprint to the reason a reviewer gave for suppressing it.
pub fn export(findings: &[Finding], dismissed: &HashMap<String, String>) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut index: HashMap<&str, usize> = HashMap::new();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let rule = *index.entry(f.rule_id.as_str()).or_insert_with(|| {
                rules.push(json!({
                    "id": f.rule_id,
                    "shortDescription": { "text": f.title },
                    "help": { "text": f.remediation },
                    "defaultConfiguration": { "level": level(f.severity) },
                    "properties": {
                        "security-severity": score(f.severity),
                        "tags": ["security", f.cwe, f.owasp]
                    }
                }));
                rules.len() - 1
            });
            let mut result = json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule,
                "level": level(f.severity),
                "message": { "text": f.message },
                "locations": [location(&f.file, f.line, &f.snippet)],
                "partialFingerprints": { "argus/v1": f.fingerprint }
            });
            if !f.trace.is_empty() {
                let steps: Vec<Value> = f
                    .trace
                    .iter()
                    .map(|s| {
                        let mut loc = location(&s.file, s.line, &s.code);
                        loc["message"] = json!({ "text": s.note });
                        json!({ "location": loc })
                    })
                    .collect();
                result["codeFlows"] = json!([{ "threadFlows": [{ "locations": steps }] }]);
            }
            result["properties"] = json!({ "category": f.category });
            if let Some(reach) = f.reachability {
                result["properties"]["reachability"] = json!(reach);
            }
            if !f.evidence.is_empty() {
                let places: Vec<Value> = f
                    .evidence
                    .iter()
                    .map(|e| location(&e.file, e.line, &e.code))
                    .collect();
                result["relatedLocations"] = json!(places);
            }
            if let Some(reason) = dismissed.get(&f.fingerprint) {
                result["suppressions"] =
                    json!([{ "kind": "external", "status": "accepted", "justification": reason }]);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Argus",
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "rules": rules
            }},
            "results": results
        }]
    })
}
