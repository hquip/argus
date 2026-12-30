//! Hard-coded credential detection: provider formats plus entropy-checked assignments.

use crate::{Category, Finding, Severity};
use regex::Regex;
use std::collections::BTreeSet;

struct Rule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    pattern: &'static str,
    /// Extension restriction; empty means every file.
    files: &'static [&'static str],
    /// Require the captured value to look random.
    min_entropy: f64,
}

const RULES: &[Rule] = &[
    Rule {
        id: "secret/private-key",
        title: "私钥文件内容",
        severity: Severity::Critical,
        pattern: r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/aws-access-key",
        title: "AWS Access Key",
        severity: Severity::Critical,
        pattern: r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/github-token",
        title: "GitHub Token",
        severity: Severity::Critical,
        pattern: r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/slack-token",
        title: "Slack Token",
        severity: Severity::High,
        pattern: r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/google-api-key",
        title: "Google API Key",
        severity: Severity::High,
        pattern: r"\b(AIza[0-9A-Za-z_\-]{35})\b",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/stripe-key",
        title: "Stripe 生产密钥",
        severity: Severity::Critical,
        pattern: r"\b([sr]k_live_[0-9A-Za-z]{20,})\b",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/jwt",
        title: "硬编码 JWT",
        severity: Severity::Medium,
        pattern: r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})",
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/connection-string",
        title: "连接串中的明文口令",
        severity: Severity::High,
        pattern: r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/"'@]*:([^@\s/"'${}<]{3,})@"#,
        files: &[],
        min_entropy: 0.0,
    },
    Rule {
        id: "secret/hardcoded-credential",
        title: "硬编码的口令或密钥",
        severity: Severity::High,
        pattern: r#"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)\w*["']?\]?\s*(?::=|=|:)\s*(?:\[\]byte\()?["'`]([^"'`\s]{8,})["'`]"#,
        files: &[],
        min_entropy: 2.8,
    },
    Rule {
        id: "secret/config-credential",
        title: "配置文件中的明文口令",
        severity: Severity::High,
        pattern: r#"(?i)^\s*[\w.\-]*(?:password|passwd|secret|token|api[_-]?key)[\w.\-]*\s*[=:]\s*([^\s"'${}<>]{8,})\s*$"#,
        files: &["properties", "yml", "yaml", "env", "ini", "conf", "toml"],
        min_entropy: 2.5,
    },
];

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let len = s.chars().count() as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn placeholder(v: &str) -> bool {
    let l = v.to_lowercase();
    [
        "example",
        "changeme",
        "change_me",
        "change-me",
        "your_",
        "your-",
        "xxxx",
        "****",
        "placeholder",
        "dummy",
        "<",
        "${",
        "{{",
        "process.env",
        "os.getenv",
        "http://",
        "https://",
    ]
    .iter()
    .any(|p| l.contains(p))
        || l.chars().collect::<BTreeSet<_>>().len() < 4
}

fn mask(secret: &str) -> String {
    let head: String = secret.chars().take(4).collect();
    format!("{head}••••••••")
}

/// Secret values found during a scan, used to scrub anything that gets stored.
/// (id, title, severity, regex) of every detector.
pub fn rules() -> impl Iterator<Item = (&'static str, &'static str, Severity, &'static str)> {
    RULES.iter().map(|r| (r.id, r.title, r.severity, r.pattern))
}

#[derive(Default)]
pub struct Redactions(BTreeSet<String>);

impl Redactions {
    pub fn insert(&mut self, secret: String) {
        self.0.insert(secret);
    }

    pub fn apply(&self, text: &mut String) {
        // longest first, so that a secret containing another is masked whole
        let mut values: Vec<_> = self.0.iter().collect();
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        for v in values {
            if text.contains(v.as_str()) {
                *text = text.replace(v.as_str(), &mask(v));
            }
        }
    }
}

pub fn scan(files: &[(String, String)]) -> (Vec<Finding>, Redactions) {
    let compiled: Vec<_> = RULES
        .iter()
        .map(|r| (r, Regex::new(r.pattern).expect("built-in secret regex")))
        .collect();
    let mut out = Vec::new();
    let mut redactions = Redactions::default();
    for (path, text) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        if matches!(
            name,
            "package-lock.json" | "Cargo.lock" | "go.sum" | "yarn.lock" | "pnpm-lock.yaml"
        ) {
            continue;
        }
        let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let mut matched = false;
            for (rule, re) in &compiled {
                if !rule.files.is_empty() && !rule.files.contains(&ext) {
                    continue;
                }
                for caps in re.captures_iter(line) {
                    let Some(value) = caps.get(1).map(|m| m.as_str()) else {
                        continue;
                    };
                    let generic = rule.min_entropy > 0.0;
                    if generic
                        && (matched || entropy(value) < rule.min_entropy || placeholder(value))
                    {
                        continue;
                    }
                    if rule.id == "secret/private-key" {
                        // redact the key body, not only the header
                        for body in lines.iter().skip(i + 1) {
                            if body.contains("-----END") {
                                break;
                            }
                            if body.trim().len() >= 16 {
                                redactions.0.insert(body.trim().to_string());
                            }
                        }
                    } else {
                        redactions.0.insert(value.to_string());
                    }
                    matched = true;
                    out.push(Finding {
                        fingerprint: String::new(),
                        rule_id: rule.id.into(),
                        category: Category::Secret,
                        title: rule.title.into(),
                        severity: rule.severity,
                        cwe: "CWE-798".into(),
                        owasp: "A07:2021".into(),
                        file: path.clone(),
                        line: i + 1,
                        message: format!("{}（熵值 {:.1}）", rule.title, entropy(value)),
                        remediation:
                            "立即轮换该凭据，改由环境变量或密钥管理服务注入，并清理版本历史。"
                                .into(),
                        snippet: line.trim().chars().take(300).collect(),
                        trace: vec![],
                        reachability: None,
                        evidence: vec![],
                        call_chain: vec![],
                        incremental: false,
                    });
                }
            }
        }
    }
    (out, redactions)
}
