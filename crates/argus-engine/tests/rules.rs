use argus_engine::*;
use std::collections::HashSet;

const PATTERN: &str = "
id: custom/no-todo-password
title: 硬编码的测试口令
severity: low
cwe: CWE-798
languages: [python]
pattern: 'password\\s*=\\s*\"test'
pattern-not: 'noqa'
message: 测试口令不要提交
";

const TAINT: &str = "
id: custom/audit-log-injection
title: 外部输入写入审计日志
kind: taint
severity: medium
languages: [python, php]
sinks: [audit.write]
sanitizers: [scrub]
argument: 0
";

fn scan_with(name: &str, code: &str, rules: RuleSet) -> ScanResult {
    let root = std::env::temp_dir().join(format!("argus-rules-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.py"), code).unwrap();
    let result = scan(
        &root,
        Options {
            rules,
            ..Default::default()
        },
    )
    .unwrap();
    std::fs::remove_dir_all(root).unwrap();
    result
}

const CODE: &str = "from flask import request
password = \"test123\"
password = \"test\"  # noqa
def f():
    name = request.args.get('n')
    audit.write(name)
    audit.write(scrub(name))
    audit.write('x', name)
    eval(name)
";

#[test]
fn custom_rules_and_switches_apply_to_scans() {
    let custom = vec![parse_rule(PATTERN).unwrap(), parse_rule(TAINT).unwrap()];
    let rules = RuleSet {
        custom: custom.clone(),
        disabled: HashSet::new(),
    };
    let r = scan_with("on", CODE, rules);
    let lines = |r: &ScanResult, id: &str| -> Vec<usize> {
        r.findings
            .iter()
            .filter(|f| f.rule_id == id)
            .map(|f| f.line)
            .collect()
    };
    assert_eq!(lines(&r, "custom/no-todo-password"), [2]);
    assert_eq!(lines(&r, "custom/audit-log-injection"), [6]);
    assert_eq!(lines(&r, "taint/code-injection"), [9]);
    let found = r
        .findings
        .iter()
        .find(|f| f.rule_id == "custom/audit-log-injection")
        .unwrap();
    assert_eq!(found.title, "外部输入写入审计日志");
    assert_eq!(found.severity, Severity::Medium);

    let disabled = [
        "custom/no-todo-password",
        "custom/audit-log-injection",
        "taint/code-injection",
    ];
    let rules = RuleSet {
        custom,
        disabled: disabled.iter().map(|s| s.to_string()).collect(),
    };
    let r = scan_with("off", CODE, rules);
    for id in disabled {
        assert!(lines(&r, id).is_empty(), "{id}");
    }
}

#[test]
fn disabling_a_secret_rule_still_redacts_the_secret() {
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
    let disabled = ["secret/github-token", "secret/hardcoded-credential"];
    let r = scan_with(
        "redact",
        &format!("token = \"{token}\"\n"),
        RuleSet {
            custom: vec![],
            disabled: disabled.iter().map(|s| s.to_string()).collect(),
        },
    );
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.files.values().all(|f| !f.contains(&token)));
}

#[test]
fn invalid_rules_are_rejected_with_a_reason() {
    let bad = [
        ("id: custom/x", "YAML"),
        (&PATTERN.replace("custom/", "pattern/"), "custom/"),
        (&PATTERN.replace("[python]", "[cobol]"), "cobol"),
        (&PATTERN.replace("[python]", "[]"), "languages"),
        (&PATTERN.replace("CWE-798", "798"), "CWE"),
        (&PATTERN.replace("password\\s*=\\s*\"test", "("), "正则"),
        (&PATTERN.replace("password\\s*=\\s*\"test", "a*"), "空行"),
        (&PATTERN.replace("severity: low", "severity: huge"), "YAML"),
        (&format!("{PATTERN}unknown: 1\n"), "unknown"),
        (&format!("{PATTERN}sinks: [a]\n"), "taint"),
        (&TAINT.replace("sinks: [audit.write]", "sinks: []"), "sinks"),
        (&TAINT.replace("php", "dockerfile"), "dockerfile"),
    ];
    for (yaml, reason) in bad {
        let error = parse_rule(yaml).unwrap_err();
        assert!(error.contains(reason), "{yaml} -> {error}");
    }
}

#[test]
fn dry_runs_use_only_the_rule_under_test() {
    let spec = parse_rule(TAINT).unwrap();
    let found = dry_run(&spec, "python", CODE).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 6);
    let found = dry_run_builtin("taint/code-injection", "python", CODE).unwrap();
    assert_eq!(found.len(), 1);
    let found = dry_run_builtin("pattern/docker-latest", "dockerfile", "FROM node\n").unwrap();
    assert_eq!(found.len(), 1);
    assert!(dry_run_builtin("pattern/nope", "python", "").is_err());
    assert!(dry_run(&spec, "cobol", "").is_err());
}

#[test]
fn builtin_registry_is_complete_and_unique() {
    let rules = builtin_rules();
    let ids: HashSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), rules.len());
    for id in [
        "taint/sql-injection",
        "taint/format-string",
        "pattern/weak-hash",
        "secret/jwt",
    ] {
        assert!(ids.contains(id), "{id}");
    }
    let sql = rules
        .iter()
        .find(|r| r.id == "taint/sql-injection")
        .unwrap();
    for language in [
        "go",
        "java",
        "python",
        "javascript",
        "php",
        "c",
        "cpp",
        "csharp",
        "rust",
        "kotlin",
    ] {
        assert!(sql.languages.iter().any(|l| l == language), "{language}");
        assert!(sql.yaml.contains(&format!("  {language}: [")));
    }
}
