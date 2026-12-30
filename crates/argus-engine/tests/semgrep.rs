use argus_engine::*;
use std::collections::HashSet;
use std::io::Write;

const PACK: &str = r#"
rules:
  - id: java.lang.exec-call
    languages: [java]
    severity: ERROR
    message: 动态命令
    metadata:
      cwe: ["CWE-78: OS Command Injection"]
      owasp: ["A03:2021 - Injection"]
      references: [https://example.com/a]
    patterns:
      - pattern: Runtime.getRuntime().exec($CMD)
      - pattern-not: Runtime.getRuntime().exec("...")
  - id: py-loaders
    languages: [python]
    severity: WARNING
    message: unsafe load
    pattern-either:
      - pattern: yaml.load($X, ...)
      - pattern: pickle.loads(...)
  - id: py-safe-loader
    languages: [python]
    severity: INFO
    message: missing loader
    patterns:
      - pattern: yaml.load(...)
      - pattern-not: yaml.load(..., Loader=yaml.SafeLoader)
  - id: js-token
    languages: [javascript, typescript]
    severity: WARNING
    message: hardcoded
    patterns:
      - pattern-regex: 'token\s*=\s*"[^"]+"'
      - pattern-not-regex: 'token\s*=\s*"example'
  - id: go-exec
    languages: [go]
    severity: ERROR
    message: exec
    patterns:
      - pattern-inside: |
          func $F(...) {
              ...
          }
      - pattern: exec.Command($BIN, ...)
      - metavariable-regex:
          metavariable: $BIN
          regex: '"(sh|bash)"'
  - id: same-var
    languages: [python]
    severity: WARNING
    message: compare
    pattern: $X == $X
  - id: declared
    languages: [java]
    severity: WARNING
    message: random
    pattern: $R = new Random();
  - id: taint-mode
    languages: [python]
    severity: ERROR
    message: x
    mode: taint
    pattern-sources: [{pattern: input()}]
    pattern-sinks: [{pattern: eval(...)}]
  - id: compare
    languages: [python]
    severity: ERROR
    message: x
    patterns:
      - pattern: f($X)
      - metavariable-comparison: {metavariable: $X, comparison: $X > 1}
  - id: ruby-only
    languages: [ruby]
    severity: ERROR
    message: x
    pattern: foo
"#;

const JAVA: &str = "class A {
  void f(String c) throws Exception {
    Runtime.getRuntime().exec(c);
    Runtime.getRuntime().exec(\"ls\");
    java.util.Random r = new Random();
  }
}
";
const PY: &str = "import yaml, pickle
a = yaml.load(data, Loader=yaml.SafeLoader)
b = yaml.load(data)
c = pickle.loads(blob)
if user == user:
    pass
if user == admin:
    pass
";
const JS: &str = "let token = \"abc\";\nlet other_token = \"example\";\n";
const GO: &str = "package main
func run(a string) {
\texec.Command(\"sh\", \"-c\", a)
\texec.Command(\"ls\", a)
}
";

fn pack() -> semgrep::Pack {
    semgrep::read_pack("pack.yaml", PACK.as_bytes()).unwrap()
}

fn found(rules: Vec<RuleSpec>) -> Vec<(String, String, usize)> {
    let root = std::env::temp_dir().join(format!("argus-semgrep-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    for (name, code) in [("A.java", JAVA), ("a.py", PY), ("a.ts", JS), ("m.go", GO)] {
        std::fs::write(root.join(name), code).unwrap();
    }
    let options = Options {
        rules: RuleSet {
            custom: rules,
            disabled: HashSet::new(),
        },
        ..Default::default()
    };
    let result = scan(&root, options).unwrap();
    std::fs::remove_dir_all(root).unwrap();
    let mut out: Vec<_> = result
        .findings
        .into_iter()
        .filter_map(|f| {
            let id = f.rule_id.strip_prefix("semgrep/")?.to_string();
            Some((id, f.file, f.line))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn semgrep_rules_match_the_syntax_tree() {
    let pack = pack();
    let rules = pack
        .rules
        .iter()
        .map(|(_, yaml)| parse_rule(yaml).unwrap())
        .collect();
    let hit = |id: &str, file: &str, line| (id.to_string(), file.to_string(), line);
    assert_eq!(
        found(rules),
        [
            hit("declared", "A.java", 5),
            hit("go-exec", "m.go", 3),
            hit("java.lang.exec-call", "A.java", 3),
            hit("js-token", "a.ts", 1),
            hit("py-loaders", "a.py", 2),
            hit("py-loaders", "a.py", 3),
            hit("py-loaders", "a.py", 4),
            hit("py-safe-loader", "a.py", 3),
            hit("same-var", "a.py", 5),
        ]
    );
}

#[test]
fn unsupported_rules_are_reported_and_skipped() {
    let pack = pack();
    let why = |id: &str| {
        let skipped = pack.skipped.iter().find(|s| s.id == id);
        skipped.unwrap_or_else(|| panic!("{id}")).reason.clone()
    };
    assert_eq!((pack.rules.len(), pack.skipped.len()), (7, 3));
    assert!(why("taint-mode").contains("mode: taint"));
    assert!(
        why("compare").contains("metavariable-comparison"),
        "{}",
        why("compare")
    );
    assert!(why("ruby-only").contains("ruby"));
    let spec = parse_rule(&pack.rules[0].1).unwrap();
    assert_eq!(spec.id, "semgrep/java.lang.exec-call");
    assert_eq!(
        (spec.cwe.as_str(), spec.owasp.as_str()),
        ("CWE-78", "A03:2021")
    );
    assert_eq!(spec.severity, Severity::High);
    assert!(spec.remediation.contains("https://example.com/a"));
    let dry = dry_run(&spec, "java", JAVA).unwrap();
    assert_eq!(dry.iter().map(|f| f.line).collect::<Vec<_>>(), [3]);
}

#[test]
fn zip_packs_import_every_rule_file() {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, text) in [
        ("rules/java/a.yaml", PACK),
        ("rules/broken.yml", "rules: ["),
        ("rules/a.test.yaml", PACK),
        ("README.md", "ignored"),
    ] {
        zip.start_file(name, options).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    let data = zip.finish().unwrap().into_inner();
    let pack = semgrep::read_pack("pack.zip", &data).unwrap();
    assert_eq!(pack.rules.len(), 7);
    assert!(pack.skipped.iter().any(|s| s.file == "rules/broken.yml"));
    assert!(semgrep::read_pack("x.zip", b"PK nonsense").is_err());
}
