use argus_engine::{scan, Category, Finding, Options, ScanResult};
use std::path::PathBuf;

fn workspace(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("argus-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (path, content) in files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    root
}

fn run(name: &str, files: &[(&str, &str)]) -> ScanResult {
    let root = workspace(name, files);
    let result = scan(&root, Options::default()).unwrap();
    std::fs::remove_dir_all(root).unwrap();
    result
}

fn has<'a>(r: &'a ScanResult, rule: &str, file: &str, line: usize) -> Option<&'a Finding> {
    r.findings
        .iter()
        .find(|f| f.rule_id == rule && f.file.ends_with(file) && f.line == line)
}

fn demo() -> ScanResult {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/demo-app");
    scan(&root, Options::default()).unwrap()
}

#[test]
fn demo_app_taint_findings_are_exactly_the_planted_ones() {
    let r = demo();
    let mut got: Vec<String> = r
        .findings
        .iter()
        .filter(|f| f.category == Category::Taint)
        .map(|f| format!("{} {}:{}", &f.rule_id[6..], f.file, f.line))
        .collect();
    got.sort();
    let mut want: Vec<String> = [
        "command-injection go/main.go:27",
        "path-traversal go/main.go:33",
        "ssrf go/main.go:48",
        "sql-injection go/store/users.go:16",
        "sql-injection java/UserRepository.java:10",
        "path-traversal java/UserController.java:32",
        "xss java/UserController.java:37",
        "unsafe-deserialization java/UserController.java:41",
        "open-redirect java/UserController.java:45",
        "path-traversal python/app.py:14",
        "sql-injection python/app.py:23",
        "command-injection python/app.py:31",
        "ssrf python/app.py:37",
        "unsafe-deserialization python/app.py:42",
        "template-injection python/app.py:49",
        "sql-injection web/server.ts:12",
        "command-injection web/server.ts:16",
        "path-traversal web/server.ts:20",
        "xss web/server.ts:25",
        "code-injection web/server.ts:29",
        "buffer-overflow c/server.c:18",
        "command-injection c/server.c:9",
        "command-injection cpp/report.cpp:12",
        "command-injection csharp/UsersController.cs:29",
        "command-injection kotlin/UserController.kt:27",
        "command-injection php/index.php:10",
        "command-injection rust/handlers.rs:16",
        "format-string c/server.c:21",
        "open-redirect csharp/UsersController.cs:42",
        "path-traversal c/server.c:25",
        "path-traversal cpp/report.cpp:26",
        "path-traversal csharp/UsersController.cs:38",
        "path-traversal kotlin/UserController.kt:22",
        "path-traversal php/index.php:16",
        "path-traversal rust/handlers.rs:22",
        "sql-injection csharp/UsersController.cs:21",
        "sql-injection kotlin/UserController.kt:16",
        "sql-injection php/repository.php:15",
        "unsafe-deserialization php/index.php:18",
        "xss php/index.php:13",
        "xss rust/handlers.rs:26",
    ]
    .map(String::from)
    .to_vec();
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn interprocedural_trace_crosses_files() {
    let r = demo();
    let f = has(&r, "taint/sql-injection", "store/users.go", 16).unwrap();
    assert_eq!(f.trace.first().unwrap().file, "go/main.go");
    assert_eq!(f.trace.first().unwrap().kind, "source");
    assert_eq!(f.trace.last().unwrap().kind, "sink");
    assert!(f.trace.iter().any(|s| s.kind == "call"));
}

#[test]
fn secrets_are_redacted_everywhere_they_are_stored() {
    let r = demo();
    assert!(has(&r, "secret/aws-access-key", "application.properties", 4).is_some());
    assert!(has(&r, "secret/connection-string", "go/main.go", 53).is_some());
    let stored = serde_json::to_string(&r).unwrap();
    for secret in [
        "AKIAIOSFODNN7EXAMPLE",
        "S3cr3t-Pg-91xQ",
        "Zx9!kQ2mWp7#Lr4",
        "q8Zr2LmV7xKp4TnB9wYc",
    ] {
        assert!(!stored.contains(secret), "{secret} leaked");
    }
}

#[test]
fn dependencies_and_patterns() {
    let r = demo();
    assert!(has(&r, "sca/CVE-2021-44228", "pom.xml", 10).is_some());
    assert!(has(&r, "sca/CVE-2021-23337", "package-lock.json", 6).is_some());
    assert!(has(&r, "pattern/tls-verify-disabled", "users.go", 27).is_some());
    assert!(has(&r, "pattern/docker-latest", "Dockerfile", 1).is_some());
}

#[test]
fn what_a_read_returns_is_not_the_path_that_named_it() {
    let r = demo();
    assert!(has(&r, "taint/xss", "server.ts", 21).is_none());
}

#[test]
fn sanitizers_and_branches() {
    let r = run(
        "sanitize",
        &[(
            "a.py",
            r#"import os, shlex
from flask import request

def safe():
    os.system("ping " + shlex.quote(request.args.get("h")))

def quote_does_not_cover_sql(cursor):
    cursor.execute("select " + shlex.quote(request.args.get("h")))

def one_branch(flag):
    h = request.args.get("h")
    if flag:
        h = "localhost"
    os.system(h)

def both_branches(flag):
    h = request.args.get("h")
    if flag:
        h = "a"
    else:
        h = "b"
    os.system(h)
"#,
        )],
    );
    let lines: Vec<usize> = r.findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, vec![8, 14]);
}

#[test]
fn gin_binding_and_struct_field_receivers() {
    let r = run(
        "gin",
        &[(
            "a.go",
            r#"package a
import (
	"database/sql"
	"github.com/gin-gonic/gin"
)
type H struct{ store *sql.DB }
type Q struct{ Name string }
func (h *H) Find(c *gin.Context) {
	var q Q
	c.ShouldBindJSON(&q)
	h.store.Query("select * from t where n='" + q.Name + "'")
}
"#,
        )],
    );
    assert!(
        has(&r, "taint/sql-injection", "a.go", 11).is_some(),
        "{:#?}",
        r.findings
    );
}

#[test]
fn recursion_and_malformed_input_terminate() {
    let deep = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    let r = run(
        "deep",
        &[
            ("deep.py", deep.as_str()),
            (
                "loop.py",
                "def f(a):\n    return g(a)\ndef g(a):\n    return f(a)\n",
            ),
            ("broken.java", "class { void ( { ;;; "),
        ],
    );
    assert!(r.findings.is_empty());
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    let root = workspace("symlink", &[("ok.txt", "hello")]);
    let outside = workspace(
        "outside",
        &[("s.properties", "db.password=Zx9!kQ2mWp7#Lr4\n")],
    );
    std::os::unix::fs::symlink(&outside, root.join("dir")).unwrap();
    std::os::unix::fs::symlink(outside.join("s.properties"), root.join("f.properties")).unwrap();
    let r = scan(&root, Options::default()).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.stats.files, 1);
}

#[test]
fn fingerprints_survive_unrelated_edits() {
    let code = "from flask import request\nimport os\ndef f():\n    os.system(request.args['c'])\n";
    let a = run("fp-a", &[("a.py", code)]);
    let b = run("fp-b", &[("a.py", &format!("# new header\n{code}"))]);
    assert_eq!(a.findings[0].fingerprint, b.findings[0].fingerprint);
}

#[test]
fn sarif_is_well_formed_and_marks_suppressions() {
    let r = demo();
    let fp = r.findings[0].fingerprint.clone();
    let doc =
        argus_engine::sarif::export(&r.findings, &[(fp, "false positive".to_string())].into());
    assert_eq!(doc["version"], "2.1.0");
    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), r.findings.len());
    assert_eq!(
        results
            .iter()
            .filter(|x| x.get("suppressions").is_some())
            .count(),
        1
    );
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    for res in results {
        assert_eq!(
            rules[res["ruleIndex"].as_u64().unwrap() as usize]["id"],
            res["ruleId"]
        );
    }
}
