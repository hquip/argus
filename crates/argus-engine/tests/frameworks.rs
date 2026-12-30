//! Multi-file web framework fixtures: every planted flow is found, sanitized twins are not.

use argus_engine::{scan, Category, Options, Reachability, ScanResult};
use std::collections::BTreeSet;
use std::path::Path;

fn fixtures(name: &str) -> ScanResult {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/frameworks")
        .join(name);
    scan(&dir, Options::default()).unwrap()
}

/// `(rule, sink file, sink line)` of every taint finding.
fn flows(r: &ScanResult) -> BTreeSet<(String, String, usize)> {
    r.findings
        .iter()
        .filter(|f| f.category == Category::Taint)
        .map(|f| {
            let rule = f.rule_id.trim_start_matches("taint/");
            (rule.to_string(), f.file.clone(), f.line)
        })
        .collect()
}

fn check(name: &str, want: &[(&str, &str, usize)]) -> ScanResult {
    let r = fixtures(name);
    let want = want
        .iter()
        .map(|(rule, file, line)| (rule.to_string(), file.to_string(), *line))
        .collect();
    assert_eq!(flows(&r), want, "{name}");
    r
}

#[test]
fn spring_boot() {
    let r = check(
        "spring",
        &[
            ("sql-injection", "UserService.java", 15),
            ("path-traversal", "UserService.java", 19),
            ("command-injection", "UserService.java", 23),
            ("ssrf", "UserService.java", 27),
            ("sql-injection", "UserMapper.java", 6),
        ],
    );
    let sql = r
        .findings
        .iter()
        .find(|f| f.file == "UserService.java" && f.line == 15)
        .unwrap();
    let steps: Vec<_> = sql
        .trace
        .iter()
        .map(|s| (s.file.as_str(), s.line, s.function.as_str()))
        .collect();
    assert_eq!(
        steps,
        [
            ("UserController.java", 17, "UserController.search"),
            ("UserController.java", 18, "UserController.search"),
            ("UserService.java", 15, "UserService.findByName"),
        ]
    );
    assert!(sql.trace.iter().all(|s| !s.code.is_empty()));
}

#[test]
fn gin_across_packages() {
    check(
        "gin",
        &[
            ("sql-injection", "store/store.go", 14),
            ("command-injection", "store/store.go", 18),
            ("path-traversal", "store/store.go", 22),
            ("ssrf", "store/store.go", 26),
        ],
    );
    // the same when the Go module is not at the root of the scanned tree
    let nested: Vec<_> = flows(&fixtures(""))
        .into_iter()
        .filter(|f| f.1.starts_with("gin/"))
        .collect();
    assert_eq!(nested.len(), 4, "{nested:?}");
}

#[test]
fn express() {
    let r = check(
        "express",
        &[
            ("xss", "routes/users.js", 7),
            ("open-redirect", "routes/users.js", 17),
            ("sql-injection", "services/users.js", 7),
            ("command-injection", "services/users.js", 11),
            ("path-traversal", "services/users.js", 15),
            ("ssrf", "services/users.js", 19),
        ],
    );
    let dep = |name: &str| r.dependencies.iter().find(|d| d.name == name).unwrap();
    let axios = dep("axios");
    assert_eq!(axios.reachability, Reachability::Reachable);
    let last = axios.call_chain.last().unwrap();
    assert_eq!((last.file.as_str(), last.line), ("services/users.js", 19));
    assert_eq!(dep("lodash").reachability, Reachability::Unreachable);
}

#[test]
fn fastify_and_koa() {
    check(
        "fastify",
        &[
            ("command-injection", "tools.js", 5),
            ("code-injection", "tools.js", 9),
        ],
    );
    check(
        "koa",
        &[("xss", "routes.js", 7), ("sql-injection", "repo.js", 3)],
    );
}

#[test]
fn django() {
    check(
        "django",
        &[
            ("xss", "shop/views.py", 8),
            ("sql-injection", "shop/services.py", 9),
            ("sql-injection", "shop/services.py", 10),
            ("unsafe-deserialization", "shop/services.py", 14),
        ],
    );
}

#[test]
fn flask_and_fastapi() {
    check(
        "flask",
        &[
            ("template-injection", "app.py", 13),
            ("command-injection", "helpers.py", 11),
            ("code-injection", "helpers.py", 15),
            ("ssrf", "helpers.py", 19),
        ],
    );
    check(
        "fastapi",
        &[
            ("sql-injection", "app/repo.py", 11),
            ("command-injection", "app/repo.py", 15),
        ],
    );
}

#[test]
fn jdk_http_server() {
    let dir = std::env::temp_dir().join(format!("argus-httpexchange-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("Ping.java"),
        r#"import com.sun.net.httpserver.HttpExchange;

class Ping {
    void handle(HttpExchange exchange) throws Exception {
        String host = exchange.getRequestURI().getQuery();
        Runtime.getRuntime().exec("ping " + host);
        Runtime.getRuntime().exec("echo " + exchange.getRequestMethod());
    }
}
"#,
    )
    .unwrap();
    let r = scan(&dir, Options::default()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let want = ("command-injection".to_string(), "Ping.java".to_string(), 6);
    assert_eq!(flows(&r), BTreeSet::from([want]));
}
