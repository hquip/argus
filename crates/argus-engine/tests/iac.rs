use argus_engine::{sarif, scan, Category, Options, Reachability, ScanResult};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn tree(name: &str, files: &[(&str, &str)]) -> ScanResult {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("argus-iac-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, text) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let result = scan(&dir, Options::default()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    result
}

fn iac(r: &ScanResult) -> Vec<(String, usize)> {
    let mut out: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.category == Category::Iac)
        .map(|f| (f.rule_id.trim_start_matches("iac/").to_string(), f.line))
        .collect();
    out.sort();
    out
}

fn expected(list: &[(&str, usize)]) -> Vec<(String, usize)> {
    let mut out: Vec<_> = list.iter().map(|(r, l)| (r.to_string(), *l)).collect();
    out.sort();
    out
}

#[test]
fn dockerfile_checks_follow_stages_and_continuations() {
    let bad = tree(
        "docker-bad",
        &[(
            "Dockerfile",
            "FROM node:20 AS build\nUSER node\nFROM ubuntu\nARG API_TOKEN=abc123def\n\
             ENV MODE prod\nRUN apt-get update && \\\n    wget -qO- http://x.test/i | sudo bash\n\
             ADD http://x.test/a.tgz /a\nCOPY --chmod=777 a /a\n",
        )],
    );
    assert_eq!(
        iac(&bad),
        expected(&[
            ("docker-latest", 3),
            ("docker-root-user", 3),
            ("docker-env-secret", 4),
            ("docker-curl-pipe", 6),
            ("docker-add-url", 8),
            ("docker-chmod-777", 9),
        ])
    );
    let good = tree(
        "docker-good",
        &[(
            "Dockerfile",
            "FROM golang:1.22 AS build\nFROM build\nENV TOKEN_FILE=/run/token PASSWORD=$PW\n\
             ADD app.tar /app\nRUN chmod 755 /app\nUSER 10001\n",
        )],
    );
    assert_eq!(iac(&good), vec![]);
}

#[test]
fn kubernetes_checks_honour_pod_and_container_context() {
    let bad = tree(
        "k8s-bad",
        &[(
            "cron.yaml",
            "apiVersion: batch/v1\nkind: CronJob\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostIPC: true\n          containers:\n            - name: job\n              securityContext:\n                privileged: true\n                capabilities: {add: [ALL, NET_BIND_SERVICE]}\n",
        )],
    );
    assert_eq!(
        iac(&bad),
        expected(&[
            ("k8s-host-namespace", 8),
            ("k8s-run-as-root", 10),
            ("k8s-no-limits", 10),
            ("k8s-writable-rootfs", 10),
            ("k8s-privileged", 12),
            ("k8s-capabilities", 13),
        ])
    );
    let good = tree(
        "k8s-good",
        &[
            (
                "pod.yml",
                "apiVersion: v1\nkind: Pod\nspec:\n  securityContext: {runAsNonRoot: true}\n  containers:\n    - name: a\n      resources: {limits: {cpu: '1', memory: 1Gi}}\n      securityContext: {readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}\n",
            ),
            ("ci.yml", "jobs:\n  build:\n    privileged: true\n"),
        ],
    );
    assert_eq!(iac(&good), vec![]);
}

#[test]
fn terraform_checks_and_credential_redaction() {
    let bad = tree(
        "tf-bad",
        &[(
            "main.tf",
            "variable \"db_password\" {\n  default = \"admin123\"\n}\nresource \"aws_s3_bucket\" \"a\" {\n  acl = \"public-read-write\"\n}\nresource \"aws_security_group_rule\" \"r\" {\n  type        = \"ingress\"\n  protocol    = \"-1\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_rds_cluster\" \"c\" {\n}\n",
        )],
    );
    assert_eq!(
        iac(&bad),
        expected(&[
            ("tf-hardcoded-credential", 2),
            ("tf-unencrypted", 4),
            ("tf-public-s3", 5),
            ("tf-open-ingress", 10),
            ("tf-unencrypted", 12),
        ])
    );
    assert!(
        bad.findings.iter().all(|f| f.category == Category::Iac),
        "duplicate findings"
    );
    // masked wherever it is stored
    assert!(!serde_json::to_string(&bad).unwrap().contains("admin123"));

    let good = tree(
        "tf-good",
        &[(
            "main.tf",
            "resource \"aws_s3_bucket\" \"a\" {\n  bucket = \"logs\"\n}\nresource \"aws_s3_bucket_server_side_encryption_configuration\" \"a\" {\n  bucket = aws_s3_bucket.a.id\n}\nresource \"aws_security_group\" \"w\" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }\n}\nresource \"aws_db_instance\" \"d\" {\n  password = var.db_password\n  storage_encrypted = true\n}\n",
        )],
    );
    assert_eq!(iac(&good), vec![]);
}

fn reach(r: &ScanResult, name: &str) -> Reachability {
    r.dependencies
        .iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("{name} not parsed"))
        .reachability
}

#[test]
fn reachability_needs_evidence_or_a_reliable_absence() {
    use Reachability::{Reachable, Unknown, Unreachable};
    let r = tree(
        "reach",
        &[
            ("go.mod", "module m\nrequire (\n\tgithub.com/a/used v1.0.0\n\tgithub.com/a/unused v1.0.0\n\tgithub.com/a/deep v1.0.0 // indirect\n)\n"),
            ("main.go", "package main\nimport (\n\tu \"github.com/a/used/pkg\"\n)\n// \"github.com/a/unused\"\nfunc main() { u.Do() }\nfunc orphan() {}\n"),
            ("web/package.json", r#"{"dependencies":{"left":"1","right":"1","@s/p":"1"}}"#),
            ("web/package-lock.json", r#"{"packages":{"node_modules/left":{"version":"1.0.0"},"node_modules/right":{"version":"1.0.0"},"node_modules/@s/p":{"version":"1.0.0"},"node_modules/nested":{"version":"1.0.0"}}}"#),
            ("web/app.ts", "import x from \"@s/p/sub\";\nconst l = require('left');\nx.run();\nfunction never() { l(); }\n"),
            // same names outside the npm project do not count
            ("other/app.js", "require('right')\n"),
            ("py/requirements.txt", "PyYAML==5.3\nflask==2.0.1\nmystery-lib==1.0\n"),
            ("py/app.py", "import os, yaml\nyaml.load(os.sep)\n"),
            ("rs/Cargo.toml", "[dependencies]\nserde-json = \"1\"\nidle = \"1\"\n"),
            ("rs/Cargo.lock", "[[package]]\nname = \"serde-json\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\n[[package]]\nname = \"idle\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\n[[package]]\nname = \"transitive\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n"),
            ("rs/src/main.rs", "fn main() { serde_json::json!({}); }\n"),
            ("php/composer.json", r#"{"require":{"guzzlehttp/guzzle":"7","monolog/monolog":"2"}}"#),
            ("php/composer.lock", r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"7.0.0","autoload":{"psr-4":{"GuzzleHttp\\":"src/"}}},{"name":"monolog/monolog","version":"2.0.0","autoload":{"psr-4":{"Monolog\\":"src/"}}}]}"#),
            ("php/index.php", "<?php\nuse GuzzleHttp\\Client;\n"),
            ("cs/app.csproj", "<PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n<PackageReference Include=\"Serilog\" Version=\"2.0.0\" />\n"),
            ("cs/Program.cs", "using Newtonsoft.Json.Linq;\n"),
            ("lonely/requirements.txt", "requests==2.0.0\n"),
        ],
    );
    for (name, want) in [
        ("github.com/a/used", Reachable),
        ("github.com/a/unused", Unreachable),
        ("github.com/a/deep", Unknown),
        // called, but nothing leads to the calling function
        ("left", Unknown),
        ("@s/p", Reachable),
        ("right", Unreachable),
        ("nested", Unknown),
        ("pyyaml", Reachable),
        ("flask", Unreachable),
        ("mystery-lib", Unknown),
        ("serde-json", Unknown),
        ("idle", Unreachable),
        ("transitive", Unknown),
        ("guzzlehttp/guzzle", Unknown),
        ("monolog/monolog", Unreachable),
        ("Newtonsoft.Json", Unknown),
        ("Serilog", Unknown),
        // no source in that project to search
        ("requests", Unknown),
    ] {
        assert_eq!(reach(&r, name), want, "{name}");
    }
    let used = r.dependencies.iter().find(|d| d.name == "pyyaml").unwrap();
    assert_eq!(
        (used.evidence[0].file.as_str(), used.evidence[0].line),
        ("py/app.py", 1)
    );
    assert_eq!(used.call_chain.last().unwrap().line, 2);
    assert!(r.files.contains_key("py/app.py"));
}

#[test]
fn demo_project_reports_config_findings_and_both_reachability_states() {
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/demo-app");
    let r = scan(&demo, Options::default()).unwrap();
    let rules: std::collections::BTreeSet<&str> = r
        .findings
        .iter()
        .filter(|f| f.category == Category::Iac)
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(rules.len(), 16, "{rules:?}");

    let log4j = r
        .findings
        .iter()
        .find(|f| f.rule_id == "sca/CVE-2021-44228")
        .unwrap();
    assert_eq!(log4j.reachability, Some(Reachability::Reachable));
    assert_eq!(log4j.evidence[0].file, "java/UserController.java");
    let text4shell = r
        .findings
        .iter()
        .find(|f| f.rule_id == "sca/CVE-2022-42889")
        .unwrap();
    assert_eq!(text4shell.reachability, Some(Reachability::Unreachable));
    assert_eq!(reach(&r, "lodash"), Reachability::Unreachable);

    let out = sarif::export(&r.findings, &HashMap::new());
    let results = out["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|x| x["properties"]["category"] == "iac"));
    assert!(results.iter().any(|x| {
        x["properties"]["reachability"] == "reachable" && x["relatedLocations"].is_array()
    }));
}
