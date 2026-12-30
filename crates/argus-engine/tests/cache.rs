use argus_engine::{scan, Options, RuleSet, ScanResult};
use std::fs;
use std::path::Path;

const CONTROLLER: &str = r#"@RestController
class C {
  @GetMapping("/x")
  String x(@RequestParam String name) throws Exception {
    return Files.readString(Paths.get(Util.dir(), name));
  }
}
"#;

const UTIL: &str =
    "class Util {\n  static String dir() { return \"/data\"; }\n  Object d = MessageDigest.getInstance(\"MD5\");\n}\n";

fn run(root: &Path, cache: Option<&Path>) -> ScanResult {
    let options = Options {
        cache: cache.map(Path::to_path_buf),
        ..Default::default()
    };
    scan(root, options).unwrap()
}

fn report(r: &ScanResult) -> String {
    serde_json::to_string(&r.findings).unwrap()
}

#[test]
fn warm_scans_match_cold_ones_and_follow_edits() {
    let base = std::env::temp_dir().join(format!("argus-cache-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (root, cache) = (base.join("src"), base.join("cache"));
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("C.java"), CONTROLLER).unwrap();
    fs::write(root.join("Util.java"), UTIL).unwrap();

    let uncached = run(&root, None);
    let cold = run(&root, Some(&cache));
    let warm = run(&root, Some(&cache));
    assert!(uncached
        .findings
        .iter()
        .any(|f| f.rule_id.starts_with("taint/")));
    assert!(uncached
        .findings
        .iter()
        .any(|f| f.rule_id == "pattern/weak-hash"));
    assert_eq!(report(&uncached), report(&cold));
    assert_eq!(report(&cold), report(&warm));
    assert_eq!((cold.stats.cached_files, warm.stats.cached_files), (0, 2));

    // only the edited file is parsed again, and the flow through it is redone
    let fixed = CONTROLLER.replace("Util.dir(), name", "Util.dir(), \"fixed\"");
    fs::write(root.join("C.java"), fixed).unwrap();
    let edited = run(&root, Some(&cache));
    assert_eq!(edited.stats.cached_files, 1);
    assert!(!edited
        .findings
        .iter()
        .any(|f| f.rule_id.starts_with("taint/")));
    assert_eq!(report(&edited), report(&run(&root, None)));

    // a damaged entry is computed again
    for entry in walk(&cache) {
        fs::write(entry, "{").unwrap();
    }
    let damaged = run(&root, Some(&cache));
    assert_eq!(damaged.stats.cached_files, 0);
    assert_eq!(report(&damaged), report(&edited));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn rule_changes_are_not_served_from_the_cache() {
    let base = std::env::temp_dir().join(format!("argus-cache-rules-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let root = base.join("src");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("C.java"),
        CONTROLLER.replace(
            "Files.readString(Paths.get(Util.dir(), name))",
            "danger(name)",
        ),
    )
    .unwrap();
    let rule = serde_json::from_value(serde_json::json!({
        "id": "custom/danger", "title": "danger", "severity": "high", "kind": "taint",
        "languages": ["java"], "sinks": ["danger"],
    }))
    .unwrap();
    let mut rules = RuleSet {
        custom: vec![rule],
        ..Default::default()
    };
    let found = |rules: &RuleSet| {
        let options = Options {
            cache: Some(base.join("cache")),
            rules: rules.clone(),
            ..Default::default()
        };
        let result = scan(&root, options).unwrap();
        result.findings.iter().any(|f| f.rule_id == "custom/danger")
    };
    assert!(found(&rules));
    rules.disabled.insert("custom/danger".into());
    assert!(!found(&rules));
    rules.disabled.clear();
    assert!(found(&rules));
    rules.custom.clear();
    assert!(!found(&rules));
    fs::remove_dir_all(&base).unwrap();
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .flat_map(|e| {
            let path = e.unwrap().path();
            if path.is_dir() {
                walk(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}
