//! SBOM exports and benchmark scoring.

use argus_engine::{bench, sbom, scan, Options};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn demo(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
}

#[test]
fn sbom_lists_packages_with_licences_advisories_and_reachability() {
    let r = scan(&demo("frameworks/express"), Options::default()).unwrap();
    let subject = sbom::Subject {
        name: "shop",
        timestamp: "2024-01-02T03:04:05Z",
    };

    let cdx = sbom::cyclonedx(&subject, &r.dependencies, &r.findings);
    assert_eq!(cdx["specVersion"], "1.5");
    let component = |purl: &str| -> Value {
        cdx["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["purl"] == purl)
            .unwrap_or_else(|| panic!("{purl}"))
            .clone()
    };
    let axios = component("pkg:npm/axios@0.21.0");
    assert_eq!(axios["licenses"][0]["license"]["name"], "MIT");
    assert_eq!(axios["properties"][0]["value"], "reachable");
    assert!(axios["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "argus:callChain"));
    let vulnerabilities = cdx["vulnerabilities"].as_array().unwrap();
    assert!(!vulnerabilities.is_empty());
    for v in vulnerabilities {
        assert!(!v["affects"].as_array().unwrap().is_empty());
    }

    let spdx = sbom::spdx(&subject, &r.dependencies, &r.findings);
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    let packages = spdx["packages"].as_array().unwrap();
    assert_eq!(packages.len(), r.dependencies.len() + 1);
    let axios = packages.iter().find(|p| p["name"] == "axios").unwrap();
    assert_eq!(axios["licenseDeclared"], "MIT");
    assert_eq!(axios["comment"], "argus:reachability=reachable");
    let lodash = packages.iter().find(|p| p["name"] == "lodash").unwrap();
    assert_eq!(lodash["comment"], "argus:reachability=unreachable");
    assert!(lodash["externalRefs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["referenceCategory"] == "SECURITY"));
    assert_eq!(sbom::rfc3339(1_704_164_645), "2024-01-02T03:04:05Z");
}

#[test]
fn benchmark_scores_true_and_false_cases() {
    let suite = std::env::temp_dir().join(format!("argus-bench-{}", std::process::id()));
    let code = suite.join("src");
    std::fs::create_dir_all(&code).unwrap();
    std::fs::write(
        suite.join("expectedresults-1.0.csv"),
        "# test name, category, real vulnerability, cwe\n\
         BenchmarkTest00001,hash,true,328\n\
         BenchmarkTest00002,hash,false,328\n\
         BenchmarkTest00003,hash,true,328\n",
    )
    .unwrap();
    for (n, algorithm) in [(1, "MD5"), (2, "SHA-256"), (3, "SHA-256")] {
        std::fs::write(
            code.join(format!("BenchmarkTest{n:05}.java")),
            format!(
                "class BenchmarkTest{n:05} {{ void f() throws Exception {{ String a = \"{algorithm}\"; java.security.MessageDigest.getInstance(a); }} }}\n"
            ),
        )
        .unwrap();
    }
    let report = bench::run(&suite, bench::Split::All).unwrap();
    let s = &report.overall;
    assert_eq!((s.tp, s.fp, s.tn, s.missed), (1, 0, 1, 1));
    assert_eq!((s.tpr, s.fpr, s.youden), (0.5, 0.0, 0.5));
    assert_eq!(report.false_negatives, ["BenchmarkTest00003 hash"]);
    let odd = bench::run(&suite, bench::Split::Odd).unwrap();
    assert_eq!(odd.overall.total(), 2);
    std::fs::remove_dir_all(suite).unwrap();
}
