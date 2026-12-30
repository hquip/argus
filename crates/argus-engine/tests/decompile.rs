#[path = "support/jvm.rs"]
mod jvm;

use argus_engine::{routes, scan, Options, ScanResult};
use std::io::Write;
use std::path::Path;

fn analyse(path: &Path) -> (ScanResult, Vec<(String, String)>) {
    let mut result = scan(
        path,
        Options {
            online: false,
            snapshot: true,
            ..Options::default()
        },
    )
    .unwrap();
    let sources = std::mem::take(&mut result.snapshot);
    (result, sources)
}

fn check(path: &Path, file: &str) {
    let (result, sources) = analyse(path);
    assert_eq!(result.decompiled_classes, 1, "{}", path.display());
    assert!(result.decompiler_used.is_some());
    let text = &sources.iter().find(|(f, _)| f == file).unwrap().1;
    for expected in [
        "package com.shop;",
        "@RestController",
        "@RequestMapping",
        "/api/users",
        "@GetMapping",
        "Connection db;",
        "executeQuery(",
        "SELECT * FROM users WHERE name = '",
    ] {
        assert!(text.contains(expected), "{expected} missing from\n{text}");
    }
    for rule in ["taint/sql-injection", "taint/command-injection"] {
        let found = result.findings.iter().find(|f| f.rule_id == rule);
        assert_eq!(found.expect(rule).file, file);
    }
    let found = routes::routes(&sources);
    let paths: Vec<_> = found.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, ["/api/users/find", "/api/users/ping"]);
}

#[test]
fn java_binaries_are_decompiled_and_audited() {
    let Some(dir) = jvm::build("scan") else {
        return;
    };
    check(&dir.join("app.jar"), "com/shop/UserController.java");
    check(
        &dir.join("app.war"),
        "WEB-INF/classes/com/shop/UserController.java",
    );
    check(&dir.join("UserController.class"), "UserController.java");

    let upload = dir.join("delivery.zip");
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&upload).unwrap());
    zip.start_file("release/app.war", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(&std::fs::read(dir.join("app.war")).unwrap())
        .unwrap();
    zip.finish().unwrap();
    check(
        &upload,
        "release/app.war/WEB-INF/classes/com/shop/UserController.java",
    );

    // a directory holding only the build output
    let deploy = dir.join("deploy");
    std::fs::create_dir(&deploy).unwrap();
    std::fs::copy(dir.join("app.jar"), deploy.join("app.jar")).unwrap();
    check(&deploy, "app.jar/com/shop/UserController.java");
    // next to the sources it was built from, the sources are audited instead
    std::fs::write(deploy.join("UserController.java"), jvm::CONTROLLER).unwrap();
    let (result, _) = analyse(&deploy);
    assert_eq!(result.decompiled_classes, 0);
    assert!(result.warnings.iter().any(|w| w.contains("未反编译")));

    std::fs::remove_dir_all(dir).unwrap();
}

/// Run with `ARGUS_DECOMPILER_JAR` pointing at a CFR or Vineflower jar.
#[test]
fn external_decompiler_is_used_when_configured() {
    if std::env::var_os("ARGUS_DECOMPILER_JAR").is_none_or(|v| v.is_empty()) {
        return;
    }
    let dir = jvm::build("external").expect("a JDK is needed to run a decompiler jar");
    let (result, _) = analyse(&dir.join("app.war"));
    let used = result.decompiler_used.clone().unwrap();
    assert!(used == "CFR" || used == "Vineflower", "{used}");
    check(
        &dir.join("app.war"),
        "WEB-INF/classes/com/shop/UserController.java",
    );
    std::fs::remove_dir_all(dir).unwrap();
}
