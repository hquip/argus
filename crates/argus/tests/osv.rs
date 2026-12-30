use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-osv-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn argus(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_argus"))
        .args(args)
        .env_remove("ARGUS_OSV_DB")
        .output()
        .unwrap()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// An advisory that exists nowhere but in the test database.
fn advisory(id: &str, ecosystem: &str, package: &str, events: &str) -> String {
    format!(
        r#"{{"id":"{id}","summary":"test advisory","database_specific":{{"severity":"CRITICAL"}},
            "affected":[{{"package":{{"ecosystem":"{ecosystem}","name":"{package}"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{events}]}}]}}]}}"#
    )
}

fn found(project: &Path, db: &Path) -> Vec<String> {
    let out = argus(&[
        "scan",
        text(project),
        "--offline",
        "--osv-db",
        text(db),
        "--format",
        "json",
    ]);
    assert!(out.status.success(), "{out:?}");
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut ids: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["category"] == "dependency")
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    ids
}

#[test]
fn imported_advisories_are_matched_by_version_range() {
    let (dump, project, out) = (temp("dump"), temp("project"), temp("out"));
    std::fs::write(
        project.join("requirements.txt"),
        "Demo_Pkg==1.4.2\nfixedpkg==2.0.0\nlastpkg==3.1\nprepkg==1.0.0rc1\n",
    )
    .unwrap();
    let records = [
        (
            "TEST-1",
            "demo-pkg",
            r#"{"introduced":"1.0"},{"fixed":"1.10.0"}"#,
        ),
        (
            "TEST-2",
            "fixedpkg",
            r#"{"introduced":"0"},{"fixed":"2.0.0"}"#,
        ),
        (
            "TEST-3",
            "lastpkg",
            r#"{"introduced":"0"},{"last_affected":"3.1.0"}"#,
        ),
        (
            "TEST-4",
            "prepkg",
            r#"{"introduced":"0"},{"fixed":"1.0.0"}"#,
        ),
        (
            "TEST-5",
            "demo-pkg",
            r#"{"introduced":"0"},{"fixed":"1.0"},{"introduced":"2.0"}"#,
        ),
    ];
    for (id, package, events) in records {
        let record = advisory(id, "PyPI", package, events);
        std::fs::write(dump.join(format!("{id}.json")), record).unwrap();
    }
    let db = out.join("osv.db");
    let done = argus(&["osv", "import", "--from", text(&dump), "-o", text(&db)]);
    assert!(done.status.success(), "{done:?}");

    let status = argus(&["osv", "status", "--db", text(&db)]);
    let status = String::from_utf8(status.stdout).unwrap();
    assert!(status.contains("公告数: 5"), "{status}");
    assert!(status.contains("生态: PyPI"), "{status}");

    assert_eq!(
        found(&project, &db),
        ["sca/TEST-1", "sca/TEST-3", "sca/TEST-4"]
    );

    // an unreadable database fails the command instead of passing the gate
    std::fs::write(&db, "damaged").unwrap();
    let out = argus(&["scan", text(&project), "--osv-db", text(&db)]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn sync_bundles_the_published_dumps() {
    let out = temp("sync");
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("TEST-9.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    let events = r#"{"introduced":"0"},{"fixed":"9.0.0"}"#;
    zip.write_all(advisory("TEST-9", "npm", "leftpad", events).as_bytes())
        .unwrap();
    let body = zip.finish().unwrap().into_inner();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 2048];
        let read = stream.read(&mut request).unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&body).unwrap();
        String::from_utf8_lossy(&request[..read]).into_owned()
    });
    let db = out.join("osv.db");
    let done = argus(&[
        "osv",
        "sync",
        "--output",
        text(&db),
        "--ecosystems",
        "npm",
        "--base-url",
        &base,
    ]);
    assert!(done.status.success(), "{done:?}");
    assert!(server.join().unwrap().starts_with("GET /npm/all.zip "));
    assert!(String::from_utf8(done.stdout)
        .unwrap()
        .contains("公告数: 1"));
}
