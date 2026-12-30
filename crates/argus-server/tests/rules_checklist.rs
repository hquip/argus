use argus_server::workspace::{self, Mode};
use argus_server::{registry, router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tower::ServiceExt;

const RULES: &str = r#"
rules:
  - id: team.no-debug-dump
    languages: [python]
    severity: ERROR
    message: debug dump
    pattern: debug_dump($X)
  - id: team.taint
    mode: taint
    languages: [python]
    severity: ERROR
    message: x
    pattern-sinks: [{pattern: eval(...)}]
"#;

fn server(root: &Path, data: &str) -> Router {
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join(data),
        allow_paths: vec![root.to_path_buf()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Cluster::default(),
    })
    .unwrap()
}

async fn send(app: &Router, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

async fn call(app: &Router, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let body = match body {
        Value::Null => Vec::new(),
        body => body.to_string().into_bytes(),
    };
    let (status, bytes) = send(app, method, uri, body).await;
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

async fn scan(app: &Router, path: &Path) -> Value {
    let source = json!({ "source": "path", "value": path });
    let (status, scan) = call(app, "POST", "/api/scans", source).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let url = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..400 {
        let scan = call(app, "GET", &url, Value::Null).await.1;
        match scan["state"].as_str().unwrap() {
            "done" => return scan,
            "failed" => panic!("{scan}"),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    panic!("scan did not finish");
}

fn project(root: &Path) -> std::path::PathBuf {
    let dir = root.join("app");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("app.py"),
        "def f(cursor, request):\n    debug_dump(request)\n    cursor.execute(\"select \" + request.args.get('q'))\n",
    )
    .unwrap();
    dir
}

fn temp(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("argus-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn item<'a>(view: &'a Value, id: &str) -> &'a Value {
    let items = view["items"].as_array().unwrap();
    items.iter().find(|i| i["id"] == id).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn semgrep_packs_are_imported_toggled_and_applied() {
    let root = temp("semgrep-api");
    let app = server(&root, "data");
    let url = "/api/rules/import/semgrep?name=team.yaml";
    let (status, bytes) = send(&app, "POST", url, RULES.into()).await;
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["imported"], json!(["semgrep/team.no-debug-dump"]));
    assert_eq!(report["skipped"][0]["id"], "team.taint");
    let (_, again) = send(&app, "POST", url, RULES.into()).await;
    let again: Value = serde_json::from_slice(&again).unwrap();
    assert_eq!(again["updated"], 1);

    let rules = call(&app, "GET", "/api/rules", Value::Null).await.1;
    let all = rules["rules"].as_array().unwrap();
    let rule = all
        .iter()
        .find(|r| r["id"] == "semgrep/team.no-debug-dump")
        .unwrap();
    assert_eq!(
        (&rule["source"], &rule["framework"]),
        (&json!("semgrep"), &json!("Semgrep"))
    );

    let test = json!({ "yaml": rule["yaml"], "language": "python", "code": "debug_dump(a)\n" });
    let hits = call(&app, "POST", "/api/rules/test", test).await.1;
    assert_eq!(hits["findings"][0]["line"], 1, "{hits}");

    let dir = project(&root);
    let fired = |scan: &Value| {
        let findings = scan["findings"].as_array().unwrap();
        findings
            .iter()
            .any(|f| f["rule_id"] == "semgrep/team.no-debug-dump")
    };
    assert!(fired(&scan(&app, &dir).await));
    let toggle = "/api/rules/semgrep/team.no-debug-dump/toggle";
    let (status, _) = call(&app, "PUT", toggle, json!({ "enabled": false })).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!fired(&scan(&app, &dir).await));

    let (status, _) = send(&app, "POST", url, b"not: rules".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let offline =
        registry::import_offline(&root.join("cli"), None, None, "t.yaml", RULES.as_bytes());
    assert_eq!(offline.unwrap().imported.len(), 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn checklist_is_kept_and_travels_with_the_workspace() {
    let root = temp("checklist");
    let app = server(&root, "data");
    let dir = project(&root);
    let id = scan(&app, &dir).await["id"].as_str().unwrap().to_string();
    let url = format!("/api/scans/{id}/checklist");

    let fresh = call(&app, "GET", &url, Value::Null).await.1;
    assert_eq!(
        (&fresh["reviewed"], &fresh["percent"]),
        (&json!(0), &json!(0))
    );
    let categories: std::collections::HashSet<_> = fresh["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["category"].as_str().unwrap())
        .collect();
    assert_eq!(categories.len(), 6);
    let related = &item(&fresh, "inj-sql")["findings"];
    assert_eq!(related[0]["file"], "app.py", "{related}");

    let marks = json!({ "items": [
        { "id": "inj-sql", "status": "risk", "note": "拼接 SQL" },
        { "id": "auth-csrf", "status": "not_applicable" },
    ] });
    let (status, view) = call(&app, "PUT", &url, marks).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!((&view["reviewed"], &view["risks"]), (&json!(2), &json!(1)));
    let bad = json!({ "items": [{ "id": "nope", "status": "passed" }] });
    assert_eq!(
        call(&app, "PUT", &url, bad).await.0,
        StatusCode::BAD_REQUEST
    );
    // a rescan of the project keeps the marks
    let next = scan(&app, &dir).await["id"].as_str().unwrap().to_string();
    let again = call(
        &app,
        "GET",
        &format!("/api/scans/{next}/checklist"),
        Value::Null,
    )
    .await
    .1;
    assert_eq!(item(&again, "inj-sql")["note"], "拼接 SQL");

    let export = format!("/api/scans/{id}/workspace/export");
    let (status, bundle) = send(&app, "GET", &export, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let restore = |data: &str, mode: Mode<'_>| {
        workspace::import_offline(&root.join(data), None, None, bundle.clone(), mode).unwrap()
    };
    let restored = restore("other", Mode::New);
    assert_eq!(restored.checklist.added, 2);

    let other = server(&root, "other");
    let url = format!("/api/scans/{}/checklist", restored.scan_id);
    let view = call(&other, "GET", &url, Value::Null).await.1;
    assert_eq!(item(&view, "inj-sql")["status"], "risk");
    let theirs = json!({ "items": [
        { "id": "inj-sql", "status": "passed", "note": "已修复" },
        { "id": "auth-csrf", "status": "pending" },
    ] });
    assert_eq!(call(&other, "PUT", &url, theirs).await.0, StatusCode::OK);
    drop(other);

    let merged = restore("other", Mode::Merge(&restored.scan_id));
    let count = merged.checklist;
    assert_eq!((count.added, count.updated, count.skipped), (0, 2, 0));
    assert!(
        merged.notes.iter().any(|n| n.contains("inj-sql")),
        "{:?}",
        merged.notes
    );
    let other = server(&root, "other");
    let view = call(&other, "GET", &url, Value::Null).await.1;
    assert_eq!(item(&view, "inj-sql")["status"], "passed");
    assert_eq!(item(&view, "inj-sql")["note"], "已修复\n[导入] 拼接 SQL");
    assert_eq!(item(&view, "auth-csrf")["status"], "not_applicable");
    std::fs::remove_dir_all(root).unwrap();
}
