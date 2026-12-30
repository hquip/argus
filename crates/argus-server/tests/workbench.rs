use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tower::ServiceExt;

const APP: &str = "from flask import request\nimport store\n\n\ndef find():\n    return store.query(request.args.get(\"name\"))\n";
const STORE: &str = "def query(value):\n    token = lookup(value)\n    return token\n\n\ndef lookup(v):\n    return v\n";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-wb-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src/pkg")).unwrap();
    std::fs::write(dir.join("src/app.py"), APP).unwrap();
    std::fs::write(dir.join("src/pkg/store.py"), STORE).unwrap();
    dir.canonicalize().unwrap()
}

fn server(root: &Path) -> Router {
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join("data"),
        allow_paths: vec![root.to_path_buf()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Cluster::default(),
    })
    .unwrap()
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .header("content-type", "application/json")
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_default())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

async fn scan(app: &Router, root: &Path) -> String {
    let body = json!({ "source": "path", "value": root.join("src") });
    let (status, scan) = call(app, "POST", "/api/scans", Some(body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let id = scan["id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        let (_, scan) = call(app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("scan did not finish");
}

#[tokio::test]
async fn manual_audit() {
    let root = temp("audit");
    let app = server(&root);
    let id = scan(&app, &root).await;
    let base = format!("/api/scans/{id}");
    let get = |path: String| {
        let app = app.clone();
        async move { call(&app, "GET", &path, None).await }
    };

    // every scanned file can be read, not only those with findings
    let (_, files) = get(format!("{base}/files")).await;
    assert_eq!(files, json!(["app.py", "pkg/store.py"]));
    let (_, file) = get(format!("{base}/file?path=pkg/store.py")).await;
    assert_eq!(file["content"], STORE);
    let (status, _) = get(format!("{base}/file?path=../data/users")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, found) = get(format!("{base}/search?q=LOOKUP&path_glob=pkg/*.py")).await;
    assert_eq!(found["total"], 2, "{found}");
    let (_, found) = get(format!("{base}/search?q=LOOKUP&case_sensitive=true")).await;
    assert_eq!(found["total"], 0);
    let (_, found) = get(format!("{base}/search?q=def%20%5Cw%2B&regex=true")).await;
    assert_eq!(found["total"], 3, "{found}");
    let (status, _) = get(format!("{base}/search?q=(&regex=true")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, symbols) = get(format!("{base}/symbols")).await;
    assert_eq!(symbols.as_array().unwrap().len(), 3, "{symbols}");
    let (_, found) = get(format!("{base}/navigate?file=app.py&line=6&symbol=query")).await;
    assert_eq!(found["definitions"][0]["file"], "pkg/store.py");
    assert_eq!(found["references"][0]["caller"], "find");

    let url = format!("{base}/debug/sessions");
    let from = json!({ "file": "pkg/store.py", "line": 3, "run_to": true });
    let (_, session) = call(&app, "POST", &url, Some(from)).await;
    assert_eq!(session["location"]["line"], 3, "{session}");
    assert_eq!(session["breakpoints"][0]["line"], 3);

    let marks = format!("{base}/bookmarks");
    let pin =
        |note: &str| json!({ "file": "pkg/store.py", "line": 2, "label": "取值", "note": note });
    let (status, _) = call(&app, "POST", &marks, Some(pin("first"))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, saved) = call(&app, "POST", &marks, Some(pin("second"))).await;
    let bad = json!({ "file": "pkg/store.py", "line": 99 });
    let (status, _) = call(&app, "POST", &marks, Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, list) = get(marks.clone()).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["note"], "second");

    let manual = json!({
        "file": "pkg/store.py", "line": 2, "end_line": 3, "title": "越权读取令牌",
        "severity": "critical", "cwe": "CWE-639", "owasp": "A01:2021",
        "description": "未校验归属", "remediation": "校验当前用户",
        "evidence": ["以他人名称请求", "返回了令牌"],
    });
    let url = format!("{base}/findings/manual");
    let (status, finding) = call(&app, "POST", &url, Some(manual.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    assert_eq!(finding["category"], "manual");
    assert_eq!(
        finding["snippet"],
        "    token = lookup(value)\n    return token"
    );
    let (status, _) = call(&app, "POST", &url, Some(manual.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    for (field, value) in [
        ("line", json!(0)),
        ("end_line", json!(99)),
        ("cwe", json!("79")),
        ("title", json!(" ")),
    ] {
        let mut wrong = manual.clone();
        wrong[field] = value;
        let (status, _) = call(&app, "POST", &url, Some(wrong)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}");
    }

    let (_, after) = get(base.clone()).await;
    assert!(after["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "manual/audit" && f["title"] == "越权读取令牌"));
    let (_, sarif) = get(format!("{base}/sarif")).await;
    assert!(sarif.to_string().contains("manual/audit"), "{sarif}");
    let (_, report) = get(format!("{base}/report.html")).await;
    let report = report.as_str().unwrap();
    for part in [
        "越权读取令牌",
        "手工审计",
        "取证步骤",
        "返回了令牌",
        "校验当前用户",
    ] {
        assert!(report.contains(part), "{part}");
    }
    let (_, compliance) = get(format!("{base}/compliance?standard=owasp")).await;
    let control = compliance["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "A01")
        .unwrap();
    assert!(control.to_string().contains("越权读取令牌"), "{compliance}");
    // the critical finding is all that can fail the gate
    assert_eq!(after["gate"]["passed"], false, "{}", after["gate"]);

    let remove = format!("{marks}?bookmark={}", saved["id"].as_str().unwrap());
    let (status, _) = call(&app, "DELETE", &remove, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, "DELETE", &remove, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, audit) = get("/api/audit".into()).await;
    let audit = audit.to_string();
    for action in ["finding.manual", "bookmark.add", "bookmark.delete"] {
        assert!(audit.contains(action), "{action}: {audit}");
    }

    // bookmarks and findings survive a restart
    call(&app, "POST", &marks, Some(pin("kept"))).await;
    let app = server(&root);
    let (_, list) = call(&app, "GET", &marks, None).await;
    assert_eq!(list[0]["note"], "kept");
    let (_, after) = call(&app, "GET", &base, None).await;
    assert!(after.to_string().contains("越权读取令牌"));
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nnot really a picture";

async fn send(app: &Router, method: &str, uri: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .body(Body::from(body.to_vec()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

#[tokio::test]
async fn routes_call_graph_edits_and_evidence() {
    let root = temp("deep");
    std::fs::write(
        root.join("src/web.py"),
        "from flask import Flask, request\nfrom pkg.store import query; import os\napp = Flask(__name__)\n\n@app.route(\"/q\")\ndef search():\n    return query(os.system(request.args.get(\"q\")))\n\n@app.route(\"/me\")\n@login_required\ndef me():\n    return 1\n",
    )
    .unwrap();
    let app = server(&root);
    let id = scan(&app, &root).await;
    let base = format!("/api/scans/{id}");
    let get = |path: String| {
        let app = app.clone();
        async move { call(&app, "GET", &path, None).await }
    };

    let (status, routes) = get(format!("{base}/routes")).await;
    assert_eq!(status, StatusCode::OK, "{routes}");
    assert_eq!(routes[0]["path"], "/me");
    assert_eq!(routes[0]["auth"], "protected");
    assert_eq!(routes[0]["findings"], 0);
    assert_eq!(routes[1]["path"], "/q");
    assert_eq!(routes[1]["auth"], "unauthenticated");
    assert_eq!(routes[1]["line"], 6);
    assert!(routes[1]["findings"].as_u64().unwrap() > 0, "{routes}");

    let (_, found) = get(format!("{base}/navigate?file=web.py&line=7&symbol=query")).await;
    assert_eq!(found["definitions"][0]["match"], "exact", "{found}");
    let (_, chain) = get(format!(
        "{base}/callgraph?file=pkg/store.py&line=1&symbol=query"
    ))
    .await;
    let callers = chain["roots"][0]["callers"].to_string();
    assert!(
        callers.contains("search") && callers.contains("web.py"),
        "{chain}"
    );
    let (_, chain) = get(format!("{base}/callgraph?file=web.py&line=7&depth=2")).await;
    assert_eq!(chain["roots"][0]["name"], "search", "{chain}");
    assert_eq!(chain["roots"][0]["callees"][0]["name"], "query");

    let manual = |title: &str, severity: &str| {
        json!({ "file": "web.py", "line": 11, "title": title, "severity": severity,
                "description": "接口缺少角色校验" })
    };
    let url = format!("{base}/findings/manual");
    let (status, finding) = call(&app, "POST", &url, Some(manual("越权", "low"))).await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let fp = finding["fingerprint"].as_str().unwrap().to_string();
    let (_, before) = get(base.clone()).await;

    let one = format!("{url}/{fp}");
    let (status, edited) = call(&app, "PUT", &one, Some(manual("水平越权", "critical"))).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["fingerprint"], fp.as_str());
    let (_, after) = get(base.clone()).await;
    assert!(after.to_string().contains("水平越权"));
    assert_eq!(after["gate"]["passed"], false);
    assert_ne!(before["findings"], after["findings"]);

    // only hand-recorded findings can be rewritten or removed
    let automatic = after["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] != "manual/audit")
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let other = format!("{url}/{automatic}");
    let (status, _) = call(&app, "DELETE", &other, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&app, "PUT", &other, Some(manual("x", "low"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let evidence = format!("{base}/findings/{fp}/evidence");
    let (status, _) = send(&app, "POST", &evidence, b"<svg onload=alert(1)>").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&app, "POST", &evidence, &vec![0; 6 << 20]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let upload = format!("{evidence}?name=%3Cburp%3E.png");
    let (status, body) = send(&app, "POST", &upload, PNG).await;
    assert_eq!(status, StatusCode::CREATED);
    let item: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(item["mime"], "image/png");
    let shot = format!("{evidence}/{}", item["id"].as_str().unwrap());
    let (_, listed) = get(evidence.clone()).await;
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    let (status, data) = send(&app, "GET", &shot, b"").await;
    assert_eq!((status, data.as_slice()), (StatusCode::OK, PNG));
    let stored = root.join("data/objects/evidence");
    assert!(stored.is_dir());

    let (_, report) = get(format!("{base}/report.html")).await;
    let report = report.as_str().unwrap();
    assert!(report.contains("data:image/png;base64,iVBOR"), "{report}");
    assert!(report.contains("&lt;burp&gt;.png") && !report.contains("<burp>"));
    assert!(report.contains("证据截图"));

    let (status, _) = call(&app, "DELETE", &shot, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&app, "GET", &shot, b"").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    send(&app, "POST", &evidence, PNG).await;
    let (status, _) = call(&app, "DELETE", &one, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, "DELETE", &one, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(evidence).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let left: Vec<_> = walk(&stored);
    assert!(left.is_empty(), "{left:?}");
    let (_, gone) = get(base.clone()).await;
    assert!(!gone.to_string().contains("水平越权"));

    let (_, audit) = get("/api/audit".into()).await;
    let audit = audit.to_string();
    for action in [
        "finding.manual.update",
        "finding.manual.delete",
        "evidence.add",
        "evidence.delete",
    ] {
        assert!(audit.contains(action), "{action}: {audit}");
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .flat_map(|e| {
            if e.path().is_dir() {
                walk(&e.path())
            } else {
                vec![e.path()]
            }
        })
        .collect()
}
