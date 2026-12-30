#[path = "../../argus-engine/tests/support/jvm.rs"]
mod jvm;

use argus_server::workspace::{self, Mode};
use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tower::ServiceExt;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nnot really a picture";
const OTHER_PNG: &[u8] = b"\x89PNG\r\n\x1a\nanother picture";
const CONTROLLER: &str = "WEB-INF/classes/com/shop/UserController.java";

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

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    kind: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .header("content-type", kind)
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
    let (status, bytes) = send(app, method, uri, "application/json", body).await;
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

async fn get(app: &Router, uri: &str) -> Value {
    let (status, body) = call(app, "GET", uri, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    body
}

async fn finished(app: &Router, scan: &Value) -> Value {
    let id = scan["id"].as_str().unwrap_or_else(|| panic!("{scan}"));
    for _ in 0..400 {
        let scan = get(app, &format!("/api/scans/{id}")).await;
        match scan["state"].as_str().unwrap() {
            "done" => return scan,
            "failed" => panic!("{scan}"),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    panic!("scan did not finish");
}

async fn upload(app: &Router, name: &str, data: &[u8]) -> Value {
    let mut body = format!(
        "--edge\r\ncontent-disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(b"\r\n--edge--\r\n");
    let kind = "multipart/form-data; boundary=edge";
    let (status, body) = send(app, "POST", "/api/uploads", kind, body).await;
    let scan = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    finished(app, &scan).await
}

fn fingerprint<'a>(scan: &'a Value, rule: &str) -> &'a str {
    let findings = scan["findings"].as_array().unwrap();
    let found = findings.iter().find(|f| f["rule_id"] == rule);
    found.unwrap_or_else(|| panic!("{rule}: {scan}"))["fingerprint"]
        .as_str()
        .unwrap()
}

/// What one auditor records about a scan.
async fn audit(app: &Router, id: &str, finding: &str, who: &str, line: usize, image: &[u8]) {
    let base = format!("/api/scans/{id}");
    let mark =
        json!({ "file": CONTROLLER, "line": line, "label": who, "note": format!("{who} 的笔记") });
    let (status, body) = call(app, "POST", &format!("{base}/bookmarks"), mark).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let manual = json!({ "file": CONTROLLER, "line": line, "title": format!("{who} 手工发现"),
                         "severity": "high", "description": "缺少鉴权" });
    let (status, body) = call(app, "POST", &format!("{base}/findings/manual"), manual).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let url = format!("{base}/findings/{finding}/evidence?name={line}.png");
    let (status, _) = send(app, "POST", &url, "image/png", image.to_vec()).await;
    assert_eq!(status, StatusCode::CREATED);
}

async fn triage(app: &Router, id: &str, fp: &str, status: &str, note: &str) {
    let body = json!({ "fingerprints": [fp], "status": status, "note": note });
    let (code, body) = call(app, "PUT", &format!("/api/scans/{id}/triage"), body).await;
    assert_eq!(code, StatusCode::NO_CONTENT, "{body}");
}

async fn import(app: &Router, bundle: &[u8], query: &str) -> Value {
    let url = format!("/api/workspace/import?{query}");
    let (status, body) = send(app, "POST", &url, "application/zip", bundle.to_vec()).await;
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn export(app: &Router, id: &str, include_source: bool) -> Vec<u8> {
    let url = format!("/api/scans/{id}/workspace/export?include_source={include_source}");
    let (status, bundle) = send(app, "GET", &url, "application/zip", Vec::new()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bundle)
    );
    bundle
}

async fn images(app: &Router, id: &str, finding: &str) -> Vec<Vec<u8>> {
    let base = format!("/api/scans/{id}/findings/{finding}/evidence");
    let mut out = Vec::new();
    for item in get(app, &base).await.as_array().unwrap() {
        let url = format!("{base}/{}", item["id"].as_str().unwrap());
        out.push(send(app, "GET", &url, "image/png", Vec::new()).await.1);
    }
    out.sort();
    out
}

fn counts(summary: &Value, kind: &str) -> (u64, u64, u64) {
    let c = &summary[kind];
    let n = |key: &str| c[key].as_u64().unwrap();
    (n("added"), n("updated"), n("skipped"))
}

fn temp() -> Option<PathBuf> {
    jvm::build("workspace").map(|d| d.canonicalize().unwrap())
}

#[tokio::test]
async fn decompiled_audit_moves_between_offline_instances() {
    let Some(root) = temp() else {
        return;
    };

    // Java archives are accepted by path and by upload
    let lead = server(&root, "lead");
    let request = json!({ "source": "path", "value": root.join("app.war") });
    let (status, scan) = call(&lead, "POST", "/api/scans", request).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let scan = finished(&lead, &scan).await;
    let id = scan["id"].as_str().unwrap().to_string();
    assert_eq!(scan["decompiled_classes"], 1, "{scan}");
    assert!(scan["decompiler_used"].is_string());
    let jar = std::fs::read(root.join("app.jar")).unwrap();
    let uploaded = upload(&lead, "app.jar", &jar).await;
    assert_eq!(uploaded["decompiled_classes"], 1, "{uploaded}");
    fingerprint(&uploaded, "taint/sql-injection");
    let class = std::fs::read(root.join("UserController.class")).unwrap();
    let uploaded = upload(&lead, "UserController.class", &class).await;
    fingerprint(&uploaded, "taint/command-injection");

    let sql = fingerprint(&scan, "taint/sql-injection").to_string();
    let cmd = fingerprint(&scan, "taint/command-injection").to_string();
    let base = format!("/api/scans/{id}");
    let source = get(&lead, &format!("{base}/file?path={CONTROLLER}")).await;
    assert!(source["content"].as_str().unwrap().contains("executeQuery"));
    let routes = get(&lead, &format!("{base}/routes")).await;
    assert_eq!(routes.as_array().unwrap().len(), 2, "{routes}");

    // a second auditor starts from the lead's first export
    let handout = export(&lead, &id, true).await;
    let peer = server(&root, "peer");
    let summary = import(&peer, &handout, "mode=new").await;
    let theirs = summary["scan_id"].as_str().unwrap().to_string();
    audit(&peer, &theirs, &sql, "乙", 3, OTHER_PNG).await;
    triage(&peer, &theirs, &sql, "confirmed", "已复现").await;
    triage(&peer, &theirs, &cmd, "false_positive", "有白名单").await;
    let delivery = export(&peer, &theirs, true).await;

    audit(&lead, &id, &sql, "甲", 2, PNG).await;
    triage(&lead, &id, &cmd, "confirmed", "可利用").await;
    let waiver = json!({ "fingerprint": cmd, "scope": "finding", "reason": "内网专用",
                         "expires_at": "2099-01-01" });
    let (status, body) = call(&lead, "POST", &format!("{base}/waivers"), waiver).await;
    assert!(status.is_success(), "{body}");

    // restore on a third machine
    let restored = server(&root, "restored");
    let full = export(&lead, &id, true).await;
    let summary = import(&restored, &full, "mode=new").await;
    assert_eq!(counts(&summary, "bookmarks"), (1, 0, 0), "{summary}");
    assert_eq!(counts(&summary, "evidence"), (1, 0, 0), "{summary}");
    assert_eq!(counts(&summary, "waivers"), (1, 0, 0), "{summary}");
    let waivers = get(&restored, "/api/waivers").await;
    assert!(waivers.to_string().contains("内网专用"), "{waivers}");
    let copy = summary["scan_id"].as_str().unwrap().to_string();
    let base_copy = format!("/api/scans/{copy}");
    let after = get(&restored, &base_copy).await;
    assert_eq!(after["source"], "import");
    assert_eq!(after["decompiled_classes"], 1);
    assert_eq!(after["total"], get(&lead, &base).await["total"]);
    assert!(after.to_string().contains("甲 手工发现"));
    assert_eq!(
        get(&restored, &format!("{base_copy}/file?path={CONTROLLER}")).await,
        source
    );
    assert_eq!(get(&restored, &format!("{base_copy}/routes")).await, routes);
    let marks = get(&restored, &format!("{base_copy}/bookmarks")).await;
    assert_eq!(marks[0]["note"], "甲 的笔记");
    assert_eq!(images(&restored, &copy, &sql).await, [PNG.to_vec()]);

    // merge the second auditor's work into the lead's
    let merge = format!("mode=merge&target={id}");
    let summary = import(&lead, &delivery, &merge).await;
    assert_eq!(counts(&summary, "findings").0, 1, "{summary}");
    assert_eq!(counts(&summary, "bookmarks"), (1, 0, 0), "{summary}");
    assert_eq!(counts(&summary, "evidence"), (1, 0, 0), "{summary}");
    assert_eq!(counts(&summary, "triage"), (1, 1, 0), "{summary}");
    assert!(
        summary["notes"].to_string().contains("研判结论冲突"),
        "{summary}"
    );
    let merged = get(&lead, &base).await;
    for part in ["甲 手工发现", "乙 手工发现"] {
        assert!(merged.to_string().contains(part), "{part}");
    }
    let finding = |fp: &str| {
        let findings = merged["findings"].as_array().unwrap();
        findings
            .iter()
            .find(|f| f["fingerprint"] == fp)
            .unwrap()
            .clone()
    };
    assert_eq!(finding(&sql)["status"], "confirmed");
    assert_eq!(finding(&sql)["note"], "已复现");
    // the lead's own conclusion stands, with the other note appended
    assert_eq!(finding(&cmd)["status"], "confirmed");
    assert_eq!(finding(&cmd)["note"], "可利用\n[导入] 有白名单");
    assert_eq!(
        images(&lead, &id, &sql).await,
        [OTHER_PNG.to_vec(), PNG.to_vec()]
    );

    // importing the same bundle again changes nothing
    let again = import(&lead, &delivery, &merge).await;
    for kind in ["findings", "triage", "bookmarks", "evidence", "waivers"] {
        let (added, updated, _) = counts(&again, kind);
        assert_eq!((added, updated), (0, 0), "{kind}: {again}");
    }

    // without source there is nothing to read, but the records arrive
    let bare = export(&lead, &id, false).await;
    assert!(bare.len() < full.len());
    let summary = import(&restored, &bare, "mode=new").await;
    let copy = summary["scan_id"].as_str().unwrap();
    let files = get(&restored, &format!("/api/scans/{copy}/files")).await;
    assert_eq!(files, json!([]));

    let url = "/api/workspace/import?mode=new";
    let (status, _) = send(&lead, "POST", url, "application/zip", b"nonsense".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let url = "/api/workspace/import?mode=merge&target=nope";
    let (status, _) = send(&lead, "POST", url, "application/zip", delivery.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let log = get(&lead, "/api/audit").await.to_string();
    assert!(log.contains("workspace.export") && log.contains("workspace.import"));

    // the command line may write to a running server's audit log
    workspace::export_offline(&root.join("lead"), None, None, &id, false).unwrap();
    export(&lead, &id, false).await;
    let log = get(&lead, "/api/audit").await;
    assert_eq!(log["intact"], true, "{log}");

    // the command line works on a data directory without a server
    let data = root.join("cli");
    let summary = workspace::import_offline(&data, None, None, full.clone(), Mode::New).unwrap();
    let merged =
        workspace::import_offline(&data, None, None, delivery, Mode::Merge(&summary.scan_id))
            .unwrap();
    assert_eq!(merged.bookmarks.added, 1);
    let bundle = workspace::export_offline(&data, None, None, &summary.scan_id, true).unwrap();
    let cli = server(&root, "cli");
    assert_eq!(images(&cli, &summary.scan_id, &sql).await.len(), 2);
    assert!(bundle.len() > 1000);

    std::fs::remove_dir_all(root).unwrap();
}
