use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tower::ServiceExt;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-api-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn app(data: PathBuf) -> Router {
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data,
        allow_paths: vec![],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Default::default(),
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn wait(app: &Router, id: &str) -> Value {
    for _ in 0..200 {
        let (_, scan) = call(app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" || scan["state"] == "failed" {
            return scan;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("scan did not finish");
}

async fn demo_scan(app: &Router) -> Value {
    let (status, scan) = call(app, "POST", "/api/scans", Some(json!({"source": "demo"}))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait(app, scan["id"].as_str().unwrap()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_triage_export_and_persistence() {
    let data = temp("flow");
    let router1 = app(data.clone());
    let scan = demo_scan(&router1).await;
    assert_eq!(scan["state"], "done", "{scan}");
    let id = scan["id"].as_str().unwrap();
    let findings = scan["findings"].as_array().unwrap();
    assert!(findings.len() > 30);
    let pick = |i: usize| findings[i]["fingerprint"].as_str().unwrap().to_string();

    for (fp, status) in [
        (pick(0), "false_positive"),
        (pick(1), "fixed"),
        (pick(2), "confirmed"),
    ] {
        let (code, _) = call(
            &router1,
            "PUT",
            &format!("/api/scans/{id}/triage"),
            Some(json!({"fingerprints": [fp], "status": status, "note": "reviewed"})),
        )
        .await;
        assert_eq!(code, StatusCode::NO_CONTENT);
    }
    let (_, sarif) = call(&router1, "GET", &format!("/api/scans/{id}/sarif"), None).await;
    let suppressed = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r.get("suppressions").is_some())
        .count();
    assert_eq!(suppressed, 1);
    let (code, cdx) = call(
        &router1,
        "GET",
        &format!("/api/scans/{id}/sbom.cdx.json"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert!(!cdx["components"].as_array().unwrap().is_empty());
    let (code, spdx) = call(
        &router1,
        "GET",
        &format!("/api/scans/{id}/sbom.spdx.json"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");

    let file = findings[0]["file"].as_str().unwrap();
    let (code, source) = call(
        &router1,
        "GET",
        &format!("/api/scans/{id}/source?path={file}"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert!(!source["content"].as_str().unwrap().is_empty());
    let (code, _) = call(
        &router1,
        "GET",
        &format!("/api/scans/{id}/source?path=/etc/passwd"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    // decisions survive a restart and a rescan; a "fixed" finding that is still there reopens
    let router2 = app(data.clone());
    let again = demo_scan(&router2).await;
    let status_of = |fp: &str| {
        again["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["fingerprint"] == fp)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(status_of(&pick(0)), "false_positive");
    assert_eq!(status_of(&pick(1)), "open");
    assert_eq!(status_of(&pick(2)), "confirmed");
    let (_, overview) = call(&router2, "GET", "/api/overview", None).await;
    assert_eq!(overview["projects"], 1);
    assert_eq!(overview["status"]["false_positive"], 1);
    std::fs::remove_dir_all(data).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_cross_site_rebinding_and_bad_input() {
    let data = temp("guard");
    let router = app(data.clone());
    for (host, header, expected) in [
        ("evil.example", true, StatusCode::FORBIDDEN),
        ("localhost:7878", false, StatusCode::FORBIDDEN),
        ("localhost:7878", true, StatusCode::ACCEPTED),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri("/api/scans")
            .header("host", host)
            .header("content-type", "application/json");
        if header {
            request = request.header("x-argus", "1");
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::from(r#"{"source":"demo"}"#)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{host} {header}");
        assert!(response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self'"));
    }
    for value in ["file:///etc", "ext::sh -c id", "--upload-pack=x", "/etc"] {
        let (code, _) = call(
            &router,
            "POST",
            "/api/scans",
            Some(json!({"source": "git", "value": value})),
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{value}");
    }
    let (code, _) = call(
        &router,
        "POST",
        "/api/scans",
        Some(json!({"source": "path", "value": "/etc"})),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, _) = call(&router, "GET", "/api/scans/..%2F..%2Fetc", None).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
}

const RULE: &str = "id: custom/no-md5-name\ntitle: 禁止 md5 命名\nseverity: critical\nlanguages: [python]\npattern: 'legacy_md5'\n";

#[tokio::test(flavor = "multi_thread")]
async fn rules_center_crud_toggle_test_and_persistence() {
    let data = temp("rules");
    let router1 = app(data.clone());
    let (code, list) = call(&router1, "GET", "/api/rules", None).await;
    assert_eq!(code, StatusCode::OK);
    let builtin = list["rules"].as_array().unwrap().len();
    assert!(builtin > 25);

    let (code, created) = call(&router1, "POST", "/api/rules", Some(json!({"yaml": RULE}))).await;
    assert_eq!(code, StatusCode::CREATED, "{created}");
    assert_eq!(created["source"], "custom");
    assert_eq!(created["enabled"], true);
    let (code, _) = call(&router1, "POST", "/api/rules", Some(json!({"yaml": RULE}))).await;
    assert_eq!(code, StatusCode::CONFLICT);
    let (code, error) = call(
        &router1,
        "POST",
        "/api/rules",
        Some(json!({"yaml": "id: custom/x"})),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(error["error"].as_str().unwrap().contains("YAML"));

    let (code, tested) = call(
        &router1,
        "POST",
        "/api/rules/test",
        Some(json!({"yaml": RULE, "language": "python", "code": "a = 1\nlegacy_md5(a)\n"})),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{tested}");
    assert_eq!(tested["findings"][0]["line"], 2);
    let (_, tested) = call(
        &router1,
        "POST",
        "/api/rules/test",
        Some(json!({"id": "taint/command-injection", "language": "php",
                    "code": "<?php\nsystem($_GET['c']);\n"})),
    )
    .await;
    assert_eq!(tested["findings"].as_array().unwrap().len(), 1, "{tested}");

    let edited = RULE.replace("critical", "low");
    let (code, updated) = call(
        &router1,
        "PUT",
        "/api/rules/custom/no-md5-name",
        Some(json!({"yaml": edited})),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(updated["severity"], "low");
    for (path, yaml) in [
        (
            "/api/rules/custom/no-md5-name",
            RULE.replace("no-md5-name", "other"),
        ),
        ("/api/rules/pattern/weak-hash", edited.clone()),
    ] {
        let (code, _) = call(&router1, "PUT", path, Some(json!({"yaml": yaml}))).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{path}");
    }
    let (code, _) = call(&router1, "DELETE", "/api/rules/pattern/weak-hash", None).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, toggled) = call(
        &router1,
        "PUT",
        "/api/rules/taint/sql-injection/toggle",
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(toggled["enabled"], false);
    let (code, _) = call(
        &router1,
        "PUT",
        "/api/rules/taint/nope/toggle",
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    // both the switch and the custom rule survive a restart and shape new scans
    let router2 = app(data.clone());
    let (_, entry) = call(&router2, "GET", "/api/rules/taint/sql-injection", None).await;
    assert_eq!(entry["enabled"], false);
    let (_, entry) = call(&router2, "GET", "/api/rules/custom/no-md5-name", None).await;
    assert_eq!(entry["severity"], "low");
    let scan = demo_scan(&router2).await;
    let findings = scan["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings
        .iter()
        .all(|f| f["rule_id"] != "taint/sql-injection"));

    let (code, _) = call(&router2, "DELETE", "/api/rules/custom/no-md5-name", None).await;
    assert_eq!(code, StatusCode::NO_CONTENT);
    let (_, list) = call(&router2, "GET", "/api/rules", None).await;
    assert_eq!(list["rules"].as_array().unwrap().len(), builtin);
    std::fs::remove_dir_all(data).unwrap();
}
