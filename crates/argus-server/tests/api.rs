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
