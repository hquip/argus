//! Runtime telemetry and boundary testing against real loopback applications.

use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const APP: &str = r#"const express = require('express');
const app = express();
app.get('/health', (req, res) => res.send('ok'));
app.get('/orders/:id', requireLogin, (req, res) => res.json(load(req.params.id)));
app.post('/orders', (req, res) => res.json(create(req.body.sku, req.body.qty)));
"#;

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

async fn serve(app: Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

async fn scan(app: &Router, path: &std::path::Path) -> String {
    let source = json!({"source": "path", "value": path});
    let (status, scan) = call(app, "POST", "/api/scans", Some(source)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let base = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..200 {
        if call(app, "GET", &base, None).await.1["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    base
}

#[tokio::test]
async fn telemetry_and_boundary_runs() {
    let root = std::env::temp_dir().join(format!("argus-iast-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("web")).unwrap();
    std::fs::create_dir_all(root.join("py")).unwrap();
    std::fs::write(root.join("web/app.js"), APP).unwrap();
    let kit = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../agents/iast/python");
    for name in ["demo_app.py", "argus_iast.py"] {
        std::fs::copy(kit.join(name), root.join("py").join(name)).unwrap();
    }
    let root = root.canonicalize().unwrap();
    let app = router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join("data"),
        allow_paths: vec![root.clone()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Default::default(),
    })
    .unwrap();
    let argus = serve(app.clone()).await;

    // a real application with the shipped middleware reports to a real server
    let base = scan(&app, &root.join("py")).await;
    let events = format!("{base}/iast/events");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut demo = Command::new("python3")
        .arg("demo_app.py")
        .current_dir(root.join("py"))
        .env("PORT", port.to_string())
        .env("ARGUS_URL", format!("http://127.0.0.1:{argus}"))
        .env("ARGUS_SCAN_ID", base.rsplit('/').next().unwrap())
        .env_remove("ARGUS_APP_ROOT")
        .stderr(Stdio::null())
        .spawn()
        .expect("python3");
    let url = format!("http://127.0.0.1:{port}/users?name=alice-qa-value");
    let mut seen = json!([]);
    for attempt in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if attempt % 10 == 1 {
            let url = url.clone();
            let _ =
                tokio::task::spawn_blocking(move || ureq::get(&url).call().map(drop).map_err(drop))
                    .await;
        }
        seen = call(&app, "GET", &events, None).await.1;
        if seen.as_array().is_some_and(|e| !e.is_empty()) {
            break;
        }
    }
    demo.kill().unwrap();
    demo.wait().unwrap();
    let event = &seen[0];
    assert_eq!(event["sink_kind"], "sql", "{seen}");
    assert_eq!(event["file"], "demo_app.py");
    assert_eq!(event["param_names"], json!(["name"]));
    assert_eq!(event["matches"][0]["basis"], "location", "{seen}");
    assert!(!seen.to_string().contains("alice-qa-value"));
    let fingerprint = event["matches"][0]["fingerprint"].clone();
    let (_, detail) = call(&app, "GET", &base, None).await;
    let finding = detail["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["fingerprint"] == fingerprint)
        .unwrap();
    assert_eq!(finding["iast_observed"], true);

    // values and secrets sent by a careless client are not kept
    let posted = json!({"route": "/x?token=abc123secret", "method": "get", "sink_kind": "sql",
        "file": "other.py", "line": 3, "param_names": ["password=Pr0d-Adm1n-9xQ2"],
        "stack_trace": ["other.py:3 password = 'Pr0d-Adm1n-9xQ2'"]});
    for _ in 0..2 {
        let (status, reply) = call(&app, "POST", &events, Some(posted.clone())).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
    }
    let (_, seen) = call(&app, "GET", &events, None).await;
    let text = seen.to_string();
    assert!(!text.contains("abc123secret") && !text.contains("Pr0d-Adm1n"));
    assert_eq!(seen[0]["count"], 2);
    assert_eq!(seen[0]["matches"], json!([]));

    // the QA stub crashes on long input and forgets to check credentials
    let authorizations = Arc::new(Mutex::new(Vec::new()));
    let log = authorizations.clone();
    let stub = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route(
            "/orders/{id}",
            get(
                move |axum::extract::Path(id): axum::extract::Path<String>, headers: HeaderMap| {
                    log.lock()
                        .unwrap()
                        .push(headers.get("authorization").is_some());
                    async move {
                        if id.len() > 1000 {
                            let trace = "Traceback (most recent call last):\n  boom";
                            (StatusCode::INTERNAL_SERVER_ERROR, trace)
                        } else {
                            (StatusCode::OK, "{}")
                        }
                    }
                },
            ),
        )
        .route("/orders", post(|Json(_): Json<Value>| async { "ok" }));
    let stub = serve(stub).await;

    let base = scan(&app, &root.join("web")).await;
    let run = format!("{base}/resilience/run");
    for url in [
        "http://8.8.8.8",
        "https://example.com",
        "http://169.254.169.254",
    ] {
        let (status, body) = call(&app, "POST", &run, Some(json!({"base_url": url}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
    }
    let target = json!({"base_url": format!("http://127.0.0.1:{stub}"),
        "authorization": "Bearer qa-token-7f3a"});
    let (status, report) = call(&app, "POST", &run, Some(target)).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let results = report["results"].as_array().unwrap();
    let has = |case: &str, issue: &str| {
        results.iter().any(|r| {
            r["route"] == "/orders/:id"
                && r["case"] == case
                && r["issues"].as_array().unwrap().contains(&json!(issue))
        })
    };
    assert!(has("long_string", "server_error"), "{report}");
    assert!(has("long_string", "stack_trace"));
    assert!(has("no_auth", "missing_auth"), "{report}");
    assert!(results
        .iter()
        .any(|r| r["route"] == "/orders" && r["case"] == "wrong_type"));
    assert!(results
        .iter()
        .all(|r| r["route"] != "/health" || r["issues"] == json!([])));
    // only the missing-credential case goes without the header
    let sent = authorizations.lock().unwrap().clone();
    assert_eq!(sent.iter().filter(|with| !**with).count(), 1);
    let (_, runs) = call(&app, "GET", &format!("{base}/resilience/runs"), None).await;
    assert_eq!(runs.as_array().unwrap().len(), 1);
    assert!(!runs.to_string().contains("qa-token"));

    let (_, audit) = call(&app, "GET", "/api/audit", None).await;
    let text = audit.to_string();
    assert_eq!(text.matches("resilience.refused").count(), 3, "{text}");
    assert_eq!(text.matches("\"resilience.run\"").count(), 1, "{text}");
    assert!(text.contains("iast.ingest"));
    assert!(!text.contains("qa-token"));
}
