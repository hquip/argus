//! CPG endpoints and the workbench AI audit against a local model stub.

use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const APP: &str = r#"const express = require('express');
const { exec } = require('child_process');
const app = express();
const password = 'Pr0d-Adm1n-9xQ2';
function run(cmd) {
  exec(cmd);
}
app.get('/ping', (req, res) => {
  run('ping ' + req.query.host);
});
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

#[tokio::test]
async fn graph_queries_and_ai_audit() {
    let root = std::env::temp_dir().join(format!("argus-cpg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/app.js"), APP).unwrap();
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

    let source = json!({"source": "path", "value": root.join("src")});
    let (status, scan) = call(&app, "POST", "/api/scans", Some(source)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let base = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..200 {
        if call(&app, "GET", &base, None).await.1["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (status, stats) = call(&app, "GET", &format!("{base}/cpg/stats"), None).await;
    assert_eq!(status, StatusCode::OK, "{stats}");
    assert!(stats["nodes"]["call"].as_u64().unwrap() > 0);
    assert!(stats["edges"]["ddg"].as_u64().is_some());
    assert_eq!(stats["presets"].as_array().unwrap().len(), 5);

    let query = format!("{base}/cpg/query");
    let cmdi = stats["presets"][1]["query"].clone();
    let (status, found) = call(&app, "POST", &query, Some(json!({"query": cmdi}))).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(found["matches"][0]["line"], 6, "{found}");
    assert!(!found["edges"].as_array().unwrap().is_empty());
    let (status, _) = call(&app, "POST", &query, Some(json!({"query": "rm -rf"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, detail) = call(&app, "GET", &base, None).await;
    let traced = detail["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"].as_str().unwrap().starts_with("taint/"))
        .unwrap();
    let symbolic = format!(
        "{base}/findings/{}/symbolic",
        traced["fingerprint"].as_str().unwrap()
    );
    for method in ["GET", "POST"] {
        let (status, report) = call(&app, method, &symbolic, None).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(report["feasibility"], "sat", "{report}");
        assert!(report["constraints"].is_array() && report["witness"].is_object());
    }
    let unknown = format!("{base}/findings/nope/symbolic");
    let (status, _) = call(&app, "GET", &unknown, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let log = seen.clone();
    let model = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            log.lock().unwrap().push(body);
            async {
                Json(
                    json!({"choices": [{"message": {"content": "<think>x</think>## 结论\n存在"}}]}),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, model).await.unwrap() });

    let audit = format!("{base}/workbench/ai-audit");
    let selection = |mode: &str| json!({"file": "app.js", "start_line": 6, "end_line": 6, "symbol": "exec", "mode": mode});
    let (status, body) = call(&app, "POST", &audit, Some(selection("explain"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "disabled: {body}");
    let settings = json!({"base_url": url, "model": "m", "enabled": true, "timeout": 5});
    call(&app, "PUT", "/api/settings/ai", Some(settings)).await;
    for mode in ["explain", "authz_logic", "poc"] {
        let (status, body) = call(&app, "POST", &audit, Some(selection(mode))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["content"], "## 结论\n存在");
        assert_eq!(body["context"]["routes"][0]["auth"], "unauthenticated");
        assert_eq!(body["context"]["methods"][0]["name"], "run");
    }
    let sent = seen.lock().unwrap()[1].to_string();
    for part in ["越权", "GET /ping", "未发现鉴权", "上游调用方", "exec(cmd)"] {
        assert!(sent.contains(part), "{part}: {sent}");
    }
    assert!(!sent.contains("Pr0d-Adm1n-9xQ2"), "{sent}");
    let bad = json!({"file": "app.js", "start_line": 99, "end_line": 99, "mode": "explain"});
    let (status, _) = call(&app, "POST", &audit, Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
