//! The multi-turn audit agent against a scripted local model.

use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const SECRET: &str = "Pr0d-Adm1n-9xQ2";

const APP: &str = r#"const express = require('express');
const app = express();
const password = 'Pr0d-Adm1n-9xQ2';
function findOrder(id) {
  return db.query('select * from orders where id = ' + id);
}
app.get('/orders/:id', (req, res) => {
  res.json(findOrder(req.params.id));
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

fn tool_call(name: &str, args: Value) -> Value {
    json!({"role": "assistant", "content": null, "tool_calls": [
        {"id": format!("id-{name}"), "type": "function",
         "function": {"name": name, "arguments": args.to_string()}}
    ]})
}

/// Model "audit" walks three tools and concludes; model "loop" never stops.
fn scripted(body: &Value) -> Value {
    let results = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .count();
    if body["model"] == "loop" {
        return tool_call("search_code", json!({"pattern": "password"}));
    }
    match results {
        0 => tool_call("list_routes", json!({})),
        1 => tool_call(
            "read_file_slice",
            json!({"path": "app.js", "start_line": 1, "end_line": 9}),
        ),
        2 => tool_call("get_callers", json!({"symbol": "findOrder"})),
        _ => {
            let answer = json!({
                "verdict": "vulnerable",
                "confidence": 85,
                "summary": format!("订单接口未鉴权且未校验归属（口令 password = '{SECRET}'）"),
                "evidence_locations": [
                    {"file": "app.js", "line": 7, "note": "路由无鉴权"},
                    {"file": "app.js", "line": 999, "note": "不存在的行"},
                    {"file": "/etc/passwd", "line": 1, "note": "仓库之外"}
                ],
                "remediation_patch": "app.get('/orders/:id', requireLogin, handler)"
            });
            json!({"role": "assistant", "content": format!("<think>x</think>{answer}")})
        }
    }
}

#[tokio::test]
async fn multi_turn_audit() {
    let root = std::env::temp_dir().join(format!("argus-agent-{}", std::process::id()));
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

    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let log = seen.clone();
    let model = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let reply = scripted(&body);
            log.lock().unwrap().push(body);
            async move { Json(json!({"choices": [{"message": reply}]})) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, model).await.unwrap() });

    let agent = format!("{base}/workbench/ai-agent");
    let run = json!({"goal": "authz_idor", "file": "app.js", "run_id": "r1"});
    let (status, body) = call(&app, "POST", &agent, Some(run.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "disabled: {body}");
    let settings = json!({"base_url": url, "model": "audit", "enabled": true, "timeout": 5});
    call(&app, "PUT", "/api/settings/ai", Some(settings)).await;

    let (status, report) = call(&app, "POST", &agent, Some(run.clone())).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let tools: Vec<&str> = report["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["tool"].as_str().unwrap())
        .collect();
    assert_eq!(tools, ["list_routes", "read_file_slice", "get_callers"]);
    assert_eq!(report["steps"][2]["turn"], 3);
    assert!(report["steps"][0]["output"]
        .as_str()
        .unwrap()
        .contains("/orders/:id"));
    assert_eq!(report["turns"], 4);
    assert_eq!(report["truncated"], false);
    assert_eq!(report["verdict"], "vulnerable");
    assert_eq!(report["confidence"], 85);
    assert_eq!(report["evidence_locations"].as_array().unwrap().len(), 1);
    assert!(report["remediation_patch"]
        .as_str()
        .unwrap()
        .contains("requireLogin"));
    assert!(!report.to_string().contains(SECRET), "{report}");
    let sent = seen.lock().unwrap().clone();
    assert!(!json!(sent).to_string().contains(SECRET));
    assert_eq!(sent[1]["messages"][3]["tool_call_id"], "id-list_routes");
    // nothing is left to follow once the run has ended
    let (_, live) = call(&app, "GET", &format!("{agent}/r1"), None).await;
    assert_eq!(live["steps"], json!([]));

    seen.lock().unwrap().clear();
    let settings = json!({"model": "loop"});
    call(&app, "PUT", "/api/settings/ai", Some(settings)).await;
    let capped = json!({"goal": "deep_triage", "max_turns": 3});
    let (status, report) = call(&app, "POST", &agent, Some(capped)).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["turns"], 3);
    assert_eq!(report["truncated"], true);
    assert_eq!(report["verdict"], "inconclusive");
    assert_eq!(report["steps"].as_array().unwrap().len(), 2);
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2]["tool_choice"], "none");

    let outside = json!({"goal": "authz_idor", "file": "../x"});
    let (status, _) = call(&app, "POST", &agent, Some(outside)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, audit) = call(&app, "GET", "/api/audit", None).await;
    let text = audit.to_string();
    assert_eq!(text.matches("ai.agent").count(), 2, "{text}");
    assert!(
        text.contains("tools=list_routes,read_file_slice,get_callers"),
        "{text}"
    );
    assert!(!text.contains(SECRET));
}
