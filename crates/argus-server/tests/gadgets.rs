//! Bytecode call chains through the API.

use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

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
async fn compiled_classes_are_listed_as_chains() {
    let root = std::env::temp_dir().join(format!("argus-gadget-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Job.java"),
        "class Job implements java.io.Serializable { String c;\n\
         public int hashCode() { try { Runtime.getRuntime().exec(c); } catch (Exception e) {} return 0; } }\n",
    )
    .unwrap();
    let compiled = std::process::Command::new("javac")
        .args(["-d", "src", "Job.java"])
        .current_dir(&root)
        .status()
        .is_ok_and(|s| s.success());
    if !compiled {
        return;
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

    let source = json!({"source": "path", "value": root.join("src")});
    let (status, scan) = call(&app, "POST", "/api/scans", Some(source)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let base = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..600 {
        if call(&app, "GET", &base, None).await.1["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (status, body) = call(&app, "GET", &format!("{base}/gadgets"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["chains"][0]["entry"], "Job.hashCode", "{body}");
    assert_eq!(body["chains"][0]["sink"], "java.lang.Runtime.exec");
    let (status, _) = call(&app, "GET", "/api/scans/missing/gadgets", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(root).unwrap();
}
