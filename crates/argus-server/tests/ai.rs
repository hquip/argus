use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const KEY: &str = "sk-test-0123456789abcdef";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-ai-{}-{name}", std::process::id()));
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

async fn demo_scan(app: &Router) -> Value {
    let (status, scan) = call(app, "POST", "/api/scans", Some(json!({"source": "demo"}))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let uri = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..200 {
        let (_, scan) = call(app, "GET", &uri, None).await;
        if scan["state"] == "done" {
            return scan;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("scan did not finish");
}

#[derive(Default)]
struct Mock {
    status: Mutex<u16>,
    content: Mutex<String>,
    calls: AtomicUsize,
    seen: Mutex<Vec<(Option<String>, Value)>>,
}

impl Mock {
    fn answer(&self, status: u16, content: &str) {
        *self.status.lock().unwrap() = status;
        *self.content.lock().unwrap() = content.into();
    }
}

async fn serve() -> (String, Arc<Mock>) {
    let mock = Arc::new(Mock::default());
    let state = mock.clone();
    let server = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let mock = state.clone();
            async move {
                mock.calls.fetch_add(1, Ordering::SeqCst);
                let auth = headers
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_string());
                mock.seen.lock().unwrap().push((auth, body));
                let status = StatusCode::from_u16(*mock.status.lock().unwrap()).unwrap();
                if status != StatusCode::OK {
                    // an endpoint that echoes the credential back
                    return (status, format!("bad key {KEY}")).into_response();
                }
                let content = mock.content.lock().unwrap().clone();
                Json(json!({"choices": [{"message": {"content": content}}]})).into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    mock.answer(200, &verdict("true_positive"));
    (url, mock)
}

fn verdict(v: &str) -> String {
    let body = json!({
        "verdict": v, "confidence": 92, "summary": "请求参数未经过滤进入查询",
        "remediation": "使用参数化查询", "suggested_patch": "-bad\n+good"
    });
    format!("<think>{{draft}}</think>\n```json\n{body}\n```")
}

async fn configure(app: &Router, url: &str) {
    let (status, body) = call(
        app,
        "PUT",
        "/api/settings/ai",
        Some(json!({"base_url": url, "model": "mock-model", "api_key": KEY, "enabled": true, "timeout": 5})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn taint_finding(scan: &Value) -> &Value {
    scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["category"] == "taint")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_mask_the_key_and_keep_it_on_its_own_server() {
    let data = temp("settings");
    let app1 = app(data.clone());
    let (url, mock) = serve().await;
    configure(&app1, &url).await;

    let (_, body) = call(&app1, "GET", "/api/settings/ai", None).await;
    assert_eq!(body["api_key_set"], true);
    assert!(body.get("api_key").is_none());
    assert!(!body.to_string().contains(KEY));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(data.join("ai.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // the key survives an update that omits it, and a restart
    let (status, _) = call(
        &app1,
        "PUT",
        "/api/settings/ai",
        Some(json!({"timeout": 9})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let app2 = app(data);
    let (status, body) = call(&app2, "POST", "/api/settings/ai/test", Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["model"], "mock-model");
    let auth = mock.seen.lock().unwrap().last().unwrap().0.clone();
    assert_eq!(auth, Some(format!("Bearer {KEY}")));

    // another server never receives it
    let (other, other_mock) = serve().await;
    let (status, _) = call(
        &app2,
        "POST",
        "/api/settings/ai/test",
        Some(json!({"base_url": other})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other_mock.seen.lock().unwrap()[0].0, None);
    let (_, body) = call(
        &app2,
        "PUT",
        "/api/settings/ai",
        Some(json!({"base_url": other})),
    )
    .await;
    assert_eq!(body["api_key_set"], false);

    for bad in [
        json!({"base_url": "ftp://host/v1"}),
        json!({"base_url": "http://user:pw@host/v1"}),
        json!({"base_url": "http://host/v1?x=1"}),
        json!({"timeout": 0}),
        json!({"api_key": "a\nb"}),
        json!({"model": ""}),
    ] {
        let (status, body) = call(&app2, "PUT", "/api/settings/ai", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad} {body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn single_and_batch_triage_are_persisted() {
    let data = temp("triage");
    let app1 = app(data.clone());
    let scan = demo_scan(&app1).await;
    let id = scan["id"].as_str().unwrap().to_string();
    let target = taint_finding(&scan);
    let fp = target["fingerprint"].as_str().unwrap();
    let uri = format!("/api/scans/{id}/findings/{fp}/ai-triage");

    let (status, body) = call(&app1, "POST", &uri, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("AI 配置"));

    let (url, mock) = serve().await;
    configure(&app1, &url).await;
    let (status, body) = call(&app1, "POST", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["verdict"], "true_positive");
    assert_eq!(body["confidence"], 92);
    assert_eq!(body["suggested_patch"], "-bad\n+good");

    let sent = mock.seen.lock().unwrap()[0].1.clone();
    assert_eq!(sent["model"], "mock-model");
    let prompt = sent["messages"][1]["content"].as_str().unwrap();
    assert!(prompt.contains("taint_flow"));
    assert!(prompt.contains(target["file"].as_str().unwrap()));
    assert!(prompt.contains(&format!("{:>5} | ", target["line"].as_u64().unwrap())));

    let (status, report) = call(
        &app1,
        "POST",
        &format!("/api/scans/{id}/ai-triage"),
        Some(json!({"limit": 3})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["done"], 3);
    assert_eq!(report["failed"], 0);
    assert!(report["remaining"].as_u64().unwrap() > 0);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 4);

    // results come back with the findings after a restart, and leave review status alone
    let app2 = app(data.clone());
    let (_, scan) = call(&app2, "GET", &format!("/api/scans/{id}"), None).await;
    let judged: Vec<&Value> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| !f["ai"].is_null())
        .collect();
    assert_eq!(judged.len(), 4);
    for f in judged {
        assert!(f["severity"] == "critical" || f["severity"] == "high");
        assert_eq!(f["status"], "open");
    }

    let (status, _) = call(&app2, "DELETE", &format!("/api/scans/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!data.join("scans").join(format!("{id}.ai.json")).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_failures_are_explained() {
    let app = app(temp("errors"));
    let scan = demo_scan(&app).await;
    let id = scan["id"].as_str().unwrap();
    let fp = taint_finding(&scan)["fingerprint"].as_str().unwrap();
    let one = format!("/api/scans/{id}/findings/{fp}/ai-triage");
    let all = format!("/api/scans/{id}/ai-triage");
    let (url, mock) = serve().await;
    configure(&app, &url).await;

    mock.answer(401, "");
    let (status, body) = call(&app, "POST", &one, None).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("API Key") && !error.contains(KEY), "{error}");

    // a batch against a rejecting endpoint stops after the first request
    let before = mock.calls.load(Ordering::SeqCst);
    let (status, _) = call(&app, "POST", &all, Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(mock.calls.load(Ordering::SeqCst), before + 1);

    for garbage in [
        "no json here",
        r#"{"verdict":"maybe","confidence":5}"#,
        "} {",
    ] {
        mock.answer(200, garbage);
        let (status, body) = call(&app, "POST", &one, None).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{garbage}");
        assert!(body["error"].as_str().unwrap().contains("JSON"));
    }

    // nothing listens on this port any more
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    configure(&app, &format!("http://127.0.0.1:{port}/v1")).await;
    let (status, body) = call(&app, "POST", &one, None).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body["error"].as_str().unwrap().contains("无法连接"));

    let (status, _) = call(
        &app,
        "POST",
        &format!("/api/scans/{id}/findings/nope/ai-triage"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, scan) = call(&app, "GET", &format!("/api/scans/{id}"), None).await;
    assert!(taint_finding(&scan)["ai"].is_null());
}
