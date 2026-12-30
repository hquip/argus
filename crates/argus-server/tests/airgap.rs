use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tower::ServiceExt;

// a binary of its own: strict offline mode holds for the whole process

const ADVISORY: &str = r#"{"id":"GHSA-test","modified":"2024-01-01T00:00:00Z","summary":"prototype pollution",
"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}"#;

fn temp() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-air-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("dump")).unwrap();
    let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.4"}}}"#;
    std::fs::write(dir.join("src/package-lock.json"), lock).unwrap();
    std::fs::write(dir.join("dump/GHSA-test.json"), ADVISORY).unwrap();
    dir.canonicalize().unwrap()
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

/// Answers every request with an empty JSON object.
fn intranet() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = std::io::Read::read(&mut stream, &mut [0; 4096]);
            let _ = std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
            );
        }
    });
    url
}

#[tokio::test]
async fn strict_offline_mode() {
    let root = temp();
    let db = root.join("osv.db");
    argus_engine::osvdb::import(&root.join("dump"), &db, &[]).unwrap();
    argus_engine::airgap::enable();

    for url in [
        "https://api.osv.dev/v1/query",
        "http://8.8.8.8/",
        "git@github.com:org/repo.git",
        "ldap://1.1.1.1:389",
        "http://10.0.0.1\\@8.8.8.8/",
    ] {
        let error = argus_engine::airgap::check_url(url).unwrap_err();
        assert!(error.to_string().contains("严格离线模式"), "{url}: {error}");
    }
    for url in [
        "http://localhost:11434/v1",
        "http://192.168.1.9/zentao",
        "git@10.1.1.1:a/b.git",
    ] {
        argus_engine::airgap::check_url(url).unwrap();
    }
    // the client itself refuses, and the intranet still answers
    let agent = argus_engine::airgap::agent().build();
    assert!(agent.get("http://8.8.8.8/").call().is_err());
    let inside = intranet();
    let answer =
        tokio::task::spawn_blocking(move || agent.get(&inside).call().ok().map(|r| r.status()));
    assert_eq!(answer.await.unwrap(), Some(200));
    assert!(argus_engine::osvdb::sync("https://8.8.8.8", &root.join("x"), &[]).is_err());

    // the database is used although the server was asked to go online
    let app = router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join("data"),
        allow_paths: vec![root.to_path_buf()],
        allow_hosts: vec![],
        online: true,
        database_url: None,
        auth: false,
        cluster: Cluster {
            osv_db: Some(db),
            ..Default::default()
        },
    })
    .unwrap();
    let (_, health) = call(&app, "GET", "/api/health", None).await;
    assert_eq!(health["airgap"], true);
    let (_, meta) = call(&app, "GET", "/api/meta", None).await;
    assert_eq!(meta["airgap"], true);

    let body = json!({ "source": "path", "value": root.join("src") });
    let (_, scan) = call(&app, "POST", "/api/scans", Some(body)).await;
    let id = scan["id"].as_str().unwrap();
    let mut done = Value::Null;
    for _ in 0..200 {
        done = call(&app, "GET", &format!("/api/scans/{id}"), None).await.1;
        if done["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(done["findings"].to_string().contains("GHSA-test"), "{done}");

    let body = json!({ "source": "git", "value": "https://github.com/org/repo.git" });
    let (status, error) = call(&app, "POST", "/api/scans", Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        error["error"].as_str().unwrap().contains("严格离线模式"),
        "{error}"
    );

    // AI audit: a model on this network is called, a public one is refused
    let body = json!({ "source": "demo" });
    let (_, scan) = call(&app, "POST", "/api/scans", Some(body)).await;
    let base = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    let mut files = Value::Null;
    for _ in 0..200 {
        if call(&app, "GET", &base, None).await.1["state"] == "done" {
            files = call(&app, "GET", &format!("{base}/files"), None).await.1;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let audit = format!("{base}/workbench/ai-audit");
    let selection = json!({ "file": files[0], "start_line": 1, "end_line": 2, "mode": "explain" });
    for (url, expected) in [
        ("http://8.8.8.8/v1", "严格离线模式"),
        ("https://api.openai.com/v1", "严格离线模式"),
        (&format!("{}/v1", intranet()), "不是 OpenAI 兼容格式"),
    ] {
        let settings = json!({ "base_url": url, "model": "m", "enabled": true, "timeout": 5 });
        let (status, body) = call(&app, "PUT", "/api/settings/ai", Some(settings)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = call(&app, "POST", &audit, Some(selection.clone())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{url}: {body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains(expected), "{url}: {error}");
        let agent = format!("{base}/workbench/ai-agent");
        let goal = json!({ "goal": "authz_idor" });
        let (status, body) = call(&app, "POST", &agent, Some(goal)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{url}: {body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains(expected), "{url}: {error}");
    }

    // boundary tests never leave the private network either
    let run = format!("{base}/resilience/run");
    for url in ["http://8.8.8.8", "https://api.openai.com"] {
        let (status, body) = call(&app, "POST", &run, Some(json!({ "base_url": url }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
    }
}
