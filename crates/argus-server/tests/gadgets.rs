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

/// A Spring-style project: a controller, a service it calls, and a fat jar
/// whose nested library is where the dangerous call is.
fn project(root: &std::path::Path) -> bool {
    let write = |path: &str, text: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        "lib/vendor/Runner.java",
        "package vendor;\npublic class Runner {\n\
         public void run(String c) throws Exception { start(c); }\n\
         void start(String c) throws Exception { Runtime.getRuntime().exec(c); }\n}\n",
    );
    write(
        "src/demo/JobController.java",
        "package demo;\n\n@RestController\npublic class JobController {\n\
         private JobService jobs;\n\n@PostMapping(\"/jobs\")\n\
         public void create(String name) throws Exception {\n    jobs.submit(name);\n}\n}\n",
    );
    write(
        "src/demo/JobService.java",
        "package demo;\n\nimport vendor.Runner;\n\n@Service\nclass JobService extends Runner {\n\
         void submit(String name) throws Exception {\n    run(name);\n}\n}\n",
    );
    let sh = |command: &str| {
        std::process::Command::new("sh")
            .args(["-c", command])
            .current_dir(root)
            .status()
            .is_ok_and(|s| s.success())
    };
    sh(
        "javac -d classes lib/vendor/Runner.java && mkdir -p fat/BOOT-INF/lib \
        && jar cf fat/BOOT-INF/lib/vendor.jar -C classes . && jar cf src/app.jar -C fat . \
        && rm -rf classes fat lib",
    )
}

#[tokio::test]
async fn source_entry_reaches_a_nested_jar_and_opens_decompiled() {
    let root = std::env::temp_dir().join(format!("argus-bridge-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    if !project(&root) {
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
    let (_, scan) = call(&app, "POST", "/api/scans", Some(source)).await;
    let base = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..600 {
        if call(&app, "GET", &base, None).await.1["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // the archive is gone by the time a node is opened
    std::fs::remove_dir_all(root.join("src")).unwrap();

    let (_, body) = call(&app, "GET", &format!("{base}/gadgets"), None).await;
    let chain = &body["chains"][0];
    assert_eq!(chain["from_source"], true, "{body}");
    assert_eq!(chain["entry"], "demo.JobController.create");
    let steps: Vec<String> = chain["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| format!("{} {} {}", s["method"], s["origin"], s["line"]))
        .collect();
    assert_eq!(
        steps,
        [
            r#""create" "demo/JobController.java" 9"#,
            r#""submit" "demo/JobService.java" 8"#,
            r#""run" "app.jar!/BOOT-INF/lib/vendor.jar" null"#,
            r#""start" "app.jar!/BOOT-INF/lib/vendor.jar" null"#,
        ]
    );

    let step = "origin=app.jar!/BOOT-INF/lib/vendor.jar&class=vendor.Runner&method=start";
    let (status, at) = call(&app, "GET", &format!("{base}/gadgets/source?{step}"), None).await;
    assert_eq!(status, StatusCode::OK, "{at}");
    let path = at["path"].as_str().unwrap();
    assert_eq!(
        path,
        "反编译/app.jar/BOOT-INF/lib/vendor.jar/vendor/Runner.java"
    );
    let encoded = path.replace("反编译", "%E5%8F%8D%E7%BC%96%E8%AF%91");
    let (status, file) = call(&app, "GET", &format!("{base}/file?path={encoded}"), None).await;
    assert_eq!(status, StatusCode::OK, "{file}");
    let content = file["content"].as_str().unwrap();
    let line = at["line"].as_u64().unwrap() as usize;
    assert!(
        content.lines().nth(line - 1).unwrap().contains("start("),
        "{line}: {content}"
    );

    let (_, files) = call(&app, "GET", &format!("{base}/files"), None).await;
    assert!(!files.to_string().contains(".class.hex"), "{files}");
    let unknown = "origin=app.jar&class=vendor.Missing&method=x";
    let (status, _) = call(
        &app,
        "GET",
        &format!("{base}/gadgets/source?{unknown}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(root).unwrap();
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
