//! Object storage, incremental scans over the API, and the NATS queue with its workers.
//! `ARGUS_TEST_NATS_URL` and `ARGUS_TEST_S3_ENDPOINT` enable the tests that need a server.

use argus_server::objects::{pack, read_packed, Objects, S3Config};
use argus_server::queue::{Queue, MAX_ATTEMPTS};
use argus_server::worker::{self, WorkerConfig};
use argus_server::{build, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tower::ServiceExt;

const VULNERABLE: &str = "from flask import request\nimport os\n\n@app.route('/p')\ndef p():\n    os.system(request.args['c'])\n";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-dist-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

async fn app(data: &Path, sources: &Path, cluster: Cluster) -> Router {
    build(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data.into(),
        allow_paths: vec![sources.into()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster,
    })
    .await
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

async fn submit(app: &Router, body: Value) -> String {
    let (status, scan) = call(app, "POST", "/api/scans", Some(body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    scan["id"].as_str().unwrap().into()
}

async fn wait(app: &Router, id: &str) -> Value {
    for _ in 0..600 {
        let (_, scan) = call(app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" || scan["state"] == "failed" {
            return scan;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("scan did not finish");
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
}

/// Two vulnerable files, of which only `new.py` differs from `main`.
fn repo(name: &str) -> PathBuf {
    let dir = temp(name);
    git(&dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("old.py"), VULNERABLE).unwrap();
    std::fs::write(dir.join("notes.txt"), "no findings here\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    std::fs::write(dir.join("new.py"), VULNERABLE).unwrap();
    dir
}

fn check_incremental(scan: &Value) {
    assert_eq!(scan["state"], "done", "{scan}");
    assert_eq!(scan["incremental"]["changed_files"], json!(["new.py"]));
    let findings = scan["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings
        .iter()
        .all(|f| f["file"] == "new.py" && f["incremental"] == true));
}

async fn source(app: &Router, id: &str, path: &str) -> (StatusCode, Value) {
    let uri = format!("/api/scans/{id}/source?path={path}");
    call(app, "GET", &uri, None).await
}

fn round_trip(objects: &Objects) {
    let packed = pack(&[("a/b.py".into(), "print(1)\n".into())]).unwrap();
    objects.put("snapshots/t.tar.gz", &packed).unwrap();
    let data = objects.get("snapshots/t.tar.gz").unwrap().unwrap();
    assert_eq!(
        read_packed(&data, "a/b.py").unwrap().as_deref(),
        Some("print(1)\n")
    );
    assert_eq!(read_packed(&data, "../a/b.py").unwrap(), None);
    objects.delete("snapshots/t.tar.gz").unwrap();
    assert!(objects.get("snapshots/t.tar.gz").unwrap().is_none());
    objects.delete("snapshots/t.tar.gz").unwrap();
}

#[test]
fn local_objects() {
    let dir = temp("objects");
    let objects = Objects::open(&dir, None).unwrap();
    assert_eq!(objects.kind(), "local");
    round_trip(&objects);
}

fn test_s3(bucket: &str) -> Option<S3Config> {
    Some(S3Config {
        endpoint: Some(env("ARGUS_TEST_S3_ENDPOINT")?),
        bucket: bucket.into(),
        access_key: env("ARGUS_TEST_S3_ACCESS_KEY")?,
        secret_key: env("ARGUS_TEST_S3_SECRET_KEY")?,
        region: "us-east-1".into(),
    })
}

#[test]
fn s3_objects() {
    let Some(config) = test_s3("argus-test") else {
        return;
    };
    let dir = temp("s3");
    let objects = Objects::open(&dir, Some(&config)).unwrap();
    assert_eq!(objects.kind(), "s3");
    round_trip(&objects);
    // the bucket exists now
    Objects::open(&dir, Some(&config)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_scan_and_snapshot_in_process() {
    let code = repo("local-src");
    let app = app(&temp("local"), &code, Cluster::default()).await;
    let path = code.to_str().unwrap();
    let full = submit(&app, json!({"source": "path", "value": path})).await;
    assert_eq!(
        wait(&app, &full).await["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let body = json!({"source": "path", "value": path, "base_ref": "main"});
    let id = submit(&app, body).await;
    check_incremental(&wait(&app, &id).await);

    // files without findings come from the snapshot, which outlives the sources
    std::fs::remove_dir_all(&code).unwrap();
    let (status, file) = source(&app, &id, "notes.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(file["content"], "no findings here\n");

    // part of a project cannot stand for the whole
    let uri = format!("/api/scans/{id}/baseline");
    let (status, _) = call(&app, "PUT", &uri, None).await;
    assert_ne!(status, StatusCode::OK);
    for body in [
        json!({"source": "demo", "base_ref": "main"}),
        json!({"source": "path", "value": "/tmp", "diff_only": true}),
        json!({"source": "path", "value": "/tmp", "base_ref": "--upload-pack=x"}),
    ] {
        let (status, _) = call(&app, "POST", "/api/scans", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (_, health) = call(&app, "GET", "/api/health", None).await;
    assert_eq!(health, json!({"status": "ok", "mode": "local"}));
    let (_, status) = call(&app, "GET", "/api/workers", None).await;
    assert_eq!(status["storage"]["objects"], "local");
}

struct Running {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Running {
    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(30), self.task)
            .await
            .expect("worker did not shut down")
            .unwrap()
            .unwrap();
    }
}

fn start_worker(data: &Path, cluster: &Cluster) -> Running {
    let config = WorkerConfig {
        id: "test-worker".into(),
        nats_url: cluster.nats_url.clone().unwrap(),
        nats_prefix: cluster.nats_prefix.clone(),
        database_url: None,
        data_dir: data.into(),
        osv_db: None,
        s3: cluster.s3.clone(),
        concurrency: 2,
        ack_wait: Duration::from_secs(2),
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(worker::run(config, async {
        let _ = stopped.await;
    }));
    Running { stop, task }
}

fn cluster(name: &str) -> Option<Cluster> {
    Some(Cluster {
        nats_url: Some(env("ARGUS_TEST_NATS_URL")?),
        nats_prefix: format!("t{}{name}", std::process::id()),
        s3: test_s3("argus-test"),
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn workers_run_queued_scans() {
    let Some(cluster) = cluster("run") else {
        return;
    };
    let (data, code) = (temp("run"), repo("run-src"));
    let app = app(&data, &code, cluster.clone()).await;
    let path = code.to_str().unwrap();

    // nothing runs until a worker is there
    let body = json!({"source": "path", "value": path, "base_ref": "main"});
    let id = submit(&app, body).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, status) = call(&app, "GET", "/api/workers", None).await;
    assert_eq!(status["mode"], "distributed");
    assert_eq!(status["queue"], json!({"pending": 1, "running": 0}));

    let worker = start_worker(&data, &cluster);
    let scan = wait(&app, &id).await;
    check_incremental(&scan);
    assert_eq!(scan["worker"], "test-worker");
    assert_eq!(scan["commit"].as_str().map(str::len), Some(40), "{scan}");
    let (status, file) = source(&app, &id, "notes.txt").await;
    assert_eq!(status, StatusCode::OK, "{file}");

    let demo = submit(&app, json!({"source": "demo"})).await;
    assert_eq!(wait(&app, &demo).await["state"], "done");
    let failing = submit(
        &app,
        json!({"source": "git", "value": "https://127.0.0.1:1/x.git"}),
    )
    .await;
    assert_eq!(wait(&app, &failing).await["state"], "failed");

    // the server audits and clears the inputs when it hears the job is done
    let mut audited = 0;
    for _ in 0..100 {
        let (_, audit) = call(&app, "GET", "/api/audit", None).await;
        audited = audit.to_string().matches("\"scan.").count();
        if audited >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(audited >= 3);
    assert!(!data.join("objects/inputs").join(&id).exists());
    let (_, status) = call(&app, "GET", "/api/workers", None).await;
    assert_eq!(status["workers"][0]["id"], "test-worker", "{status}");
    assert_eq!(status["queue"], json!({"pending": 0, "running": 0}));

    worker.stop().await;
    let (_, status) = call(&app, "GET", "/api/workers", None).await;
    assert_eq!(status["workers"], json!([]));
}

/// Takes the queued job as a worker that dies before acknowledging it.
async fn crash(queue: &Queue) {
    let consumer = queue.job_consumer(Duration::from_secs(2)).await.unwrap();
    let mut batch = consumer
        .fetch()
        .max_messages(1)
        .expires(Duration::from_secs(5))
        .messages()
        .await
        .unwrap();
    batch.next().await.expect("no job").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_is_retried_after_a_crash_and_given_up_eventually() {
    for (name, crashes, state) in [("retry", 1, "done"), ("giveup", MAX_ATTEMPTS, "failed")] {
        let Some(cluster) = cluster(name) else {
            return;
        };
        let (data, code) = (temp(name), temp(&format!("{name}-src")));
        let app = app(&data, &code, cluster.clone()).await;
        let queue = Queue::connect(cluster.nats_url.as_deref().unwrap(), &cluster.nats_prefix)
            .await
            .unwrap();
        let id = submit(&app, json!({"source": "demo"})).await;
        for _ in 0..crashes {
            crash(&queue).await;
        }
        let worker = start_worker(&data, &cluster);
        let scan = wait(&app, &id).await;
        assert_eq!(scan["state"], state, "{scan}");
        worker.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn other_tenants_jobs_stay_in_their_tenant() {
    let Some(cluster) = cluster("tenant") else {
        return;
    };
    let (data, code) = (temp("tenant"), repo("tenant-src"));
    let app = app(&data, &code, cluster.clone()).await;
    let body = json!({"id": "acme", "name": "Acme"});
    let (status, _) = call(&app, "POST", "/api/tenants", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    let as_acme = |method: &str, uri: String, body: String| {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1")
            .header("x-argus", "1")
            .header("x-argus-tenant", "acme")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };
    let body = json!({"source": "path", "value": code.to_str().unwrap()});
    let queued = as_acme("POST", "/api/scans".into(), body.to_string()).await;
    let id = queued["id"].as_str().unwrap().to_string();

    let worker = start_worker(&data, &cluster);
    let mut scan = Value::Null;
    for _ in 0..200 {
        scan = as_acme("GET", format!("/api/scans/{id}"), String::new()).await;
        if scan["state"] == "done" || scan["state"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(scan["state"], "done", "{scan}");
    let (status, _) = call(&app, "GET", &format!("/api/scans/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    worker.stop().await;
}
