use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::extract::{Request as Incoming, State};
use axum::http::{Request, StatusCode};
use axum::Router;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const MASTER: &str = "test-master-key-0123456789abcdef";
const HOOK_SECRET: &str = "inbound-webhook-secret";
const VULNERABLE: &str =
    "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args.get('cmd'))\n";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-int-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(data: &Path, sources: &Path) -> Config {
    Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data.to_path_buf(),
        allow_paths: vec![sources.canonicalize().unwrap()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Cluster {
            master_key: Some(MASTER.into()),
            ..Default::default()
        },
    }
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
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
    send(app, request).await
}

async fn finished(app: &Router, id: &str) -> Value {
    for _ in 0..600 {
        let (_, scan) = call(app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" || scan["state"] == "failed" {
            return scan;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("scan did not finish");
}

async fn scan_path(app: &Router, path: &Path) -> Value {
    let body = json!({ "source": "path", "value": path.canonicalize().unwrap() });
    let (status, reply) = call(app, "POST", "/api/scans", Some(body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    finished(app, reply["id"].as_str().unwrap()).await
}

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    authorization: String,
    body: Value,
}

type Answer = dyn Fn(&Seen, &[Seen]) -> (u16, Value) + Send + Sync;

#[derive(Clone)]
struct Mock {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    answer: Arc<Answer>,
}

impl Mock {
    async fn start(
        answer: impl Fn(&Seen, &[Seen]) -> (u16, Value) + Send + Sync + 'static,
    ) -> Mock {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Mock {
            url: format!("http://{}", listener.local_addr().unwrap()),
            seen: Arc::default(),
            answer: Arc::new(answer),
        };
        let app = Router::new().fallback(handle).with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        mock
    }

    fn requests(&self, method: &str, ending: &str) -> Vec<Seen> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|s| s.method == method && s.path.ends_with(ending))
            .cloned()
            .collect()
    }
}

async fn handle(State(mock): State<Mock>, request: Incoming) -> (StatusCode, String) {
    let (parts, body) = request.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let authorization = header("authorization")
        .or_else(|| header("private-token"))
        .or_else(|| header("token"))
        .unwrap_or_default();
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    let seen = Seen {
        method: parts.method.to_string(),
        path: parts.uri.path().to_string(),
        authorization,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    };
    let (status, reply) = (mock.answer)(&seen, &mock.seen.lock().unwrap());
    mock.seen.lock().unwrap().push(seen);
    (StatusCode::from_u16(status).unwrap(), reply.to_string())
}

fn settings(mock: &str) -> Value {
    json!({
        "pr": {
            "enabled": true, "min_severity": "high",
            "github": { "api_url": mock, "token": "gh-token-value" },
            "gitlab": { "api_url": mock, "token": "gl-token-value" },
        },
        "jira": {
            "enabled": true, "base_url": mock, "project_key": "SEC", "issue_type": "Bug",
            "api_version": 3, "user": "bot@example.com", "token": "jira-token-value",
        },
        "zentao": {
            "enabled": true, "base_url": mock, "product_id": 7,
            "account": "bot", "password": "zentao-password-value",
        },
    })
}

async fn configure(app: &Router, body: Value) {
    let (status, reply) = call(app, "PUT", "/api/settings/integrations", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

fn everything_under(dir: &Path) -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.push_str(&everything_under(&path));
        } else {
            out.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
        }
    }
    out
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn repository(name: &str) -> (PathBuf, String) {
    let dir = temp(name);
    std::fs::write(dir.join("app.py"), VULNERABLE).unwrap();
    git(&dir, &["init", "--quiet"]);
    git(&dir, &["add", "app.py"]);
    git(&dir, &["commit", "--quiet", "-m", "one"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    (dir, head)
}

/// Every line of the vulnerable file as an addition.
fn patch() -> String {
    let added: String = VULNERABLE.lines().map(|l| format!("+{l}\n")).collect();
    format!("@@ -0,0 +1,5 @@\n{added}")
}

/// Comments and reviews are remembered, so that a second run sees the first.
fn github(head: String) -> impl Fn(&Seen, &[Seen]) -> (u16, Value) + Send + Sync {
    move |request, earlier| {
        let posted = |ending: &str| -> Vec<&Seen> {
            earlier
                .iter()
                .filter(|s| s.method == "POST" && s.path.ends_with(ending))
                .collect()
        };
        let reply = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/repos/acme/shop/pulls/5") => json!({ "head": { "sha": head } }),
            ("GET", p) if p.ends_with("/files") => {
                json!([{ "filename": "app.py", "status": "modified", "patch": patch() }])
            }
            ("GET", p) if p.ends_with("/comments") => posted("/reviews")
                .iter()
                .flat_map(|r| r.body["comments"].as_array().cloned().unwrap_or_default())
                .collect(),
            ("GET", p) if p.ends_with("/reviews") => posted("/reviews")
                .iter()
                .map(|r| json!({ "id": 11, "body": r.body["body"] }))
                .collect(),
            _ => json!({ "id": 11 }),
        };
        (200, reply)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn github_reviews_are_inline_and_not_repeated() {
    let (data, (code, head)) = (temp("gh"), repository("gh-src"));
    let mock = Mock::start(github(head)).await;
    let app = router(config(&data, &code)).unwrap();
    configure(&app, settings(&mock.url)).await;
    let scan = scan_path(&app, &code).await;
    let uri = format!("/api/scans/{}/pr-review", scan["id"].as_str().unwrap());
    let pr = json!({ "provider": "github", "repo": "acme/shop", "number": 5 });

    let (status, reply) = call(&app, "POST", &uri, Some(pr.clone())).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["comments"], 1);
    let reviews = mock.requests("POST", "/pulls/5/reviews");
    let review = &reviews[0].body;
    assert_eq!(reviews[0].authorization, "Bearer gh-token-value");
    assert_eq!(review["event"], "COMMENT");
    assert_eq!(review["comments"][0]["path"], "app.py");
    assert_eq!(review["comments"][0]["line"], 5);
    assert_eq!(review["comments"][0]["side"], "RIGHT");
    let comment = review["comments"][0]["body"].as_str().unwrap();
    assert!(comment.contains("CWE-78") && comment.contains("app.py:5"));
    let summary = review["body"].as_str().unwrap();
    assert!(summary.contains("<!-- argus:default:summary -->"));
    assert!(summary.contains("质量门禁") && summary.contains("| CWE-78 |"));

    // the stored request is reused: the summary changes, nothing is posted twice
    let (status, reply) = call(&app, "POST", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["comments"], 0);
    assert_eq!(mock.requests("POST", "/pulls/5/reviews").len(), 1);
    assert_eq!(mock.requests("POST", "/pulls/5/comments").len(), 0);
    assert_eq!(mock.requests("PUT", "/pulls/5/reviews/11").len(), 1);
    let (_, scan) = call(&app, "GET", uri.trim_end_matches("/pr-review"), None).await;
    assert_eq!(scan["pr"]["review"]["ok"], true);

    let bad = json!({ "provider": "github", "repo": "../../x", "number": 5 });
    let (status, _) = call(&app, "POST", &uri, Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn gitlab_discussions_are_placed_on_the_diff() {
    let (data, (code, head)) = (temp("gl"), repository("gl-src"));
    let sha = head.clone();
    let mock = Mock::start(move |request, earlier| {
        let posted = |ending: &str| {
            earlier
                .iter()
                .filter(move |s| s.method == "POST" && s.path.ends_with(ending))
                .collect::<Vec<_>>()
        };
        let reply = match (request.method.as_str(), request.path.as_str()) {
            ("GET", p) if p.ends_with("/merge_requests/3") => {
                json!({ "diff_refs": { "base_sha": "b", "start_sha": "s", "head_sha": sha } })
            }
            ("GET", p) if p.ends_with("/diffs") => json!([{
                "old_path": "app.py", "new_path": "app.py",
                "diff": "@@ -4,2 +4,2 @@\n def run():\n-    pass\n+    os.system(x)\n",
            }]),
            ("GET", p) if p.ends_with("/discussions") => posted("/discussions")
                .iter()
                .map(|d| json!({ "notes": [{ "body": d.body["body"] }] }))
                .collect(),
            ("GET", p) if p.ends_with("/notes") => posted("/notes")
                .iter()
                .map(|n| json!({ "id": 9, "body": n.body["body"] }))
                .collect(),
            _ => json!({ "id": 9 }),
        };
        (200, reply)
    })
    .await;
    let app = router(config(&data, &code)).unwrap();
    configure(&app, settings(&mock.url)).await;
    let scan = scan_path(&app, &code).await;
    let uri = format!("/api/scans/{}/pr-review", scan["id"].as_str().unwrap());
    let pr = json!({ "provider": "gitlab", "repo": "42", "number": 3 });

    let (status, reply) = call(&app, "POST", &uri, Some(pr.clone())).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let discussions = mock.requests("POST", "/api/v4/projects/42/merge_requests/3/discussions");
    assert_eq!(discussions.len(), 1);
    assert_eq!(discussions[0].authorization, "gl-token-value");
    let position = &discussions[0].body["position"];
    assert_eq!(position["position_type"], "text");
    assert_eq!(position["head_sha"], head.as_str());
    assert_eq!(position["new_path"], "app.py");
    assert_eq!(position["new_line"], 5);
    assert!(position.get("old_line").is_none());

    let (status, reply) = call(&app, "POST", &uri, Some(pr)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["comments"], 0);
    assert_eq!(mock.requests("POST", "/discussions").len(), 1);
    assert_eq!(mock.requests("POST", "/notes").len(), 1);
    assert_eq!(mock.requests("PUT", "/notes/9").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_pull_request_webhook_posts_its_review() {
    let (data, (code, head)) = (temp("hook"), repository("hook-src"));
    git(&code, &["update-ref", "refs/pull/5/head", "HEAD"]);
    let mock = Mock::start(github(head)).await;
    let server = Mock::git(code.clone()).await;
    let app = router(config(&data, &code)).unwrap();
    configure(&app, settings(&mock.url)).await;
    let body = json!({ "outbound": [], "secret": HOOK_SECRET });
    let (status, _) = call(&app, "PUT", "/api/settings/webhooks", Some(body)).await;
    assert_eq!(status, StatusCode::OK);

    let payload = json!({
        "action": "opened",
        "pull_request": { "number": 5 },
        "repository": { "full_name": "acme/shop", "clone_url": server },
    })
    .to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(HOOK_SECRET.as_bytes()).unwrap();
    mac.update(payload.as_bytes());
    let signature: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let request = Request::builder()
        .method("POST")
        .uri("/api/webhooks/git")
        .header("host", "127.0.0.1:7878")
        .header("x-hub-signature-256", format!("sha256={signature}"))
        .body(Body::from(payload))
        .unwrap();
    let (status, reply) = send(&app, request).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    let scan = finished(&app, reply["id"].as_str().unwrap()).await;
    assert_eq!(scan["state"], "done", "{scan}");
    for _ in 0..400 {
        if !mock.requests("POST", "/pulls/5/reviews").is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no review was posted");
}

impl Mock {
    /// Serves a repository over git's smart HTTP protocol.
    async fn git(root: PathBuf) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/repo.git", listener.local_addr().unwrap());
        let app = Router::new().fallback(move |request: Incoming| {
            let root = root.clone();
            async move {
                let advertise = request.method() == "GET";
                let input = to_bytes(request.into_body(), usize::MAX).await.unwrap();
                let mut command = Command::new("git");
                command.args(["upload-pack", "--stateless-rpc"]);
                if advertise {
                    command.arg("--advertise-refs");
                }
                let mut child = command
                    .arg(&root)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(&input).unwrap();
                let mut body = Vec::new();
                if advertise {
                    body.extend_from_slice(b"001e# service=git-upload-pack\n0000");
                }
                body.extend(child.wait_with_output().unwrap().stdout);
                let kind = if advertise {
                    "application/x-git-upload-pack-advertisement"
                } else {
                    "application/x-git-upload-pack-result"
                };
                ([("content-type", kind)], body)
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tickets_are_created_once_audited_and_credentials_sealed() {
    ticket_flow("tickets", None).await;
}

async fn execute(url: String, sql: String) {
    tokio::task::spawn_blocking(move || {
        postgres::Client::connect(&url, postgres::NoTls)
            .unwrap()
            .batch_execute(&sql)
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn tickets_and_settings_are_stored_in_postgres() {
    let Ok(url) = std::env::var("ARGUS_TEST_DATABASE_URL") else {
        eprintln!("skipped: ARGUS_TEST_DATABASE_URL is not set");
        return;
    };
    let schema = format!("argus_int_{}", std::process::id());
    execute(url.clone(), format!("CREATE SCHEMA {schema}")).await;
    let mark = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{mark}options=-csearch_path%3D{schema}");
    ticket_flow("tickets-pg", Some(scoped.clone())).await;
    // fails unless both tables were written, with nothing in the clear
    let check = "DO $$ BEGIN
        IF (SELECT count(*) FROM tickets) = 0 OR (SELECT count(*) FROM integrations) = 0
           OR EXISTS (SELECT 1 FROM integrations WHERE body::text LIKE '%-value%')
        THEN RAISE EXCEPTION 'unexpected rows'; END IF;
    END $$";
    execute(scoped, check.into()).await;
    execute(url, format!("DROP SCHEMA {schema} CASCADE")).await;
}

async fn ticket_flow(name: &str, database_url: Option<String>) {
    let (data, code) = (temp(name), temp(&format!("{name}-src")));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    let mock = Mock::start(|request, _| match request.path.as_str() {
        "/rest/api/3/issue" => (201, json!({ "key": "SEC-123" })),
        "/api.php/v1/tokens" => (201, json!({ "token": "session-token" })),
        "/api.php/v1/products/7/bugs" => (200, json!({ "id": 45 })),
        _ => (404, json!({})),
    })
    .await;
    let app = router(Config {
        database_url,
        ..config(&data, &code)
    })
    .unwrap();
    configure(&app, settings(&mock.url)).await;

    let stored = everything_under(&data);
    for secret in [
        "gh-token-value",
        "gl-token-value",
        "jira-token-value",
        "zentao-password-value",
    ] {
        assert!(!stored.contains(secret), "{secret}");
    }
    let (_, view) = call(&app, "GET", "/api/settings/integrations", None).await;
    assert_eq!(view["jira"]["token_set"], true);
    assert!(!view.to_string().contains("token-value"));
    // an unchanged secret is kept, but never sent to a new address
    let mut body = settings(&mock.url);
    body["jira"].as_object_mut().unwrap().remove("token");
    configure(&app, body.clone()).await;
    body["jira"]["base_url"] = json!("http://elsewhere.invalid");
    let (status, _) = call(&app, "PUT", "/api/settings/integrations", Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let scan = scan_path(&app, &code).await;
    let id = scan["id"].as_str().unwrap();
    let fp = scan["findings"][0]["fingerprint"].as_str().unwrap();
    let one = format!("/api/scans/{id}/findings/{fp}/tickets");

    let jira = json!({ "provider": "jira" });
    let (status, ticket) = call(&app, "POST", &one, Some(jira.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{ticket}");
    assert_eq!(ticket["key"], "SEC-123");
    assert_eq!(ticket["url"], format!("{}/browse/SEC-123", mock.url));
    let issue = &mock.requests("POST", "/rest/api/3/issue")[0];
    assert!(issue.authorization.starts_with("Basic "));
    assert_eq!(issue.body["fields"]["project"]["key"], "SEC");
    assert_eq!(issue.body["fields"]["description"]["type"], "doc");
    let (status, _) = call(&app, "POST", &one, Some(jira.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(mock.requests("POST", "/rest/api/3/issue").len(), 1);

    // batch: only confirmed findings without a ticket
    let zentao = json!({ "provider": "zentao" });
    let batch = format!("/api/scans/{id}/tickets");
    let (_, report) = call(&app, "POST", &batch, Some(zentao.clone())).await;
    assert_eq!(report["created"], json!([]));
    let triage = json!({ "fingerprints": [fp], "status": "confirmed" });
    let uri = format!("/api/scans/{id}/triage");
    let (status, _) = call(&app, "PUT", &uri, Some(triage)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, report) = call(&app, "POST", &batch, Some(zentao.clone())).await;
    assert_eq!(report["created"][0]["key"], "45", "{report}");
    let (_, report) = call(&app, "POST", &batch, Some(zentao)).await;
    assert_eq!(report["existing"], 1);
    let bug = &mock.requests("POST", "/products/7/bugs")[0];
    assert_eq!(bug.authorization, "session-token");
    assert_eq!(bug.body["type"], "security");
    assert_eq!(bug.body["openedBuild"], json!(["trunk"]));

    // the tickets stay with the finding across rescans
    let again = scan_path(&app, &code).await;
    let linked = &again["findings"][0]["linked_tickets"];
    assert_eq!(linked[0]["key"], "SEC-123");
    assert_eq!(linked[1]["url"], format!("{}/bug-view-45.html", mock.url));

    let (_, audit) = call(&app, "GET", "/api/audit", None).await;
    let text = audit.to_string();
    assert_eq!(text.matches("\"ticket.create\"").count(), 2, "{text}");
    assert!(text.contains("settings.integrations"));
    assert!(!text.contains("token-value"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_uploaded_database_replaces_the_online_lookup() {
    let (data, code) = (temp("osv"), temp("osv-src"));
    std::fs::write(code.join("requirements.txt"), "demo-pkg==1.0.0\n").unwrap();
    let app = router(config(&data, &code)).unwrap();
    let (_, status) = call(&app, "GET", "/api/settings/osv-db", None).await;
    assert_eq!(status["mode"], "skipped");

    let upload = |bytes: Vec<u8>| {
        Request::builder()
            .method("POST")
            .uri("/api/settings/osv-db/import")
            .header("host", "127.0.0.1:7878")
            .header("x-argus", "1")
            .body(Body::from(bytes))
            .unwrap()
    };
    let (code_, reply) = send(&app, upload(b"not a database".to_vec())).await;
    assert_eq!(code_, StatusCode::BAD_REQUEST, "{reply}");

    let source = temp("osv-records");
    let record = json!({
        "id": "TEST-UPLOAD", "affected": [{
            "package": { "ecosystem": "PyPI", "name": "demo-pkg" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }],
        }],
    });
    std::fs::write(source.join("a.json"), record.to_string()).unwrap();
    let bundle = source.join("bundle.db");
    argus_engine::osvdb::import(&source.join("a.json"), &bundle, &[]).unwrap();
    let (code_, reply) = send(&app, upload(std::fs::read(&bundle).unwrap())).await;
    assert_eq!(code_, StatusCode::OK, "{reply}");
    assert_eq!(reply["mode"], "local");
    assert_eq!(reply["database"]["advisories"], 1);

    let scan = scan_path(&app, &code).await;
    assert_eq!(scan["findings"][0]["rule_id"], "sca/TEST-UPLOAD", "{scan}");
}
