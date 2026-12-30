use argus_server::{router, Config};
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Once};
use std::time::Duration;
use tower::ServiceExt;

const PASSWORD: &str = "test-admin-password";
const SECRET: &str = "webhook-secret-for-tests";
const VULNERABLE: &str =
    "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args.get('cmd'))\n";
const MORE: &str =
    "from flask import request\n\ndef calc():\n    return eval(request.args.get('expr'))\n";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-platform-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(data: &Path, sources: &Path, auth: bool, database_url: Option<String>) -> Router {
    static ADMIN: Once = Once::new();
    ADMIN.call_once(|| std::env::set_var("ARGUS_ADMIN_PASSWORD", PASSWORD));
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data.to_path_buf(),
        allow_paths: vec![sources.canonicalize().unwrap()],
        allow_hosts: vec![],
        online: false,
        database_url,
        auth,
        cluster: Default::default(),
    })
    .unwrap()
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
    cookie: String,
    csp: String,
}

async fn send(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let head = |name| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let (cookie, csp) = (
        head(header::SET_COOKIE),
        head(header::CONTENT_SECURITY_POLICY),
    );
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&bytes).into_owned(),
        cookie,
        csp,
    }
}

async fn call(app: &Router, session: &str, method: &str, uri: &str, body: Option<Value>) -> Reply {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .header("cookie", session)
        .header("content-type", "application/json")
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_default())
        .unwrap();
    send(app, request).await
}

async fn login(app: &Router, username: &str, password: &str) -> Reply {
    let body = json!({ "username": username, "password": password });
    call(app, "", "POST", "/api/auth/login", Some(body)).await
}

async fn session(app: &Router, username: &str, password: &str) -> String {
    let reply = login(app, username, password).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    reply.cookie.split(';').next().unwrap().to_string()
}

async fn finished(app: &Router, who: &str, id: &str) -> Value {
    for _ in 0..400 {
        let scan = call(app, who, "GET", &format!("/api/scans/{id}"), None).await;
        if scan.body["state"] == "done" || scan.body["state"] == "failed" {
            return scan.body;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("scan did not finish");
}

async fn scan_path(app: &Router, who: &str, path: &Path) -> Value {
    let body = json!({ "source": "path", "value": path.canonicalize().unwrap() });
    let reply = call(app, who, "POST", "/api/scans", Some(body)).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.text);
    finished(app, who, reply.body["id"].as_str().unwrap()).await
}

async fn audit(app: &Router, who: &str) -> Value {
    call(app, who, "GET", "/api/audit", None).await.body
}

fn actions(log: &Value) -> Vec<(String, String)> {
    log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["actor"].as_str().unwrap().to_string(),
                e["action"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn roles_sessions_and_audit() {
    let (data, code) = (temp("auth"), temp("auth-src"));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    let app = open(&data, &code, true, None);

    for uri in ["/api/scans", "/api/overview", "/api/rules", "/api/audit"] {
        let reply = call(&app, "", "GET", uri, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let me = call(&app, "", "GET", "/api/auth/me", None).await;
    assert_eq!(me.body, json!({ "auth": true, "user": null }));
    assert_eq!(
        login(&app, "admin", "wrong-password").await.status,
        StatusCode::UNAUTHORIZED
    );
    let reply = login(&app, "admin", PASSWORD).await;
    assert!(reply.cookie.contains("HttpOnly") && reply.cookie.contains("SameSite=Strict"));
    let admin = reply.cookie.split(';').next().unwrap().to_string();

    let stored = std::fs::read_to_string(data.join("users/admin.json")).unwrap();
    assert!(stored.contains("$argon2id$") && !stored.contains(PASSWORD));

    for (name, role) in [("rita", "reviewer"), ("vic", "viewer")] {
        let body = json!({ "username": name, "password": "password-123", "role": role });
        let made = call(&app, &admin, "POST", "/api/users", Some(body)).await;
        assert_eq!(made.status, StatusCode::CREATED);
    }
    let reviewer = session(&app, "rita", "password-123").await;
    let viewer = session(&app, "vic", "password-123").await;

    let scan = scan_path(&app, &reviewer, &code).await;
    let id = scan["id"].as_str().unwrap();
    let fingerprint = scan["findings"][0]["fingerprint"].clone();
    let triage = json!({ "fingerprints": [fingerprint], "status": "confirmed" });
    let new_scan = json!({ "source": "demo" });

    let forbidden = [
        (&viewer, "POST", "/api/scans".to_string(), Some(new_scan)),
        (
            &viewer,
            "PUT",
            format!("/api/scans/{id}/triage"),
            Some(triage.clone()),
        ),
        (&viewer, "PUT", format!("/api/scans/{id}/baseline"), None),
        (&viewer, "GET", "/api/users".to_string(), None),
        (&reviewer, "GET", "/api/audit".to_string(), None),
        (&reviewer, "GET", "/api/settings/ai".to_string(), None),
        (
            &reviewer,
            "PUT",
            "/api/settings/gate".to_string(),
            Some(json!({})),
        ),
        (
            &reviewer,
            "POST",
            "/api/rules".to_string(),
            Some(json!({ "yaml": "" })),
        ),
        (&reviewer, "DELETE", format!("/api/scans/{id}"), None),
    ];
    for (who, method, uri, body) in forbidden {
        let reply = call(&app, who, method, &uri, body).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    let read = call(&app, &viewer, "GET", &format!("/api/scans/{id}"), None).await;
    assert_eq!(read.status, StatusCode::OK);
    let done = call(
        &app,
        &reviewer,
        "PUT",
        &format!("/api/scans/{id}/triage"),
        Some(triage),
    )
    .await;
    assert_eq!(done.status, StatusCode::NO_CONTENT);
    let toggled = call(
        &app,
        &admin,
        "PUT",
        "/api/rules/iac/docker-latest/toggle",
        Some(json!({ "enabled": false })),
    )
    .await;
    assert!(toggled.status.is_success(), "{}", toggled.text);
    let gate = json!({ "new_only": true, "max_critical": 1, "max_high": null, "max_medium": null });
    let saved = call(&app, &admin, "PUT", "/api/settings/gate", Some(gate)).await;
    assert_eq!(saved.status, StatusCode::OK);

    let last = call(&app, &admin, "DELETE", "/api/users/admin", None).await;
    assert_eq!(last.status, StatusCode::BAD_REQUEST);

    // a role change or removal ends that account's sessions
    let demote = json!({ "role": "viewer" });
    call(&app, &admin, "PUT", "/api/users/rita", Some(demote)).await;
    let stale = call(&app, &reviewer, "GET", "/api/scans", None).await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED);
    call(&app, &viewer, "POST", "/api/auth/logout", None).await;
    let gone = call(&app, &viewer, "GET", "/api/scans", None).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);

    let log = audit(&app, &admin).await;
    assert_eq!(log["intact"], true);
    let seen = actions(&log);
    for (actor, action) in [
        ("system", "user.bootstrap"),
        ("admin", "login.failed"),
        ("admin", "login"),
        ("admin", "user.create"),
        ("rita", "scan.create"),
        ("system", "scan.completed"),
        ("rita", "triage"),
        ("admin", "rule.edit"),
        ("admin", "settings.gate"),
        ("admin", "user.update"),
        ("vic", "logout"),
    ] {
        assert!(
            seen.contains(&(actor.into(), action.into())),
            "missing {actor} {action}: {seen:?}"
        );
    }
    assert!(!log.to_string().contains(PASSWORD));

    // editing the file behind the server's back is detected
    let path = data.join("audit.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("\"rita\"", "\"mallory\"", 1)).unwrap();
    assert_eq!(audit(&app, &admin).await["intact"], false);

    for _ in 0..5 {
        login(&app, "vic", "nope-nope").await;
    }
    assert_eq!(
        login(&app, "vic", "password-123").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn baseline_diff_gate_and_report() {
    let (data, code) = (temp("diff"), temp("diff-src"));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    std::fs::write(
        code.join("Dockerfile"),
        "FROM alpine:latest\nRUN echo '<script>x</script>' && chmod 777 /tmp\n",
    )
    .unwrap();
    let app = open(&data, &code, false, None);

    let first = scan_path(&app, "", &code).await;
    let first_id = first["id"].as_str().unwrap();
    assert!(first.get("diff").is_none());
    assert_eq!(first["gate"]["passed"], false);
    let none = call(
        &app,
        "",
        "GET",
        &format!("/api/scans/{first_id}/diff"),
        None,
    )
    .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);
    let set = call(
        &app,
        "",
        "PUT",
        &format!("/api/scans/{first_id}/baseline"),
        None,
    )
    .await;
    assert_eq!(set.status, StatusCode::NO_CONTENT);

    std::fs::remove_file(code.join("app.py")).unwrap();
    std::fs::write(code.join("calc.py"), MORE).unwrap();
    let second = scan_path(&app, "", &code).await;
    let id = second["id"].as_str().unwrap();
    let diff = call(&app, "", "GET", &format!("/api/scans/{id}/diff"), None)
        .await
        .body;
    assert_eq!(diff["baseline"], first_id);
    let size = |key: &str| diff[key].as_array().unwrap().len();
    assert!(size("new") >= 1 && size("existing") >= 1 && size("fixed") >= 1);
    assert!(diff["fixed"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["file"] == "app.py"));
    for f in second["findings"].as_array().unwrap() {
        let expected = if f["file"] == "calc.py" {
            "new"
        } else {
            "existing"
        };
        assert_eq!(f["diff"], expected, "{f}");
    }

    let projects = call(&app, "", "GET", "/api/projects", None).await.body;
    let project = &projects["projects"][0];
    assert_eq!(project["baseline"], first_id);
    assert_eq!(project["diff"]["new"], size("new"));
    assert_eq!(project["scans"].as_array().unwrap().len(), 2);
    let one = format!("/api/projects/{}", project["id"].as_str().unwrap());
    assert_eq!(
        call(&app, "", "GET", &one, None).await.status,
        StatusCode::OK
    );

    // only what is new counts against the gate, unless configured otherwise
    let lenient =
        json!({ "new_only": true, "max_critical": 50, "max_high": 50, "max_medium": null });
    call(&app, "", "PUT", "/api/settings/gate", Some(lenient)).await;
    let passing = call(&app, "", "GET", &format!("/api/scans/{id}"), None).await;
    assert_eq!(passing.body["gate"]["passed"], true);
    let strict = json!({ "new_only": true, "max_critical": 0, "max_high": 0, "max_medium": 0 });
    call(&app, "", "PUT", "/api/settings/gate", Some(strict)).await;
    let failing = call(&app, "", "GET", &format!("/api/scans/{id}"), None).await;
    assert!(failing.body["gate"]["reasons"][0]
        .as_str()
        .unwrap()
        .contains("新增"));

    let report = call(
        &app,
        "",
        "GET",
        &format!("/api/scans/{id}/report.html"),
        None,
    )
    .await;
    assert_eq!(report.status, StatusCode::OK);
    assert!(report.csp.contains("script-src 'sha256-"));
    for part in [
        "执行摘要",
        "重点问题",
        "数据流",
        "配置审计（IaC）",
        "依赖可达性（SCA）",
        "质量门禁：未通过",
        "@media print",
        "与基线",
    ] {
        assert!(report.text.contains(part), "report lacks {part}");
    }
    assert!(!report.text.contains("<script>x</script>"));
    assert!(!report.text.contains("src=\"") && !report.text.contains("<link"));

    let gone = call(&app, "", "DELETE", &format!("/api/scans/{first_id}"), None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    let after = call(&app, "", "GET", "/api/projects", None).await.body;
    assert_eq!(after["projects"][0]["baseline"], Value::Null);
}

/// Accepts HTTP requests and hands their bodies to the test.
fn receiver() -> (String, mpsc::Receiver<Value>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/hook/token-in-path",
        listener.local_addr().unwrap()
    );
    let (send, received) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut data = Vec::new();
            let mut chunk = [0; 4096];
            let body = loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                data.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&data);
                if let Some((_, body)) = text.split_once("\r\n\r\n") {
                    if let Ok(value) = serde_json::from_str::<Value>(body) {
                        break value;
                    }
                }
                if n == 0 {
                    break Value::Null;
                }
            };
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            if send.send(body).is_err() {
                break;
            }
        }
    });
    (url, received)
}

async fn hook(app: &Router, headers: &[(&str, String)], body: &str) -> Reply {
    // Git servers send neither the console's header nor a session
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/webhooks/git")
        .header("host", "127.0.0.1:7878");
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    send(app, request.body(Body::from(body.to_string())).unwrap()).await
}

fn sign(secret: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let bytes = mac.finalize().into_bytes();
    format!(
        "sha256={}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn webhooks_in_and_out() {
    let (data, code) = (temp("hooks"), temp("hooks-src"));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    let app = open(&data, &code, true, None);
    let admin = session(&app, "admin", PASSWORD).await;
    let body = json!({
        "after": "1111111111111111111111111111111111111111",
        "repository": { "clone_url": "http://127.0.0.1:1/team/app.git" },
    })
    .to_string();
    let signed = [("x-hub-signature-256", sign(SECRET, &body))];

    let unset = hook(&app, &signed, &body).await;
    assert_eq!(unset.status, StatusCode::SERVICE_UNAVAILABLE);

    let (url, received) = receiver();
    let targets: Vec<Value> = ["generic", "feishu", "dingtalk", "slack"]
        .iter()
        .map(|format| json!({ "url": url, "format": format, "enabled": true }))
        .collect();
    let settings = json!({ "outbound": targets, "secret": SECRET });
    let saved = call(
        &app,
        &admin,
        "PUT",
        "/api/settings/webhooks",
        Some(settings),
    )
    .await;
    assert_eq!(saved.body["secret_set"], true);
    assert!(!saved.text.contains(SECRET));

    for bad in [
        vec![],
        vec![(
            "x-hub-signature-256",
            sign("another-secret-entirely", &body),
        )],
        vec![("x-hub-signature-256", sign(SECRET, "{}"))],
        vec![("x-gitlab-token", "wrong".to_string())],
    ] {
        assert_eq!(
            hook(&app, &bad, &body).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let ping = r#"{"zen":"hi"}"#;
    let ignored = hook(&app, &[("x-hub-signature-256", sign(SECRET, ping))], ping).await;
    assert_eq!(ignored.body["ignored"], true);
    let gitlab = hook(&app, &[("x-gitlab-token", SECRET.to_string())], ping).await;
    assert_eq!(gitlab.status, StatusCode::OK);

    let accepted = hook(&app, &signed, &body).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{}", accepted.text);
    assert_eq!(accepted.body["project"], "http://127.0.0.1:1/team/app.git");
    // nothing listens there, so the scan fails, which is also announced
    let id = accepted.body["id"].as_str().unwrap();
    assert_eq!(finished(&app, &admin, id).await["state"], "failed");
    let next = || received.recv_timeout(Duration::from_secs(10)).unwrap();
    let generic = next();
    assert_eq!(generic["event"], "scan.completed");
    assert_eq!(generic["state"], "failed");
    let feishu = next();
    assert_eq!(feishu["msg_type"], "text");
    assert!(feishu["content"]["text"]
        .as_str()
        .unwrap()
        .contains("Argus"));
    assert_eq!(next()["msgtype"], "text");
    assert!(next()["text"].as_str().unwrap().contains("扫描失败"));

    scan_path(&app, &admin, &code).await;
    let done = next();
    assert_eq!(done["state"], "done");
    assert_eq!(done["gate"]["passed"], false);

    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = audit(&app, &admin).await.to_string();
    assert!(log.contains("webhook.notify") && !log.contains("token-in-path"));
}

/// Everything a restart must keep, on whichever backend `database_url` selects.
async fn survives_restart(name: &str, database_url: Option<String>) {
    let (data, code) = (temp(name), temp(&format!("{name}-src")));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    let app = open(&data, &code, true, database_url.clone());
    let admin = session(&app, "admin", PASSWORD).await;
    let scan = scan_path(&app, &admin, &code).await;
    let id = scan["id"].as_str().unwrap().to_string();
    let fingerprint = scan["findings"][0]["fingerprint"].clone();
    let steps = [
        (
            "PUT",
            format!("/api/scans/{id}/triage"),
            json!({ "fingerprints": [fingerprint], "status": "confirmed", "note": "nul \u{1} ok" }),
        ),
        ("PUT", format!("/api/scans/{id}/baseline"), Value::Null),
        (
            "PUT",
            "/api/rules/iac/docker-latest/toggle".to_string(),
            json!({ "enabled": false }),
        ),
        (
            "PUT",
            "/api/settings/ai".to_string(),
            json!({ "base_url": "http://127.0.0.1:9/v1", "model": "local", "api_key": "sk-kept", "enabled": true, "timeout": 30 }),
        ),
        (
            "PUT",
            "/api/settings/webhooks".to_string(),
            json!({ "outbound": [], "secret": SECRET }),
        ),
        (
            "PUT",
            "/api/settings/gate".to_string(),
            json!({ "new_only": false, "max_critical": 7, "max_high": 7, "max_medium": 7 }),
        ),
        (
            "POST",
            "/api/users".to_string(),
            json!({ "username": "rita", "password": "password-123", "role": "reviewer" }),
        ),
    ];
    for (method, uri, body) in steps {
        let body = Some(body).filter(|b| !b.is_null());
        let reply = call(&app, &admin, method, &uri, body).await;
        assert!(reply.status.is_success(), "{method} {uri}: {}", reply.text);
    }
    let entries = audit(&app, &admin).await["total"].as_u64().unwrap();
    drop(app);

    let app = open(&data, &code, true, database_url);
    let get = |uri: String| {
        let (app, admin) = (app.clone(), admin.clone());
        async move { call(&app, &admin, "GET", &uri, None).await.body }
    };
    // the session is stored too, so the old cookie still works
    let again = get(format!("/api/scans/{id}")).await;
    assert_eq!(again["findings"].as_array(), {
        let mut expected = scan["findings"].as_array().unwrap().clone();
        expected[0]["status"] = json!("confirmed");
        expected[0]["note"] = json!("nul \u{1} ok");
        for f in &mut expected {
            f["diff"] = json!("existing");
        }
        Some(&expected.clone())
    });
    assert_eq!(again["diff"]["baseline"], id.as_str());
    assert_eq!(get("/api/settings/ai".into()).await["api_key_set"], true);
    assert_eq!(
        get("/api/settings/webhooks".into()).await["secret_set"],
        true
    );
    assert_eq!(get("/api/settings/gate".into()).await["max_high"], 7);
    let rule = get("/api/rules/iac/docker-latest".into()).await;
    assert_eq!(rule["enabled"], false);
    session(&app, "rita", "password-123").await;
    let log = audit(&app, &admin).await;
    assert_eq!(log["intact"], true);
    assert_eq!(log["total"].as_u64().unwrap(), entries + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn file_storage_survives_restart() {
    survives_restart("files", None).await;
}

/// Needs an empty database, e.g.
/// `ARGUS_TEST_DATABASE_URL=postgres://postgres:pw@127.0.0.1:5432/postgres`.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_storage_survives_restart() {
    let Ok(url) = std::env::var("ARGUS_TEST_DATABASE_URL") else {
        eprintln!("skipped: ARGUS_TEST_DATABASE_URL is not set");
        return;
    };
    // a schema of its own, so that the test can be repeated
    let schema = format!("argus_test_{}", std::process::id());
    let sql = format!("CREATE SCHEMA {schema}");
    let admin_url = url.clone();
    tokio::task::spawn_blocking(move || {
        postgres::Client::connect(&admin_url, postgres::NoTls)
            .unwrap()
            .batch_execute(&sql)
            .unwrap();
    })
    .await
    .unwrap();
    let mark = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{mark}options=-csearch_path%3D{schema}");
    survives_restart("postgres", Some(scoped.clone())).await;

    tokio::task::spawn_blocking(move || {
        let mut client = postgres::Client::connect(&scoped, postgres::NoTls).unwrap();
        for sql in [
            "UPDATE audit_logs SET body = '{}'",
            "DELETE FROM audit_logs",
            "TRUNCATE audit_logs",
        ] {
            let refused = client.batch_execute(sql).unwrap_err();
            let message = refused.as_db_error().unwrap().message();
            assert!(message.contains("append-only"), "{sql}: {message}");
        }
        for table in [
            "users",
            "sessions",
            "projects",
            "scans",
            "findings",
            "triage",
            "rules",
            "ai_settings",
            "webhooks",
            "audit_logs",
        ] {
            let rows: i64 = client
                .query_one(&format!("SELECT count(*) FROM {table}"), &[])
                .unwrap()
                .get(0);
            assert!(rows > 0, "{table} is empty");
        }
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .unwrap();
    })
    .await
    .unwrap();
}
