use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;
use tower::ServiceExt;

const PASSWORD: &str = "test-admin-password";
const MASTER: &str = "test-master-key-0123456789abcdef";
const VULNERABLE: &str =
    "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args.get('cmd'))\n";

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-gov-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(data: &Path, sources: &Path, auth: bool, master: Option<&str>) -> Config {
    static ADMIN: Once = Once::new();
    ADMIN.call_once(|| std::env::set_var("ARGUS_ADMIN_PASSWORD", PASSWORD));
    Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data.to_path_buf(),
        allow_paths: vec![sources.canonicalize().unwrap()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth,
        cluster: Cluster {
            master_key: master.map(str::to_string),
            ..Default::default()
        },
    }
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
    cookie: String,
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
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or_default()
        .to_string();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&bytes).into_owned(),
        cookie,
    }
}

async fn session(app: &Router, username: &str) -> String {
    let body = json!({ "username": username, "password": PASSWORD });
    let reply = call(app, "", "POST", "/api/auth/login", Some(body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    reply.cookie
}

async fn scan_path(app: &Router, who: &str, path: &Path) -> Value {
    let body = json!({ "source": "path", "value": path.canonicalize().unwrap() });
    let reply = call(app, who, "POST", "/api/scans", Some(body)).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.text);
    let uri = format!("/api/scans/{}", reply.body["id"].as_str().unwrap());
    for _ in 0..400 {
        let scan = call(app, who, "GET", &uri, None).await;
        if scan.body["state"] == "done" || scan.body["state"] == "failed" {
            return scan.body;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("scan did not finish");
}

#[tokio::test(flavor = "multi_thread")]
async fn tenants_cannot_see_or_change_each_other() {
    let (data, code) = (temp("iso"), temp("iso-src"));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    let app = router(config(&data, &code, true, None)).unwrap();
    let admin = session(&app, "admin").await;

    let body = json!({ "id": "acme", "name": "Acme" });
    let reply = call(&app, &admin, "POST", "/api/tenants", Some(body.clone())).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let reply = call(&app, &admin, "POST", "/api/tenants", Some(body)).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    let body = json!({ "id": "../x", "name": "x" });
    let reply = call(&app, &admin, "POST", "/api/tenants", Some(body)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    for (name, role, tenants) in [
        ("acme-admin", "admin", json!(["acme"])),
        ("viewer1", "viewer", json!([])),
    ] {
        let body =
            json!({ "username": name, "password": PASSWORD, "role": role, "tenants": tenants });
        let reply = call(&app, &admin, "POST", "/api/users", Some(body)).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    }
    let acme = session(&app, "acme-admin").await;
    let viewer = session(&app, "viewer1").await;

    // a scan in the default tenant
    let scan = scan_path(&app, &admin, &code).await;
    let id = scan["id"].as_str().unwrap();
    let fingerprint = scan["findings"][0]["fingerprint"].clone();

    // the other tenant sees nothing of it, by list or by id
    let list = call(&app, &acme, "GET", "/api/scans", None).await;
    assert_eq!(list.body, json!([]));
    let projects = call(&app, &acme, "GET", "/api/projects", None).await;
    assert_eq!(projects.body["projects"], json!([]));
    for path in [
        "",
        "/sarif",
        "/report.html",
        "/sbom.cdx.json",
        "/diff",
        "/source?path=app.py",
    ] {
        let reply = call(&app, &acme, "GET", &format!("/api/scans/{id}{path}"), None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let body = json!({ "fingerprints": [fingerprint], "status": "false_positive" });
    let uri = format!("/api/scans/{id}/triage");
    let reply = call(&app, &acme, "PUT", &uri, Some(body)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = call(&app, &acme, "DELETE", &format!("/api/scans/{id}"), None).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    // nor can it be selected by someone who does not belong
    for who in [&acme, &viewer] {
        let other = if who == &acme { "default" } else { "acme" };
        let body = json!({ "id": other });
        let reply = call(&app, who, "PUT", "/api/auth/tenant", Some(body)).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        let request = Request::builder()
            .uri("/api/scans")
            .header("host", "127.0.0.1:7878")
            .header("cookie", who.as_str())
            .header("x-argus-tenant", other)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    // a forged cookie falls back to a tenant the account does belong to
    let forged = format!("{acme}; argus_tenant=default");
    let list = call(&app, &forged, "GET", "/api/scans", None).await;
    assert_eq!(list.body, json!([]));

    // a tenant administrator does not manage users or tenants
    for (method, uri) in [("GET", "/api/users"), ("POST", "/api/tenants")] {
        let body = (method == "POST").then(|| json!({ "id": "zz", "name": "z" }));
        let reply = call(&app, &acme, method, uri, body).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{uri}");
    }
    let names = call(&app, &acme, "GET", "/api/tenants", None).await;
    assert_eq!(names.body["tenants"].as_array().unwrap().len(), 1);

    // settings, rules and audit logs are separate
    let gate =
        json!({ "new_only": false, "max_critical": 7, "max_high": null, "max_medium": null });
    let reply = call(&app, &acme, "PUT", "/api/settings/gate", Some(gate)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let mine = call(&app, &admin, "GET", "/api/settings/gate", None).await;
    assert_eq!(mine.body["max_critical"], 0);
    let yaml = "id: custom/acme-only\ntitle: Acme\nseverity: low\nkind: pattern\nlanguages: [python]\npattern: os\\.system\nmessage: m\n";
    let body = json!({ "yaml": yaml });
    let reply = call(&app, &acme, "POST", "/api/rules", Some(body)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let reply = call(&app, &admin, "GET", "/api/rules/custom/acme-only", None).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let log = call(&app, &acme, "GET", "/api/audit", None).await;
    assert_eq!(log.body["intact"], true);
    assert!(!log.text.contains(id), "{}", log.text);
    let log = call(&app, &admin, "GET", "/api/audit", None).await;
    assert_eq!(log.body["intact"], true);
    assert!(!log.text.contains("acme-only"));

    // the other tenant's own scan of the same code starts with its own state
    let theirs = scan_path(&app, &acme, &code).await;
    assert_ne!(theirs["id"], scan["id"]);
    assert_eq!(theirs["project"], scan["project"]);

    // records stay where they belong across a restart
    let app = router(config(&data, &code, true, None)).unwrap();
    let admin = session(&app, "admin").await;
    let list = call(&app, &admin, "GET", "/api/scans", None).await;
    assert_eq!(list.body.as_array().unwrap().len(), 1);
    let body = json!({ "disabled": true });
    let reply = call(&app, &admin, "PUT", "/api/tenants/acme", Some(body)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let acme = session(&app, "acme-admin").await;
    let reply = call(&app, &acme, "GET", "/api/scans", None).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

fn everything_under(dir: &Path) -> String {
    let mut all = String::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all.push_str(&everything_under(&path));
        } else {
            all.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
        }
    }
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn stored_credentials_are_encrypted_with_a_master_key() {
    let (data, code) = (temp("vault"), temp("vault-src"));
    let secrets = [
        "sk-plaintext-api-key",
        "inbound-webhook-secret-value",
        "hook-token-in-the-url",
        "oidc-client-secret-value",
        "ldap-bind-password-value",
    ];

    // without a master key they are stored as given
    let app = router(config(&data, &code, false, None)).unwrap();
    let ai = json!({ "base_url": "http://127.0.0.1:9/v1", "model": "m", "api_key": secrets[0] });
    let reply = call(&app, "", "PUT", "/api/settings/ai", Some(ai)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let hooks = json!({
        "secret": secrets[1],
        "outbound": [{ "url": format!("https://example.invalid/{}", secrets[2]),
                       "format": "generic", "enabled": false }],
    });
    let reply = call(&app, "", "PUT", "/api/settings/webhooks", Some(hooks)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let sso = json!({
        "public_url": "", "default_role": null,
        "oidc": { "enabled": false, "issuer": "", "client_id": "", "scopes": "", "role_claim": "",
                  "mapping": [], "client_secret": secrets[3] },
        "saml": { "enabled": false, "idp_entity_id": "", "idp_sso_url": "", "idp_certificate": "",
                  "role_attribute": "", "mapping": [] },
        "ldap": { "enabled": false, "url": "", "start_tls": false, "bind_dn": "", "base_dn": "",
                  "user_filter": "", "group_attribute": "", "mapping": [],
                  "bind_password": secrets[4] },
    });
    let reply = call(&app, "", "PUT", "/api/settings/sso", Some(sso)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let stored = everything_under(&data);
    assert!(secrets.iter().all(|s| stored.contains(s)));

    // the first start with a key encrypts what was there
    let app = router(config(&data, &code, false, Some(MASTER))).unwrap();
    let stored = everything_under(&data);
    assert!(secrets.iter().all(|s| !stored.contains(s)), "{stored}");
    assert!(stored.contains("enc:v1:"));
    let ai = call(&app, "", "GET", "/api/settings/ai", None).await;
    assert_eq!(ai.body["api_key_set"], true);
    let hooks = call(&app, "", "GET", "/api/settings/webhooks", None).await;
    assert!(hooks.text.contains(secrets[2]));
    assert!(!hooks.text.contains(secrets[1]));
    let sso = call(&app, "", "GET", "/api/settings/sso", None).await;
    assert_eq!(sso.body["oidc"]["client_secret_set"], true);
    assert_eq!(sso.body["ldap"]["bind_password_set"], true);
    assert!(secrets.iter().skip(3).all(|s| !sso.text.contains(s)));

    // neither a missing nor a different key may silently replace them
    assert!(router(config(&data, &code, false, None)).is_err());
    let other = "another-master-key-0123456789";
    assert!(router(config(&data, &code, false, Some(other))).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn waivers_exempt_from_the_gate_until_they_expire() {
    let (data, code) = (temp("waiver"), temp("waiver-src"));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    let app = router(config(&data, &code, true, None)).unwrap();
    let admin = session(&app, "admin").await;
    for (name, role) in [("rev", "reviewer"), ("view", "viewer")] {
        let body = json!({ "username": name, "password": PASSWORD, "role": role });
        call(&app, &admin, "POST", "/api/users", Some(body)).await;
    }
    let (reviewer, viewer) = (session(&app, "rev").await, session(&app, "view").await);

    let scan = scan_path(&app, &admin, &code).await;
    assert_eq!(scan["gate"]["passed"], false);
    let findings = scan["findings"].as_array().unwrap();
    assert!(findings.iter().all(|f| f["waiver"].is_null()));
    let id = scan["id"].as_str().unwrap();
    let uri = format!("/api/scans/{id}/waivers");
    let ask = |scope: &str, expires: &str| {
        json!({ "fingerprint": findings[0]["fingerprint"], "scope": scope,
                "reason": "compensating control", "expires_at": expires })
    };

    let reply = call(
        &app,
        &viewer,
        "POST",
        &uri,
        Some(ask("project", "2099-01-01")),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    for expires in ["2001-01-01", "soon", ""] {
        let reply = call(&app, &reviewer, "POST", &uri, Some(ask("project", expires))).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{expires}");
    }
    let asked = call(
        &app,
        &reviewer,
        "POST",
        &uri,
        Some(ask("project", "2099-01-01")),
    )
    .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.text);
    assert_eq!(asked.body["status"], "pending");
    let again = call(
        &app,
        &reviewer,
        "POST",
        &uri,
        Some(ask("project", "2099-01-01")),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    // nothing is exempt before approval, and only administrators decide
    let scan_uri = format!("/api/scans/{id}");
    let pending = call(&app, &admin, "GET", &scan_uri, None).await.body;
    assert_eq!(pending["gate"]["passed"], false);
    assert_eq!(pending["findings"][0]["waiver"]["status"], "pending");
    let waiver = asked.body["id"].as_str().unwrap();
    let decide = format!("/api/waivers/{waiver}/decision");
    let yes = json!({ "approve": true, "comment": "ok" });
    let reply = call(&app, &reviewer, "POST", &decide, Some(yes.clone())).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let reply = call(&app, &admin, "POST", &decide, Some(yes.clone())).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);

    let exempt = call(&app, &admin, "GET", &scan_uri, None).await.body;
    assert_eq!(exempt["gate"]["passed"], true, "{}", exempt["gate"]);
    assert_eq!(exempt["gate"]["waived"], findings.len());
    // still listed, marked as exempt
    assert_eq!(exempt["findings"].as_array().unwrap().len(), findings.len());
    assert_eq!(exempt["findings"][0]["waiver"]["status"], "approved");

    // let the approved waiver run out
    let file = data.join(format!("{waiver}.json"));
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    stored["expires_at"] = json!(1);
    std::fs::write(&file, stored.to_string()).unwrap();
    let expired = call(&app, &admin, "GET", &scan_uri, None).await.body;
    assert_eq!(expired["gate"]["passed"], false);
    assert!(expired["findings"][0]["waiver"].is_null());
    let list = call(&app, &viewer, "GET", "/api/waivers", None).await;
    assert_eq!(list.body["waivers"][0]["status"], "expired");
    let reply = call(&app, &admin, "POST", &decide, Some(yes)).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);

    // rejection, and withdrawal of an approval
    for (first, second) in [(false, None), (true, Some(false))] {
        let asked = call(
            &app,
            &reviewer,
            "POST",
            &uri,
            Some(ask("finding", "2099-01-01")),
        )
        .await;
        assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.text);
        let decide = format!(
            "/api/waivers/{}/decision",
            asked.body["id"].as_str().unwrap()
        );
        for approve in std::iter::once(first).chain(second) {
            let body = json!({ "approve": approve });
            let reply = call(&app, &admin, "POST", &decide, Some(body)).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        }
    }

    let log = call(&app, &admin, "GET", "/api/audit", None).await.body;
    assert_eq!(log["intact"], true);
    let count = |action: &str| {
        let entries = log["entries"].as_array().unwrap();
        entries.iter().filter(|e| e["action"] == action).count()
    };
    assert_eq!(count("waiver.requested"), 3);
    assert_eq!(count("waiver.approved"), 2);
    assert_eq!(count("waiver.rejected"), 2);
    assert_eq!(count("waiver.expired"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn findings_map_to_compliance_controls() {
    let (data, code) = (temp("comply"), temp("comply-src"));
    std::fs::write(code.join("app.py"), VULNERABLE).unwrap();
    std::fs::write(code.join("Dockerfile"), "FROM alpine:latest\nRUN true\n").unwrap();
    let app = router(config(&data, &code, false, None)).unwrap();
    let scan = scan_path(&app, "", &code).await;
    let id = scan["id"].as_str().unwrap();

    let find = |report: &Value, control: &str| {
        let controls = report["controls"].as_array().unwrap();
        controls
            .iter()
            .find(|c| c["id"] == control)
            .unwrap()
            .clone()
    };
    let uri = format!("/api/scans/{id}/compliance?standard=owasp");
    let owasp = call(&app, "", "GET", &uri, None).await;
    assert_eq!(owasp.status, StatusCode::OK, "{}", owasp.text);
    assert_eq!(owasp.body["controls"].as_array().unwrap().len(), 10);
    assert_eq!(find(&owasp.body, "A03")["status"], "fail");
    assert_eq!(find(&owasp.body, "A10")["status"], "pass");
    assert_eq!(find(&owasp.body, "A09")["status"], "manual");
    let uri = format!("/api/scans/{id}/compliance?standard=mlps2");
    let mlps = call(&app, "", "GET", &uri, None).await;
    assert_eq!(find(&mlps.body, "8.1.4.4")["status"], "fail");

    // dismissed findings no longer count against a control
    let all: Vec<Value> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["fingerprint"].clone())
        .collect();
    let body = json!({ "fingerprints": all, "status": "false_positive" });
    let triage = format!("/api/scans/{id}/triage");
    call(&app, "", "PUT", &triage, Some(body)).await;
    let clean = call(&app, "", "GET", &uri, None).await;
    assert_eq!(clean.body["summary"]["fail"], 0);

    for standard in ["owasp", "mlps2"] {
        let uri = format!("/api/scans/{id}/compliance-report.html?standard={standard}");
        let page = call(&app, "", "GET", &uri, None).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.text.contains("合规基线报告"));
    }
    let uri = format!("/api/scans/{id}/compliance?standard=pci");
    let reply = call(&app, "", "GET", &uri, None).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

/// Needs a server with TLS: `ARGUS_TEST_PG_TLS_URL` (host `localhost`, without
/// `sslmode`) and `ARGUS_TEST_PG_TLS_CA` naming its certificate authority.
#[test]
fn postgres_tls_modes() {
    let (Ok(url), Ok(ca)) = (
        std::env::var("ARGUS_TEST_PG_TLS_URL"),
        std::env::var("ARGUS_TEST_PG_TLS_CA"),
    ) else {
        return;
    };
    let open = |url: String, name: &str| {
        let mut config = config(&temp(name), &temp("pgtls-src"), false, None);
        config.database_url = Some(url);
        router(config).map(drop)
    };
    let with = |url: &str, mode: &str| format!("{url}?sslmode={mode}");
    let root = format!("&sslrootcert={ca}");
    for (n, mode) in ["prefer", "require"].iter().enumerate() {
        open(with(&url, mode), &format!("pgtls-{n}")).unwrap();
    }
    open(with(&url, "verify-ca") + &root, "pgtls-ca").unwrap();
    open(with(&url, "verify-full") + &root, "pgtls-full").unwrap();
    // the test authority is not a public one
    assert!(open(with(&url, "verify-full"), "pgtls-untrusted").is_err());
    // the certificate names localhost, not the address
    let by_address = url.replace("@localhost", "@127.0.0.1");
    open(with(&by_address, "verify-ca") + &root, "pgtls-ip-ca").unwrap();
    assert!(open(with(&by_address, "verify-full") + &root, "pgtls-ip-full").is_err());
}
