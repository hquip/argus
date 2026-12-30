use argus_server::export::{self, Choices, Format};
use argus_server::workspace::{self, Mode};
use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use tower::ServiceExt;

fn server(root: &Path, data: &str) -> Router {
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join(data),
        allow_paths: vec![root.to_path_buf()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Cluster::default(),
    })
    .unwrap()
}

async fn send(app: &Router, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-argus", "1")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

async fn call(app: &Router, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let body = match body {
        Value::Null => Vec::new(),
        body => body.to_string().into_bytes(),
    };
    let (status, bytes) = send(app, method, uri, body).await;
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

async fn scan(app: &Router, path: &Path) -> Value {
    let source = json!({ "source": "path", "value": path });
    let (status, scan) = call(app, "POST", "/api/scans", source).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{scan}");
    let url = format!("/api/scans/{}", scan["id"].as_str().unwrap());
    for _ in 0..400 {
        let scan = call(app, "GET", &url, Value::Null).await.1;
        match scan["state"].as_str().unwrap() {
            "done" => return scan,
            "failed" => panic!("{scan}"),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    panic!("scan did not finish");
}

fn temp(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("argus-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// A 2x2 RGBA PNG.
fn png() -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8], data: &[u8]) {
        out.extend((data.len() as u32).to_be_bytes());
        let body = [kind, data].concat();
        out.extend(&body);
        let mut crc = flate2::Crc::new();
        crc.update(&body);
        out.extend(crc.sum().to_be_bytes());
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
    std::io::Write::write_all(&mut z, &[0, 255, 0, 0, 255, 0, 255, 0, 128].repeat(2)).unwrap();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut out, b"IHDR", &[0, 0, 0, 2, 0, 0, 0, 2, 8, 6, 0, 0, 0]);
    chunk(&mut out, b"IDAT", &z.finish().unwrap());
    chunk(&mut out, b"IEND", &[]);
    out
}

const VULNERABLE: &str = r#"from flask import Flask, request
app = Flask(__name__)


@app.route("/users")
def users():
    cursor.execute("select * from u where n = '" + request.args.get("q") + "'")
    os.system("ping " + request.args.get("host"))
    eval(request.args.get("expr"))
"#;

fn entry(docx: &[u8], name: &str) -> Vec<u8> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(docx)).unwrap();
    let mut out = Vec::new();
    zip.by_name(name)
        .unwrap_or_else(|_| panic!("missing {name}"))
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn text(docx: &[u8]) -> String {
    String::from_utf8(entry(docx, "word/document.xml")).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_retests_and_dashboard() {
    // the built-in writer, whatever browser the host has
    std::env::set_var("ARGUS_CHROMIUM", "none");
    let root = temp("report-dashboard");
    let app = server(&root, "data");
    let dir = root.join("shop");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.py"), VULNERABLE).unwrap();
    let first = scan(&app, &dir).await;
    let id = first["id"].as_str().unwrap().to_string();
    let findings = first["findings"].as_array().unwrap();
    let by_cwe = |cwe: &str| {
        let found = findings.iter().find(|f| f["cwe"] == cwe).unwrap();
        found["fingerprint"].as_str().unwrap().to_string()
    };
    let (sqli, cmdi) = (by_cwe("CWE-89"), by_cwe("CWE-78"));
    let url = format!("/api/scans/{id}");

    let upload = format!("{url}/findings/{sqli}/evidence?name=proof.png");
    let (status, body) = send(&app, "POST", &upload, png()).await;
    assert!(status.is_success(), "{}", String::from_utf8_lossy(&body));
    let marks =
        json!({ "items": [{ "id": "injection.sql", "status": "risk", "note": "拼接查询语句" }] });
    let view = call(&app, "GET", &format!("{url}/checklist"), Value::Null)
        .await
        .1;
    let item = view["items"][0]["id"].clone();
    let mut marks = marks;
    marks["items"][0]["id"] = item;
    let (status, body) = call(&app, "PUT", &format!("{url}/checklist"), marks).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let metrics = call(&app, "GET", "/api/dashboard/metrics", Value::Null)
        .await
        .1;
    let critical_high =
        metrics["open_critical"].as_u64().unwrap() + metrics["open_high"].as_u64().unwrap();
    assert!(critical_high >= 2, "{metrics}");
    assert_eq!(metrics["closure_rate"], 0);
    let total = metrics["tracked"].as_u64().unwrap();

    // retest lifecycle
    let retest = |fp: &str| format!("{url}/findings/{fp}/retest");
    for state in ["submitted", "failed", "passed"] {
        let change = json!({ "status": state, "note": "参数化查询已验证" });
        let (status, saved) = call(&app, "PUT", &retest(&sqli), change).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["status"], state);
        assert!(saved["at"].as_u64().unwrap() > 0 && saved["verifier"] != "");
    }
    let bad = call(&app, "PUT", &retest("nope"), json!({ "status": "passed" })).await;
    assert_eq!(bad.0, StatusCode::NOT_FOUND);
    let bad = call(&app, "PUT", &retest(&sqli), json!({ "status": "done" })).await;
    assert!(bad.0.is_client_error());
    let seen = call(&app, "GET", &url, Value::Null).await.1;
    let finding = seen["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["fingerprint"] == sqli.as_str())
        .unwrap();
    assert_eq!(finding["retest"]["status"], "passed");
    let audit = call(&app, "GET", "/api/audit", Value::Null).await.1;
    assert!(audit.to_string().contains("finding.retest"), "{audit}");
    // a finding verified as fixed is no longer open on the overview
    let overview = call(&app, "GET", "/api/overview", Value::Null).await.1;
    let open: u64 = overview["severity"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(Value::as_u64)
        .sum();
    assert_eq!(open, total - 1, "{overview}");

    let triage = json!({ "fingerprints": [cmdi], "status": "false_positive", "note": "" });
    assert_eq!(
        call(&app, "PUT", &format!("{url}/triage"), triage).await.0,
        StatusCode::NO_CONTENT
    );

    // Word
    let (status, docx) = send(&app, "GET", &format!("{url}/report.docx"), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let xml = text(&docx);
    for wanted in [
        "代码安全审计报告",
        "执行摘要",
        "OWASP Top 10",
        "网络安全等级保护",
        "手工审计清单",
        "拼接查询语句",
        "接口入口概览",
        "/users",
        "未鉴权",
        "cursor.execute",
        "污点数据流",
        "复测通过",
        "参数化查询已验证",
        "r:embed=\"img1\"",
    ] {
        assert!(xml.contains(wanted), "docx lacks {wanted}");
    }
    assert!(
        !xml.contains("os.system(&quot;ping"),
        "false positive listed"
    );
    assert_eq!(entry(&docx, "word/media/image1.png"), png());
    for part in [
        "[Content_Types].xml",
        "_rels/.rels",
        "word/styles.xml",
        "word/_rels/document.xml.rels",
    ] {
        assert!(entry(&docx, part).starts_with(b"<?xml"));
    }
    let bare =
        format!("{url}/report.docx?exclude_false_positives=false&checklist=false&routes=false");
    let xml = text(&send(&app, "GET", &bare, vec![]).await.1);
    assert!(
        xml.contains("os.system") && !xml.contains("拼接查询语句") && !xml.contains("接口入口概览")
    );

    let (status, html) = send(&app, "GET", &format!("{url}/report.html"), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(html).unwrap();
    assert!(
        html.contains("复测通过")
            && html.contains("data:image/png;base64,")
            && html.contains("接口入口概览")
    );

    let (status, pdf) = send(&app, "GET", &format!("{url}/report.pdf"), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(pdf.starts_with(b"%PDF-1.5") && pdf.ends_with(b"%%EOF\n"));
    let body = String::from_utf8_lossy(&pdf);
    assert!(body.contains("/STSong-Light") && body.contains("/Subtype /Image"));
    let offline = export::report_offline(
        &root.join("data"),
        None,
        None,
        &id,
        Format::Docx,
        Choices::default(),
    )
    .unwrap();
    assert!(text(&offline).contains("复测通过"));

    // a rescan after the fix: the verified finding stays counted as closed
    let fixed = VULNERABLE.replace(
        "    cursor.execute(\"select * from u where n = '\" + request.args.get(\"q\") + \"'\")\n",
        "",
    );
    std::fs::write(dir.join("app.py"), fixed).unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = scan(&app, &dir).await;
    let other = root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("a.py"), "print(1)\n").unwrap();
    scan(&app, &other).await;
    let metrics = call(&app, "GET", "/api/dashboard/metrics", Value::Null)
        .await
        .1;
    assert_eq!(
        (&metrics["projects"], &metrics["scans"]),
        (&json!(2), &json!(3)),
        "{metrics}"
    );
    assert_eq!(metrics["closed"], 1, "{metrics}");
    assert!(metrics["closure_rate"].as_u64().unwrap() > 0 && total >= 2);
    let trend = metrics["trend"].as_array().unwrap();
    assert_eq!(trend.len(), 3);
    let exposure = |p: &Value| p["critical"].as_u64().unwrap() + p["high"].as_u64().unwrap();
    assert_eq!(trend[1]["scan_id"], second["id"]);
    assert!(exposure(&trend[0]) >= exposure(&trend[1]));
    assert!(metrics["ranking"][0]["project"]
        .as_str()
        .unwrap()
        .ends_with("shop"));
    assert_eq!(metrics["ranking"][0]["scan_id"], second["id"]);
    assert!(metrics["ranking"][0]["checklist"].as_u64().unwrap() > 0);
    assert_eq!(metrics["ranking"][1]["score"], 0);

    // workspace bundles carry retests
    let export_url = format!("{url}/workspace/export?include_source=true");
    let (status, bundle) = send(&app, "GET", &export_url, vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let restored =
        workspace::import_offline(&root.join("copy"), None, None, bundle.clone(), Mode::New)
            .unwrap();
    assert_eq!(restored.retests.added, 1);
    let copy = server(&root, "copy");
    let seen = call(
        &copy,
        "GET",
        &format!("/api/scans/{}", restored.scan_id),
        Value::Null,
    )
    .await
    .1;
    let finding = seen["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["fingerprint"] == sqli.as_str())
        .unwrap();
    assert_eq!(finding["retest"]["status"], "passed", "{finding}");
    assert_eq!(finding["retest"]["note"], "参数化查询已验证");
    let again = workspace::import_offline(
        &root.join("copy"),
        None,
        None,
        bundle,
        Mode::Merge(&restored.scan_id),
    )
    .unwrap();
    assert_eq!((again.retests.added, again.retests.skipped), (0, 1));
    let _ = std::fs::remove_dir_all(&root);
}
