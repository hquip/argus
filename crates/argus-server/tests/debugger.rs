use argus_server::dap::Client;
use argus_server::{router, Cluster, Config};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tower::ServiceExt;

const APP: &str = r#"import sys
from flask import Flask, request
import store

app = Flask(__name__)


@app.route("/find")
def find():
    name = request.args.get("name", "")
    password = "hunter2-not-for-the-report"
    return store.query(name)


if __name__ == "__main__":
    app.run("127.0.0.1", int(sys.argv[1]), threaded=True)
"#;

const STORE: &str = r#"import sqlite3


def query(value):
    db = sqlite3.connect(":memory:")
    db.execute("create table t (n text)")
    sql = "select * from t where n = '" + value + "'"
    rows = db.execute(sql).fetchall()
    return str(rows)
"#;
const SINK_LINE: u64 = 8;

/// A Python with `debugpy` and `flask`; the runtime tests pass without one.
fn python() -> Option<String> {
    std::env::var("ARGUS_TEST_PYTHON").ok()
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-dbg-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/app.py"), APP).unwrap();
    std::fs::write(dir.join("src/store.py"), STORE).unwrap();
    dir.canonicalize().unwrap()
}

fn server(root: &Path, dap: bool) -> Router {
    router(Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: root.join("data"),
        allow_paths: vec![root.to_path_buf()],
        allow_hosts: vec![],
        online: false,
        database_url: None,
        auth: false,
        cluster: Cluster {
            dap,
            ..Default::default()
        },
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
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// Scans the sample and returns the scan id and its cross-file SQL injection.
async fn scanned(app: &Router, root: &Path) -> (String, Value) {
    let body = json!({ "source": "path", "value": root.join("src") });
    let (status, reply) = call(app, "POST", "/api/scans", Some(body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    let id = reply["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let (_, scan) = call(app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" {
            let finding = scan["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["rule_id"] == "taint/sql-injection")
                .expect("SQL injection finding")
                .clone();
            return (id, finding);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("scan did not finish");
}

#[tokio::test(flavor = "multi_thread")]
async fn static_debug_session_lifecycle() {
    let root = temp("static");
    let app = server(&root, false);
    let (id, finding) = scanned(&app, &root).await;

    let start = format!("/api/scans/{id}/debug/sessions");
    let body = json!({ "fingerprint": finding["fingerprint"] });
    let (status, s) = call(&app, "POST", &start, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{s}");
    let session = format!("/api/debug/{}", s["id"].as_str().unwrap());
    assert_eq!(s["location"]["kind"], "entry");
    assert_eq!(s["location"]["function"], "find");
    assert_eq!(s["breakpoints"][0]["kind"], "watch");
    assert_eq!(s["files"], json!(["app.py", "store.py"]));
    let (_, files) = call(&app, "GET", &format!("/api/scans/{id}/debug/files"), None).await;
    assert_eq!(files, s["files"]);

    let step = |action: &str| {
        let (app, uri) = (app.clone(), format!("{session}/step"));
        let body = json!({ "action": action });
        async move {
            let (status, s) = call(&app, "POST", &uri, Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{s}");
            s
        }
    };
    let s = step("continue").await;
    assert_eq!(s["location"]["file"], "store.py");
    assert_eq!(s["location"]["line"], SINK_LINE);
    assert_eq!(s["frames"][0]["function"], "query");
    assert_eq!(s["frames"][1]["function"], "find");
    assert_eq!(s["breakpoints"][0]["hits"], 1);
    assert!(s["alert"].as_str().unwrap().contains("SQL"));
    let s = step("step_back").await;
    assert_eq!(s["location"]["kind"], "entry");
    for action in ["step_into", "step_over", "step_out", "restart"] {
        step(action).await;
    }

    // toggling the variable away makes the sink quiet, and back
    step("continue").await;
    for (tainted, state) in [(false, "sanitized"), (true, "tainted")] {
        let body = json!({ "name": "sql", "tainted": tainted });
        let (_, s) = call(&app, "POST", &format!("{session}/variables"), Some(body)).await;
        let sql = s["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "sql")
            .unwrap();
        assert_eq!(sql["status"], state);
        assert_eq!(s["alert"].is_null(), !tainted, "{s}");
    }

    let breakpoints = format!("{session}/breakpoints");
    for kind in ["source", "watch", "sink", "sanitizer"] {
        let body = json!({ "action": "add", "file": "app.py", "line": 10, "kind": kind });
        let (status, s) = call(&app, "POST", &breakpoints, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{s}");
    }
    let (_, s) = call(&app, "GET", &session, None).await;
    assert_eq!(s["breakpoints"].as_array().unwrap().len(), 5);
    let added = s["breakpoints"][1]["id"].clone();
    let body = json!({ "action": "toggle", "id": added });
    let (_, s) = call(&app, "POST", &breakpoints, Some(body)).await;
    assert_eq!(s["breakpoints"][1]["enabled"], false);
    let body = json!({ "action": "remove", "id": added });
    let (_, s) = call(&app, "POST", &breakpoints, Some(body.clone())).await;
    assert_eq!(s["breakpoints"].as_array().unwrap().len(), 4);
    let (status, _) = call(&app, "POST", &breakpoints, Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let body = json!({ "action": "add", "file": "../etc/passwd", "line": 1, "kind": "watch" });
    let (status, _) = call(&app, "POST", &breakpoints, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // a session can start anywhere, with a variable declared tainted
    let body = json!({ "file": "store.py", "line": 7, "variable": "value" });
    let (status, s) = call(&app, "POST", &start, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{s}");
    assert_eq!(s["entry"]["file"], "store.py");
    assert_eq!(s["breakpoints"][0]["kind"], "source");

    let (status, _) = call(&app, "GET", "/api/debug/dbg-0-999", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    call(&app, "DELETE", &format!("/api/scans/{id}"), None).await;
    let (status, _) = call(&app, "GET", &session, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn listening(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "port {port} never opened");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn get(url: &str) -> String {
    ureq::get(url)
        .timeout(Duration::from_secs(10))
        .call()
        .unwrap()
        .into_string()
        .unwrap()
}

/// A breakpoint hit in a real Flask app running under `debugpy`.
#[tokio::test(flavor = "multi_thread")]
async fn dap_verification_against_a_running_program() {
    let Some(python) = python() else { return };
    let root = temp("runtime");
    let source = root.join("src");
    let (debug_port, web_port) = (free_port(), free_port());
    let _target = Process(
        Command::new(&python)
            .args([
                "-m",
                "debugpy",
                "--listen",
                &format!("127.0.0.1:{debug_port}"),
            ])
            .arg(source.join("app.py"))
            .arg(web_port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    listening(web_port);

    let app = server(&root, true);
    let (id, finding) = scanned(&app, &root).await;
    let fingerprint = finding["fingerprint"].as_str().unwrap();
    let verify = format!("/api/scans/{id}/findings/{fingerprint}/dap-verify");
    let base = format!("http://127.0.0.1:{web_port}");
    let request = json!({
        "host": "127.0.0.1", "port": debug_port, "preset": "python", "source_root": source,
        "marker": "ARGUS_MARK", "timeout_secs": 30,
        "trigger": { "url": format!("{base}/find?name=ARGUS_MARK%27%20OR%201%3D1--") }
    });

    let off = server(&root, false);
    let (status, reply) = call(&off, "POST", &verify, Some(request.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");

    let (status, proof) = call(&app, "POST", &verify, Some(request.clone())).await;
    assert_eq!(status, StatusCode::OK, "{proof}");
    println!("{}", serde_json::to_string_pretty(&proof).unwrap());
    assert_eq!(proof["status"], "verified_exploitable", "{proof}");
    assert_eq!(proof["line"], SINK_LINE);
    assert_eq!(proof["frames"][0]["function"], "query");
    assert_eq!(proof["frames"][0]["line"], SINK_LINE);
    assert_eq!(proof["frames"][1]["function"], "find");
    let value = |name: &str| {
        proof["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .map(|v| v["value"].as_str().unwrap().to_string())
    };
    assert!(value("value").unwrap().contains("ARGUS_MARK' OR 1=1--"));
    assert!(value("sql").unwrap().contains("select * from t"));
    assert_eq!(proof["response"], "HTTP 200");

    // the program was let go and keeps serving
    assert_eq!(get(&format!("{base}/find?name=x")), "[]");

    let (_, scan) = call(&app, "GET", &format!("/api/scans/{id}"), None).await;
    let stored = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["fingerprint"] == fingerprint)
        .unwrap();
    assert_eq!(stored["runtime_proof"]["status"], "verified_exploitable");
    let (_, audit) = call(&app, "GET", "/api/audit", None).await;
    assert!(audit.to_string().contains("dap.verify"), "{audit}");

    // a request that never reaches the line
    let mut idle = request.clone();
    idle["timeout_secs"] = json!(3);
    idle["trigger"] = json!({ "url": format!("{base}/nothing") });
    let (_, proof) = call(&app, "POST", &verify, Some(idle)).await;
    assert_eq!(proof["status"], "not_hit", "{proof}");
    assert_eq!(proof["response"], "HTTP 404");

    // the line runs, but not with our payload
    let mut other = request.clone();
    other["timeout_secs"] = json!(5);
    other["trigger"] = json!({ "url": format!("{base}/find?name=harmless") });
    let (_, proof) = call(&app, "POST", &verify, Some(other)).await;
    assert_eq!(proof["status"], "not_hit", "{proof}");
    let shown = proof["variables"].to_string();
    assert!(shown.contains("harmless"), "{shown}");

    let mut closed = request;
    closed["port"] = json!(free_port());
    let (_, proof) = call(&app, "POST", &verify, Some(closed)).await;
    assert_eq!(proof["status"], "error", "{proof}");
    assert_eq!(get(&format!("{base}/find?name=x")), "[]");
}

/// The same client over an adapter's standard streams, launching the program.
#[test]
fn dap_client_over_stdio() {
    let Some(python) = python() else { return };
    let root = temp("stdio");
    let script = root.join("src/run.py");
    std::fs::write(&script, "import store\nstore.query('over-stdio')\n").unwrap();
    let mut command = Command::new(&python);
    command.args(["-m", "debugpy.adapter"]);
    let mut client = Client::stdio(command).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let store = root.join("src/store.py").to_string_lossy().into_owned();
    let launch = json!({
        "type": "python", "program": script, "console": "internalConsole",
        "python": python, "cwd": root.join("src"), "justMyCode": false
    });
    let verified = client
        .configure(
            "debugpy",
            "launch",
            launch,
            &store,
            SINK_LINE as usize,
            deadline,
        )
        .unwrap();
    assert!(verified);
    let stopped = client.event("stopped", deadline).unwrap();
    let stop = client
        .snapshot(stopped["threadId"].as_i64().unwrap(), deadline)
        .unwrap();
    assert_eq!(stop.frames[0].function, "query");
    assert!(stop
        .variables
        .iter()
        .any(|v| v.name == "value" && v.value.contains("over-stdio")));
    client.detach(&store, stopped["threadId"].as_i64());
}

/// The Node preset: js-debug's DAP server in front of Node's inspector.
#[tokio::test(flavor = "multi_thread")]
async fn dap_verification_of_a_node_program() {
    // path of js-debug's `dapDebugServer.js`
    let Ok(adapter) = std::env::var("ARGUS_TEST_JS_DEBUG") else {
        return;
    };
    let root = temp("node");
    let source = root.join("src");
    std::fs::write(
        source.join("server.js"),
        r#"const http = require("http");
const { exec } = require("child_process");

function ping(req, res) {
  const host = new URL(req.url, "http://x").searchParams.get("host");
  exec("echo " + host, (err, out) => res.end(out));
}

http.createServer(ping).listen(process.argv[2], "127.0.0.1");
"#,
    )
    .unwrap();
    let (inspect, dap, web) = (free_port(), free_port(), free_port());
    let spawn = |args: &[String]| {
        Process(
            Command::new("node")
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let _target = spawn(&[
        format!("--inspect=127.0.0.1:{inspect}"),
        source.join("server.js").to_string_lossy().into_owned(),
        web.to_string(),
    ]);
    let _adapter = spawn(&[adapter, dap.to_string(), "127.0.0.1".into()]);
    listening(web);
    listening(dap);

    let app = server(&root, true);
    let body = json!({ "source": "path", "value": source });
    let (_, reply) = call(&app, "POST", "/api/scans", Some(body)).await;
    let id = reply["id"].as_str().unwrap().to_string();
    let mut finding = Value::Null;
    for _ in 0..600 {
        let (_, scan) = call(&app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" {
            finding = scan["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["file"] == "server.js" && f["rule_id"] == "taint/command-injection")
                .expect("command injection finding")
                .clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let verify = format!(
        "/api/scans/{id}/findings/{}/dap-verify",
        finding["fingerprint"].as_str().unwrap()
    );
    let request = json!({
        "host": "127.0.0.1", "port": dap, "preset": "node", "source_root": source,
        "attach": { "attachSimplePort": inspect }, "marker": "ARGUS_MARK", "timeout_secs": 30,
        "trigger": { "url": format!("http://127.0.0.1:{web}/?host=ARGUS_MARK%3Bid") }
    });
    let (status, proof) = call(&app, "POST", &verify, Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{proof}");
    assert_eq!(proof["status"], "verified_exploitable", "{proof}");
    assert_eq!(proof["frames"][0]["function"], "Server.ping", "{proof}");
    assert!(proof["variables"].to_string().contains("ARGUS_MARK;id"));
    assert_eq!(proof["response"], "HTTP 200", "{proof}");
    assert!(get(&format!("http://127.0.0.1:{web}/?host=ok")).contains("ok"));
}

/// The Go preset: a headless Delve server holding a running program.
#[tokio::test(flavor = "multi_thread")]
async fn dap_verification_of_a_go_program() {
    // path of `dlv`; `go` must be on PATH
    let Ok(dlv) = std::env::var("ARGUS_TEST_DLV") else {
        return;
    };
    let root = temp("go");
    let source = root.join("src");
    std::fs::write(source.join("go.mod"), "module target\n\ngo 1.21\n").unwrap();
    std::fs::write(
        source.join("main.go"),
        r#"package main

import (
	"net/http"
	"os"
	"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "echo "+host).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/", ping)
	http.ListenAndServe("127.0.0.1:"+os.Args[1], nil)
}
"#,
    )
    .unwrap();
    let binary = root.join("target");
    let built = Command::new("go")
        .args(["build", "-gcflags=all=-N -l", "-o"])
        .arg(&binary)
        .arg(".")
        .current_dir(&source)
        .status()
        .unwrap();
    assert!(built.success());
    let (debug_port, web) = (free_port(), free_port());
    let _target = Process(
        Command::new(dlv)
            .arg("exec")
            .arg(&binary)
            .args(["--headless", "--accept-multiclient", "--continue"])
            .arg(format!("--listen=127.0.0.1:{debug_port}"))
            .arg("--")
            .arg(web.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    listening(web);

    let app = server(&root, true);
    let body = json!({ "source": "path", "value": source });
    let (_, reply) = call(&app, "POST", "/api/scans", Some(body)).await;
    let id = reply["id"].as_str().unwrap().to_string();
    let mut finding = Value::Null;
    for _ in 0..600 {
        let (_, scan) = call(&app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" {
            finding = scan["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["rule_id"] == "taint/command-injection")
                .expect("command injection finding")
                .clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let verify = format!(
        "/api/scans/{id}/findings/{}/dap-verify",
        finding["fingerprint"].as_str().unwrap()
    );
    let request = json!({
        "host": "127.0.0.1", "port": debug_port, "preset": "go", "source_root": source,
        "marker": "ARGUS_MARK", "timeout_secs": 30,
        "trigger": { "url": format!("http://127.0.0.1:{web}/?host=ARGUS_MARK%3Bid") }
    });
    // twice: the program and the debug server must survive a detach
    for _ in 0..2 {
        let (status, proof) = call(&app, "POST", &verify, Some(request.clone())).await;
        assert_eq!(status, StatusCode::OK, "{proof}");
        assert_eq!(proof["status"], "verified_exploitable", "{proof}");
        assert_eq!(proof["frames"][0]["function"], "main.ping", "{proof}");
        assert!(proof["variables"].to_string().contains("ARGUS_MARK;id"));
        assert_eq!(proof["response"], "HTTP 200", "{proof}");
        assert!(get(&format!("http://127.0.0.1:{web}/?host=ok")).contains("ok"));
    }
}

const JAVA_SERVER: &str = r#"package shop;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;

public class Server {
    public static void main(String[] args) throws IOException {
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", Integer.parseInt(args[0]));
        HttpServer server = HttpServer.create(address, 0);
        server.createContext("/ping", Server::ping);
        server.start();
    }

    static void ping(HttpExchange exchange) throws IOException {
        String query = exchange.getRequestURI().getQuery();
        String host = query.substring(query.indexOf('=') + 1);
        byte[] out = new Pinger().run(host);
        exchange.sendResponseHeaders(200, out.length);
        exchange.getResponseBody().write(out);
        exchange.close();
    }
}
"#;

const JAVA_PINGER: &str = r#"package shop;

import java.io.IOException;

class Pinger {
    private final String shell = "sh";

    byte[] run(String host) throws IOException {
        StringBuilder log = new StringBuilder("ping ").append(host);
        String[] argv = {shell, "-c", "echo " + host};
        Process process = Runtime.getRuntime().exec(argv);
        return process.getInputStream().readAllBytes();
    }
}
"#;

const JAVA_SINK_LINE: u64 = 11;

/// The Java preset: the JVM's own JDWP port, including a class that is only
/// loaded by the request that hits it.
#[tokio::test(flavor = "multi_thread")]
async fn jdwp_verification_of_a_java_program() {
    // the JDK's `bin` directory
    let Ok(jdk) = std::env::var("ARGUS_TEST_JAVA") else {
        return;
    };
    let jdk = PathBuf::from(jdk);
    let root = temp("java");
    let source = root.join("src");
    std::fs::create_dir(source.join("shop")).unwrap();
    std::fs::write(source.join("shop/Server.java"), JAVA_SERVER).unwrap();
    std::fs::write(source.join("shop/Pinger.java"), JAVA_PINGER).unwrap();
    let start = |classes: &str, debug: &str| {
        let built = Command::new(jdk.join("javac"))
            .args([debug, "-d"])
            .arg(root.join(classes))
            .args(["shop/Server.java", "shop/Pinger.java"])
            .current_dir(&source)
            .status()
            .unwrap();
        assert!(built.success());
        let (jdwp, web) = (free_port(), free_port());
        let target = Process(
            Command::new(jdk.join("java"))
                .arg(format!(
                    "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:{jdwp}"
                ))
                .arg("-cp")
                .arg(root.join(classes))
                .args(["shop.Server", &web.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        // probing the JDWP port would consume the handshake, so only the web one
        listening(web);
        (target, jdwp, format!("http://127.0.0.1:{web}"))
    };
    let (_target, jdwp, base) = start("classes", "-g");

    let app = server(&root, true);
    let body = json!({ "source": "path", "value": source });
    let (_, reply) = call(&app, "POST", "/api/scans", Some(body)).await;
    let id = reply["id"].as_str().unwrap().to_string();
    let mut finding = Value::Null;
    for _ in 0..600 {
        let (_, scan) = call(&app, "GET", &format!("/api/scans/{id}"), None).await;
        if scan["state"] == "done" {
            finding = scan["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["rule_id"] == "taint/command-injection")
                .expect("command injection finding")
                .clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(finding["file"], "shop/Pinger.java");
    assert_eq!(finding["line"], JAVA_SINK_LINE);
    let verify = format!(
        "/api/scans/{id}/findings/{}/dap-verify",
        finding["fingerprint"].as_str().unwrap()
    );
    let request = json!({
        "host": "127.0.0.1", "port": jdwp, "preset": "java", "source_root": source,
        "marker": "ARGUS_JAVA_MARK", "timeout_secs": 30,
        "trigger": { "url": format!("{base}/ping?host=ARGUS_JAVA_MARK%3Bid") }
    });
    // the class is loaded by the first request, and already there for the second
    for _ in 0..2 {
        let (status, proof) = call(&app, "POST", &verify, Some(request.clone())).await;
        assert_eq!(status, StatusCode::OK, "{proof}");
        println!("{}", serde_json::to_string_pretty(&proof).unwrap());
        assert_eq!(proof["status"], "verified_exploitable", "{proof}");
        assert_eq!(proof["frames"][0]["function"], "shop.Pinger.run");
        assert_eq!(proof["frames"][0]["line"], JAVA_SINK_LINE);
        assert_eq!(proof["frames"][0]["file"], proof["source"]);
        assert_eq!(proof["frames"][1]["function"], "shop.Server.ping");
        let value = |name: &str| {
            proof["variables"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == name)
                .map(|v| v["value"].as_str().unwrap().to_string())
        };
        assert_eq!(value("host").unwrap(), "\"ARGUS_JAVA_MARK;id\"");
        assert_eq!(value("log").unwrap(), "\"ping ARGUS_JAVA_MARK;id\"");
        assert_eq!(value("argv").unwrap(), "java.lang.String[3]");
        assert_eq!(value("argv[2]").unwrap(), "\"echo ARGUS_JAVA_MARK;id\"");
        assert_eq!(value("this.shell").unwrap(), "\"sh\"");
        assert_eq!(proof["response"], "HTTP 200", "{proof}");
        assert!(get(&format!("{base}/ping?host=ok")).contains("ok"));
    }

    // the line runs, but not with our payload
    let mut other = request.clone();
    other["timeout_secs"] = json!(5);
    other["trigger"] = json!({ "url": format!("{base}/ping?host=harmless") });
    let (_, proof) = call(&app, "POST", &verify, Some(other)).await;
    assert_eq!(proof["status"], "not_hit", "{proof}");
    assert!(proof["variables"].to_string().contains("harmless"));

    let mut idle = request.clone();
    idle["timeout_secs"] = json!(3);
    idle["trigger"] = json!({ "url": format!("{base}/nothing") });
    let (_, proof) = call(&app, "POST", &verify, Some(idle)).await;
    assert_eq!(proof["status"], "not_hit", "{proof}");
    assert_eq!(proof["message"], "等待超时，断点未被执行到", "{proof}");

    let mut wrong = request.clone();
    wrong["port"] = json!(base.rsplit(':').next().unwrap().parse::<u16>().unwrap());
    let (_, proof) = call(&app, "POST", &verify, Some(wrong)).await;
    assert_eq!(proof["status"], "error", "{proof}");
    assert!(proof["message"].as_str().unwrap().contains("JDWP"));

    // without `-g` there are no local variables to look for the marker in
    let (_bare, jdwp, base) = start("bare", "-g:source,lines");
    let mut stripped = request;
    stripped["port"] = json!(jdwp);
    stripped["timeout_secs"] = json!(5);
    stripped["trigger"] = json!({ "url": format!("{base}/ping?host=ARGUS_JAVA_MARK") });
    let (_, proof) = call(&app, "POST", &verify, Some(stripped)).await;
    assert_eq!(proof["frames"][0]["line"], JAVA_SINK_LINE, "{proof}");
    assert!(
        proof["variables"].to_string().contains("javac -g"),
        "{proof}"
    );
    assert_eq!(get(&format!("{base}/ping?host=ok")), "ok\n");
}
