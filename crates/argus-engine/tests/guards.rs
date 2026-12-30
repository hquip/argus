use argus_engine::{scan, Options};

fn rules(name: &str, list: &[(&str, &str)]) -> Vec<String> {
    let dir = std::env::temp_dir().join(format!("argus-guards-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (path, text) in list {
        std::fs::write(dir.join(path), text).unwrap();
    }
    let result = scan(&dir, Options::default()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    result
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("taint/"))
        .map(|f| f.rule_id.clone())
        .collect()
}

fn java(body: &str, helpers: &str) -> String {
    format!(
        "@RestController\nclass C {{\n  private Path base;\n  private Set<String> allowedHosts;\n  @GetMapping(\"/x\")\n  void x(@RequestParam String name, HttpServletRequest request) throws Exception {{\n{body}\n  }}\n{helpers}\n}}\n"
    )
}

fn flagged(name: &str, body: &str, helpers: &str) -> bool {
    !rules(name, &[("C.java", &java(body, helpers))]).is_empty()
}

#[test]
fn canonical_path_checks_cover_the_path_they_came_from() {
    let open = "Path target = base.resolve(name);\nFiles.readString(target);";
    assert!(flagged("open", open, ""));
    let guarded = "Path target = base.resolve(name);\nPath real = target.toAbsolutePath().normalize();\nif (!real.startsWith(base)) { throw new SecurityException(); }\nFiles.readString(target);";
    assert!(!flagged("normalized", guarded, ""));
    // without canonicalising, a prefix says nothing about `..`
    let prefix = "Path target = base.resolve(name);\nif (!target.startsWith(base)) { throw new SecurityException(); }\nFiles.readString(target);";
    assert!(flagged("prefix", prefix, ""));
}

#[test]
fn loop_skips_and_inline_canonical_checks_guard() {
    let skip = "for (int i = 0; i < 3; i++) {\n Path t = base.resolve(name).normalize();\n if (!t.startsWith(base)) { continue; }\n Files.readString(t);\n }";
    assert!(!flagged("continue", skip, ""));
    let body = "Path t = base.resolve(name);\ninside(base, t);\nFiles.readString(t);";
    let helper = "  static void inside(Path root, Path t) {\n    if (!t.normalize().startsWith(root.normalize())) { throw new SecurityException(); }\n  }";
    assert!(!flagged("containment", body, helper));
}

#[test]
fn a_validator_that_throws_guards_its_caller() {
    let body = "check(name);\nFiles.readString(Paths.get(\"/data\", name));";
    let both = "  static void check(String s) {\n    if (s == null || \"..\".equals(s) || s.indexOf('/') >= 0) { throw new IllegalArgumentException(); }\n  }";
    assert!(!flagged("validator", body, both));
    // rejecting separators alone still lets `..` through
    let one = "  static void check(String s) {\n    if (s.indexOf('/') >= 0) { throw new IllegalArgumentException(); }\n  }";
    assert!(flagged("half", body, one));
}

#[test]
fn destination_checks_settle_ssrf() {
    let fetch = "new URL(name).openStream();";
    assert!(flagged("fetch", fetch, ""));
    let listed = "URI uri = URI.create(name);\nString host = uri.getHost();\nif (!allowedHosts.contains(host)) { throw new SecurityException(); }\nnew URL(name).openStream();";
    assert!(!flagged("listed", listed, ""));
    let inline = "URI uri = URI.create(name);\nif (!allowedHosts.contains(uri.getHost())) { return; }\nnew URL(name).openStream();";
    assert!(!flagged("inline", inline, ""));
    let private = "InetAddress a = InetAddress.getByName(URI.create(name).getHost());\nif (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isAnyLocalAddress()) { throw new SecurityException(); }\nnew URL(name).openStream();";
    assert!(!flagged("private", private, ""));
    let partial = "InetAddress a = InetAddress.getByName(URI.create(name).getHost());\nif (a.isLoopbackAddress()) { throw new SecurityException(); }\nnew URL(name).openStream();";
    assert!(flagged("partial", partial, ""));
    // a host check says nothing about file paths
    let path = "URI uri = URI.create(name);\nString host = uri.getHost();\nif (!allowedHosts.contains(host)) { return; }\nFiles.readString(Paths.get(name));";
    assert!(flagged("other-sink", path, ""));
}

#[test]
fn an_appended_request_path_cannot_choose_the_host() {
    let suffix = "new URL(\"http://\" + base + request.getRequestURI()).openStream();";
    assert!(!flagged("suffix", suffix, ""));
    let query = "new URL(base + \"?\" + name).openStream();";
    assert!(!flagged("query", query, ""));
    let fixed = "new URL(\"https://api.example.com/v1/\" + name).openStream();";
    assert!(!flagged("fixed", fixed, ""));
    let chosen = "new URL(\"http://\" + name).openStream();";
    assert!(flagged("chosen", chosen, ""));
}

#[test]
fn python_and_go_guards() {
    let python = r#"from flask import Flask, request, abort
import os, requests
from urllib.parse import urlparse
app = Flask(__name__)

@app.route("/f")
def f():
    full = os.path.realpath(os.path.join("/data", request.args["n"]))
    if not full.startswith("/data/"):
        abort(400)
    return open(full).read()

@app.route("/u")
def u():
    url = request.args["u"]
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        abort(400)
    return requests.get(url).text
"#;
    assert_eq!(rules("python", &[("a.py", python)]), Vec::<String>::new());
    let go = r#"package main

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func h(w http.ResponseWriter, r *http.Request) {
	p := filepath.Clean(filepath.Join("/data", r.URL.Query().Get("n")))
	if !strings.HasPrefix(p, "/data/") {
		return
	}
	os.ReadFile(p)
	target := r.URL.Query().Get("u")
	parsed, err := url.Parse(target)
	if parsed.Hostname() != allowedHost {
		return
	}
	http.Get(target)
}
"#;
    assert_eq!(rules("go", &[("main.go", go)]), Vec::<String>::new());
}
