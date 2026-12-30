//! Construction of the code property graph and the query language over it.

use argus_engine::cpg::{Cpg, Kind, QueryResult, PRESETS};

fn files(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

const APP: &str = r#"const express = require('express');
const { exec } = require('child_process');
const app = express();
function run(cmd) {
  exec(cmd);
}
app.get('/ping', (req, res) => {
  const host = req.query.host;
  if (host) {
    run('ping ' + host);
  }
  res.send('ok');
});
"#;

fn lines(result: &QueryResult) -> Vec<usize> {
    result.matches.iter().map(|m| m.line).collect()
}

fn graph() -> Cpg {
    Cpg::build(&files(&[("app.js", APP)]))
}

#[test]
fn builds_every_layer() {
    let stats = graph().stats();
    for kind in [
        Kind::Method,
        Kind::Parameter,
        Kind::Call,
        Kind::Literal,
        Kind::Control,
        Kind::Route,
    ] {
        assert!(stats.nodes.contains_key(&kind), "{kind:?}: {stats:?}");
    }
    for edge in ["ast", "cfg", "cdg", "ddg", "call"] {
        assert!(stats.edges[edge] > 0, "{edge}: {stats:?}");
    }
}

#[test]
fn answers_chained_queries() {
    let cpg = graph();
    let q = |text: &str| cpg.query(text).unwrap();
    assert_eq!(lines(&q(r#"cpg.method.name("run").caller"#)), [7]);
    assert_eq!(lines(&q(r#"cpg.call.name("run").callee"#)), [4]);
    assert_eq!(lines(&q(r#"cpg.literal.regex("^ping")"#)), [10]);
    assert_eq!(lines(&q("cpg.route.unauthenticated")), [7]);
    assert_eq!(lines(&q(r#"cpg.call.name("run").controlledBy"#)), [9]);
    let flow = q(r#"cpg.call.name("exec").argument.reachableBy(cpg.source)"#);
    assert_eq!(lines(&flow), [5]);
    let on_path: Vec<usize> = flow.nodes.iter().map(|n| n.line).collect();
    assert!(
        on_path.contains(&8) && on_path.contains(&10) && on_path.contains(&5),
        "{on_path:?}"
    );
    assert!(
        flow.edges.iter().any(|e| e.kind == "call"),
        "{:?}",
        flow.edges
    );
    let params = q(r#"cpg.call.name("exec").argument.reachableBy(cpg.parameter)"#);
    assert_eq!(lines(&params), [5]);
    assert!(cpg.query("cpg.nothing").is_err());
    assert!(cpg.query(r#"cpg.call.name("(")"#).is_err());
}

#[test]
fn presets_and_ten_languages() {
    let cpg = Cpg::build(&files(&[
        ("a.go", "package a\nfunc f(x string) { g(x) }\nfunc g(y string) { exec.Command(y) }\n"),
        ("B.java", "class B {\n void f(String x) { g(x); }\n void g(String y) { Runtime.getRuntime().exec(y); }\n}\n"),
        ("c.py", "def f(x):\n    g(x)\ndef g(y):\n    os.system(y)\n"),
        ("d.ts", "function f(x: string) { g(x); }\nfunction g(y: string) { exec(y); }\n"),
        ("e.php", "<?php\nfunction f($x) { g($x); }\nfunction g($y) { system($y); }\n"),
        ("f.c", "void g(char *y) { system(y); }\nvoid f(char *x) { g(x); }\n"),
        ("g.cpp", "void h(char *y) { system(y); }\nvoid i(char *x) { h(x); }\n"),
        ("H.cs", "class H {\n void F(string x) { G2(x); }\n void G2(string y) { Process.Start(y); }\n}\n"),
        ("i.rs", "fn j(x: String) { k(x); }\nfn k(y: String) { Command::new(y); }\n"),
        ("J.kt", "fun l(x: String) { m(x) }\nfun m(y: String) { Runtime.getRuntime().exec(y) }\n"),
    ]));
    assert_eq!(cpg.stats().languages.len(), 10);
    let found = cpg
        .query(
            r#"cpg.call.name("exec|system|Command|Start|new").argument.reachableBy(cpg.parameter)"#,
        )
        .unwrap();
    let mut seen: Vec<&str> = found.matches.iter().map(|m| m.file.as_str()).collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 10, "{seen:?}");
    for preset in PRESETS {
        cpg.query(preset.query).unwrap();
    }
}

#[test]
fn context_of_a_selection() {
    let around = graph().context("app.js", 5, 5, "exec");
    assert_eq!(around.methods[0].name, "run");
    assert_eq!(around.callers[0].line, 7);
    assert_eq!(around.routes[0].auth, "unauthenticated");
    assert_eq!(around.routes[0].name, "GET /ping");
}

/// The lines of the `sink` calls that data from any source reaches.
fn reached(path: &str, source: &str, sink: &str) -> Vec<usize> {
    let cpg = Cpg::build(&files(&[(path, source)]));
    lines(
        &cpg.query(&format!(
            r#"cpg.call.name("{sink}").argument.reachableBy(cpg.source)"#
        ))
        .unwrap(),
    )
}

#[test]
fn reachable_by_tells_fields_apart() {
    let js = "const { exec } = require('child_process');
function f(req) {
  const a = {};
  a.x = req.query.host;
  a.y = 'safe';
  exec(a.y);
  exec(a.x);
}
";
    assert_eq!(reached("a.js", js, "exec"), [7]);
}

#[test]
fn reachable_by_tells_instances_apart() {
    let java = r#"class Box {
  String v;
  String other;
  Box() {}
  Box(String v) { this.v = v; }
  void set(String s) { this.v = s; }
  String get() { return v; }
  void run() throws Exception { Runtime.getRuntime().exec(v); }
}
class C {
  void go(HttpServletRequest req) throws Exception {
    Box a = new Box();
    Box b = new Box();
    a.set(req.getParameter("x"));
    b.set("ls");
    Box c = new Box(req.getParameter("y"));
    Box d = new Box("ls");
    a.other = "ls";
    Runtime.getRuntime().exec(b.get());
    Runtime.getRuntime().exec(d.get());
    Runtime.getRuntime().exec(b.v);
    Runtime.getRuntime().exec(a.other);
    Runtime.getRuntime().exec(a.get());
    Runtime.getRuntime().exec(c.get());
    Runtime.getRuntime().exec(c.v);
    b.run();
    d.run();
  }
}
"#;
    assert_eq!(reached("C.java", java, "exec"), [23, 24, 25]);
    let run = java.replace("    b.run();\n", "    a.run();\n");
    assert_eq!(reached("C.java", &run, "exec"), [8, 23, 24, 25]);

    let python = "class Box:
    def __init__(self, v):
        self.v = v
    def get(self):
        return self.v

def go():
    a = Box(request.args.get('x'))
    b = Box('ls')
    os.system(b.get())
    os.system(a.get())
    os.system(b.v)
    os.system(a.v)
";
    assert_eq!(reached("c.py", python, "system"), [11, 13]);
}

#[test]
fn an_instance_that_escapes_is_shared_again() {
    let java = r#"class Box {
  String v;
  String get() { return v; }
}
class C {
  static Box kept;
  void keep(Box box) { kept = box; }
  void go(HttpServletRequest req, Box other) throws Exception {
    Box a = new Box();
    a.v = req.getParameter("x");
    keep(a);
    Runtime.getRuntime().exec(other.v);
  }
}
"#;
    assert_eq!(reached("C.java", java, "exec"), [12]);
}

#[test]
fn reachable_by_prunes_sanitized_paths() {
    let java = r#"class C {
  void q(HttpServletRequest req, Connection db, Statement st) throws Exception {
    String id = req.getParameter("id");
    PreparedStatement p = db.prepareStatement("select * from t where id = ?");
    p.setString(1, id);
    p.executeQuery();
    int n = Integer.parseInt(id);
    st.executeQuery("select " + n);
    st.executeQuery("select " + id);
  }
}
"#;
    assert_eq!(reached("C.java", java, "executeQuery"), [9]);
    let guarded = "const { exec } = require('child_process');
function f(req) {
  const host = req.query.host;
  if (!/^[a-z]+$/.test(host)) return;
  exec(host);
}
function g(req) {
  exec(req.query.host);
}
";
    assert_eq!(reached("a.js", guarded, "exec"), [8]);
}
