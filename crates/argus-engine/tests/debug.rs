use argus_engine::debug::{Action, BreakpointKind, Debugger, Event, Override, Program};
use std::sync::Arc;

const APP: &str = r#"from flask import Flask, request
import sqlite3
import data

app = Flask(__name__)


@app.route("/find")
def find():
    name = request.args.get("name")
    label = "fixed"
    rows = data.query(name)
    return rows
"#;

const DATA: &str = r#"import sqlite3


def query(value):
    db = sqlite3.connect("x.db")
    sql = "select * from t where n = '" + value + "'"
    return db.execute(sql)
"#;

fn program() -> Program {
    Program::new(
        &[
            ("app.py".into(), APP.into()),
            ("data.py".into(), DATA.into()),
        ],
        Default::default(),
    )
}

fn debugger(line: usize) -> Debugger {
    Debugger::new(Arc::new(program()), "app.py", line).unwrap()
}

fn location(d: &Debugger) -> (&str, usize) {
    (&d.current().file, d.current().line)
}

fn status<'a>(e: &'a Event, name: &str) -> &'a str {
    e.variables
        .iter()
        .find(|v| v.name == name)
        .map_or("absent", |v| v.status)
}

#[test]
fn steps_across_files_with_a_call_stack() {
    let mut d = debugger(10);
    assert_eq!(d.current().kind, "entry");
    while location(&d) != ("app.py", 12) {
        d.act(Action::StepOver);
    }
    assert_eq!(status(d.current(), "label"), "clean");
    d.act(Action::StepInto);
    assert_eq!(d.current().file, "data.py");
    assert_eq!(d.current().function, "query");
    assert_eq!(d.current().stack.len(), 2);
    assert_eq!(d.current().stack[0].line, 12);
    assert_eq!(status(d.current(), "value"), "tainted");
    d.act(Action::StepOut);
    assert_eq!(location(&d), ("app.py", 13));
    d.act(Action::StepBack);
    assert_eq!(d.current().file, "data.py");
    d.act(Action::StepBack);
    assert_eq!(location(&d), ("app.py", 12));
    d.act(Action::StepOver);
    assert_eq!(location(&d), ("app.py", 13));
    d.act(Action::Restart);
    assert_eq!((d.position(), d.history().count()), (0, 0));
    d.act(Action::Continue);
    assert_eq!(d.position(), d.events().len() - 1);
}

#[test]
fn watch_breakpoints_count_hits_and_interrupt_steps() {
    let mut d = debugger(10);
    d.add("data.py".into(), 7, BreakpointKind::Watch, None);
    d.act(Action::Continue);
    assert_eq!(location(&d), ("data.py", 7));
    assert_eq!(d.current().sink.as_deref(), Some("SQL 注入"));
    let id = d.breakpoints()[0].id;
    assert_eq!(d.hits(id), 1);
    d.act(Action::Restart);
    while location(&d) != ("app.py", 12) {
        d.act(Action::StepOver);
    }
    // a breakpoint inside the call interrupts stepping over it
    d.act(Action::StepOver);
    assert_eq!(location(&d), ("data.py", 7));
    assert!(d.toggle(id));
    d.act(Action::Restart);
    d.act(Action::Continue);
    assert_eq!(d.position(), d.events().len() - 1);
    assert!(d.remove(id));
    assert!(d.breakpoints().is_empty());
}

#[test]
fn source_sanitizer_sink_and_variable_toggles() {
    let mut d = debugger(10);
    d.add("app.py".into(), 10, BreakpointKind::Sanitizer, None);
    d.add("app.py".into(), 12, BreakpointKind::Sink, None);
    d.act(Action::Continue);
    d.act(Action::Continue);
    assert_eq!(location(&d), ("app.py", 12));
    assert_eq!(status(d.current(), "name"), "sanitized");
    assert!(d.alert().is_none());
    assert!(d.events().iter().all(|e| e.sink.is_none()));

    let sanitizer = d.breakpoints()[0].id;
    d.remove(sanitizer);
    assert_eq!(status(d.current(), "name"), "tainted");
    assert!(d.alert().unwrap().contains("自定义汇点"));

    d.set_variable("name", false);
    assert_eq!(status(d.current(), "name"), "sanitized");
    assert!(d.events().iter().all(|e| e.sink.is_none()));
    d.set_variable("name", true);
    assert_eq!(status(d.current(), "name"), "tainted");
    assert!(d.events().iter().any(|e| e.sink.is_some()));

    let mut d = debugger(11);
    d.add(
        "app.py".into(),
        11,
        BreakpointKind::Source,
        Some("label".into()),
    );
    while location(&d) != ("app.py", 12) {
        d.act(Action::StepOver);
    }
    assert_eq!(status(d.current(), "label"), "tainted");

    let events = program().trace(
        "app.py",
        11,
        &[Override {
            file: "app.py".into(),
            line: 11,
            variable: None,
            tainted: true,
        }],
    );
    let after = events.iter().find(|e| e.line == 12).unwrap();
    assert_eq!(status(after, "label"), "tainted");
}

#[test]
fn every_language_can_be_replayed() {
    let samples = [
        ("a.go", "package a\nfunc f(x string) {\n\ty := x\n}\n"),
        (
            "A.java",
            "class A {\n  void f(String x) {\n    String y = x;\n  }\n}\n",
        ),
        ("a.py", "def f(x):\n    y = x\n"),
        ("a.js", "function f(x) {\n  const y = x;\n}\n"),
        ("a.php", "<?php\nfunction f($x) {\n  $y = $x;\n}\n"),
        ("a.c", "void f(char *x) {\n  char *y = x;\n}\n"),
        ("a.cpp", "void f(char *x) {\n  char *y = x;\n}\n"),
        (
            "a.cs",
            "class A {\n  void f(string x) {\n    string y = x;\n  }\n}\n",
        ),
        ("a.rs", "fn f(x: String) {\n    let y = x;\n}\n"),
        ("a.kt", "fun f(x: String) {\n    val y = x\n}\n"),
    ];
    for (path, source) in samples {
        let program = Program::new(&[(path.into(), source.into())], Default::default());
        let line = source.lines().position(|l| l.contains('y')).unwrap() + 1;
        let seeded = Override {
            file: path.into(),
            line: line - 1,
            variable: None,
            tainted: true,
        };
        let events = program.trace(path, line, &[seeded]);
        assert!(events.len() >= 2, "{path}: {events:?}");
        assert!(
            events[1].variables.iter().any(|v| v.status == "tainted"),
            "{path}: {:?}",
            events[1]
        );
    }
}
