use argus_engine::symbolic::{Feasibility, Point, Project, Report};
use argus_engine::{scan, Category, Options};

/// Analyses the line marked `SINK`.
fn at(file: &str, source: &str) -> Report {
    let line = source
        .lines()
        .position(|l| l.contains("SINK"))
        .expect("marker")
        + 1;
    let files = vec![(file.to_string(), source.to_string())];
    Project::new(&files).analyze(&[Point {
        file,
        line,
        function: "f",
    }])
}

fn java(body: &str) -> Report {
    at(
        "A.java",
        &format!("class A {{\n void f(int x, int y, String s, String role) {{\n{body}\n }}\n}}\n"),
    )
}

#[track_caller]
fn expect(report: Report, wanted: Feasibility) -> Report {
    assert_eq!(report.feasibility, wanted, "{report:#?}");
    report
}

use Feasibility::{Sat, Unknown, Unsat};

#[test]
fn contradicting_numbers_strings_and_booleans_are_unsat() {
    let r = expect(
        java("if (x > 10) {\n if (y > 0) {\n if (x < 5) {\n run(s); // SINK\n } } }"),
        Unsat,
    );
    let why = r.contradiction.unwrap();
    assert!(
        why.contains("x > 10（第 3 行）") && why.contains("x < 5"),
        "{why}"
    );
    assert!(!why.contains("y > 0"), "only the clashing pair: {why}");

    expect(
        java("if (role.equals(\"admin\")) {\n if (!\"admin\".equals(role)) {\n run(s); // SINK\n } }"),
        Unsat,
    );
    expect(
        java("if (s.length() == 0 && s.contains(\"'\")) {\n run(s); // SINK\n }"),
        Unsat,
    );
    expect(
        java("boolean ok = false;\nif (ok) {\n run(s); // SINK\n }"),
        Unsat,
    );
    expect(
        java("if (x + y > 10 && x <= 2) {\n if (y * 2 < 16) {\n run(s); // SINK\n } }"),
        Unsat,
    );
    expect(
        java("if (s.startsWith(\"a\") && s.startsWith(\"b\")) {\n run(s); // SINK\n }"),
        Unsat,
    );
}

#[test]
fn early_returns_and_else_branches_constrain_the_path() {
    let r = expect(
        java("if (x >= 5) {\n return;\n }\n if (x > 7) {\n run(s); // SINK\n }"),
        Unsat,
    );
    assert!(r
        .constraints
        .iter()
        .any(|c| c.kind == "guard" && c.text == "!(x >= 5)"));
    expect(
        java("if (x < 3) {\n log(s);\n } else if (x < 2) {\n run(s); // SINK\n }"),
        Unsat,
    );
    expect(
        java("switch (role) {\n case \"guest\":\n if (role.equals(\"admin\")) {\n run(s); // SINK\n }\n break;\n }"),
        Unsat,
    );
}

#[test]
fn witnesses_satisfy_the_conditions() {
    let r = expect(
        at(
            "a.js",
            "function f(id, n) {\n if (!id.startsWith('ord_') || id.length <= 6) return;\n if (n > 3 && n < 9) {\n db.run(id); // SINK\n }\n}\n",
        ),
        Sat,
    );
    let id = r.witness["id"].trim_matches('"');
    assert!(id.starts_with("ord_") && id.len() > 6, "{id}");
    assert!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    let n: i64 = r.witness["n"].parse().unwrap();
    assert!(n > 3 && n < 9);

    let r = expect(
        java("if (role.equals(\"viewer\") && x == 7) {\n run(s); // SINK\n }"),
        Sat,
    );
    assert_eq!(r.witness["role"], "\"viewer\"");
    assert_eq!(r.witness["x"], "7");
}

#[test]
fn special_characters_are_described_rather_than_generated() {
    let r = expect(java("if (s.contains(\"<\")) {\n run(s); // SINK\n }"), Sat);
    assert!(r.witness["s"].starts_with('（'), "{r:?}");
}

#[test]
fn unmodelled_conditions_are_unknown_not_unsat() {
    let r = expect(java("if (x * y == 12) {\n run(s); // SINK\n }"), Unknown);
    assert!(!r.constraints[0].modeled);
    expect(
        java("if (check(s) && x > 1) {\n run(s); // SINK\n }"),
        Unknown,
    );
    // but a contradiction among the modelled parts still counts
    expect(
        java("if (check(s) && x > 1 && x < 0) {\n run(s); // SINK\n }"),
        Unsat,
    );
}

#[test]
fn values_that_may_have_changed_do_not_contradict() {
    for body in [
        "if (x > 10) {\n x = read();\n if (x < 5) {\n run(s); // SINK\n } }",
        "if (x > 10) {\n x++;\n x -= 20;\n if (x < 5) {\n run(s); // SINK\n } }",
        "int i = 0;\n while (more()) {\n if (i > 3) {\n run(s); // SINK\n }\n i = i + 1;\n }",
        "boolean seen = false;\n for (int i = 0; i < y; i++) {\n seen = true;\n }\n if (seen) {\n run(s); // SINK\n }",
        "if (this.open) {\n close();\n if (!this.open) {\n run(s); // SINK\n } }",
        "if (s != \"a\") {\n if (s.equals(\"a\")) {\n run(s); // SINK\n } }",
        "if (x > 0) {\n for (;;) { return; }\n }\n if (x > 1) {\n run(s); // SINK\n }",
        "int n = 1;\n n = n + 1;\n if (n == 2) {\n run(s); // SINK\n }",
    ] {
        let r = java(body);
        assert_ne!(r.feasibility, Unsat, "{body}\n{r:#?}");
    }
    let r = at(
        "a.py",
        "def f(a):\n    x = 1\n    for x in a:\n        pass\n    if x != 1:\n        run(a)  # SINK\n",
    );
    assert_ne!(r.feasibility, Unsat, "{r:#?}");
}

#[test]
fn every_language_family_contributes_conditions() {
    for (file, source) in [
        ("a.go", "package a\nfunc f(n int, s string) {\n if n > 10 {\n  return\n }\n if n > 20 && strings.HasPrefix(s, \"a\") {\n  run(s) // SINK\n }\n}\n"),
        ("a.py", "def f(n, s):\n    if n > 10:\n        return\n    if n > 20 and s.startswith('a'):\n        run(s)  # SINK\n"),
        ("a.ts", "function f(n: number) {\n if (n > 10) { throw new Error(); }\n if (n > 20) {\n  run(n); // SINK\n }\n}\n"),
        ("a.php", "<?php\nfunction f($n) {\n if ($n > 10) { return; }\n if ($n > 20) {\n  run($n); // SINK\n }\n}\n"),
        ("a.c", "void f(int n) {\n if (n > 10) return;\n if (n > 20) {\n  run(n); // SINK\n }\n}\n"),
        ("a.cpp", "void f(int n) {\n if (n > 10) { return; }\n if (n > 20) {\n  run(n); // SINK\n }\n}\n"),
        ("A.cs", "class A {\n void f(int n) {\n if (n > 10) return;\n if (n > 20) {\n  Run(n); // SINK\n }\n }\n}\n"),
        ("a.rs", "fn f(n: i32) {\n if n > 10 {\n  return;\n }\n if n > 20 {\n  run(n); // SINK\n }\n}\n"),
        ("a.kt", "fun f(n: Int) {\n if (n > 10) return\n if (n > 20) {\n  run(n) // SINK\n }\n}\n"),
    ] {
        let r = at(file, source);
        assert_eq!(r.feasibility, Unsat, "{file}\n{r:#?}");
    }
}

#[test]
fn a_callee_inherits_the_callers_conditions() {
    let files = vec![(
        "a.py".to_string(),
        "def use(v):\n    if v < 5:\n        run(v)\n\ndef f(n):\n    if n > 10:\n        use(n)\n"
            .to_string(),
    )];
    let point = |line, function| Point {
        file: "a.py",
        line,
        function,
    };
    let r = Project::new(&files).analyze(&[point(7, "f"), point(3, "use")]);
    assert_eq!(r.feasibility, Unsat, "{r:#?}");
}

#[test]
fn scans_note_infeasible_paths_and_prune_them_on_request() {
    let dir = std::env::temp_dir().join(format!("argus-symbolic-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("app.js"),
        "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\napp.get('/a', (req, res) => {\n  const n = Number(req.query.n);\n  if (n > 10) {\n    if (n < 5) {\n      exec('ping ' + req.query.host);\n    }\n  }\n});\napp.get('/b', (req, res) => {\n  exec('ping ' + req.query.host);\n});\n",
    )
    .unwrap();
    let taint = |prune_infeasible| {
        let options = Options {
            prune_infeasible,
            ..Default::default()
        };
        let mut found = scan(&dir, options).unwrap().findings;
        found.retain(|f| f.category == Category::Taint);
        found
    };
    let all = taint(false);
    assert_eq!(all.len(), 2, "{all:#?}");
    let dead = all.iter().find(|f| f.line == 8).unwrap();
    assert!(dead.infeasible.as_ref().unwrap().contains("n < 5"));
    assert!(all.iter().any(|f| f.line == 13 && f.infeasible.is_none()));
    let kept = taint(true);
    assert_eq!(kept.len(), 1, "{kept:#?}");
    assert_eq!(kept[0].line, 13);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_request_value_copied_to_a_local_gets_a_string_witness() {
    let r = expect(
        at(
            "a.js",
            "app.get('/a', (req, res) => {\n const id = req.query.id;\n if (!id.startsWith('ord_') || id.length < 6) return;\n run(id); // SINK\n});\n",
        ),
        Sat,
    );
    assert_eq!(r.witness["id"], "\"ord_12\"");
    assert_eq!(r.witness["req.query.id"], r.witness["id"]);
    expect(
        at(
            "a.js",
            "app.get('/a', (req, res) => {\n const id = req.query.id;\n if (id === 'a' && req.query.id === 'b') {\n  run(id); // SINK\n }\n});\n",
        ),
        Unsat,
    );
}
