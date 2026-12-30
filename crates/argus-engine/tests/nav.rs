use argus_engine::nav::{navigate, search, symbols, Query};

fn files(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(p, s)| (p.to_string(), s.to_string()))
        .collect()
}

#[test]
fn definitions_and_callers_in_every_language() {
    let cases = [
        (
            "a.go",
            "package a\nfunc target() {}\nfunc caller() { target() }\n",
        ),
        (
            "A.java",
            "class A {\n void target() {}\n void caller() { this.target(); }\n}\n",
        ),
        (
            "a.py",
            "# x\ndef target():\n    pass\ndef caller(): obj.target()\n",
        ),
        (
            "a.ts",
            "// x\nconst target = () => 1;\nfunction caller() { return target(); }\n",
        ),
        (
            "a.php",
            "<?php\nfunction target() {}\nfunction caller() { target(); }\n",
        ),
        (
            "a.c",
            "\nvoid target(void) {}\nvoid caller(void) { target(); }\n",
        ),
        (
            "a.cpp",
            "\nint *target() { return 0; }\nvoid caller() { ns::target(); }\n",
        ),
        (
            "A.cs",
            "class A {\n void target() {}\n void caller() { this.target(); }\n}\n",
        ),
        ("a.rs", "\nfn target() {}\nfn caller() { target(); }\n"),
        ("a.kt", "\nfun target() {}\nfun caller() { target() }\n"),
    ];
    for (path, source) in cases {
        let found = navigate(&files(&[(path, source)]), path, 1, "target");
        let lines: Vec<usize> = found.definitions.iter().map(|d| d.line).collect();
        assert_eq!(lines, [2], "{path}: {:?}", found.definitions);
        assert_eq!(found.references.len(), 1, "{path}: {:?}", found.references);
        let call = &found.references[0];
        assert!(call.call, "{path}: {call:?}");
        assert!(call.caller.ends_with("caller"), "{path}: {call:?}");
    }
}

#[test]
fn across_files_types_and_receivers() {
    let all = files(&[
        ("web/app.py", "import store\nstore.query(1)\n"),
        (
            "web/store.py",
            "class Store:\n    def query(self, q):\n        return q\nx = Store()\ny = query\n",
        ),
    ]);
    let found = navigate(&all, "web/app.py", 2, "query");
    assert_eq!(found.definitions[0].file, "web/store.py");
    assert_eq!(found.definitions[0].container, "Store");
    let calls: Vec<(&str, bool)> = found
        .references
        .iter()
        .map(|r| (r.file.as_str(), r.call))
        .collect();
    assert_eq!(calls, [("web/app.py", true), ("web/store.py", false)]);
    // the receiver of a call is not itself called
    assert!(!navigate(&all, "", 0, "store")
        .references
        .iter()
        .any(|r| r.call));
    assert!(navigate(&all, "", 0, "Store").references[0].call);

    let names: Vec<String> = symbols(&all, Some("web/store.py"))
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["Store", "query"]);
}

#[test]
fn literal_and_regex_search() {
    let all = files(&[
        ("src/a/db.py", "SELECT * FROM t\nprint(\"中文 a.b(\")\n"),
        ("src/b.js", "select(1)\naxb\n"),
    ]);
    let run = |text: &str, regex, case_sensitive, path_glob: &str| {
        let q = Query {
            text,
            regex,
            case_sensitive,
            path_glob,
        };
        search(&all, &q).map(|f| {
            f.files
                .into_iter()
                .flat_map(|f| {
                    f.hits
                        .into_iter()
                        .map(move |h| (f.file.clone(), h.line, h.start, h.end))
                })
                .collect::<Vec<_>>()
        })
    };
    let at = |file: &str, line, start, end| (file.to_string(), line, start, end);
    assert_eq!(
        run("select", false, false, "").unwrap(),
        [at("src/a/db.py", 1, 0, 6), at("src/b.js", 1, 0, 6)]
    );
    assert_eq!(
        run("select", false, true, "").unwrap(),
        [at("src/b.js", 1, 0, 6)]
    );
    // columns count characters, and a literal is not a pattern
    assert_eq!(
        run("a.b(", false, false, "").unwrap(),
        [at("src/a/db.py", 2, 10, 14)]
    );
    assert_eq!(
        run("^a.b$", true, false, "").unwrap(),
        [at("src/b.js", 2, 0, 3)]
    );
    for (glob, hits) in [
        ("*.py", 1),
        ("src/*.js", 1),
        ("src/*.py", 0),
        ("src/**/*.py", 1),
        ("src/**", 2),
    ] {
        assert_eq!(
            run("select", false, false, glob).unwrap().len(),
            hits,
            "{glob}"
        );
    }
    assert!(run("(", true, false, "").is_err());
    assert!(run("", false, false, "").is_err());
}
