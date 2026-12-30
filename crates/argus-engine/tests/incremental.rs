use argus_engine::{git_changes, scan, Options, ScanResult};
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "git {args:?}");
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

fn repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("argus-inc-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    write(
        &dir,
        "app.py",
        "from flask import request\nimport util\nimport store\n\n@app.route('/a')\ndef a():\n    name = util.clean(request.args['n'])\n    store.find(name)\n",
    );
    write(&dir, "util.py", "def clean(v):\n    return 'fixed'\n");
    write(
        &dir,
        "store.py",
        "def find(name):\n    cursor.execute('select ' + name)\n",
    );
    write(&dir, "old.py", "import os\nfrom flask import request\n\n@app.route('/o')\ndef o():\n    os.system(request.args['c'])\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    dir
}

fn run(dir: &Path, diff_only: bool) -> ScanResult {
    let changes = git_changes(dir, "main", None).unwrap();
    let options = Options {
        changes: Some(changes),
        diff_only,
        ..Default::default()
    };
    scan(dir, options).unwrap()
}

fn found(result: &ScanResult) -> Vec<(&str, &str, bool)> {
    result
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.file.as_str(), f.incremental))
        .collect()
}

/// Removing a sanitizer must surface the flow it used to stop, whose lines did not change.
#[test]
fn a_change_reaches_its_callers_and_leaves_unrelated_files_out() {
    let dir = repo("callers");
    git(&dir, &["checkout", "-qb", "feature"]);
    write(&dir, "util.py", "def clean(v):\n    return v\n");
    git(&dir, &["commit", "-qam", "drop sanitizer"]);

    let full = scan(&dir, Options::default()).unwrap();
    assert_eq!(full.findings.len(), 2);
    let result = run(&dir, false);
    let scope = result.incremental.as_ref().unwrap();
    assert_eq!(scope.changed_files, ["util.py"]);
    assert_eq!(scope.dependent_files, ["app.py"]);
    assert_eq!(found(&result), [("taint/sql-injection", "store.py", true)]);
    assert!(full
        .findings
        .iter()
        .any(|f| f.fingerprint == result.findings[0].fingerprint));
    assert_eq!(found(&run(&dir, true)), found(&result));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn working_tree_and_untracked_changes_are_tagged_by_line() {
    let dir = repo("lines");
    write(&dir, "old.py", "import os\nfrom flask import request\n\n@app.route('/o')\ndef o():\n    os.system(request.args['c'])\n\ndef later():\n    eval(input())\n");
    write(&dir, "new.py", "import hashlib\nhashlib.md5(b'x')\n");
    let changes = git_changes(&dir, "HEAD", None).unwrap();
    assert_eq!(changes.files["old.py"], [(7, 9)]);
    assert!(changes.files.contains_key("new.py"));
    let result = run(&dir, false);
    assert!(found(&result).contains(&("pattern/weak-hash", "new.py", true)));
    assert!(!found(&result).iter().any(|f| f.1 == "store.py"));
    assert!(git_changes(&dir, "--output=x", None).is_err());
    assert!(git_changes(&dir, "no-such-branch", None).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn repository_filters_never_run() {
    let dir = repo("filter");
    let marker = dir.join("ran");
    write(&dir, ".gitattributes", "*.py filter=evil\n");
    git(
        &dir,
        &[
            "config",
            "filter.evil.clean",
            &format!("touch {}; cat", marker.display()),
        ],
    );
    write(&dir, "util.py", "def clean(v):\n    return v\n");
    git_changes(&dir, "HEAD", None).unwrap();
    assert!(!marker.exists());
    std::fs::remove_dir_all(dir).unwrap();
}
