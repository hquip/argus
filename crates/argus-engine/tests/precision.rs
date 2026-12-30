//! Field, call-site and path sensitivity of the taint engine.

use argus_engine::{scan, Category, Options};
use std::fs;

/// Lines of `source` that a taint finding ends on.
fn sinks(file: &str, source: &str) -> Vec<usize> {
    let dir = std::env::temp_dir().join(format!(
        "argus-precision-{}-{file}-{}",
        std::process::id(),
        source.len()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(file), source).unwrap();
    let result = scan(&dir, Options::default()).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let mut lines: Vec<usize> = result
        .findings
        .iter()
        .filter(|f| f.category == Category::Taint)
        .map(|f| f.line)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

/// The lines marked `BAD`.
fn expected(source: &str) -> Vec<usize> {
    source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("BAD"))
        .map(|(i, _)| i + 1)
        .collect()
}

fn check(file: &str, source: &str) {
    assert_eq!(sinks(file, source), expected(source), "{file}");
}

#[test]
fn members_and_keys_are_kept_apart() {
    check(
        "app.js",
        r#"const { exec } = require('child_process');
app.get('/a', (req, res) => {
  const o = {};
  o.a = req.query.x;
  o.b = 'ls';
  exec(o.b);
  exec(o.a); // BAD
  const m = { k1: req.query.y, k2: 'id' };
  exec(m['k2']);
  exec(m['k1']); // BAD
  const copy = m;
  exec(copy.k2);
  run(o);
  only({ a: 'ls', b: req.query.z });
  exec(o.a); // BAD
  o.a = 'ok';
  exec(o.a);
});
function run(v) { exec(v.a); } // BAD
function only(v) { exec(v.a); }
"#,
    );
    check(
        "app.py",
        r#"import os
from flask import request

def a():
    m = {}
    m["k1"] = request.args["x"]
    m["k2"] = "date"
    os.system(m["k2"])
    os.system(m["k1"])  # BAD
    d = {"safe": "ls", "bad": request.args["y"]}
    os.system(d["safe"])
    os.system(d["bad"])  # BAD

def b(flag):
    o = type("O", (), {})()
    o.cmd = request.args["x"]
    if flag:
        o.cmd = "ls"
    os.system(o.cmd)  # BAD
"#,
    );
}

#[test]
fn a_helper_is_judged_per_call_site_and_member() {
    check(
        "main.go",
        r#"package main

import (
	"net/http"
	"os/exec"
)

type Job struct{ Cmd, Name string }

func pick(v string) string { return v }

func clean(w http.ResponseWriter, r *http.Request) {
	a := pick("ls")
	exec.Command("sh", "-c", a).Run()
}

func dirty(w http.ResponseWriter, r *http.Request) {
	b := pick(r.FormValue("c"))
	exec.Command("sh", "-c", b).Run() // BAD
}
"#,
    );
    check(
        "app.js",
        r#"const { exec } = require('child_process');
const name = (job) => job;
function first(job) { return job.name; }
app.get('/a', (req, res) => {
  const job = {};
  job.name = 'ls';
  job.args = req.query.args;
  exec(first(job));
  exec(job.args); // BAD
});
"#,
    );
}

#[test]
fn dead_branches_and_guards_prune_paths() {
    check(
        "app.py",
        r#"import os, re
from flask import request

ALLOWED = ("a", "b")

def a():
    x = request.args["x"]
    if False:
        os.system(x)
    if 1 > 2:
        os.system(x)
    else:
        os.system(x)  # BAD

def b():
    x = request.args["x"]
    if x not in ("ls", "id"):
        return
    os.system(x)

def c():
    x = request.args["x"]
    if not re.fullmatch(r"[a-z0-9_]+", x):
        abort(400)
    os.system(x)

def d():
    x = request.args["x"]
    if x.isalnum():
        os.system(x)
    os.system(x)  # BAD

def e():
    x = request.args["x"]
    if not re.match(r"^.*$", x):
        return
    os.system(x)  # BAD
"#,
    );
    check(
        "app.js",
        r#"const { exec } = require('child_process');
app.get('/a', (req, res) => {
  const x = req.query.x;
  if (false) { exec(x); }
  if (!isValid(x)) return;
  exec(x);
});
app.get('/b', (req, res) => {
  const x = req.query.x;
  if (/^[a-z]+$/.test(x)) { exec(x); }
  if (!isValid(x) && !req.admin) return;
  exec(x); // BAD
});
app.get('/c', (req, res) => {
  const x = req.query.x;
  if (!['ls', 'id'].includes(x)) { return res.end(); }
  exec(x);
});
"#,
    );
    check(
        "main.go",
        r#"package main

import (
	"net/http"
	"os/exec"
)

var allowed = map[string]bool{"ls": true}

func a(w http.ResponseWriter, r *http.Request) {
	x := r.FormValue("c")
	if false {
		exec.Command("sh", "-c", x).Run()
	}
	if !allowed[x] {
		return
	}
	exec.Command("sh", "-c", x).Run()
}
"#,
    );
    check(
        "a.php",
        r#"<?php
function a() {
    $x = $_GET['x'];
    if (false) { system($x); }
    if (!in_array($x, ['ls', 'id'], true)) { die(); }
    system($x);
}
function b() {
    $x = $_GET['x'];
    system($x); // BAD
    if (!preg_match('/^[a-z]+$/', $x)) { return; }
    system($x);
}
"#,
    );
}
