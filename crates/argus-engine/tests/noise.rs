//! Look-alikes found while scanning large real projects.

use argus_engine::{scan, Options};
use std::fs;

/// Lines of `source` reported by `rule`.
fn lines(rule: &str, file: &str, source: &str) -> Vec<usize> {
    let dir = std::env::temp_dir().join(format!(
        "argus-noise-{}-{file}-{}",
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
        .filter(|f| f.rule_id == rule)
        .map(|f| f.line)
        .collect();
    lines.sort_unstable();
    lines
}

/// The lines marked `BAD` are the ones to report.
fn check(rule: &str, file: &str, source: &str) {
    let expected: Vec<usize> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("BAD"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(lines(rule, file, source), expected, "{rule} in {file}");
}

#[test]
fn key_names_and_translations_are_not_credentials() {
    check(
        "secret/hardcoded-credential",
        "Keys.java",
        r#"class Keys {
  static final String ACCESS_KEY_HEADER = "Spas-AccessKey";
  static final String ENV_API_KEY = "COPILOT_API_KEY";
  static final String CSRF_TOKEN = "csrf_token";
  static final String AUTH_DISABLED_TOKEN = "AUTH_DISABLED";
  static final String RESPONSE_ACCESS_TOKEN = "access_token";
  static final String TRUST_PWD = ".tls.trustStorePassword";
  String password = "Пароль-пользователя";
  String apiKey = "replace-with-your-key";
  static final String DB_PASSWORD = "Zq8#vT2m!xLp9"; // BAD
  static final String SECRET_KEY = "nX7_qPz4-Lm2Rw9"; // BAD
  String password = "S3cr3t.Pa55"; // BAD
}
"#,
    );
    check(
        "secret/hardcoded-credential",
        "grammar.js",
        "const rule = { token: 'string.quote' };\nconst token = 'gk3Jd8sLq0Vn5tYb'; // BAD\n",
    );
    let bundle = format!("var token=\"gk3Jd8sLq0Vn5tYb\";{}\n", "f();".repeat(300));
    assert!(lines("secret/hardcoded-credential", "min.js", &bundle).is_empty());
}

#[test]
fn fastjson_two_does_not_enable_autotype() {
    let source = |package: &str| {
        format!("import {package}.JSON;\nclass A {{ Object f(String s) {{ return JSON.parseObject(s); }} }}\n")
    };
    let rule = "pattern/fastjson-parse";
    assert_eq!(lines(rule, "A.java", &source("com.alibaba.fastjson")), [2]);
    assert!(lines(rule, "A.java", &source("com.alibaba.fastjson2")).is_empty());
}

#[test]
fn constant_markup_and_digest_setters_are_quiet() {
    check(
        "pattern/dom-xss-sink",
        "a.js",
        r#"el.innerHTML = open ? '+' : '-';
el.innerHTML = blankHTML + input; // BAD
el.innerHTML = BLANK_HTML;
el.innerHTML = data; // BAD
"#,
    );
    check(
        "pattern/weak-hash",
        "B.java",
        r#"class B {
  public Builder md5(String md5) { return this; }
  void f(Builder b, String md5) { b.md5(md5); }
  String g(byte[] d) { return DigestUtils.md5(d); } // BAD
}
"#,
    );
}

#[test]
fn a_safe_constructor_cannot_build_arbitrary_types() {
    check(
        "taint/unsafe-deserialization",
        "C.java",
        r#"class C {
  void a(HttpServletRequest req) {
    new Yaml(new SafeConstructor(new LoaderOptions())).load(req.getParameter("y"));
  }
  void b(HttpServletRequest req) {
    new Yaml().load(req.getParameter("y")); // BAD
  }
}
"#,
    );
}
