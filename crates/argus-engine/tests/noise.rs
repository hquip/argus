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

/// Findings of `rule` as `path:line`, over a small project.
fn project(rule: &str, files: &[(&str, &str)], all_code: bool) -> Vec<String> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "argus-noise-project-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    for (path, source) in files {
        let path = dir.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let options = Options {
        all_code,
        ..Options::default()
    };
    let result = scan(&dir, options).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let mut found: Vec<String> = result
        .findings
        .iter()
        .filter(|f| f.rule_id == rule)
        .map(|f| format!("{}:{}", f.file, f.line))
        .collect();
    found.sort();
    found
}

#[test]
fn test_code_is_listed_only_on_request() {
    let password = "class A { String password = \"Zq8#vT2m!xLp9\"; }\n";
    let key = "const k = 'AKIAZQ3MVN7KPLW4TR8H';\n";
    let files = [
        ("src/main/java/A.java", password),
        ("src/test/java/A.java", password),
        ("it/LoginITCase.java", password),
        ("web/__tests__/key.js", key),
    ];
    let rule = "secret/hardcoded-credential";
    assert_eq!(project(rule, &files, false), ["src/main/java/A.java:1"]);
    assert_eq!(project(rule, &files, true).len(), 3);
    // a provider key is live wherever it is committed
    assert_eq!(
        project("secret/aws-access-key", &files, false),
        ["web/__tests__/key.js:1"]
    );
}

#[test]
fn copied_libraries_and_bundles_are_not_the_project() {
    let sink = "el.innerHTML = name;\n";
    let library = format!("/*!\n * Select2 4.0.13\n */\n{sink}");
    let bundle = format!("{sink}{}el.innerHTML = name;\n", "f();".repeat(300));
    let files = [
        ("static/js/app.js", sink),
        ("static/js/select2.js", library.as_str()),
        ("static/ajax/libs/view/view.js", sink),
        ("static/js/index-a1.js", bundle.as_str()),
    ];
    assert_eq!(
        project("pattern/dom-xss-sink", &files, false),
        ["static/js/app.js:1", "static/js/index-a1.js:1"]
    );
}

#[test]
fn comparisons_and_escaped_markup_are_not_sinks() {
    check(
        "pattern/dom-xss-sink",
        "view.js",
        "if (el.innerHTML === '-') {}\nif (el.innerHTML == mark) {}\ncontainer.innerHTML = escapeMarkup(content);\nel.innerHTML = DOMPurify.sanitize(html);\nel.innerHTML = escape(a) + b; // BAD\nel.innerHTML = data.html; // BAD\n",
    );
}

#[test]
fn checksums_and_shuffling_are_not_security_uses() {
    check(
        "pattern/weak-hash",
        "Index.java",
        "class Index {\n  void f(Chunk c, String content) {\n    c.setChunkHash(md5(content));\n    String stored = md5(password); // BAD\n  }\n}\n",
    );
    check(
        "pattern/weak-hash",
        "a.php",
        "<?php\n$h = md5($input); // BAD\n",
    );
    assert!(lines(
        "pattern/java-weak-random",
        "Pick.java",
        "class Pick { java.util.Random r = new java.util.Random(); }\n"
    )
    .is_empty());
    check(
        "pattern/java-weak-random",
        "Codes.java",
        "class Codes {\n  String sessionToken() { return \"\" + new java.util.Random().nextLong(); } // BAD\n}\n",
    );
}

#[test]
fn dump_only_yaml_and_deep_copies_are_quiet() {
    assert!(lines(
        "pattern/snakeyaml-constructor",
        "Out.java",
        "import org.yaml.snakeyaml.Yaml;\nclass Out { String f(Object o) { return new Yaml().dump(o); } }\n"
    )
    .is_empty());
    check(
        "pattern/java-native-deserialize",
        "Copy.java",
        "class Copy {\n  Object copy(ByteArrayOutputStream out) throws Exception {\n    ByteArrayInputStream in = new ByteArrayInputStream(out.toByteArray());\n    return new ObjectInputStream(in).readObject();\n  }\n  int a;\n  int b;\n  int c;\n  Object read(InputStream body) throws Exception {\n    return new ObjectInputStream(body).readObject(); // BAD\n  }\n}\n",
    );
}

#[test]
fn identifiers_grammars_and_lists_are_not_credentials() {
    check(
        "secret/hardcoded-credential",
        "Names.java",
        "class Names {\n  static final String DOCKER_SECRET_KEY = \"env_spas_secretKey\";\n  static final String TLS_TRUST_PWD = \".certPrivateKeyPassword\";\n  String single_token = \"br,input,link,meta,img\";\n  static final String ADMIN_PASSWORD = \"Summer_2024_Prod\"; // BAD\n}\n",
    );
    assert!(lines(
        "secret/hardcoded-credential",
        "grammar.js",
        "const rule = { token: 'stringLiteral.block' };\nconst theme = { token: 'stringLiteral' };\n"
    )
    .is_empty());
}

#[test]
fn a_nested_class_does_not_capture_another_files_constructor() {
    let files = [
        (
            "api/Result.java",
            "package api;\npublic class Result {\n  String data;\n  public Result(String data) { this.data = data; }\n  public static Result success(String data) { return new Result(data); }\n}\n",
        ),
        (
            "ai/Builder.java",
            "package ai;\nimport java.io.File;\nclass Builder {\n  static class Result {\n    Result(String path) { new File(path); }\n  }\n}\n",
        ),
        (
            "web/C.java",
            "package web;\nimport api.Result;\n@RestController\nclass C {\n  @GetMapping(\"/a\")\n  Result a(@RequestParam String name) { return Result.success(name); }\n}\n",
        ),
    ];
    assert!(project("taint/path-traversal", &files, false).is_empty());
}

#[test]
fn numbers_encoded_values_and_json_bodies_cannot_inject() {
    let source = r#"package web;
import java.io.File;
import java.net.URLEncoder;
@RestController
class C {
  @GetMapping("/n")
  void number(@RequestParam long id) { new File("/data/" + id); }
  @GetMapping("/l")
  void length(@RequestParam String id) {
    int size = measure(id);
    new File("/data/" + size + count(id));
  }
  int measure(String s) { return Math.min(s.length(), 9); }
  long count(String s) { return Math.max(s.length(), 1); }
  @GetMapping("/s")
  void text(@RequestParam String id) { new File("/data/" + id); } // BAD
}
"#;
    check("taint/path-traversal", "C.java", source);
    check(
        "taint/open-redirect",
        "R.java",
        r#"class R extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) {
    String base = request.getScheme() + "://" + request.getServerName();
    response.sendRedirect(base + "/login?e=" + URLEncoder.encode(request.getParameter("e"), "UTF-8"));
    response.sendRedirect(request.getParameter("next")); // BAD
  }
}
"#,
    );
    check(
        "taint/xss",
        "W.java",
        r#"class W extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) {
    json(response, request.getParameter("a"));
    html(response, request.getParameter("b"));
  }
  static void json(HttpServletResponse response, String body) {
    response.setContentType("application/json");
    response.getWriter().write(body);
  }
  static void html(HttpServletResponse response, String page) {
    response.setContentType("text/html");
    response.getWriter().write(page); // BAD
  }
}
"#,
    );
}
