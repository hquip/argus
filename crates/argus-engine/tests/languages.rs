use argus_engine::{scan, Category, Options, ScanResult};

fn run(name: &str, files: &[(&str, &str)]) -> ScanResult {
    let root = std::env::temp_dir().join(format!("argus-lang-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    for (path, content) in files {
        std::fs::write(root.join(path), content).unwrap();
    }
    let result = scan(&root, Options::default()).unwrap();
    std::fs::remove_dir_all(root).unwrap();
    result
}

/// (rule, line) of every taint finding.
fn taint(name: &str, file: &str, code: &str) -> Vec<(String, usize)> {
    let mut out: Vec<_> = run(name, &[(file, code)])
        .findings
        .into_iter()
        .filter(|f| f.category == Category::Taint)
        .map(|f| (f.rule_id[6..].to_string(), f.line))
        .collect();
    out.sort();
    out
}

fn expect(found: Vec<(String, usize)>, want: &[(&str, usize)]) {
    let want: Vec<_> = want.iter().map(|(r, l)| (r.to_string(), *l)).collect();
    assert_eq!(found, want);
}

#[test]
fn php_sources_sanitizers_and_methods() {
    let code = r#"<?php
class Repo {
    private PDO $db;
    function run($q) {
        return $this->db->query($q);
    }
}
$id = intval($_GET['id']);
system("kill $id");
system("ping {$_GET['h']}");
system("ping " . escapeshellarg($_GET['h']));
echo htmlentities($_GET['a']);
header("X-Trace: " . $_GET['a']);
header("Location: " . $_GET['to']);
foreach ($_POST['names'] as $n) {
    $r = new Repo();
    $r->run("select '" . $n . "'");
}
"#;
    expect(
        taint("php", "a.php", code),
        &[
            ("command-injection", 10),
            ("open-redirect", 14),
            ("sql-injection", 5),
        ],
    );
}

#[test]
fn c_buffers_written_by_input_functions() {
    let code = r#"#include <stdio.h>
static void go(const char *arg) {
    char cmd[64];
    sprintf(cmd, "ls %s", arg);
    if (system(cmd) != 0) {
        puts("failed");
    }
}
int main(void) {
    char a[64], b[64];
    scanf("%63s", a);
    go(a);
    int n = atoi(getenv("N"));
    snprintf(b, sizeof(b), "kill %d", n);
    system(b);
    printf("%s\n", a);
    return 0;
}
"#;
    expect(
        taint("c", "a.c", code),
        &[("buffer-overflow", 4), ("command-injection", 5)],
    );
}

#[test]
fn cpp_streams_and_out_of_class_methods() {
    let code = r#"#include <string>
class Shell {
    void run(const std::string &s);
};
void Shell::run(const std::string &s) {
    std::system(s.c_str());
}
int main() {
    std::string line;
    std::getline(std::cin, line);
    Shell shell;
    shell.run("echo " + line);
    std::system("uptime");
}
"#;
    expect(taint("cpp", "a.cpp", code), &[("command-injection", 6)]);
}

#[test]
fn csharp_bound_parameters_and_parsed_values() {
    let code = r#"public class C : ControllerBase {
    private readonly AppDb db;
    public void A([FromQuery] string q, [FromQuery] int n) {
        db.Database.ExecuteSqlRaw("delete from t where id = " + n);
        db.Database.ExecuteSqlRaw($"delete from t where name = '{q}'");
    }
    public void B() {
        var id = int.Parse(Request.Query["id"]);
        new SqlCommand("select " + id);
        var raw = Request.Form["id"];
        new SqlCommand("select " + raw);
    }
}
"#;
    expect(
        taint("csharp", "a.cs", code),
        &[("sql-injection", 5), ("sql-injection", 11)],
    );
}

#[test]
fn rust_extractors_input_and_parse() {
    let code = r#"use std::process::Command;
pub async fn a(Query(q): Query<String>, Path(id): Path<u32>) {
    let n = format!("{id}");
    Command::new("sh").arg(n);
    Command::new("sh").arg(&q);
}
fn main() {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line);
    let n: u32 = line.trim().parse().unwrap();
    std::fs::read_to_string(format!("{n}"));
    match line.len() {
        0 => {}
        _ => { std::fs::remove_file(line.trim()); }
    }
}
"#;
    expect(
        taint("rust", "a.rs", code),
        &[("command-injection", 5), ("path-traversal", 14)],
    );
}

#[test]
fn kotlin_templates_expression_bodies_and_ktor() {
    let code = r#"class K(private val jdbc: JdbcTemplate) {
    private fun sql(n: String) = "select * from t where n = '$n'"
    fun a(@RequestParam q: String) {
        jdbc.queryForList(sql(q))
    }
    fun b(@RequestParam q: String) {
        jdbc.queryForList("select * from t where n = ?", q.toInt())
    }
}
fun Route.c() {
    get("/f") {
        val name = call.parameters["name"]
        File(name).readText()
    }
}
"#;
    expect(
        taint("kotlin", "a.kt", code),
        &[("path-traversal", 13), ("sql-injection", 4)],
    );
}

#[test]
fn pattern_rules_cover_the_new_languages() {
    let r = run(
        "patterns",
        &[
            ("a.c", "#define H(x) MD5(x)\n// gets(s);\n*p = gets(s);\n"),
            ("a.php", "<?php\n# md5($x)\n$h = md5($x);\n"),
            ("a.cs", "var f = new BinaryFormatter();\n"),
            ("a.rs", "b.danger_accept_invalid_certs(true);\n"),
            ("a.kt", "settings.javaScriptEnabled = true\n"),
            ("a.cpp", "char *n = tmpnam(nullptr);\n"),
        ],
    );
    let mut got: Vec<String> = r
        .findings
        .iter()
        .map(|f| format!("{} {}:{}", f.rule_id, f.file, f.line))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            "pattern/android-webview-js a.kt:1",
            "pattern/c-tmpnam a.cpp:1",
            "pattern/c-unsafe-function a.c:3",
            "pattern/csharp-insecure-deserializer a.cs:1",
            "pattern/tls-verify-disabled a.rs:1",
            "pattern/weak-hash a.c:1",
            "pattern/weak-hash a.php:3",
        ]
    );
    for language in ["PHP", "C", "C++", "C#", "Rust", "Kotlin"] {
        assert!(r.stats.languages.contains_key(language), "{language}");
    }
}
