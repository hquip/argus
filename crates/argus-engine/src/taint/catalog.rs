//! Framework knowledge: vulnerability classes, sinks, sanitizers and request objects.

use crate::ir::Lang;
use crate::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Vuln {
    Sql,
    Command,
    Code,
    Deserialization,
    Path,
    Ssrf,
    Xss,
    Redirect,
    Jndi,
    Template,
}

pub struct VulnInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub cwe: &'static str,
    pub owasp: &'static str,
    pub severity: Severity,
    pub remediation: &'static str,
}

impl Vuln {
    pub fn bit(self) -> u32 {
        1 << self as u32
    }

    pub fn info(self) -> VulnInfo {
        use Severity::*;
        let (id, title, cwe, owasp, severity, remediation) = match self {
            Vuln::Sql => (
                "taint/sql-injection",
                "SQL 注入",
                "CWE-89",
                "A03:2021",
                Critical,
                "使用参数化查询或预编译语句，不要用字符串拼接构造 SQL。",
            ),
            Vuln::Command => (
                "taint/command-injection",
                "命令注入",
                "CWE-78",
                "A03:2021",
                Critical,
                "避免经由 shell 执行命令；以参数数组传参并对取值做白名单校验。",
            ),
            Vuln::Code => (
                "taint/code-injection",
                "代码注入",
                "CWE-94",
                "A03:2021",
                Critical,
                "不要对用户输入做 eval/表达式求值，改用显式的解析或映射表。",
            ),
            Vuln::Deserialization => (
                "taint/unsafe-deserialization",
                "不安全的反序列化",
                "CWE-502",
                "A08:2021",
                Critical,
                "不要反序列化不可信数据；改用 JSON 等纯数据格式并限定类型。",
            ),
            Vuln::Path => (
                "taint/path-traversal",
                "路径穿越",
                "CWE-22",
                "A01:2021",
                High,
                "仅取文件名（basename），并校验解析后的路径仍位于允许的根目录内。",
            ),
            Vuln::Ssrf => (
                "taint/ssrf",
                "服务端请求伪造 (SSRF)",
                "CWE-918",
                "A10:2021",
                High,
                "对目标协议与主机做白名单校验，并拦截内网与元数据地址。",
            ),
            Vuln::Xss => (
                "taint/xss",
                "跨站脚本 (XSS)",
                "CWE-79",
                "A03:2021",
                High,
                "按输出上下文做转义，或使用自动转义的模板引擎。",
            ),
            Vuln::Redirect => (
                "taint/open-redirect",
                "开放重定向",
                "CWE-601",
                "A01:2021",
                Medium,
                "只允许站内相对路径或白名单域名作为跳转目标。",
            ),
            Vuln::Jndi => (
                "taint/jndi-injection",
                "JNDI 注入",
                "CWE-74",
                "A03:2021",
                Critical,
                "不要用外部输入构造 JNDI 名称。",
            ),
            Vuln::Template => (
                "taint/template-injection",
                "服务端模板注入",
                "CWE-1336",
                "A03:2021",
                Critical,
                "模板内容应为常量，用户数据仅作为模板变量传入。",
            ),
        };
        VulnInfo {
            id,
            title,
            cwe,
            owasp,
            severity,
            remediation,
        }
    }
}

pub enum Matcher {
    /// Canonical callee path, matched whole or as a dotted suffix.
    Func(&'static str),
    /// Unqualified call with no receiver (`eval`, `open`).
    Builtin(&'static str),
    /// Method on a receiver of one of `types`, or (when its type is unknown)
    /// whose expression mentions one of `hints`. Both empty matches any receiver.
    Method(
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
    ),
    New(&'static str),
}

pub enum Args {
    At(usize),
    From(usize),
}

pub struct Sink {
    pub lang: Lang,
    pub vuln: Vuln,
    pub matcher: Matcher,
    pub args: Args,
}

const GO_DB: &[&str] = &["DB", "Tx", "Conn", "Stmt"];
const GO_DB_HINTS: &[&str] = &["db", "tx", "conn", "sql", "gorm"];
const JDBC: &[&str] = &["JdbcTemplate", "NamedParameterJdbcTemplate", "Statement"];
const JDBC_HINTS: &[&str] = &["jdbc", "stmt", "statement"];
const JS_DB_HINTS: &[&str] = &[
    "db",
    "pool",
    "conn",
    "client",
    "sequelize",
    "knex",
    "mysql",
    "pg",
];
const JS_RES: &[&str] = &["=res", "=response", "=reply"];

pub fn sinks() -> Vec<Sink> {
    use Args::{At, From};
    use Lang::{Go, Java, JavaScript as Js, Python as Py};
    use Matcher::{Builtin, Func, Method, New};
    use Vuln::*;
    let mut out = Vec::new();
    let mut add = |lang, vuln, matcher, args| {
        out.push(Sink {
            lang,
            vuln,
            matcher,
            args,
        })
    };

    for m in [
        "Query", "QueryRow", "Exec", "Prepare", "Raw", "Where", "Order",
    ] {
        add(Go, Sql, Method(m, GO_DB, GO_DB_HINTS), At(0));
    }
    for m in [
        "QueryContext",
        "QueryRowContext",
        "ExecContext",
        "PrepareContext",
    ] {
        add(Go, Sql, Method(m, GO_DB, GO_DB_HINTS), At(1));
    }
    add(Go, Command, Func("os/exec.Command"), From(0));
    add(Go, Command, Func("os/exec.CommandContext"), From(1));
    add(Go, Command, Func("syscall.Exec"), From(0));
    for f in [
        "os.Open",
        "os.OpenFile",
        "os.ReadFile",
        "os.WriteFile",
        "os.Create",
        "os.Remove",
        "os.RemoveAll",
        "os.ReadDir",
        "os.MkdirAll",
        "io/ioutil.ReadFile",
        "io/ioutil.WriteFile",
    ] {
        add(Go, Path, Func(f), At(0));
    }
    add(Go, Path, Func("net/http.ServeFile"), At(2));
    add(Go, Path, Method("File", &["Context"], &[]), At(0));
    for f in [
        "net/http.Get",
        "net/http.Post",
        "net/http.Head",
        "net/http.PostForm",
    ] {
        add(Go, Ssrf, Func(f), At(0));
    }
    add(Go, Ssrf, Func("net/http.NewRequest"), At(1));
    add(Go, Ssrf, Func("net/http.NewRequestWithContext"), At(2));
    add(
        Go,
        Ssrf,
        Method("Get", &["Client"], &["=client", "=httpClient"]),
        At(0),
    );
    add(Go, Redirect, Func("net/http.Redirect"), At(2));
    add(Go, Redirect, Method("Redirect", &["Context"], &[]), At(1));
    for f in [
        "fmt.Fprint",
        "fmt.Fprintf",
        "fmt.Fprintln",
        "io.WriteString",
    ] {
        add(Go, Xss, Func(f), From(1));
    }
    add(Go, Xss, Method("Write", &["ResponseWriter"], &[]), At(0));
    add(Go, Xss, Func("html/template.HTML"), At(0));

    for m in [
        "executeQuery",
        "executeUpdate",
        "executeLargeUpdate",
        "prepareStatement",
        "prepareCall",
        "addBatch",
        "createQuery",
        "createNativeQuery",
        "createSQLQuery",
    ] {
        add(Java, Sql, Method(m, &[], &[]), At(0));
    }
    for m in [
        "execute",
        "query",
        "queryForObject",
        "queryForList",
        "queryForMap",
        "update",
        "batchUpdate",
    ] {
        add(Java, Sql, Method(m, JDBC, JDBC_HINTS), At(0));
    }
    add(
        Java,
        Command,
        Method("exec", &["Runtime"], &["runtime"]),
        At(0),
    );
    add(Java, Command, New("ProcessBuilder"), From(0));
    add(
        Java,
        Command,
        Method("command", &["ProcessBuilder"], &[]),
        From(0),
    );
    for t in [
        "File",
        "FileInputStream",
        "FileOutputStream",
        "FileReader",
        "FileWriter",
        "RandomAccessFile",
    ] {
        add(Java, Path, New(t), From(0));
    }
    add(Java, Path, Func("Paths.get"), From(0));
    add(Java, Path, Func("Path.of"), From(0));
    for t in ["URL", "HttpGet", "HttpPost"] {
        add(Java, Ssrf, New(t), At(0));
    }
    for m in [
        "getForObject",
        "getForEntity",
        "postForObject",
        "postForEntity",
        "exchange",
    ] {
        add(
            Java,
            Ssrf,
            Method(m, &["RestTemplate"], &["resttemplate"]),
            At(0),
        );
    }
    add(Java, Redirect, Method("sendRedirect", &[], &[]), At(0));
    for m in ["print", "println", "printf", "write", "append"] {
        add(
            Java,
            Xss,
            Method(m, &["PrintWriter"], &["getwriter"]),
            From(0),
        );
    }
    add(Java, Deserialization, New("ObjectInputStream"), At(0));
    add(Java, Deserialization, New("XMLDecoder"), At(0));
    add(Java, Deserialization, Method("load", &["Yaml"], &[]), At(0));
    add(
        Java,
        Jndi,
        Method(
            "lookup",
            &["InitialContext", "Context"],
            &["=ctx", "initialcontext"],
        ),
        At(0),
    );
    add(
        Java,
        Code,
        Method("eval", &["ScriptEngine"], &["engine"]),
        At(0),
    );
    add(Java, Code, Method("parseExpression", &[], &[]), At(0));

    for m in ["execute", "executemany", "executescript"] {
        add(Py, Sql, Method(m, &[], &[]), At(0));
    }
    add(Py, Sql, Method("raw", &[], &["objects"]), At(0));
    add(Py, Sql, Func("sqlalchemy.text"), At(0));
    add(Py, Command, Func("os.system"), At(0));
    add(Py, Command, Func("os.popen"), At(0));
    for f in ["run", "call", "check_call", "check_output", "Popen"] {
        let name: &'static str = match f {
            "run" => "subprocess.run",
            "call" => "subprocess.call",
            "check_call" => "subprocess.check_call",
            "check_output" => "subprocess.check_output",
            _ => "subprocess.Popen",
        };
        add(Py, Command, Func(name), At(0));
    }
    add(Py, Path, Builtin("open"), At(0));
    for f in ["os.remove", "os.unlink", "flask.send_file", "shutil.rmtree"] {
        add(Py, Path, Func(f), At(0));
    }
    for f in [
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.head",
        "httpx.get",
        "httpx.post",
        "urllib.request.urlopen",
    ] {
        add(Py, Ssrf, Func(f), At(0));
    }
    add(Py, Ssrf, Func("requests.request"), At(1));
    add(Py, Xss, Func("flask.Markup"), At(0));
    add(Py, Xss, Func("markupsafe.Markup"), At(0));
    add(Py, Template, Func("flask.render_template_string"), At(0));
    add(Py, Redirect, Func("flask.redirect"), At(0));
    add(Py, Redirect, Func("django.shortcuts.redirect"), At(0));
    for f in [
        "pickle.loads",
        "pickle.load",
        "yaml.load",
        "yaml.unsafe_load",
        "marshal.loads",
    ] {
        add(Py, Deserialization, Func(f), At(0));
    }
    add(Py, Code, Builtin("eval"), At(0));
    add(Py, Code, Builtin("exec"), At(0));

    for m in ["query", "execute", "raw"] {
        add(Js, Sql, Method(m, &[], JS_DB_HINTS), At(0));
    }
    for f in [
        "child_process.exec",
        "child_process.execSync",
        "child_process.spawn",
        "child_process.execFile",
    ] {
        add(Js, Command, Func(f), At(0));
    }
    for f in [
        "fs.readFile",
        "fs.readFileSync",
        "fs.writeFile",
        "fs.writeFileSync",
        "fs.createReadStream",
        "fs.unlink",
        "fs.unlinkSync",
        "fs.promises.readFile",
        "fs/promises.readFile",
        "fs/promises.writeFile",
    ] {
        add(Js, Path, Func(f), At(0));
    }
    add(Js, Path, Method("sendFile", &[], JS_RES), At(0));
    add(Js, Path, Method("download", &[], JS_RES), At(0));
    add(Js, Ssrf, Builtin("fetch"), At(0));
    add(Js, Ssrf, Builtin("axios"), At(0));
    for f in [
        "axios.get",
        "axios.post",
        "axios.request",
        "http.get",
        "http.request",
        "https.get",
        "https.request",
    ] {
        add(Js, Ssrf, Func(f), At(0));
    }
    for m in ["send", "write", "end"] {
        add(Js, Xss, Method(m, &[], JS_RES), At(0));
    }
    add(Js, Xss, Func("document.write"), At(0));
    add(Js, Redirect, Method("redirect", &[], JS_RES), From(0));
    add(Js, Code, Builtin("eval"), At(0));
    add(Js, Code, New("Function"), From(0));
    add(Js, Code, Func("vm.runInNewContext"), At(0));
    add(Js, Code, Func("vm.runInThisContext"), At(0));
    out
}

/// Vulnerability classes a call neutralizes, as a bit mask.
pub fn sanitizer(lang: Lang, path: &str) -> u32 {
    use Vuln::*;
    let all = u32::MAX;
    let matches = |list: &[&str]| {
        list.iter()
            .any(|s| path == *s || path.ends_with(&format!(".{s}")))
    };
    let (full, xss, path_only, command): (&[&str], &[&str], &[&str], &[&str]) = match lang {
        Lang::Go => (
            &[
                "strconv.Atoi",
                "strconv.ParseInt",
                "strconv.ParseUint",
                "strconv.ParseBool",
                "strconv.ParseFloat",
                "uuid.Parse",
            ],
            &[
                "html.EscapeString",
                "template.HTMLEscapeString",
                "template.JSEscapeString",
            ],
            &["path/filepath.Base", "path.Base"],
            &[],
        ),
        Lang::Java => (
            &[
                "Integer.parseInt",
                "Integer.valueOf",
                "Long.parseLong",
                "Long.valueOf",
                "Boolean.parseBoolean",
                "UUID.fromString",
            ],
            &["escapeHtml", "escapeHtml4", "htmlEscape", "forHtml"],
            &["FilenameUtils.getName"],
            &[],
        ),
        Lang::Python => (
            &["int", "float", "bool", "uuid.UUID"],
            &[
                "html.escape",
                "markupsafe.escape",
                "bleach.clean",
                "flask.escape",
            ],
            &["os.path.basename", "werkzeug.utils.secure_filename"],
            &["shlex.quote"],
        ),
        Lang::JavaScript => (
            &["parseInt", "parseFloat", "Number", "Boolean"],
            &[
                "encodeURIComponent",
                "escapeHtml",
                "DOMPurify.sanitize",
                "he.encode",
                "validator.escape",
            ],
            &["path.basename"],
            &["shellQuote.quote"],
        ),
    };
    if matches(full) {
        all
    } else if matches(xss) {
        Xss.bit()
    } else if matches(path_only) {
        Path.bit()
    } else if matches(command) {
        Command.bit()
    } else {
        0
    }
}

pub fn is_request_type(lang: Lang, ty: &str) -> bool {
    let list: &[&str] = match lang {
        Lang::Go => &["http.Request", "gin.Context", "echo.Context", "fiber.Ctx"],
        Lang::Java => &["HttpServletRequest", "ServletRequest", "WebRequest"],
        Lang::Python | Lang::JavaScript => &[],
    };
    list.iter().any(|t| ty.trim_start_matches('*') == *t)
}

/// Request members that are set by the server rather than the client.
pub fn is_safe_request_member(name: &str) -> bool {
    matches!(
        name,
        "method"
            | "Method"
            | "Context"
            | "context"
            | "getMethod"
            | "getContextPath"
            | "getSession"
            | "getAttribute"
            | "setAttribute"
            | "user"
            | "session"
            | "app"
            | "res"
            | "log"
            | "state"
            | "Next"
            | "Set"
            | "JSON"
            | "String"
            | "HTML"
            | "Status"
            | "AbortWithStatus"
            | "AbortWithStatusJSON"
            | "Abort"
            | "MustGet"
            | "Redirect"
            | "File"
    )
}
