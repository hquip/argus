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
    Overflow,
    Format,
    Ldap,
    Xpath,
    TrustBoundary,
    /// Index into the user-defined taint rules.
    Custom(u16),
}

/// How many user-defined taint rules fit in the sanitizer bit mask.
pub const MAX_CUSTOM: usize = 48;

pub struct VulnInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub cwe: &'static str,
    pub owasp: &'static str,
    pub severity: Severity,
    pub remediation: &'static str,
}

impl Vuln {
    pub const BUILTIN: [Vuln; 15] = [
        Vuln::Sql,
        Vuln::Command,
        Vuln::Code,
        Vuln::Deserialization,
        Vuln::Path,
        Vuln::Ssrf,
        Vuln::Xss,
        Vuln::Redirect,
        Vuln::Jndi,
        Vuln::Template,
        Vuln::Overflow,
        Vuln::Format,
        Vuln::Ldap,
        Vuln::Xpath,
        Vuln::TrustBoundary,
    ];

    pub fn bit(self) -> u64 {
        match self {
            Vuln::Custom(i) => 1 << (16 + i as u64),
            v => {
                1 << Vuln::BUILTIN
                    .iter()
                    .position(|b| *b == v)
                    .unwrap_or_default()
            }
        }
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
            Vuln::Overflow => (
                "taint/buffer-overflow",
                "缓冲区溢出",
                "CWE-120",
                "A03:2021",
                High,
                "使用带长度限制的接口 (snprintf/strlcpy/std::string)，并校验输入长度。",
            ),
            Vuln::Format => (
                "taint/format-string",
                "格式化字符串漏洞",
                "CWE-134",
                "A03:2021",
                High,
                "格式串必须是常量，外部数据只能作为参数传入。",
            ),
            Vuln::Ldap => (
                "taint/ldap-injection",
                "LDAP 注入",
                "CWE-90",
                "A03:2021",
                High,
                "对过滤器中的外部数据做 LDAP 转义，或使用参数化过滤器。",
            ),
            Vuln::Xpath => (
                "taint/xpath-injection",
                "XPath 注入",
                "CWE-643",
                "A03:2021",
                High,
                "使用 XPath 变量绑定，不要拼接表达式。",
            ),
            Vuln::TrustBoundary => (
                "taint/trust-boundary",
                "信任边界违规",
                "CWE-501",
                "A04:2021",
                Low,
                "写入会话前先校验外部数据。",
            ),
            // described by the rule that defines it
            Vuln::Custom(_) => ("custom/taint", "自定义污点规则", "", "", Medium, ""),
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
    /// A user-supplied callee name or dotted path.
    Callee(String),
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
const JS_REDIRECT: &[&str] = &["=res", "=response", "=reply", "=ctx"];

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
    for f in [
        "Files.readString",
        "Files.readAllBytes",
        "Files.readAllLines",
        "Files.newInputStream",
        "Files.newOutputStream",
        "Files.write",
        "Files.writeString",
        "Files.delete",
    ] {
        add(Java, Path, Func(f), At(0));
    }
    add(Java, Sql, Builtin("__mybatis_sql"), At(0));
    add(
        Java,
        Ldap,
        Method(
            "search",
            &["DirContext", "InitialDirContext", "LdapContext"],
            &["=ctx", "=idc", "dircontext"],
        ),
        From(1),
    );
    for m in ["evaluate", "compile"] {
        add(Java, Xpath, Method(m, &["XPath"], &["=xp", "xpath"]), At(0));
    }
    for m in ["setAttribute", "putValue"] {
        add(
            Java,
            TrustBoundary,
            Method(m, &["HttpSession"], &["getsession", "=session"]),
            From(0),
        );
    }

    for m in ["execute", "executemany", "executescript"] {
        add(Py, Sql, Method(m, &[], &[]), At(0));
    }
    add(Py, Sql, Method("raw", &[], &["objects"]), At(0));
    add(
        Py,
        Sql,
        Method("extra", &[], &["objects", "queryset"]),
        From(0),
    );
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
    add(Py, Sql, Func("django.db.models.expressions.RawSQL"), At(0));
    add(Py, Xss, Func("django.utils.safestring.mark_safe"), At(0));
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
    add(Js, Redirect, Method("redirect", &[], JS_REDIRECT), From(0));
    add(Js, Code, Builtin("eval"), At(0));
    add(Js, Code, New("Function"), From(0));
    add(Js, Code, Func("vm.runInNewContext"), At(0));
    add(Js, Code, Func("vm.runInThisContext"), At(0));
    more_sinks(&mut out);
    out
}

/// Sinks for PHP, C, C++, C#, Rust and Kotlin.
fn more_sinks(out: &mut Vec<Sink>) {
    use Args::{At, From};
    use Lang::{CSharp as Cs, Cpp, Kotlin as Kt, Php, Rust as Rs, C};
    use Matcher::{Builtin, Func, Method, New};
    use Vuln::*;
    let mut add = |lang, vuln, matcher, args| {
        out.push(Sink {
            lang,
            vuln,
            matcher,
            args,
        })
    };

    for f in ["mysqli_query", "mysqli_real_query", "mysqli_multi_query"] {
        add(Php, Sql, Builtin(f), At(1));
    }
    for f in ["mysql_query", "sqlite_query"] {
        add(Php, Sql, Builtin(f), At(0));
    }
    add(Php, Sql, Builtin("pg_query"), From(0));
    for m in ["query", "exec", "prepare", "multi_query"] {
        add(
            Php,
            Sql,
            Method(m, &["PDO", "mysqli"], &["db", "pdo", "mysqli", "conn"]),
            At(0),
        );
    }
    for f in ["DB.raw", "DB.select", "DB.statement"] {
        add(Php, Sql, Func(f), At(0));
    }
    for m in [
        "whereRaw",
        "orWhereRaw",
        "orderByRaw",
        "havingRaw",
        "selectRaw",
        "groupByRaw",
    ] {
        add(Php, Sql, Method(m, &[], &[]), At(0));
    }
    for f in ["Db.query", "Db.execute", "Db.raw"] {
        add(Php, Sql, Func(f), At(0));
    }
    // ThinkPHP takes a string condition verbatim
    add(Php, Sql, Method("where", &[], &[]), At(0));
    for m in ["$queryRawUnsafe", "$executeRawUnsafe"] {
        add(Lang::JavaScript, Sql, Method(m, &[], &[]), At(0));
    }
    add(
        Lang::JavaScript,
        Sql,
        Func("@prisma/client.Prisma.raw"),
        At(0),
    );
    add(
        Lang::JavaScript,
        Sql,
        Method(
            "query",
            &[
                "Repository",
                "TreeRepository",
                "MongoRepository",
                "DataSource",
                "EntityManager",
                "QueryRunner",
                "Connection",
            ],
            &["repo", "datasource", "manager", "queryrunner"],
        ),
        At(0),
    );
    for f in [
        "system",
        "exec",
        "shell_exec",
        "passthru",
        "popen",
        "proc_open",
    ] {
        add(Php, Command, Builtin(f), At(0));
    }
    for f in ["eval", "assert", "create_function"] {
        add(Php, Code, Builtin(f), From(0));
    }
    add(Php, Deserialization, Builtin("unserialize"), At(0));
    for f in [
        "include",
        "fopen",
        "file_get_contents",
        "file_put_contents",
        "readfile",
        "unlink",
        "file",
    ] {
        add(Php, Path, Builtin(f), At(0));
    }
    add(Php, Ssrf, Builtin("curl_init"), At(0));
    for f in ["echo", "print", "printf"] {
        add(Php, Xss, Builtin(f), From(0));
    }
    add(Php, Redirect, Builtin("header"), At(0));
    add(Php, Redirect, Builtin("redirect"), At(0));

    for lang in [C, Cpp] {
        for f in ["system", "popen"] {
            add(lang, Command, Builtin(f), At(0));
        }
        for f in ["execl", "execlp", "execle", "execv", "execve", "execvp"] {
            add(lang, Command, Builtin(f), From(0));
        }
        for f in [
            "fopen", "open", "remove", "unlink", "opendir", "ifstream", "ofstream",
        ] {
            add(lang, Path, Builtin(f), At(0));
        }
        for f in ["ifstream", "ofstream", "fstream"] {
            add(lang, Path, New(f), At(0));
        }
        add(lang, Sql, Builtin("sqlite3_exec"), At(1));
        add(lang, Sql, Builtin("mysql_query"), At(1));
        add(lang, Sql, Builtin("PQexec"), At(1));
        for f in ["strcpy", "strcat"] {
            add(lang, Overflow, Builtin(f), At(1));
        }
        add(lang, Overflow, Builtin("sprintf"), From(1));
        add(lang, Format, Builtin("printf"), At(0));
        for f in ["fprintf", "syslog"] {
            add(lang, Format, Builtin(f), At(1));
        }
    }

    add(Cs, Sql, New("SqlCommand"), At(0));
    add(Cs, Sql, New("SqliteCommand"), At(0));
    add(Cs, Sql, New("MySqlCommand"), At(0));
    add(Cs, Sql, New("NpgsqlCommand"), At(0));
    for m in [
        "ExecuteSqlRaw",
        "ExecuteSqlRawAsync",
        "FromSqlRaw",
        "SqlQueryRaw",
    ] {
        add(Cs, Sql, Method(m, &[], &[]), At(0));
    }
    add(Cs, Command, Func("Process.Start"), From(0));
    add(Cs, Command, New("ProcessStartInfo"), From(0));
    for f in [
        "File.ReadAllText",
        "File.ReadAllBytes",
        "File.ReadAllLines",
        "File.WriteAllText",
        "File.Open",
        "File.OpenRead",
        "File.Delete",
    ] {
        add(Cs, Path, Func(f), At(0));
    }
    add(Cs, Path, New("FileStream"), At(0));
    add(Cs, Path, New("StreamReader"), At(0));
    for m in ["GetAsync", "GetStringAsync", "PostAsync", "DownloadString"] {
        add(Cs, Ssrf, Method(m, &[], &["client", "http"]), At(0));
    }
    add(Cs, Xss, Func("Response.WriteAsync"), At(0));
    add(Cs, Xss, Func("Response.Write"), At(0));
    add(Cs, Xss, Method("Raw", &[], &["=html"]), At(0));
    add(Cs, Redirect, Builtin("Redirect"), At(0));
    add(Cs, Redirect, Func("Response.Redirect"), At(0));
    add(
        Cs,
        Deserialization,
        Method("Deserialize", &["BinaryFormatter"], &["formatter"]),
        At(0),
    );

    add(Rs, Command, Func("Command.new"), At(0));
    for m in ["arg", "args"] {
        add(Rs, Command, Method(m, &["Command"], &["command"]), At(0));
    }
    for f in [
        "sqlx.query",
        "sqlx.query_as",
        "sqlx.query_scalar",
        "sql_query",
    ] {
        add(Rs, Sql, Func(f), At(0));
    }
    for m in ["execute", "query", "query_row", "prepare", "batch_execute"] {
        add(
            Rs,
            Sql,
            Method(
                m,
                &["Connection", "Client"],
                &["conn", "db", "client", "pool"],
            ),
            At(0),
        );
    }
    for f in [
        "fs.read_to_string",
        "fs.read",
        "fs.write",
        "fs.remove_file",
        "File.open",
        "File.create",
    ] {
        add(Rs, Path, Func(f), At(0));
    }
    add(Rs, Ssrf, Func("reqwest.get"), At(0));
    add(Rs, Xss, Func("Html"), At(0));
    add(Rs, Redirect, Func("Redirect.to"), At(0));
    add(Rs, Redirect, Func("Redirect.temporary"), At(0));

    for m in [
        "executeQuery",
        "executeUpdate",
        "prepareStatement",
        "createQuery",
        "createNativeQuery",
        "rawQuery",
        "execSQL",
    ] {
        add(Kt, Sql, Method(m, &[], &[]), At(0));
    }
    for m in [
        "execute",
        "query",
        "queryForObject",
        "queryForList",
        "update",
    ] {
        add(Kt, Sql, Method(m, JDBC, JDBC_HINTS), At(0));
    }
    add(
        Kt,
        Command,
        Method("exec", &["Runtime"], &["runtime"]),
        At(0),
    );
    add(Kt, Command, Builtin("ProcessBuilder"), From(0));
    for f in ["File", "FileInputStream", "FileOutputStream", "FileReader"] {
        add(Kt, Path, Builtin(f), From(0));
    }
    add(Kt, Path, Func("Paths.get"), From(0));
    add(Kt, Ssrf, Builtin("URL"), At(0));
    add(Kt, Redirect, Method("sendRedirect", &[], &[]), At(0));
    add(Kt, Redirect, Method("respondRedirect", &[], &[]), At(0));
    for m in ["print", "println", "write"] {
        add(Kt, Xss, Method(m, &["PrintWriter"], &["writer"]), From(0));
    }
    add(Kt, Deserialization, Builtin("ObjectInputStream"), At(0));
}

/// Where a standard-library input function puts the data it reads.
pub enum Input {
    Returns,
    /// Writes into the arguments in this index range.
    Writes(usize, usize),
}

pub fn input_function(lang: Lang, path: &str) -> Option<Input> {
    use Input::{Returns, Writes};
    Some(match (lang, path) {
        (Lang::C | Lang::Cpp, "getenv" | "cin") => Returns,
        (Lang::C | Lang::Cpp, "gets" | "fgets") => Writes(0, 1),
        (Lang::C | Lang::Cpp, "read" | "recv" | "recvfrom") => Writes(1, 2),
        (Lang::C | Lang::Cpp, "scanf") => Writes(1, 16),
        (Lang::C | Lang::Cpp, "fscanf") => Writes(2, 16),
        (Lang::Cpp, "getline") => Writes(1, 2),
        (Lang::C, "getline") => Writes(0, 1),
        (Lang::Rust, "env.args" | "std.env.args" | "env.var" | "std.env.var") => Returns,
        (Lang::Rust, p) if p.ends_with(".read_line") => Writes(0, 1),
        (Lang::Kotlin, "readLine" | "readln") => Returns,
        (Lang::CSharp, "Console.ReadLine") => Returns,
        // ThinkPHP's request helper
        (Lang::Php, "input") => Returns,
        _ => return None,
    })
}

/// C string functions that copy their later arguments into the first.
pub fn copies_into_first(lang: Lang, path: &str) -> bool {
    matches!(lang, Lang::C | Lang::Cpp)
        && matches!(
            path,
            "strcpy" | "strncpy" | "strcat" | "strncat" | "sprintf" | "snprintf" | "memcpy"
        )
}

/// Vulnerability classes a call neutralizes, as a bit mask.
pub fn sanitizer(lang: Lang, path: &str) -> u64 {
    use Vuln::*;
    let all = u64::MAX;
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
            &[
                "escapeHtml",
                "escapeHtml4",
                "htmlEscape",
                "forHtml",
                "encodeForHTML",
                "encodeForHTMLAttribute",
            ],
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
                "django.utils.html.escape",
                "django.utils.html.format_html",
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
                "dompurify.sanitize",
                "isomorphic-dompurify.sanitize",
                "escape-html",
                "sanitize-html",
                "lodash.escape",
                "he.encode",
                "validator.escape",
            ],
            &["path.basename"],
            &["shellQuote.quote"],
        ),
        Lang::Php => (
            &["intval", "floatval", "boolval"],
            &["htmlspecialchars", "htmlentities", "strip_tags"],
            &["basename"],
            &["escapeshellarg", "escapeshellcmd"],
        ),
        Lang::C | Lang::Cpp => (
            &["atoi", "atol", "atoll", "strtol", "strtoul", "stoi", "stol"],
            &[],
            &["basename"],
            &[],
        ),
        Lang::CSharp => (
            &["int.Parse", "long.Parse", "Guid.Parse", "Convert.ToInt32"],
            &["HtmlEncode", "Encode"],
            &["Path.GetFileName"],
            &[],
        ),
        Lang::Rust => (
            &["parse"],
            &["encode_text", "encode_safe"],
            &["file_name"],
            &[],
        ),
        Lang::Kotlin => (
            &["toInt", "toLong", "toBoolean", "UUID.fromString"],
            &["escapeHtml4", "htmlEscape", "escapeHTML"],
            &["FilenameUtils.getName"],
            &[],
        ),
    };
    if lang == Lang::Java && path.ends_with("URLEncoder.encode") {
        // the result cannot introduce a scheme or host
        Redirect.bit()
    } else if matches(full) {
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

/// Calls after which a prefix check on the path is meaningful.
pub fn normalizes_path(lang: Lang, path: &str, callee: &str) -> bool {
    match lang {
        Lang::Java | Lang::Kotlin => {
            matches!(callee, "normalize" | "getCanonicalPath" | "toRealPath")
        }
        Lang::Go => matches!(path, "path/filepath.Clean" | "path/filepath.Abs"),
        Lang::Python => {
            matches!(
                path,
                "os.path.realpath" | "os.path.abspath" | "os.path.normpath"
            ) || callee == "resolve"
        }
        Lang::JavaScript => matches!(path, "path.resolve" | "path.normalize" | "path.join"),
        _ => false,
    }
}

pub fn is_request_type(lang: Lang, ty: &str) -> bool {
    let list: &[&str] = match lang {
        Lang::Go => &["http.Request", "gin.Context", "echo.Context", "fiber.Ctx"],
        Lang::Java => &[
            "HttpServletRequest",
            "ServletRequest",
            "WebRequest",
            "HttpExchange",
        ],
        Lang::Php => &["Request"],
        Lang::CSharp => &["HttpRequest"],
        Lang::Rust => &["HttpRequest"],
        Lang::Kotlin => &["HttpServletRequest", "ApplicationRequest"],
        Lang::Python | Lang::JavaScript | Lang::C | Lang::Cpp => &[],
    };
    list.iter().any(|t| ty.trim_start_matches('*') == *t)
}

/// Declared types whose values cannot hold attacker-chosen text.
pub fn is_scalar(ty: &str) -> bool {
    matches!(
        ty,
        "int"
            | "long"
            | "short"
            | "boolean"
            | "float"
            | "double"
            | "Integer"
            | "Long"
            | "Short"
            | "Boolean"
            | "Float"
            | "Double"
    )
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
            | "getRequestMethod"
            | "getResponseBody"
            | "getResponseHeaders"
            | "getLocalAddress"
            | "getContextPath"
            | "getScheme"
            | "getServerName"
            | "getServerPort"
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
