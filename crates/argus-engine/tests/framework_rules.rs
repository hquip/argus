use argus_engine::*;

/// A vulnerable snippet for each framework rule: `(rule, language, code)`.
const SAMPLES: &[(&str, &str, &str)] = &[
    (
        "mybatis-xml-dollar",
        "xml",
        r###"<mapper namespace="a">
<select id="q">select * from t order by ${column}</select>
</mapper>"###,
    ),
    (
        "mybatis-annotation-dollar",
        "java",
        r###"@Select("select * from u where name = '${name}'")"###,
    ),
    (
        "mybatis-plus-raw",
        "java",
        r###"wrapper.last("limit " + size);"###,
    ),
    (
        "fastjson-parse",
        "java",
        r###"import com.alibaba.fastjson.JSON;
Object o = JSON.parseObject(body);"###,
    ),
    (
        "fastjson-autotype",
        "java",
        r###"ParserConfig.getGlobalInstance().setAutoTypeSupport(true);"###,
    ),
    (
        "shiro-hardcoded-key",
        "java",
        r###"rememberMeManager.setCipherKey(Base64.decode("kPH+bIxk5D2deZiIxcaaaA=="));"###,
    ),
    (
        "shiro-anon-wildcard",
        "java",
        r###"map.put("/admin/**", "anon");"###,
    ),
    (
        "shiro-path-bypass",
        "java",
        r###"map.put("/admin/*", "authc");"###,
    ),
    (
        "log4j-lookup",
        "java",
        r###"import org.apache.logging.log4j.Logger;
logger.info("ua " + request.getHeader("User-Agent"));"###,
    ),
    (
        "log4j-jndi-config",
        "config",
        r###"log4j2.enableJndiLookup=true"###,
    ),
    (
        "jackson-default-typing",
        "java",
        r###"mapper.enableDefaultTyping();"###,
    ),
    (
        "xstream-unrestricted",
        "java",
        r###"XStream x = new XStream();"###,
    ),
    (
        "snakeyaml-constructor",
        "java",
        r###"import org.yaml.snakeyaml.Yaml;
Yaml yaml = new Yaml();"###,
    ),
    (
        "java-native-deserialize",
        "java",
        r###"ObjectInputStream in = new ObjectInputStream(s);"###,
    ),
    (
        "spel-parser",
        "java",
        r###"new SpelExpressionParser().parseExpression(expr).getValue();"###,
    ),
    (
        "jndi-lookup-dynamic",
        "java",
        r###"import javax.naming.InitialContext;
Object o = ctx.lookup(name);"###,
    ),
    (
        "ldap-filter-concat",
        "java",
        r###"String f = "(uid=" + user + ")";"###,
    ),
    (
        "java-xxe-reader",
        "java",
        r###"SAXReader reader = new SAXReader();"###,
    ),
    (
        "java-zip-slip",
        "java",
        r###"File f = new File(dir, entry.getName());"###,
    ),
    (
        "actuator-expose-all",
        "config",
        r###"# exposure
management.endpoints.web.exposure.include=*"###,
    ),
    (
        "actuator-env-values",
        "config",
        r###"management.endpoint.env.show-values=ALWAYS"###,
    ),
    (
        "spring-cors-credentials",
        "java",
        r###"config.addAllowedOriginPattern("*");
config.setAllowCredentials(true);"###,
    ),
    (
        "spring-csrf-disabled",
        "java",
        r###"http.csrf().disable();"###,
    ),
    (
        "spring-permit-all",
        "java",
        r###".requestMatchers("/admin/**").permitAll()"###,
    ),
    (
        "spring-ssrf-client",
        "java",
        r###"restTemplate.getForObject(url, String.class);"###,
    ),
    (
        "java-trust-all",
        "java",
        r###"public void checkServerTrusted(X509Certificate[] c, String a) {}"###,
    ),
    (
        "java-password-encoder-noop",
        "java",
        r###"return NoOpPasswordEncoder.getInstance();"###,
    ),
    (
        "java-static-iv",
        "java",
        r###"new SecretKeySpec("1234567890123456".getBytes(), "AES")"###,
    ),
    (
        "jwt-alg-none",
        "javascript",
        r###"jwt.verify(token, key, { algorithms: ["none"] })"###,
    ),
    (
        "jwt-hardcoded-secret",
        "javascript",
        r###"jwt.sign(payload, "secret123")"###,
    ),
    (
        "jwt-no-verify",
        "python",
        r###"jwt.decode(t, options={"verify_signature": False})"###,
    ),
    (
        "thinkphp-raw-where",
        "php",
        r###"Db::name("user")->where("id=$id")->find();"###,
    ),
    (
        "thinkphp-order-input",
        "php",
        r###"$q->order(input("sort"));"###,
    ),
    (
        "thinkphp-exp-query",
        "php",
        r###"Db::query("select * from a where id=" . $id);"###,
    ),
    ("thinkphp-debug", "php", r###"'app_debug' => true,"###),
    (
        "php-unserialize",
        "php",
        r###"$o = unserialize($_COOKIE["u"]);"###,
    ),
    (
        "php-phar-deserialize",
        "php",
        r###"file_exists($_GET["path"]);"###,
    ),
    ("php-dynamic-eval", "php", r###"assert($_POST["x"]);"###),
    (
        "php-dynamic-call",
        "php",
        r###"call_user_func($_GET["f"], $a);"###,
    ),
    (
        "php-preg-eval",
        "php",
        r###"preg_replace("/x/e", $r, $s);"###,
    ),
    (
        "php-file-include",
        "php",
        r###"include $_GET["page"] . ".php";"###,
    ),
    (
        "php-upload-original-name",
        "php",
        r###"move_uploaded_file($t, "up/" . $_FILES["f"]["name"]);"###,
    ),
    (
        "laravel-db-raw",
        "php",
        r###"User::whereRaw("name = '$n'")->get();"###,
    ),
    (
        "laravel-blade-unescaped",
        "php",
        r###"<div>{!! $html !!}</div>"###,
    ),
    (
        "laravel-mass-assignment",
        "php",
        r###"User::create($request->all());"###,
    ),
    (
        "jinja2-ssti",
        "python",
        r###"return render_template_string(tpl)"###,
    ),
    (
        "jinja2-autoescape-off",
        "python",
        r###"env = Environment(autoescape=False)"###,
    ),
    (
        "mako-ssti",
        "python",
        r###"from mako.template import Template
Template(source).render()"###,
    ),
    (
        "pyyaml-unsafe-load",
        "python",
        r###"data = yaml.load(text)"###,
    ),
    ("python-pickle", "python", r###"obj = pickle.loads(data)"###),
    (
        "django-raw-sql",
        "python",
        r###"User.objects.raw("select * from u where n = '%s'" % n)"###,
    ),
    (
        "django-mark-safe",
        "python",
        r###"return mark_safe(comment)"###,
    ),
    (
        "django-settings-insecure",
        "python",
        r###"ALLOWED_HOSTS = ["*"]"###,
    ),
    (
        "python-shell-true",
        "python",
        r###"subprocess.run(cmd, shell=True)"###,
    ),
    (
        "python-tempfile-mktemp",
        "python",
        r###"p = tempfile.mktemp()"###,
    ),
    (
        "go-text-template",
        "go",
        r###"import "net/http"
import "text/template""###,
    ),
    (
        "go-template-unescaped",
        "go",
        r###"v := template.HTML(input)"###,
    ),
    (
        "gorm-raw-order",
        "go",
        r###"import "gorm.io/gorm"
db.Order(c.Query("sort")).Find(&u)"###,
    ),
    ("go-weak-tls", "go", r###"MinVersion: tls.VersionTLS10,"###),
    (
        "go-file-server-root",
        "go",
        r###"http.FileServer(http.Dir("."))"###,
    ),
    ("go-pprof-exposed", "go", r###"_ "net/http/pprof""###),
    (
        "node-prototype-pollution",
        "javascript",
        r###"_.merge(config, req.body);"###,
    ),
    (
        "node-vm-eval",
        "javascript",
        r###"vm.runInNewContext(code);"###,
    ),
    (
        "node-child-exec",
        "javascript",
        r###"const { exec } = require("child_process");
exec(`ping ${host}`)"###,
    ),
    (
        "node-eval-request",
        "javascript",
        r###"eval(req.query.expr)"###,
    ),
    (
        "node-serialize",
        "javascript",
        r###"const serialize = require("node-serialize");
serialize.unserialize(req.cookies.p)"###,
    ),
    (
        "express-session-insecure",
        "javascript",
        r###"app.use(session({ secret: "keyboard cat" }))"###,
    ),
    (
        "dom-xss-sink",
        "javascript",
        r###"el.innerHTML = location.hash;"###,
    ),
    (
        "jsp-unescaped-el",
        "html",
        r###"<p><%= request.getParameter("q") %></p>"###,
    ),
    (
        "csharp-sql-concat",
        "csharp",
        r###"ctx.Users.FromSqlRaw($"select * from u where n='{n}'");"###,
    ),
    (
        "csharp-xxe",
        "csharp",
        r###"settings.DtdProcessing = DtdProcessing.Parse;"###,
    ),
    ("csharp-html-raw", "csharp", r###"@Html.Raw(Model.Body)"###),
    (
        "csharp-request-validation-off",
        "csharp",
        r###"[ValidateInput(false)]"###,
    ),
    (
        "rust-sql-format",
        "rust",
        r###"sqlx::query(&format!("select * from u where id={id}"))"###,
    ),
    (
        "rust-shell-command",
        "rust",
        r###"Command::new("sh").arg("-c").arg(input);"###,
    ),
    (
        "rust-unchecked",
        "rust",
        r###"let s = std::str::from_utf8_unchecked(buf);"###,
    ),
    (
        "config-druid-console",
        "config",
        r###"spring.datasource.druid.stat-view-servlet.enabled=true"###,
    ),
    (
        "config-h2-console",
        "config",
        r###"spring.h2.console.enabled=true"###,
    ),
];

fn hits(id: &str, language: &str, code: &str) -> usize {
    dry_run_builtin(&format!("pattern/{id}"), language, code)
        .unwrap()
        .len()
}

#[test]
fn every_framework_rule_fires_on_its_sample() {
    let missed: Vec<_> = SAMPLES
        .iter()
        .filter(|(id, language, code)| hits(id, language, code) == 0)
        .map(|s| s.0)
        .collect();
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn safe_forms_and_file_conditions_are_respected() {
    for (id, language, code) in [
        ("mybatis-xml-dollar", "xml", "<mapper>\n<select>where id = #{id}</select>\n</mapper>"),
        ("mybatis-xml-dollar", "xml", "<project><version>${revision}</version></project>"),
        ("fastjson-parse", "java", "Object o = JSON.parseObject(body);"),
        ("pyyaml-unsafe-load", "python", "yaml.load(x, Loader=yaml.SafeLoader)"),
        ("java-xxe-reader", "java", "SAXReader r = new SAXReader();\nr.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);"),
        ("php-unserialize", "php", "unserialize($d, ['allowed_classes' => false]);"),
        ("php-dynamic-eval", "php", "$this->assert($value);"),
        ("jinja2-ssti", "python", "render_template_string(\"<b>{{ n }}</b>\", n=n)"),
        ("jwt-hardcoded-secret", "javascript", "jwt.sign(payload, process.env.KEY)"),
        ("laravel-db-raw", "php", "User::whereRaw('name = ?', [$n]);"),
        ("spel-parser", "java", "new SpelExpressionParser().parseExpression(\"1+1\");"),
    ] {
        assert_eq!(hits(id, language, code), 0, "{id}: {code}");
    }
}

#[test]
fn the_rule_pack_is_large_and_grouped() {
    let rules = builtin_rules();
    assert!(rules.len() >= 100, "{}", rules.len());
    let ids: std::collections::HashSet<_> = rules.iter().map(|r| &r.id).collect();
    assert_eq!(ids.len(), rules.len());
    assert!(rules.iter().all(|r| !r.framework.is_empty()));
    for framework in [
        "MyBatis", "Fastjson", "Shiro", "ThinkPHP", "Laravel", "JWT", "GORM",
    ] {
        assert!(
            rules.iter().any(|r| r.framework == framework),
            "{framework}"
        );
    }
}

#[test]
fn a_line_pattern_does_not_repeat_a_traced_finding() {
    let dir = std::env::temp_dir().join(format!("argus-dedupe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("app.py"),
        "from flask import request\nimport pickle\n\ndef load():\n    return pickle.loads(request.data)\n",
    )
    .unwrap();
    let result = argus_engine::scan(&dir, Default::default()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let rules: Vec<&str> = result
        .findings
        .iter()
        .filter(|f| f.line == 5)
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(rules, ["taint/unsafe-deserialization"]);
}
