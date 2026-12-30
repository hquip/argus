use argus_engine::{scan, Finding, Options};

fn project(name: &str, files: &[(&str, &str)]) -> Vec<Finding> {
    let dir = std::env::temp_dir().join(format!("argus-deser-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (path, text) in files {
        std::fs::write(dir.join(path), text).unwrap();
    }
    let findings = scan(&dir, Options::default()).unwrap().findings;
    std::fs::remove_dir_all(dir).unwrap();
    findings
}

/// Lines of the native deserialization findings, and of the weak filters.
fn lines(name: &str, class: &str) -> (usize, usize) {
    let findings = project(name, &[("A.java", class)]);
    let count = |rule: &str| findings.iter().filter(|f| f.rule_id == rule).count();
    (
        count("pattern/java-native-deserialize") + count("taint/deserialization"),
        count("pattern/deserialize-weak-filter"),
    )
}

fn resolving(name: &str, body: &str) -> (usize, usize) {
    let class = format!(
        r#"class A extends ObjectInputStream {{
    protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {{
        {body}
    }}
    static Object read(InputStream in) throws Exception {{
        return new ObjectInputStream(in) {{
            protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {{
                {body}
            }}
        }}.readObject();
    }}
}}
"#
    );
    lines(name, &class)
}

#[test]
fn resolve_class_allowlists_are_told_from_blocklists() {
    let allow = r#"if (!ALLOWED.contains(desc.getName())) { throw new InvalidClassException("no"); }
        return super.resolveClass(desc);"#;
    assert_eq!(resolving("allow", allow), (0, 0));
    let accept = r#"if (desc.getName().equals("demo.User")) { return super.resolveClass(desc); }
        throw new InvalidClassException("no");"#;
    assert_eq!(resolving("accept", accept), (0, 0));
    let block = r#"if (BLOCKED.contains(desc.getName())) { throw new InvalidClassException("no"); }
        return super.resolveClass(desc);"#;
    let (streams, weak) = resolving("block", block);
    assert_eq!(streams, 1);
    assert_eq!(weak, 2);
    assert_eq!(
        resolving("none", "return super.resolveClass(desc);"),
        (1, 0)
    );
}

fn filtered(name: &str, setup: &str) -> (usize, usize) {
    let class = format!(
        r#"class A {{
    Object read(InputStream in) throws Exception {{
        ObjectInputStream stream = new ObjectInputStream(in);
        {setup}
        return stream.readObject();
    }}
}}
"#
    );
    lines(name, &class)
}

#[test]
fn object_input_filters_count_only_when_they_refuse_the_rest() {
    let strict =
        r#"stream.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.*;!*"));"#;
    assert_eq!(filtered("strict", strict), (0, 0));
    let variable = r#"ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("demo.User;!*");
        ObjectInputFilter.Config.setObjectInputFilter(stream, filter);"#;
    assert_eq!(filtered("variable", variable), (0, 0));
    let lambda = r#"stream.setObjectInputFilter(info -> info.serialClass() == null || ALLOWED.contains(info.serialClass().getName())
            ? ObjectInputFilter.Status.ALLOWED : ObjectInputFilter.Status.REJECTED);"#;
    assert_eq!(filtered("lambda", lambda), (0, 0));
    let block =
        r#"stream.setObjectInputFilter(ObjectInputFilter.Config.createFilter("!org.evil.*"));"#;
    let (streams, weak) = filtered("blocklist", block);
    assert_eq!(streams, 1);
    assert!(weak >= 1);
    let limits =
        r#"stream.setObjectInputFilter(ObjectInputFilter.Config.createFilter("maxdepth=5"));"#;
    assert_eq!(filtered("limits", limits), (1, 0));
    let other = r#"other.setObjectInputFilter(ObjectInputFilter.Config.createFilter("!*"));"#;
    assert_eq!(filtered("other", other), (1, 0));
    let global = r#"ObjectInputFilter.Config.setSerialFilter(ObjectInputFilter.Config.createFilter("demo.*;!*"));"#;
    assert_eq!(filtered("global", global), (0, 0));
}

#[test]
fn jackson_yaml_and_shiro_guards() {
    let jackson = |validator: &str| {
        let class = format!(
            "import com.fasterxml.jackson.databind.ObjectMapper;\nclass A {{ void f(ObjectMapper m) {{\n  var ptv = {validator};\n  m.activateDefaultTyping(ptv);\n}} }}\n"
        );
        project("jackson", &[("A.java", class.as_str())])
            .iter()
            .filter(|f| f.rule_id == "pattern/jackson-default-typing")
            .count()
    };
    let listed = r#"BasicPolymorphicTypeValidator.builder().allowIfSubType("demo.model.").build()"#;
    assert_eq!(jackson(listed), 0);
    let anything = "BasicPolymorphicTypeValidator.builder().allowIfBaseType(Object.class).build()";
    assert_eq!(jackson(anything), 1);
    assert_eq!(jackson("LaissezFaireSubTypeValidator.instance"), 1);

    let safe = "import org.yaml.snakeyaml.Yaml;\nclass A { Object f(String s) { return new Yaml(new SafeConstructor()).load(s); } }\n";
    let found = project("yaml", &[("A.java", safe)]);
    assert!(found.iter().all(|f| f.cwe != "CWE-502"), "{found:?}");

    let shiro = |key: &str| {
        let class = format!(
            "class A {{ void f(CookieRememberMeManager m) {{ m.setCipherKey({key}); }} }}\n"
        );
        project("shiro", &[("A.java", class.as_str())])
            .iter()
            .any(|f| f.rule_id == "pattern/shiro-hardcoded-key")
    };
    assert!(shiro(r#"Base64.decode("kPH+bIxk5D2deZiIxcaaaA==")"#));
    assert!(!shiro("keyFromVault()"));
}
