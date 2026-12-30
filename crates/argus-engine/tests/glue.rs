use argus_engine::{scan, Finding, Options};

fn project(name: &str, files: &[(&str, &str)]) -> Vec<Finding> {
    let dir = std::env::temp_dir().join(format!("argus-glue-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, text) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let findings = scan(&dir, Options::default()).unwrap().findings;
    std::fs::remove_dir_all(dir).unwrap();
    findings
}

fn traced<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule).collect()
}

const CONTROLLER: &str = r#"package demo;

@RestController
public class UserController {
    @Autowired
    private UserService userService;

    @GetMapping("/users")
    public Object list(@RequestParam String order, @RequestParam String name, @RequestParam int limit) {
        return userService.search(order, name, limit);
    }
}
"#;
const SERVICE: &str = r#"package demo;

public interface UserService {
    Object search(String order, String name, int limit);
}
"#;
const IMPL: &str = r#"package demo;

@Service
public class UserServiceImpl implements UserService {
    private final UserMapper userMapper;

    public UserServiceImpl(UserMapper userMapper) {
        this.userMapper = userMapper;
    }

    public Object search(String order, String name, int limit) {
        return userMapper.search(order, name, limit);
    }
}
"#;
const MAPPER: &str = r#"package demo;

public interface UserMapper {
    Object search(@Param("sort") String order, @Param("name") String name, @Param("limit") int limit);
}
"#;
const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="demo.UserMapper">
  <!-- ${commented} -->
  <sql id="paging">
    limit ${limit}
  </sql>
  <select id="search" resultType="map">
    select * from users where name = #{name}
    order by ${sort}
    <include refid="paging"/>
  </select>
</mapper>
"#;

#[test]
fn controller_to_mapper_xml_is_one_chain() {
    let findings = project(
        "mybatis",
        &[
            ("src/demo/UserController.java", CONTROLLER),
            ("src/demo/UserService.java", SERVICE),
            ("src/demo/UserServiceImpl.java", IMPL),
            ("src/demo/UserMapper.java", MAPPER),
            ("resources/mapper/UserMapper.xml", XML),
        ],
    );
    let flows = traced(&findings, "taint/sql-injection");
    // the `int` limit cannot carry SQL, and `#{name}` is bound
    assert_eq!(flows.len(), 1, "{flows:#?}");
    let flow = flows[0];
    assert_eq!(flow.file, "resources/mapper/UserMapper.xml");
    assert_eq!(flow.line, 9);
    let visited: Vec<&str> = flow.trace.iter().map(|s| s.file.as_str()).collect();
    for file in ["UserController.java", "UserServiceImpl.java"] {
        assert!(visited.iter().any(|v| v.ends_with(file)), "{visited:?}");
    }
}

#[test]
fn injected_beans_win_over_other_implementations() {
    let other = r#"package demo;

public class Recording implements Runner {
    public void start(String c) throws Exception { Runtime.getRuntime().exec(c); }
}
"#;
    let bean = r#"package demo;

@Component
public class Quiet implements Runner {
    public void start(String c) { log(c); }
}
"#;
    let app = r#"package demo;

@RestController
public class Api {
    @Resource
    private Runner runner;

    @GetMapping("/run")
    public void run(@RequestParam String cmd) throws Exception { runner.start(cmd); }
}
"#;
    let runner =
        "package demo;\npublic interface Runner { void start(String c) throws Exception; }\n";
    let files = [
        ("Api.java", app),
        ("Runner.java", runner),
        ("Recording.java", other),
    ];
    let alone = project("poly", &files);
    assert_eq!(traced(&alone, "taint/command-injection").len(), 1);
    let mut with_bean = files.to_vec();
    with_bean.push(("Quiet.java", bean));
    let injected = project("bean", &with_bean);
    assert!(traced(&injected, "taint/command-injection").is_empty());
}

#[test]
fn constant_reflection_reaches_the_named_method() {
    let app = r#"package demo;

@RestController
public class Api {
    @GetMapping("/run")
    public void run(@RequestParam String cmd) throws Exception {
        Class<?> type = Class.forName("demo.Tool");
        java.lang.reflect.Method method = type.getMethod("launch", String.class);
        method.invoke(null, cmd);
    }
}
"#;
    let tool = r#"package demo;

public class Tool {
    public static void launch(String c) throws Exception { Runtime.getRuntime().exec(c); }
}
"#;
    let findings = project("reflect", &[("Api.java", app), ("Tool.java", tool)]);
    let flows = traced(&findings, "taint/command-injection");
    assert_eq!(flows.len(), 1, "{findings:#?}");
    assert_eq!(flows[0].file, "Tool.java");
}

#[test]
fn bodiless_lookups_pass_taint_and_inherited_accessors_stay_external() {
    let controller = r#"package demo;

@RestController
public class C {
    @Autowired
    private Tables tables;

    @GetMapping("/gen")
    public void gen(@RequestParam String name) throws Exception {
        Table table = tables.byName(name);
        new java.io.FileInputStream(table.getPath());
    }

    @GetMapping("/inherited")
    public void inherited(@RequestParam String name) throws Exception {
        Sub request = new Sub();
        request.setName(name);
        Sub other = new Sub();
        new java.io.FileInputStream(other.getName());
    }
}
"#;
    let tables = "package demo;\n\npublic interface Tables {\n    Table byName(String name);\n}\n";
    let base = "package demo;\n\nclass Base {\n    String name;\n    void setName(String name) { this.name = name; }\n    String getName() { return name; }\n}\n";
    let sub = "package demo;\n\nclass Sub extends Base {}\n";
    let findings = project(
        "lookup",
        &[
            ("C.java", controller),
            ("Tables.java", tables),
            ("Base.java", base),
            ("Sub.java", sub),
        ],
    );
    let lines: Vec<usize> = traced(&findings, "taint/path-traversal")
        .iter()
        .map(|f| f.line)
        .collect();
    assert_eq!(lines, [11]);
}
