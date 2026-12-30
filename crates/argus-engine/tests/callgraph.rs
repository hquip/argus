use argus_engine::callgraph::Graph;
use argus_engine::nav::navigate;

fn files(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(p, s)| (p.to_string(), s.to_string()))
        .collect()
}

fn java() -> Vec<(String, String)> {
    files(&[
        (
            "app/UserController.java",
            "package app;\nclass UserController {\n  private UserService service;\n  @GetMapping(\"/u\")\n  public String show(String id) {\n    return service.find(id);\n  }\n}\n",
        ),
        (
            "app/UserService.java",
            "package app;\nclass UserService {\n  private UserRepo repo;\n  @Override\n  public String find(String id) {\n    return repo.load(id);\n  }\n}\n",
        ),
        (
            "app/UserRepo.java",
            "package app;\nclass UserRepo {\n  String load(String id) { return id; }\n}\n",
        ),
        (
            "app/Other.java",
            "package app;\nclass Other {\n  String find(String id) { return id; }\n  String run() { return find(\"x\"); }\n}\n",
        ),
    ])
}

#[test]
fn receiver_type_picks_the_exact_definition() {
    let found = navigate(&java(), "app/UserController.java", 6, "find");
    let ranked: Vec<_> = found
        .definitions
        .iter()
        .map(|d| (d.file.as_str(), d.matched))
        .collect();
    assert_eq!(
        ranked,
        [
            ("app/UserService.java", "exact"),
            ("app/Other.java", "name_match")
        ]
    );
    let calls: Vec<_> = found
        .references
        .iter()
        .map(|r| (r.file.as_str(), r.matched))
        .collect();
    assert_eq!(
        calls,
        [
            ("app/UserController.java", "exact"),
            ("app/Other.java", "name_match")
        ]
    );
}

#[test]
fn callers_and_callees_follow_the_chain() {
    let graph = Graph::new(&java());
    let chain = graph.chain("app/UserService.java", 5, "find", 3);
    assert_eq!(chain.roots.len(), 1);
    let root = &chain.roots[0];
    assert_eq!(root.container, "UserService");
    assert_eq!(root.callers.len(), 1);
    assert_eq!(root.callers[0].name, "show");
    assert_eq!(root.callers[0].call_line, 6);
    assert_eq!(root.callees[0].name, "load");
    assert_eq!(root.callees[0].file, "app/UserRepo.java");
    // a line inside a body stands for its function; depth bounds the walk
    let chain = graph.chain("app/UserController.java", 6, "", 1);
    assert_eq!(chain.roots[0].name, "show");
    assert_eq!(chain.roots[0].callees[0].name, "find");
    assert!(chain.roots[0].callees[0].children.is_empty());
}

#[test]
fn python_imports_and_recursion() {
    let all = files(&[
        (
            "app/main.py",
            "from store import query\n\ndef handler(x):\n    return query(x)\n",
        ),
        (
            "app/store.py",
            "def query(x):\n    if x:\n        return query(x[1:])\n    return x\n",
        ),
        ("app/legacy.py", "def query(x):\n    return x\n"),
    ]);
    let found = navigate(&all, "app/main.py", 4, "query");
    assert_eq!(found.definitions[0].file, "app/store.py");
    assert_eq!(found.definitions[0].matched, "exact");
    assert_eq!(found.definitions[1].matched, "name_match");
    let chain = Graph::new(&all).chain("app/store.py", 1, "query", 5);
    let callers: Vec<_> = chain.roots[0]
        .callers
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert!(callers.contains(&"handler") && callers.contains(&"query"));
}

#[test]
fn callbacks_matched_by_name_stay_nearby_and_are_not_exact() {
    let files = [
        (
            "other/main.go",
            "package main\n\ntype Server struct{}\n\nfunc (s *Server) Search() {}\n",
        ),
        (
            "gin/main.go",
            "package main\n\nfunc main() {\n\tr.GET(\"/users\", handlers.Search)\n}\n",
        ),
        (
            "gin/handlers/users.go",
            "package handlers\n\nfunc Search() {}\n",
        ),
    ]
    .map(|(p, t)| (p.to_string(), t.to_string()));
    let graph = argus_engine::callgraph::Graph::new(&files);
    assert!(graph.targets("gin/main.go", 4, "Search").is_empty());
    let far = graph.chain("other/main.go", 5, "Search", 1);
    assert!(far.roots[0].callers.is_empty(), "{far:?}");
    let near = graph.chain("gin/handlers/users.go", 3, "Search", 1);
    assert_eq!(near.roots[0].callers[0].name, "main");
}
