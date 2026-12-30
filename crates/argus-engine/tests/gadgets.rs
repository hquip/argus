use argus_engine::{scan, Options, ScanResult};
use std::path::Path;
use std::process::Command;

fn compile(name: &str, source: &str) -> Option<std::path::PathBuf> {
    let dir = std::env::temp_dir().join(format!("argus-gadgets-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("classes")).unwrap();
    std::fs::write(dir.join("src/Demo.java"), source).unwrap();
    Command::new("javac")
        .args(["-d", "classes", "src/Demo.java"])
        .current_dir(&dir)
        .status()
        .is_ok_and(|s| s.success())
        .then_some(dir)
}

fn run(root: &Path) -> ScanResult {
    scan(root, Options::default()).unwrap()
}

const APP: &str = r#"
import java.io.*;

interface Task { void execute(String s) throws Exception; }

class Shell implements Task {
    public void execute(String s) throws Exception { Runtime.getRuntime().exec(s); }
}

class Base implements Serializable {
    Task task;
    String name;
    void dispatch() throws Exception { task.execute(name); }
}

class Job extends Base {
    private void readObject(ObjectInputStream in) throws Exception {
        in.defaultReadObject();
        int n = name.length();
        switch (n) { case 0: break; case 1: break; default: break; }
        dispatch();
    }
}

class Key implements Serializable {
    String type;
    public int hashCode() {
        try { return Class.forName(type).hashCode(); } catch (Exception e) { return 0; }
    }
}

class NotSerializable {
    public String toString() {
        try { new ProcessBuilder("id").start(); } catch (Exception e) { }
        return "";
    }
}

class Quiet implements Serializable {
    public int hashCode() { return 1; }
}
"#;

#[test]
fn finds_chains_through_inheritance_and_interfaces_in_a_jar() {
    let Some(dir) = compile("jar", APP) else {
        return;
    };
    std::fs::create_dir_all(dir.join("out")).unwrap();
    let packed = Command::new("jar")
        .args(["cf", "out/app.jar", "-C", "classes", "."])
        .current_dir(&dir)
        .status()
        .is_ok_and(|s| s.success());
    if !packed {
        return;
    }
    let chains = run(&dir.join("out/app.jar")).gadgets;
    let exec = chains
        .iter()
        .find(|c| c.entry == "Job.readObject")
        .expect("readObject chain");
    assert_eq!(exec.sink, "java.lang.Runtime.exec");
    assert_eq!(exec.severity, "critical");
    let path: Vec<String> = exec
        .steps
        .iter()
        .map(|s| format!("{}.{}", s.class, s.method))
        .collect();
    assert_eq!(path, ["Job.readObject", "Base.dispatch", "Shell.execute"]);
    assert!(!exec.remediation.is_empty());
    assert!(chains
        .iter()
        .any(|c| c.entry == "Key.hashCode" && c.sink == "java.lang.Class.forName"));
    assert!(!chains
        .iter()
        .any(|c| c.entry.starts_with("NotSerializable")));
    assert!(!chains.iter().any(|c| c.entry.starts_with("Quiet")));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn class_files_are_analysed_next_to_sources_and_dependencies() {
    let Some(dir) = compile("tree", APP) else {
        return;
    };
    let result = run(&dir);
    assert!(result.gadgets.iter().any(|c| c.entry == "Job.readObject"));
    assert_eq!(result.decompiled_classes, 0);
    assert_eq!(result.decompiler_used, None);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn nesting_is_followed_only_so_far() {
    let root = std::env::temp_dir().join(format!("argus-nest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("Job.java"),
        "class Job implements java.io.Serializable { String c;\n\
         public int hashCode() { try { Runtime.getRuntime().exec(c); } catch (Exception e) {} return 0; } }\n",
    )
    .unwrap();
    let chains = |levels: usize| {
        let mut script =
            "rm -rf out deep && mkdir deep && javac -d out Job.java && jar cf deep/0.jar -C out ."
                .to_string();
        for i in 1..=levels {
            let previous = i - 1;
            script += &format!(
                " && cd deep && jar cf {i}.jar {previous}.jar && rm {previous}.jar && cd .."
            );
        }
        let built = std::process::Command::new("sh")
            .args(["-c", &script])
            .current_dir(&root)
            .status()
            .is_ok_and(|s| s.success());
        built.then(|| {
            let result = scan(&root.join("deep"), Options::default()).unwrap();
            let warned = result.warnings.iter().any(|w| w.contains("调用链分析上限"));
            (result.gadgets.len(), warned)
        })
    };
    if let Some(found) = chains(3) {
        assert_eq!(found, (1, false));
        assert_eq!(chains(4), Some((0, true)));
    }
    std::fs::remove_dir_all(root).unwrap();
}
