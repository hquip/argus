//! A small Spring application compiled into real archives with the local JDK.

use std::path::{Path, PathBuf};
use std::process::Command;

pub const CONTROLLER: &str = r#"package com.shop;

import org.springframework.web.bind.annotation.*;
import java.sql.*;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private Connection db;

    @GetMapping("/find")
    public String find(@RequestParam("name") String name) throws Exception {
        Statement st = db.createStatement();
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        ResultSet rs = st.executeQuery(sql);
        return rs.next() ? rs.getString(1) : "";
    }

    @PostMapping("/ping")
    public void ping(@RequestParam("host") String host) throws Exception {
        String[] cmd = {"sh", "-c", "ping -c 1 " + host};
        Runtime.getRuntime().exec(cmd);
    }
}
"#;

/// Just enough of Spring for the controller to compile.
const STUBS: &[(&str, &str)] = &[
    ("RestController", ""),
    ("RequestMapping", "String value();"),
    ("GetMapping", "String value();"),
    ("PostMapping", "String value();"),
    ("RequestParam", "String value();"),
];

fn run(dir: &Path, program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .status()
        .is_ok_and(|s| s.success())
}

/// Writes `app.jar`, `app.war` and `UserController.class` into a fresh
/// directory, or `None` where no JDK is installed.
pub fn build(name: &str) -> Option<PathBuf> {
    let javac = Command::new("javac").arg("-version").output();
    if !javac.is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: no JDK");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("argus-jvm-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let stubs = dir.join("stub/org/springframework/web/bind/annotation");
    let source = dir.join("src/com/shop");
    std::fs::create_dir_all(&stubs).unwrap();
    std::fs::create_dir_all(&source).unwrap();
    let mut inputs = vec!["src/com/shop/UserController.java".to_string()];
    for (name, member) in STUBS {
        let text = format!(
            "package org.springframework.web.bind.annotation;\n\
             @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n\
             public @interface {name} {{ {member} }}\n"
        );
        std::fs::write(stubs.join(format!("{name}.java")), text).unwrap();
        inputs.push(format!(
            "stub/org/springframework/web/bind/annotation/{name}.java"
        ));
    }
    std::fs::write(source.join("UserController.java"), CONTROLLER).unwrap();
    let mut args = vec!["-g", "-d", "build"];
    args.extend(inputs.iter().map(String::as_str));
    assert!(run(&dir, "javac", &args));
    let class = "com/shop/UserController.class";
    let classes = dir.join("WEB-INF/classes");
    std::fs::create_dir_all(classes.join("com/shop")).unwrap();
    std::fs::copy(dir.join("build").join(class), classes.join(class)).unwrap();
    std::fs::write(dir.join("WEB-INF/web.xml"), "<web-app/>\n").unwrap();
    assert!(run(&dir, "jar", &["cf", "app.war", "WEB-INF"]));
    let pack = ["cf", "app.jar", "-C", "WEB-INF/classes", "com"];
    assert!(run(&dir, "jar", &pack));
    std::fs::copy(classes.join(class), dir.join("UserController.class")).unwrap();
    Some(dir)
}
