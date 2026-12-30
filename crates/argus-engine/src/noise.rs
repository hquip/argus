//! Findings that are not about the project's own production code, or cannot happen.

use crate::{Category, Finding};
use regex::Regex;
use std::sync::OnceLock;

fn test_code(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    crate::reach::is_test(path)
        || path.split('/').any(|p| p == "__mocks__")
        || ["Tests.java", "TestCase.java", "ITCase.java", "Test.kt"]
            .iter()
            .any(|s| name.ends_with(s))
}

/// A front-end library copied into the repository.
fn vendored(path: &str, text: &str) -> bool {
    if ![".js", ".css"].iter().any(|e| path.ends_with(e)) {
        return false;
    }
    static BANNER: OnceLock<Regex> = OnceLock::new();
    let banner = BANNER.get_or_init(|| {
        Regex::new(
            r"^\s*/\*!|@license\b|(?i:(released|licensed|distributed) under (the )?MIT|The MIT License)",
        )
        .expect("banner regex")
    });
    let rooted = format!("/{path}");
    let library_dir = ["/static/", "/public/", "/assets/", "/webjars/"]
        .iter()
        .any(|d| rooted.contains(d))
        && ["/libs/", "/lib/", "/plugins/", "/webjars/"]
            .iter()
            .any(|d| rooted.contains(d));
    library_dir || text.lines().take(30).any(|l| banner.is_match(l))
}

/// Provider key formats are live credentials wherever they are committed.
fn provider_secret(f: &Finding) -> bool {
    f.category == Category::Secret
        && !matches!(
            f.rule_id.as_str(),
            "secret/hardcoded-credential" | "secret/config-credential"
        )
}

/// Drops findings in test code and copied libraries; returns how many of each.
pub fn out_of_scope(files: &[(String, String)], findings: &mut Vec<Finding>) -> (usize, usize) {
    let (mut tests, mut libraries) = (0, 0);
    findings.retain(|f| {
        if provider_secret(f) || f.category == Category::Dependency {
            return true;
        }
        if test_code(&f.file) {
            tests += 1;
            return false;
        }
        let copied = files
            .binary_search_by(|(path, _)| path.cmp(&f.file))
            .is_ok_and(|i| vendored(&f.file, &files[i].1));
        libraries += usize::from(copied);
        !copied
    });
    (tests, libraries)
}

/// A response declared as JSON or plain text just before the write is not rendered as HTML.
pub fn drop_non_html_writes(files: &[(String, String)], findings: &mut Vec<Finding>) {
    static DECLARED: OnceLock<Regex> = OnceLock::new();
    let declared = DECLARED.get_or_init(|| {
        Regex::new(r"(?i)(setContentType\(|content[-_]type\b).*(json|text[/_]plain)")
            .expect("content type regex")
    });
    findings.retain(|f| {
        if f.rule_id != "taint/xss" || !f.file.ends_with(".java") {
            return true;
        }
        let Ok(i) = files.binary_search_by(|(path, _)| path.cmp(&f.file)) else {
            return true;
        };
        let before: Vec<&str> = files[i].1.lines().take(f.line.saturating_sub(1)).collect();
        !before
            .iter()
            .rev()
            .take(6)
            // not past the start of the enclosing method
            .take_while(|l| !l.trim_end().ends_with('{') || !l.contains('('))
            .any(|l| declared.is_match(l))
    });
}
