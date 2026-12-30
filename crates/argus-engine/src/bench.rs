//! Scores a scan against the OWASP Benchmark's expected results.

use crate::{scan, Options};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Score {
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    #[serde(rename = "fn")]
    pub missed: usize,
    pub tpr: f64,
    pub fpr: f64,
    pub precision: f64,
    pub youden: f64,
}

impl Score {
    fn add(&mut self, vulnerable: bool, reported: bool) {
        match (vulnerable, reported) {
            (true, true) => self.tp += 1,
            (true, false) => self.missed += 1,
            (false, true) => self.fp += 1,
            (false, false) => self.tn += 1,
        }
        let ratio = |a: usize, b: usize| if b == 0 { 0.0 } else { a as f64 / b as f64 };
        self.tpr = ratio(self.tp, self.tp + self.missed);
        self.fpr = ratio(self.fp, self.fp + self.tn);
        self.precision = ratio(self.tp, self.tp + self.fp);
        self.youden = self.tpr - self.fpr;
    }

    pub fn total(&self) -> usize {
        self.tp + self.fp + self.tn + self.missed
    }
}

/// Which test cases to score, by the parity of their number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Split {
    #[default]
    All,
    Odd,
    Even,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub categories: BTreeMap<String, Score>,
    /// Every scored case, including categories no rule covers.
    pub overall: Score,
    /// Unweighted mean over categories, as the Benchmark scorecard reports it.
    pub average_tpr: f64,
    pub average_fpr: f64,
    pub average_youden: f64,
    pub duration_ms: u64,
    /// `test category` for every false positive and false negative.
    pub false_positives: Vec<String>,
    pub false_negatives: Vec<String>,
}

/// `suite` is a BenchmarkJava checkout: `expectedresults-*.csv` next to `src/`.
pub fn run(suite: &Path, split: Split) -> std::io::Result<Report> {
    run_with(suite, split, Options::default())
}

pub fn run_with(suite: &Path, split: Split, options: Options) -> std::io::Result<Report> {
    let invalid = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.to_string());
    let expected = std::fs::read_dir(suite)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("expectedresults-") && n.ends_with(".csv"))
        })
        .ok_or_else(|| invalid("未找到 expectedresults-*.csv"))?;
    let expected = std::fs::read_to_string(expected)?;
    let result = scan(&suite.join("src"), options)?;
    let mut found: HashMap<&str, HashSet<&str>> = HashMap::new();
    for f in &result.findings {
        let name = f.file.rsplit('/').next().unwrap_or(&f.file);
        if let Some(test) = name.strip_suffix(".java") {
            found.entry(test).or_default().insert(&f.cwe);
        }
    }

    let mut report = Report {
        duration_ms: result.stats.duration_ms,
        ..Default::default()
    };
    for line in expected.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        let [test, category, vulnerable, cwe, ..] = fields[..] else {
            continue;
        };
        let number: usize = test
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .parse()
            .map_err(|_| invalid("用例名缺少编号"))?;
        let wanted = match split {
            Split::All => true,
            Split::Odd => number % 2 == 1,
            Split::Even => number.is_multiple_of(2),
        };
        if !wanted {
            continue;
        }
        let vulnerable = vulnerable == "true";
        let cwe = format!("CWE-{cwe}");
        let reported = found.get(test).is_some_and(|c| c.contains(cwe.as_str()));
        report
            .categories
            .entry(category.to_string())
            .or_default()
            .add(vulnerable, reported);
        report.overall.add(vulnerable, reported);
        match (vulnerable, reported) {
            (false, true) => report.false_positives.push(format!("{test} {category}")),
            (true, false) => report.false_negatives.push(format!("{test} {category}")),
            _ => {}
        }
    }
    let n = report.categories.len().max(1) as f64;
    report.average_tpr = report.categories.values().map(|s| s.tpr).sum::<f64>() / n;
    report.average_fpr = report.categories.values().map(|s| s.fpr).sum::<f64>() / n;
    report.average_youden = report.average_tpr - report.average_fpr;
    Ok(report)
}
