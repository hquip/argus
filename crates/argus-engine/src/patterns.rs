//! Line-oriented pattern rules for risky constructs that need no data flow.

use crate::{Category, Finding, Severity};
use regex::Regex;

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub cwe: &'static str,
    pub owasp: &'static str,
    /// File extensions, or `Dockerfile`.
    pub files: &'static [&'static str],
    pub pattern: &'static str,
    pub remediation: &'static str,
}

const JS: &[&str] = &["js", "jsx", "ts", "tsx", "mjs", "cjs"];
const CODE: &[&str] = &["go", "java", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs"];

macro_rules! rule {
    ($id:literal, $title:literal, $sev:ident, $cwe:literal, $owasp:literal, $files:expr, $pattern:expr, $fix:literal) => {
        Rule {
            id: $id,
            title: $title,
            severity: Severity::$sev,
            cwe: $cwe,
            owasp: $owasp,
            files: $files,
            pattern: $pattern,
            remediation: $fix,
        }
    };
}

pub const RULES: &[Rule] = &[
    rule!(
        "pattern/weak-hash",
        "使用弱哈希算法 (MD5/SHA-1)",
        Medium,
        "CWE-327",
        "A02:2021",
        CODE,
        r#"\b(md5|sha1)\.(New|Sum)\b|MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"|hashlib\.(md5|sha1)\(|createHash\(\s*['"](md5|sha1)['"]"#,
        "安全用途请使用 SHA-256 及以上；口令存储使用 bcrypt/argon2。"
    ),
    rule!(
        "pattern/weak-cipher",
        "使用弱加密算法或 ECB 模式",
        High,
        "CWE-327",
        "A02:2021",
        CODE,
        r#"Cipher\.getInstance\(\s*"(DES|DESede|RC4|AES/ECB|AES")|\bdes\.NewCipher\b|\brc4\.NewCipher\b|DES\.new\(|MODE_ECB|createCipher(iv)?\(\s*['"](des|rc4|aes-\d+-ecb)"#,
        "使用 AES-GCM 或 ChaCha20-Poly1305。"
    ),
    rule!(
        "pattern/tls-verify-disabled",
        "关闭了 TLS 证书校验",
        High,
        "CWE-295",
        "A02:2021",
        CODE,
        r#"InsecureSkipVerify:\s*true|verify\s*=\s*False|rejectUnauthorized:\s*false|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NODE_TLS_REJECT_UNAUTHORIZED"#,
        "保持证书校验开启；私有 CA 应加入信任链。"
    ),
    rule!(
        "pattern/insecure-random",
        "安全场景使用了可预测随机数",
        Medium,
        "CWE-338",
        "A02:2021",
        CODE,
        r#"(?i)(token|secret|password|session|nonce|otp|salt)\w*\s*(:=|=)\s*.*(math\.Random\(|Math\.random\(|new Random\(|rand\.(Intn|Int63|Int31|Int)\(|random\.(random|randint|choice)\()"#,
        "使用 crypto/rand、SecureRandom、secrets 或 crypto.randomBytes。"
    ),
    rule!(
        "pattern/cors-wildcard",
        "CORS 允许任意来源",
        Medium,
        "CWE-942",
        "A05:2021",
        CODE,
        r#"Access-Control-Allow-Origin["']\s*,\s*["']\*["']|@CrossOrigin\(\s*(origins\s*=\s*)?"\*"|AllowAllOrigins:\s*true|origin:\s*['"]\*['"]"#,
        "显式列出允许的来源。"
    ),
    rule!(
        "pattern/debug-enabled",
        "生产代码开启了调试模式",
        Medium,
        "CWE-489",
        "A05:2021",
        &["py"],
        r#"\.run\([^)]*debug\s*=\s*True|^DEBUG\s*=\s*True"#,
        "生产环境关闭 debug。"
    ),
    rule!(
        "pattern/react-dangerous-html",
        "直接注入 HTML (dangerouslySetInnerHTML)",
        Medium,
        "CWE-79",
        "A03:2021",
        JS,
        r#"dangerouslySetInnerHTML"#,
        "避免直接注入 HTML，或先用 DOMPurify 净化。"
    ),
    rule!(
        "pattern/xxe",
        "XML 解析器可能允许外部实体",
        Medium,
        "CWE-611",
        "A05:2021",
        &["java"],
        r#"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\(\)"#,
        "禁用 DTD 与外部实体 (disallow-doctype-decl)。"
    ),
    rule!(
        "pattern/docker-latest",
        "基础镜像未固定版本",
        Low,
        "CWE-1104",
        "A06:2021",
        &["Dockerfile"],
        r#"(?i)^FROM\s+(\S+:latest|[^\s:@$]+)(\s+AS\s+\S+)?\s*$"#,
        "固定镜像版本或摘要。"
    ),
    rule!(
        "pattern/docker-curl-pipe",
        "构建时直接执行远程脚本",
        High,
        "CWE-494",
        "A08:2021",
        &["Dockerfile"],
        r#"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b"#,
        "下载后校验摘要再执行。"
    ),
];

fn applies(rule: &Rule, path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    rule.files.iter().any(|f| {
        if *f == "Dockerfile" {
            name == "Dockerfile" || name.ends_with(".Dockerfile") || name.starts_with("Dockerfile.")
        } else {
            name.rsplit_once('.').is_some_and(|(_, e)| e == *f)
        }
    })
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    ["//", "#", "*", "/*", "<!--"]
        .iter()
        .any(|p| t.starts_with(p))
}

pub fn scan(files: &[(String, String)]) -> Vec<Finding> {
    let compiled: Vec<_> = RULES
        .iter()
        .map(|r| (r, Regex::new(r.pattern).expect("built-in rule regex")))
        .collect();
    let mut out = Vec::new();
    for (path, text) in files {
        let rules: Vec<_> = compiled.iter().filter(|(r, _)| applies(r, path)).collect();
        if rules.is_empty() {
            continue;
        }
        // names of earlier build stages are not images
        let stages: Vec<&str> = text
            .lines()
            .filter_map(|l| l.split_once(" AS ").or_else(|| l.split_once(" as ")))
            .map(|(_, s)| s.trim())
            .collect();
        for (i, line) in text.lines().enumerate() {
            if is_comment(line) {
                continue;
            }
            for (rule, re) in &rules {
                if !re.is_match(line) {
                    continue;
                }
                if rule.id == "pattern/docker-latest" {
                    let image = line.split_whitespace().nth(1).unwrap_or_default();
                    if image == "scratch" || stages.contains(&image) {
                        continue;
                    }
                }
                out.push(Finding {
                    fingerprint: String::new(),
                    rule_id: rule.id.into(),
                    category: Category::Pattern,
                    title: rule.title.into(),
                    severity: rule.severity,
                    cwe: rule.cwe.into(),
                    owasp: rule.owasp.into(),
                    file: path.clone(),
                    line: i + 1,
                    message: format!("匹配规则：{}", rule.title),
                    remediation: rule.remediation.into(),
                    snippet: line.trim().chars().take(300).collect(),
                    trace: vec![],
                });
            }
        }
    }
    out
}
