//! Configuration auditing for Dockerfiles, Kubernetes manifests and Terraform.

use crate::{Category, Finding, Severity};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use tree_sitter::{Node, Parser};

const MAX_DEPTH: usize = 64;

pub struct Rule {
    pub id: &'static str,
    /// `dockerfile`, `kubernetes` or `terraform`.
    pub target: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub cwe: &'static str,
    pub remediation: &'static str,
}

macro_rules! rules {
    ($($id:literal, $target:literal, $severity:ident, $cwe:literal, $title:literal, $fix:literal;)*) => {
        pub const RULES: &[Rule] = &[$(Rule {
            id: $id,
            target: $target,
            title: $title,
            severity: Severity::$severity,
            cwe: $cwe,
            remediation: $fix,
        }),*];
    };
}

rules! {
    "iac/docker-root-user", "dockerfile", Medium, "CWE-250", "容器以 root 身份运行", "创建普通用户，并在最终阶段用 USER 切换。";
    "iac/docker-latest", "dockerfile", Low, "CWE-1104", "基础镜像未固定版本", "固定镜像版本或摘要。";
    "iac/docker-curl-pipe", "dockerfile", High, "CWE-494", "构建时直接执行远程脚本", "下载后校验摘要再执行。";
    "iac/docker-env-secret", "dockerfile", High, "CWE-798", "ENV / ARG 中写入密钥", "用构建密钥 (--secret) 或运行时注入，不要写进镜像。";
    "iac/docker-add-url", "dockerfile", Medium, "CWE-494", "ADD 直接拉取远程文件", "改用下载后校验摘要，或使用 ADD --checksum。";
    "iac/docker-chmod-777", "dockerfile", Medium, "CWE-732", "文件权限过宽 (777)", "只授予运行所需的最小权限。";
    "iac/k8s-privileged", "kubernetes", Critical, "CWE-250", "特权容器", "移除 privileged: true。";
    "iac/k8s-host-namespace", "kubernetes", High, "CWE-653", "共享宿主机命名空间", "关闭 hostNetwork / hostPID / hostIPC。";
    "iac/k8s-run-as-root", "kubernetes", Medium, "CWE-250", "未强制以非 root 运行", "设置 runAsNonRoot: true，并使用非 0 的 runAsUser。";
    "iac/k8s-no-limits", "kubernetes", Low, "CWE-770", "缺少 CPU / 内存限制", "在 resources.limits 中同时设置 cpu 和 memory。";
    "iac/k8s-writable-rootfs", "kubernetes", Low, "CWE-732", "根文件系统可写", "设置 readOnlyRootFilesystem: true。";
    "iac/k8s-capabilities", "kubernetes", High, "CWE-250", "添加了危险的 Linux capability", "drop: [ALL]，仅按需添加低风险能力。";
    "iac/tf-public-s3", "terraform", High, "CWE-284", "S3 存储桶可公开访问", "使用 private ACL，并开启全部 public access block。";
    "iac/tf-open-ingress", "terraform", Critical, "CWE-284", "管理或数据库端口向公网开放", "把来源限制到可信网段。";
    "iac/tf-unencrypted", "terraform", Medium, "CWE-311", "存储未启用加密", "开启 storage_encrypted / encrypted 或服务端加密配置。";
    "iac/tf-hardcoded-credential", "terraform", High, "CWE-798", "Terraform 中硬编码凭据", "改用变量、密钥管理服务或环境变量注入。";
}

struct Hit {
    rule: &'static str,
    line: usize,
    message: String,
}

#[derive(Default)]
struct Hits {
    found: Vec<Hit>,
    /// Literal credentials, to be masked wherever they are stored.
    secrets: Vec<String>,
}

impl Hits {
    fn add(&mut self, rule: &'static str, line: usize, message: impl Into<String>) {
        self.found.push(Hit {
            rule,
            line,
            message: message.into(),
        });
    }

    fn secret(&mut self, rule: &'static str, line: usize, name: &str, value: &str) {
        if value.len() >= 4 {
            self.secrets.push(value.to_string());
        }
        self.add(rule, line, format!("{name} 直接写入了凭据明文。"));
    }
}

fn is_dockerfile(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == "Dockerfile" || name.ends_with(".Dockerfile") || name.starts_with("Dockerfile.")
}

fn secret_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(password|passwd|secret|secret_key|secret_string|access_key|api_?key|token|private_key)$",
        )
        .expect("secret name regex")
    })
    .is_match(name)
}

fn literal_secret(value: &str) -> bool {
    !value.is_empty() && !value.contains('$') && !value.starts_with('<') && value != "changeme"
}

/// Splits on blanks, keeping quoted values together.
fn words(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote = None;
    for c in text.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => out.push(String::new()),
            _ => out.last_mut().expect("never empty").push(c),
        }
    }
    out.retain(|w| !w.is_empty());
    out
}

/// Logical instructions as (first line, keyword, rest), with continuations joined.
fn instructions(text: &str) -> Vec<(usize, String, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut open = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        let body = t.strip_suffix('\\').unwrap_or(t);
        match out.last_mut() {
            Some((_, joined)) if open => {
                joined.push(' ');
                joined.push_str(body);
            }
            _ => out.push((i + 1, body.to_string())),
        }
        open = t.ends_with('\\');
    }
    out.into_iter()
        .map(|(line, s)| {
            let (k, rest) = s.split_once(char::is_whitespace).unwrap_or((&s, ""));
            (line, k.to_ascii_uppercase(), rest.trim().to_string())
        })
        .collect()
}

fn dockerfile(text: &str, hits: &mut Hits) {
    let pipe = Regex::new(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b").expect("regex");
    let chmod = Regex::new(r"\bchmod\b[^;&|]*\s(0?777|a\+rwx)\b|--chmod=0?777\b").expect("regex");
    let mut stages: Vec<String> = Vec::new();
    // line and name of the user the final stage runs as
    let mut base = None;
    let mut user: Option<(usize, String)> = None;
    for (line, keyword, rest) in instructions(text) {
        let args = words(&rest);
        match keyword.as_str() {
            "FROM" => {
                let mut values = args.iter().filter(|a| !a.starts_with("--"));
                let image = values.next().cloned().unwrap_or_default();
                let tagless = !image.rsplit('/').next().unwrap_or_default().contains(':');
                if image != "scratch"
                    && !stages.iter().any(|s| s.eq_ignore_ascii_case(&image))
                    && !image.contains(['@', '$'])
                    && (tagless || image.ends_with(":latest"))
                {
                    hits.add("iac/docker-latest", line, format!("{image} 未固定版本。"));
                }
                if let (Some(_), Some(name)) = (values.next(), values.next()) {
                    stages.push(name.clone());
                }
                base = Some(line);
                user = None;
            }
            "USER" => user = Some((line, args.first().cloned().unwrap_or_default())),
            "RUN" => {
                if pipe.is_match(&rest) {
                    hits.add("iac/docker-curl-pipe", line, "远程脚本未经校验直接执行。");
                }
                if chmod.is_match(&rest) {
                    hits.add("iac/docker-chmod-777", line, "任何用户都可改写这些文件。");
                }
            }
            "COPY" | "ADD" => {
                if keyword == "ADD"
                    && args
                        .iter()
                        .any(|a| a.starts_with("http://") || a.starts_with("https://"))
                    && !rest.contains("--checksum=")
                {
                    hits.add("iac/docker-add-url", line, "ADD 下载的内容没有完整性校验。");
                }
                if chmod.is_match(&rest) {
                    hits.add("iac/docker-chmod-777", line, "任何用户都可改写这些文件。");
                }
            }
            "ENV" | "ARG" => {
                let pairs: Vec<(&str, &str)> = match args.first() {
                    Some(first) if keyword == "ENV" && !first.contains('=') => args
                        .get(1)
                        .map(|v| (first.as_str(), v.as_str()))
                        .into_iter()
                        .collect(),
                    _ => args.iter().filter_map(|a| a.split_once('=')).collect(),
                };
                for (name, value) in pairs {
                    if secret_name(name) && literal_secret(value) {
                        hits.secret("iac/docker-env-secret", line, name, value);
                    }
                }
            }
            _ => {}
        }
    }
    let Some(from) = base else { return };
    match user {
        None => hits.add(
            "iac/docker-root-user",
            from,
            "最终阶段没有 USER 指令，容器默认以 root 运行。",
        ),
        Some((line, name)) => {
            if matches!(name.split(':').next(), Some("root" | "0")) {
                hits.add("iac/docker-root-user", line, "最终阶段以 root 用户运行。");
            }
        }
    }
}

fn parse(language: tree_sitter::Language, text: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    parser.parse(text, None)
}

fn named(n: Node) -> Vec<Node> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor).collect()
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    ['"', '\'']
        .iter()
        .find_map(|&q| s.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(s)
}

enum Yaml {
    Map(Vec<(String, usize, Yaml)>),
    Seq(Vec<(usize, Yaml)>),
    Scalar(String),
}

impl Yaml {
    fn entry(&self, key: &str) -> Option<(usize, &Yaml)> {
        match self {
            Yaml::Map(m) => m.iter().find(|e| e.0 == key).map(|e| (e.1, &e.2)),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Yaml> {
        self.entry(key).map(|e| e.1)
    }

    fn items(&self) -> &[(usize, Yaml)] {
        match self {
            Yaml::Seq(s) => s,
            _ => &[],
        }
    }

    fn str(&self) -> &str {
        match self {
            Yaml::Scalar(s) => s,
            _ => "",
        }
    }

    fn is_true(&self) -> bool {
        self.str().eq_ignore_ascii_case("true")
    }
}

fn content(n: Node) -> Option<Node> {
    named(n)
        .into_iter()
        .find(|c| !matches!(c.kind(), "comment" | "anchor" | "tag"))
}

fn yaml(n: Node, text: &str, depth: usize) -> Yaml {
    if depth > MAX_DEPTH {
        return Yaml::Scalar(String::new());
    }
    match n.kind() {
        "block_node" | "flow_node" | "document" | "block_sequence_item" => content(n)
            .map(|c| yaml(c, text, depth + 1))
            .unwrap_or_else(|| Yaml::Scalar(String::new())),
        "block_mapping" | "flow_mapping" => Yaml::Map(
            named(n)
                .into_iter()
                .filter_map(|pair| {
                    let key = pair.child_by_field_name("key")?;
                    let value = pair
                        .child_by_field_name("value")
                        .map(|v| yaml(v, text, depth + 1))
                        .unwrap_or_else(|| Yaml::Scalar(String::new()));
                    let key_text = unquote(&text[key.byte_range()]).to_string();
                    Some((key_text, key.start_position().row + 1, value))
                })
                .collect(),
        ),
        "block_sequence" | "flow_sequence" => Yaml::Seq(
            named(n)
                .into_iter()
                .filter(|c| c.kind() != "comment")
                .map(|c| (c.start_position().row + 1, yaml(c, text, depth + 1)))
                .collect(),
        ),
        _ => Yaml::Scalar(unquote(&text[n.byte_range()]).to_string()),
    }
}

fn kubernetes(text: &str, hits: &mut Hits) {
    if !text.contains("apiVersion") {
        return;
    }
    let Some(tree) = parse(tree_sitter_yaml::LANGUAGE.into(), text) else {
        return;
    };
    for document in named(tree.root_node()) {
        if document.kind() == "document" {
            resource(
                &yaml(document, text, 0),
                document.start_position().row + 1,
                hits,
            );
        }
    }
}

fn resource(doc: &Yaml, line: usize, hits: &mut Hits) {
    if doc.get("apiVersion").is_none() {
        return;
    }
    let path: &[&str] = match doc.get("kind").map(Yaml::str) {
        Some("Pod") => &["spec"],
        Some(
            "Deployment"
            | "StatefulSet"
            | "DaemonSet"
            | "ReplicaSet"
            | "Job"
            | "ReplicationController",
        ) => &["spec", "template", "spec"],
        Some("CronJob") => &["spec", "jobTemplate", "spec", "template", "spec"],
        Some("List") => {
            for (line, item) in doc.get("items").map(Yaml::items).unwrap_or_default() {
                resource(item, *line, hits);
            }
            return;
        }
        _ => return,
    };
    let Some(pod) = path.iter().try_fold(doc, |node, key| node.get(key)) else {
        return;
    };
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if let Some((line, value)) = pod.entry(key) {
            if value.is_true() {
                hits.add("iac/k8s-host-namespace", line, format!("{key}: true"));
            }
        }
    }
    let pod_context = pod.get("securityContext");
    for list in ["initContainers", "containers"] {
        for (at, c) in pod.get(list).map(Yaml::items).unwrap_or_default() {
            let at = if *at == 0 { line } else { *at };
            let name = c.get("name").map(Yaml::str).unwrap_or("?");
            let context = c.get("securityContext");
            // container settings override the pod's
            let effective = |key: &str| {
                context
                    .and_then(|s| s.entry(key))
                    .or_else(|| pod_context.and_then(|s| s.entry(key)))
            };
            if let Some((line, v)) = context.and_then(|s| s.entry("privileged")) {
                if v.is_true() {
                    hits.add(
                        "iac/k8s-privileged",
                        line,
                        format!("容器 {name} 以特权模式运行。"),
                    );
                }
            }
            let uid = effective("runAsUser");
            let non_root = effective("runAsNonRoot").is_some_and(|(_, v)| v.is_true());
            match uid {
                Some((line, v)) if v.str() == "0" => hits.add(
                    "iac/k8s-run-as-root",
                    line,
                    format!("容器 {name} 指定了 runAsUser: 0。"),
                ),
                None if !non_root => hits.add(
                    "iac/k8s-run-as-root",
                    at,
                    format!("容器 {name} 未设置 runAsNonRoot。"),
                ),
                _ => {}
            }
            let limits = c.get("resources").and_then(|r| r.get("limits"));
            let missing: Vec<&str> = ["cpu", "memory"]
                .into_iter()
                .filter(|k| limits.is_none_or(|l| l.get(k).is_none()))
                .collect();
            // init containers run once and are commonly left unbounded
            if list == "containers" && !missing.is_empty() {
                hits.add(
                    "iac/k8s-no-limits",
                    at,
                    format!("容器 {name} 缺少 {} 限制。", missing.join(" / ")),
                );
            }
            if !context
                .and_then(|s| s.get("readOnlyRootFilesystem"))
                .is_some_and(Yaml::is_true)
            {
                hits.add(
                    "iac/k8s-writable-rootfs",
                    at,
                    format!("容器 {name} 未设置 readOnlyRootFilesystem: true。"),
                );
            }
            let added = context
                .and_then(|s| s.get("capabilities"))
                .and_then(|s| s.get("add"));
            for (line, cap) in added.map(Yaml::items).unwrap_or_default() {
                let cap = cap.str().trim_start_matches("CAP_");
                if matches!(cap, "SYS_ADMIN" | "NET_ADMIN" | "ALL") {
                    hits.add(
                        "iac/k8s-capabilities",
                        *line,
                        format!("容器 {name} 添加了 {cap}。"),
                    );
                }
            }
        }
    }
}

struct Block {
    kind: String,
    labels: Vec<String>,
    line: usize,
    /// Name, raw expression text, line.
    attrs: Vec<(String, String, usize)>,
    blocks: Vec<Block>,
}

impl Block {
    fn attr(&self, name: &str) -> Option<(&str, usize)> {
        self.attrs
            .iter()
            .find(|a| a.0 == name)
            .map(|a| (a.1.as_str(), a.2))
    }

    fn value(&self, name: &str) -> &str {
        self.attr(name).map(|a| unquote(a.0)).unwrap_or_default()
    }

    fn children<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Block> {
        self.blocks.iter().filter(move |b| b.kind == kind)
    }
}

fn fill(block: &mut Block, body: Node, text: &str, depth: usize) {
    for n in named(body) {
        let parts = named(n);
        match n.kind() {
            "attribute" => {
                if let [name, value] = parts[..] {
                    block.attrs.push((
                        text[name.byte_range()].to_string(),
                        text[value.byte_range()].to_string(),
                        n.start_position().row + 1,
                    ));
                }
            }
            "block" if depth < MAX_DEPTH => {
                let mut child = Block {
                    kind: String::new(),
                    labels: vec![],
                    line: n.start_position().row + 1,
                    attrs: vec![],
                    blocks: vec![],
                };
                for part in parts {
                    match part.kind() {
                        "identifier" if child.kind.is_empty() => {
                            child.kind = text[part.byte_range()].to_string()
                        }
                        "identifier" | "string_lit" => child
                            .labels
                            .push(unquote(&text[part.byte_range()]).to_string()),
                        "body" => fill(&mut child, part, text, depth + 1),
                        _ => {}
                    }
                }
                block.blocks.push(child);
            }
            _ => {}
        }
    }
}

fn terraform_file(text: &str) -> Block {
    let mut root = Block {
        kind: String::new(),
        labels: vec![],
        line: 1,
        attrs: vec![],
        blocks: vec![],
    };
    if let Some(tree) = parse(tree_sitter_hcl::LANGUAGE.into(), text) {
        for body in named(tree.root_node()) {
            if body.kind() == "body" {
                fill(&mut root, body, text, 0);
            }
        }
    }
    root
}

/// Administrative and database ports.
const SENSITIVE_PORTS: &[u32] = &[22, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 27017];

fn open_ingress(rule: &Block, hits: &mut Hits) {
    let open = ["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"]
        .iter()
        .filter_map(|k| rule.attr(k))
        .find(|(v, _)| v.contains("\"0.0.0.0/0\"") || v.contains("\"::/0\""));
    let Some((_, line)) = open else { return };
    let protocol = match rule.value("protocol") {
        "" => rule.value("ip_protocol"),
        p => p,
    };
    let port = |name: &str| rule.value(name).parse::<u32>().ok();
    let exposed: Vec<String> = match (port("from_port"), port("to_port")) {
        _ if protocol == "-1" => vec!["全部".into()],
        (Some(from), Some(to)) => SENSITIVE_PORTS
            .iter()
            .filter(|p| (from..=to).contains(p))
            .map(u32::to_string)
            .collect(),
        _ => vec![],
    };
    if !exposed.is_empty() {
        hits.add(
            "iac/tf-open-ingress",
            line,
            format!("公网 (0.0.0.0/0) 可访问端口 {}。", exposed.join("、")),
        );
    }
}

fn credentials(block: &Block, hits: &mut Hits) {
    let variable = block.kind == "variable" && block.labels.first().is_some_and(|l| secret_name(l));
    for (name, raw, line) in &block.attrs {
        let quoted = raw.starts_with('"') && raw.ends_with('"');
        let value = unquote(raw);
        if quoted && literal_secret(value) && (secret_name(name) || variable && name == "default") {
            hits.secret("iac/tf-hardcoded-credential", *line, name, value);
        }
    }
    for child in &block.blocks {
        credentials(child, hits);
    }
}

/// `encrypted_buckets` names the buckets configured by a separate encryption resource.
fn terraform(root: &Block, encrypted_buckets: &str, hits: &mut Hits) {
    credentials(root, hits);
    for r in root.children("resource") {
        let [kind, name] = &r.labels[..] else {
            continue;
        };
        match kind.as_str() {
            "aws_s3_bucket" | "aws_s3_bucket_acl" => {
                if let Some((v, line)) = r.attr("acl") {
                    if matches!(unquote(v), "public-read" | "public-read-write") {
                        hits.add("iac/tf-public-s3", line, format!("{name} 的 ACL 为 {v}。"));
                    }
                }
                let own = r
                    .blocks
                    .iter()
                    .any(|b| b.kind == "server_side_encryption_configuration");
                let separate = encrypted_buckets.contains(&format!("aws_s3_bucket.{name}."))
                    || r.attr("bucket")
                        .is_some_and(|(v, _)| encrypted_buckets.lines().any(|l| l == unquote(v)));
                if kind == "aws_s3_bucket" && !own && !separate {
                    hits.add(
                        "iac/tf-unencrypted",
                        r.line,
                        format!("存储桶 {name} 没有显式的服务端加密配置。"),
                    );
                }
            }
            "aws_s3_bucket_public_access_block" => {
                for (key, value, line) in &r.attrs {
                    if value == "false" {
                        hits.add("iac/tf-public-s3", *line, format!("{name}: {key} = false"));
                    }
                }
            }
            "aws_security_group" => {
                for rule in r.children("ingress") {
                    open_ingress(rule, hits);
                }
            }
            "aws_security_group_rule" if r.value("type") == "ingress" => open_ingress(r, hits),
            "aws_vpc_security_group_ingress_rule" => open_ingress(r, hits),
            "aws_db_instance" | "aws_rds_cluster" | "aws_ebs_volume" => {
                let key = if kind == "aws_ebs_volume" {
                    "encrypted"
                } else {
                    "storage_encrypted"
                };
                // replicas inherit encryption; variables cannot be judged
                if matches!(r.value(key), "" | "false") && r.attr("replicate_source_db").is_none() {
                    let line = r.attr(key).map_or(r.line, |a| a.1);
                    hits.add("iac/tf-unencrypted", line, format!("{name} 未启用 {key}。"));
                }
            }
            _ => {}
        }
    }
}

/// Findings, plus the literal credentials seen so that callers can mask them.
pub fn scan(files: &[(String, String)]) -> (Vec<Finding>, Vec<String>) {
    let terraform_files: BTreeMap<&str, Block> = files
        .iter()
        .filter(|(p, _)| p.ends_with(".tf"))
        .map(|(p, t)| (p.as_str(), terraform_file(t)))
        .collect();
    // `bucket = ...` of every separate encryption resource, one per line
    let encrypted: String = terraform_files
        .values()
        .flat_map(|f| f.children("resource"))
        .filter(|r| {
            r.labels.first().map(String::as_str)
                == Some("aws_s3_bucket_server_side_encryption_configuration")
        })
        .map(|r| format!("{}\n", r.value("bucket")))
        .collect();

    let mut out = Vec::new();
    let mut secrets = Vec::new();
    for (path, text) in files {
        let mut hits = Hits::default();
        if is_dockerfile(path) {
            dockerfile(text, &mut hits);
        } else if path.ends_with(".yaml") || path.ends_with(".yml") {
            kubernetes(text, &mut hits);
        } else if let Some(root) = terraform_files.get(path.as_str()) {
            terraform(root, &encrypted, &mut hits);
        }
        secrets.append(&mut hits.secrets);
        let lines: Vec<&str> = text.lines().collect();
        for hit in hits.found {
            let Some(rule) = RULES.iter().find(|r| r.id == hit.rule) else {
                continue;
            };
            out.push(Finding {
                fingerprint: String::new(),
                rule_id: rule.id.into(),
                category: Category::Iac,
                title: rule.title.into(),
                severity: rule.severity,
                cwe: rule.cwe.into(),
                owasp: "A05:2021".into(),
                file: path.clone(),
                line: hit.line,
                message: hit.message,
                remediation: rule.remediation.into(),
                snippet: crate::code_line(&lines, hit.line),
                trace: vec![],
                reachability: None,
                evidence: vec![],
                call_chain: vec![],
                incremental: false,
                infeasible: None,
            });
        }
    }
    (out, secrets)
}
