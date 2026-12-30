//! Class-hierarchy analysis over bytecode: which methods that deserialization
//! runs on its own can reach a dangerous call. Static and read-only; nothing is
//! loaded, instantiated or serialized.

use super::classfile::{self, Reader};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{Cursor, Read};

const MAX_DEPTH: usize = 8;
const MAX_TARGETS: usize = 24;
const MAX_CHAINS: usize = 200;
const MAX_VISITS: usize = 2_000_000;
const MAX_CLASSES: usize = 60_000;
const MAX_BYTES: u64 = 512 * 1024 * 1024;

const ACC_STATIC: u16 = 0x0008;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainStep {
    pub class: String,
    pub method: String,
    /// The archive or directory entry the class was read from.
    pub origin: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chain {
    /// The method deserialization reaches on its own.
    pub entry: String,
    pub sink: String,
    pub category: String,
    pub severity: String,
    /// From the entry to the method that makes the dangerous call.
    pub steps: Vec<ChainStep>,
    pub remediation: String,
}

struct Call {
    fixed: bool,
    owner: String,
    name: String,
    desc: String,
}

struct Method {
    name: String,
    desc: String,
    access: u16,
    calls: Vec<Call>,
}

struct Type {
    parent: String,
    interfaces: Vec<String>,
    methods: Vec<Method>,
    origin: String,
}

#[derive(Default)]
pub struct Hierarchy {
    types: BTreeMap<String, Type>,
    bytes: u64,
    pub truncated: bool,
}

/// (sink kind, severity, advice)
fn sink(owner: &str, name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let found = match (owner, name) {
        ("java/lang/Runtime", "exec") | ("java/lang/ProcessBuilder", "start") => (
            "命令执行",
            "critical",
            "不要在反序列化可达的方法中启动进程；对反序列化入口设置白名单 ObjectInputFilter。",
        ),
        ("javax/naming/InitialContext" | "javax/naming/Context", "lookup")
        | ("javax/naming/directory/InitialDirContext", "lookup") => (
            "JNDI 查找",
            "critical",
            "查找名称应为常量；禁用远程类加载，并用白名单过滤反序列化类型。",
        ),
        ("javax/script/ScriptEngine", "eval") => (
            "脚本执行",
            "critical",
            "避免从对象状态取得脚本内容；对反序列化类型设置白名单。",
        ),
        ("java/lang/ClassLoader", "defineClass") => (
            "动态定义类",
            "critical",
            "禁止由可序列化对象携带字节码；对反序列化类型设置白名单。",
        ),
        ("java/lang/reflect/Method", "invoke")
        | ("java/lang/reflect/Constructor", "newInstance") => (
            "反射调用",
            "high",
            "反射目标应为固定集合，相关字段设为 transient 或在 readObject 中校验。",
        ),
        ("java/lang/Class", "forName") => (
            "按名称加载类",
            "medium",
            "类名应来自固定集合，不要取自反序列化后的字段。",
        ),
        ("java/io/FileOutputStream", "<init>") | ("java/nio/file/Files", "write") => (
            "文件写入",
            "medium",
            "反序列化回调中不要写文件；路径应固定并校验。",
        ),
        _ => return None,
    };
    Some(found)
}

/// Methods that `ObjectInputStream`, or a collection being rebuilt, calls.
fn magic(name: &str, desc: &str) -> bool {
    matches!(
        (name, desc),
        ("readObject", "(Ljava/io/ObjectInputStream;)V")
            | ("readObjectNoData", "()V")
            | ("readResolve", "()Ljava/lang/Object;")
            | ("readExternal", "(Ljava/io/ObjectInput;)V")
            | ("hashCode", "()I")
            | ("equals", "(Ljava/lang/Object;)Z")
            | ("toString", "()Ljava/lang/String;")
            | ("finalize", "()V")
    ) || name == "compareTo" && desc.ends_with(")I")
        || name == "compare" && desc.ends_with(")I")
}

fn dotted(name: &str) -> String {
    name.replace('/', ".")
}

fn instruction_length(code: &[u8], at: usize) -> Option<usize> {
    let word = |i: usize| -> Option<i64> {
        Some(i32::from_be_bytes(code.get(i..i + 4)?.try_into().ok()?).into())
    };
    let aligned = (at + 4) & !3;
    Some(match code[at] {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
        0x11 | 0x13 | 0x14 | 0x84 | 0x99..=0xa8 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => 3,
        0xc6 | 0xc7 => 3,
        0xc5 => 4,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0xc4 => {
            if code.get(at + 1) == Some(&0x84) {
                6
            } else {
                4
            }
        }
        0xaa => {
            let count = word(aligned + 8)? - word(aligned + 4)? + 1;
            aligned + 12 + usize::try_from(count).ok()?.checked_mul(4)? - at
        }
        0xab => {
            let count = usize::try_from(word(aligned + 4)?).ok()?;
            aligned + 8 + count.checked_mul(8)? - at
        }
        _ => 1,
    })
}

fn calls(class: &classfile::Class, code: &[u8]) -> Vec<Call> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < code.len() {
        if matches!(code[at], 0xb6..=0xb9) {
            let mut r = Reader::new(code);
            r.pos = at + 1;
            if let Some(index) = r.u2() {
                let (owner, name, desc) = class.member(index);
                out.push(Call {
                    fixed: matches!(code[at], 0xb7 | 0xb8),
                    owner: owner.into(),
                    name: name.into(),
                    desc: desc.into(),
                });
            }
        }
        match instruction_length(code, at) {
            Some(n) if n > 0 => at += n,
            _ => break,
        }
    }
    out
}

impl Hierarchy {
    /// Takes in a `.class`, or an archive with every class and library inside it.
    pub fn add(&mut self, origin: &str, data: &[u8]) {
        self.take(origin, data, 0);
    }

    fn take(&mut self, origin: &str, data: &[u8], depth: usize) {
        if data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
            self.class(origin, data);
            return;
        }
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else {
            return;
        };
        for i in 0..zip.len() {
            let Ok(mut entry) = zip.by_index(i) else {
                continue;
            };
            let name = entry.name().to_string();
            let nested = depth == 0 && (name.ends_with(".jar") || name.ends_with(".war"));
            if !(nested || name.ends_with(".class")) {
                continue;
            }
            let mut body = Vec::new();
            let limit = MAX_BYTES.saturating_sub(self.bytes);
            if (&mut entry).take(limit).read_to_end(&mut body).is_err() {
                continue;
            }
            self.bytes += body.len() as u64;
            if self.bytes >= MAX_BYTES {
                self.truncated = true;
                return;
            }
            if nested {
                self.take(&name, &body, depth + 1);
            } else {
                self.class(origin, &body);
            }
        }
    }

    fn class(&mut self, origin: &str, data: &[u8]) {
        if self.types.len() >= MAX_CLASSES {
            self.truncated = true;
            return;
        }
        let Some(class) = classfile::parse(data) else {
            return;
        };
        let methods = class
            .methods
            .iter()
            .map(|m| Method {
                name: m.name.clone(),
                desc: m.desc.clone(),
                access: m.access,
                calls: m
                    .code
                    .as_ref()
                    .map(|c| calls(&class, c.bytes))
                    .unwrap_or_default(),
            })
            .collect();
        self.types.entry(class.name.clone()).or_insert(Type {
            parent: class.parent.clone(),
            interfaces: class.interfaces.clone(),
            methods,
            origin: origin.to_string(),
        });
    }

    /// `name` and everything it extends or implements.
    fn supertypes<'a>(&'a self, name: &'a str) -> BTreeSet<&'a str> {
        let mut seen = BTreeSet::new();
        let mut queue = vec![name];
        while let Some(n) = queue.pop() {
            if !seen.insert(n) {
                continue;
            }
            if let Some(t) = self.types.get(n) {
                queue.push(&t.parent);
                queue.extend(t.interfaces.iter().map(String::as_str));
            }
        }
        seen
    }

    fn declared(&self, class: &str, name: &str, desc: &str) -> Option<usize> {
        self.types
            .get(class)?
            .methods
            .iter()
            .position(|m| m.name == name && m.desc == desc)
    }

    /// The method `class` runs for this signature, inherited ones included.
    fn lookup<'a>(&'a self, class: &'a str, name: &str, desc: &str) -> Option<(&'a str, usize)> {
        let mut at = class;
        for _ in 0..32 {
            if let Some(i) = self.declared(at, name, desc) {
                return Some((at, i));
            }
            at = &self.types.get(at)?.parent;
        }
        None
    }

    /// Chains from deserialization callbacks to dangerous calls, shortest first.
    pub fn chains(&self) -> Vec<Chain> {
        let mut subtypes: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut serializable = HashSet::new();
        for name in self.types.keys() {
            for s in self.supertypes(name) {
                if s != name {
                    subtypes.entry(s).or_default().push(name);
                }
                if matches!(
                    s,
                    "java/io/Serializable" | "java/io/Externalizable" | "java/lang/Throwable"
                ) {
                    serializable.insert(name.as_str());
                }
            }
        }
        let mut out = Vec::new();
        let mut visits = 0;
        for (name, class) in &self.types {
            if !serializable.contains(name.as_str()) {
                continue;
            }
            let handler = self
                .supertypes(name)
                .contains("java/lang/reflect/InvocationHandler");
            for (i, method) in class.methods.iter().enumerate() {
                let entry = magic(&method.name, &method.desc) || handler && method.name == "invoke";
                if !entry || method.access & ACC_STATIC != 0 {
                    continue;
                }
                self.search((name, i), &subtypes, &serializable, &mut visits, &mut out);
            }
        }
        out.sort_by_key(|c| {
            let rank = match c.severity.as_str() {
                "critical" => 0,
                "high" => 1,
                _ => 2,
            };
            (rank, c.steps.len(), c.entry.clone(), c.sink.clone())
        });
        out.truncate(MAX_CHAINS);
        out
    }

    fn search<'a>(
        &'a self,
        entry: (&'a str, usize),
        subtypes: &HashMap<&'a str, Vec<&'a str>>,
        serializable: &HashSet<&'a str>,
        visits: &mut usize,
        out: &mut Vec<Chain>,
    ) {
        type Node<'a> = (&'a str, usize);
        let mut parent: HashMap<Node, (Option<Node>, usize)> = HashMap::new();
        parent.insert(entry, (None, 0));
        let mut queue = VecDeque::from([entry]);
        let mut found = HashSet::new();
        while let Some(node @ (class, i)) = queue.pop_front() {
            *visits += 1;
            if *visits > MAX_VISITS {
                return;
            }
            let depth = parent[&node].1;
            for call in &self.types[class].methods[i].calls {
                let target = self
                    .supertypes(&call.owner)
                    .into_iter()
                    .find_map(|s| sink(s, &call.name));
                if let Some((category, severity, advice)) = target {
                    let called = format!("{}.{}", dotted(&call.owner), call.name);
                    if found.insert(category) {
                        let mut steps = Vec::new();
                        let mut at = Some(node);
                        while let Some((c, m)) = at {
                            steps.push(ChainStep {
                                class: dotted(c),
                                method: self.types[c].methods[m].name.clone(),
                                origin: self.types[c].origin.clone(),
                            });
                            at = parent[&(c, m)].0;
                        }
                        steps.reverse();
                        out.push(Chain {
                            entry: format!("{}.{}", steps[0].class, steps[0].method),
                            sink: called,
                            category: category.into(),
                            severity: severity.into(),
                            steps,
                            remediation: advice.into(),
                        });
                    }
                    continue;
                }
                if depth >= MAX_DEPTH {
                    continue;
                }
                let mut next: Vec<Node> = Vec::new();
                next.extend(self.lookup(&call.owner, &call.name, &call.desc));
                if !call.fixed {
                    // on a bare `Object` only what can arrive in the stream runs
                    let object = call.owner == "java/lang/Object";
                    let below: Box<dyn Iterator<Item = &str>> = if object {
                        Box::new(serializable.iter().copied())
                    } else {
                        Box::new(
                            subtypes
                                .get(call.owner.as_str())
                                .into_iter()
                                .flatten()
                                .copied(),
                        )
                    };
                    let mut overrides: Vec<Node> = below
                        .filter_map(|t| Some((t, self.declared(t, &call.name, &call.desc)?)))
                        .collect();
                    overrides.sort_unstable();
                    next.extend(overrides.into_iter().take(MAX_TARGETS));
                }
                for n in next {
                    parent.entry(n).or_insert_with(|| {
                        queue.push_back(n);
                        (Some(node), depth + 1)
                    });
                }
            }
        }
    }
}
