//! Language-independent intermediate representation consumed by the taint engine.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Lang {
    Go,
    Java,
    Python,
    JavaScript,
    Php,
    C,
    Cpp,
    CSharp,
    Rust,
    Kotlin,
}

impl Lang {
    pub const ALL: [Lang; 10] = [
        Lang::Go,
        Lang::Java,
        Lang::Python,
        Lang::JavaScript,
        Lang::Php,
        Lang::C,
        Lang::Cpp,
        Lang::CSharp,
        Lang::Rust,
        Lang::Kotlin,
    ];

    /// Identifier used by rule files and the API.
    pub fn id(self) -> &'static str {
        match self {
            Lang::Go => "go",
            Lang::Java => "java",
            Lang::Python => "python",
            Lang::JavaScript => "javascript",
            Lang::Php => "php",
            Lang::C => "c",
            Lang::Cpp => "cpp",
            Lang::CSharp => "csharp",
            Lang::Rust => "rust",
            Lang::Kotlin => "kotlin",
        }
    }

    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            Lang::Go => &["go"],
            Lang::Java => &["java"],
            Lang::Python => &["py"],
            Lang::JavaScript => &["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"],
            Lang::Php => &["php", "phtml"],
            Lang::C => &["c", "h"],
            Lang::Cpp => &["cpp", "cc", "cxx", "hpp", "hh"],
            Lang::CSharp => &["cs"],
            Lang::Rust => &["rs"],
            Lang::Kotlin => &["kt", "kts"],
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Lang::Go => "Go",
            Lang::Java => "Java",
            Lang::Python => "Python",
            Lang::JavaScript => "JavaScript/TypeScript",
            Lang::Php => "PHP",
            Lang::C => "C",
            Lang::Cpp => "C++",
            Lang::CSharp => "C#",
            Lang::Rust => "Rust",
            Lang::Kotlin => "Kotlin",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Expr {
    Ident(String),
    Field(Box<Expr>, String),
    Call(Box<Call>),
    /// Keyword argument (`shell=True`).
    Kw(String, Box<Expr>),
    /// A literal, carrying its source text.
    Lit(String),
    /// Any expression whose value derives from all of its parts.
    Union(Vec<Expr>),
    /// List/array literal.
    List(Vec<Expr>),
    /// `&x`: the callee may write into `x`.
    Addr(Box<Expr>),
    Closure(Box<Func>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Call {
    pub recv: Option<Expr>,
    pub name: String,
    pub args: Vec<Expr>,
    pub line: usize,
    pub is_new: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Stmt {
    Assign {
        targets: Vec<Expr>,
        values: Vec<Expr>,
        /// `+=` and friends keep the previous taint.
        augment: bool,
        decl_type: Option<String>,
        line: usize,
    },
    Expr(Expr),
    Return(Vec<Expr>, usize),
    /// Alternative branches; control may also skip all of them when `exhaustive` is false.
    Branch {
        branches: Vec<Vec<Stmt>>,
        exhaustive: bool,
    },
    Loop(Vec<Stmt>),
    /// Control only continues when `var` passed a check that neutralizes `mask`.
    Guard {
        var: String,
        mask: u64,
        /// The check only holds for a canonicalized path.
        needs_normalized: bool,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub ty: Option<String>,
    /// Set when the framework binds this parameter from the request.
    pub source: Option<String>,
    pub line: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Func {
    pub name: String,
    pub class: Option<String>,
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
    pub line: usize,
    pub ret_type: Option<String>,
    /// Invoked by a framework (route handler, message listener).
    pub entry: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Module {
    pub path: String,
    pub lang: Lang,
    /// Local alias -> canonical import path (`exec` -> `os/exec`).
    pub imports: HashMap<String, String>,
    pub funcs: Vec<Func>,
    /// Methods declared without a body; calls to them stay external.
    pub declarations: Vec<Func>,
    /// (class, field) -> declared type.
    #[serde(with = "crate::cache::pairs")]
    pub fields: HashMap<(String, String), String>,
    /// class -> implemented interfaces / base classes.
    pub supertypes: HashMap<String, Vec<String>>,
    /// Classes a container instantiates and injects (Spring, NestJS).
    pub beans: HashSet<String>,
    /// Functions a framework calls to build a handler's arguments (`Depends`).
    pub providers: HashSet<String>,
    /// (mapper class, method) -> (`@Param` name, parameter).
    #[serde(with = "crate::cache::pairs")]
    pub sql_aliases: HashMap<(String, String), Vec<(String, String)>>,
    /// Weak algorithms chosen through a constant: (line, pattern rule id).
    #[serde(deserialize_with = "rule_ids")]
    pub weak: Vec<(usize, &'static str)>,
}

/// Weak entries name a built-in pattern rule.
fn rule_ids<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(usize, &'static str)>, D::Error> {
    Vec::<(usize, String)>::deserialize(d)?
        .into_iter()
        .map(|(line, id)| {
            crate::patterns::builtin()
                .iter()
                .find(|r| r.id == id)
                .map(|r| (line, r.id.as_str()))
                .ok_or_else(|| serde::de::Error::custom("unknown rule"))
        })
        .collect()
}
