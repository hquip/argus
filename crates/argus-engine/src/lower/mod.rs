//! Tree-sitter parsing and lowering into [`crate::ir`].

mod clike;
mod fold;
pub mod frameworks;
mod go;
mod guard;
pub mod helpers;
mod java;
mod java_const;
mod js;
pub mod mybatis;
mod python;

use crate::ir::{Expr, Lang, Module, Stmt};
pub(crate) use fold::fold;
use std::collections::HashMap;
use tree_sitter::{Node, Parser};

/// Nesting beyond this is not lowered, which bounds recursion on hostile input.
const MAX_DEPTH: usize = 200;

pub fn language_of(path: &str) -> Option<Lang> {
    let ext = path.rsplit_once('.')?.1;
    Lang::ALL
        .into_iter()
        .find(|l| l.extensions().contains(&ext))
}

pub fn grammar(path: &str) -> Option<tree_sitter::Language> {
    let lang = language_of(path)?;
    Some(match lang {
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::JavaScript if path.ends_with("tsx") => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::JavaScript if path.ends_with("ts") => {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        }
        Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
    })
}

/// `props` are the project's `.properties` entries.
pub fn lower(path: &str, source: &str, props: &HashMap<String, String>) -> Option<Module> {
    let lang = language_of(path)?;
    let grammar = grammar(path)?;
    let mut parser = Parser::new();
    parser.set_language(&grammar).ok()?;
    let tree = parser.parse(source, None)?;
    let mut ctx = Ctx {
        src: source,
        depth: 0,
        props,
        consts: Default::default(),
        reflect: Default::default(),
        module: Module {
            path: path.to_string(),
            lang,
            imports: Default::default(),
            funcs: Vec::new(),
            declarations: Vec::new(),
            fields: Default::default(),
            supertypes: Default::default(),
            beans: Default::default(),
            providers: Default::default(),
            sql_aliases: Default::default(),
            weak: Vec::new(),
        },
    };
    let root = tree.root_node();
    match lang {
        Lang::Go => go::lower(&mut ctx, root),
        Lang::Java => java::lower(&mut ctx, root),
        Lang::Python => python::lower(&mut ctx, root),
        Lang::JavaScript => js::lower(&mut ctx, root),
        _ => clike::lower(&mut ctx, root),
    }
    Some(ctx.module)
}

pub(crate) struct Ctx<'s> {
    pub src: &'s str,
    pub depth: usize,
    pub module: Module,
    pub props: &'s HashMap<String, String>,
    /// Constant locals of the Java method being lowered.
    pub consts: HashMap<String, java_const::Const>,
    /// Java locals holding a `Class` or `Method` named by constants.
    pub reflect: HashMap<String, (String, Option<String>)>,
}

impl<'s> Ctx<'s> {
    pub fn text(&self, n: Node) -> &'s str {
        &self.src[n.byte_range()]
    }

    pub fn field_text(&self, n: Node, field: &str) -> Option<String> {
        n.child_by_field_name(field)
            .map(|c| self.text(c).to_string())
    }

    pub fn enter(&mut self) -> bool {
        self.depth += 1;
        self.depth <= MAX_DEPTH
    }

    pub fn leave(&mut self) {
        self.depth -= 1;
    }
}

pub(crate) fn line(n: Node) -> usize {
    n.start_position().row + 1
}

pub(crate) fn named(n: Node) -> Vec<Node> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment"))
        .collect()
}

pub(crate) fn union(mut parts: Vec<Expr>) -> Expr {
    match parts.len() {
        1 => parts.pop().unwrap(),
        _ => Expr::Union(parts),
    }
}

pub(crate) fn branch(branches: Vec<Vec<Stmt>>, exhaustive: bool) -> Stmt {
    Stmt::Branch {
        branches,
        exhaustive,
    }
}

/// The member named by a literal key, as in `m["id"]`.
pub(crate) fn key_of(key: &str) -> Option<String> {
    let inner = key
        .strip_prefix(['"', '\''])
        .and_then(|k| k.strip_suffix(['"', '\'']))?;
    (!inner.contains(['"', '\'', '$', '{', '\0'])).then(|| format!("[{inner}]"))
}

pub(crate) fn strip_quotes(s: &str) -> String {
    s.trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_string()
}
