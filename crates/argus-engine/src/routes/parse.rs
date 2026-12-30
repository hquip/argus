//! A file with its comments removed, plus where its functions and classes are.

use crate::lower;
use tree_sitter::{Node, Parser};

use crate::cache::Cache;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Def {
    pub name: String,
    /// The enclosing class or impl, empty at top level.
    pub class: String,
    /// Annotations, decorators or attributes, without `@` or brackets.
    pub notes: Vec<String>,
    /// Everything before the body.
    pub header: String,
    pub line: usize,
    pub end_line: usize,
}

pub struct Source<'a> {
    pub path: &'a str,
    /// The text with comments blanked; offsets and lines are unchanged.
    pub code: String,
    /// `code` with the inside of strings blanked too, for matching brackets.
    pub mask: String,
    pub funcs: Vec<Def>,
    pub classes: Vec<Def>,
}

const FUNCTIONS: [&str; 9] = [
    "function_declaration",
    "function_definition",
    "method_declaration",
    "method_definition",
    "function_item",
    "function_expression",
    "arrow_function",
    "local_function_statement",
    "generator_function_declaration",
];
const CLASSES: [&str; 4] = [
    "class_declaration",
    "class_definition",
    "interface_declaration",
    "impl_item",
];

impl<'a> Source<'a> {
    pub fn cached(path: &'a str, text: &str, cache: Option<&Cache>) -> Option<Source<'a>> {
        let Some(cache) = cache else {
            return Source::parse(path, text);
        };
        lower::grammar(path)?;
        let key = cache.key([path.as_bytes(), text.as_bytes()]);
        if let Some((code, mask, funcs, classes)) = cache.get("routes", &key) {
            return Some(Source {
                path,
                code,
                mask,
                funcs,
                classes,
            });
        }
        let s = Source::parse(path, text)?;
        cache.put("routes", &key, &(&s.code, &s.mask, &s.funcs, &s.classes));
        Some(s)
    }

    pub fn parse(path: &'a str, text: &str) -> Option<Source<'a>> {
        let grammar = lower::grammar(path)?;
        let mut parser = Parser::new();
        parser.set_language(&grammar).ok()?;
        let tree = parser.parse(text, None)?;
        let mut code = text.as_bytes().to_vec();
        let mut strings = Vec::new();
        let mut funcs = Vec::new();
        let mut classes = Vec::new();
        let mut stack = vec![(tree.root_node(), String::new())];
        while let Some((node, mut class)) = stack.pop() {
            let kind = node.kind();
            if kind.contains("comment") {
                blank(&mut code, node.start_byte(), node.end_byte());
                continue;
            }
            if kind.contains("string") || kind == "regex" {
                if node.end_byte() - node.start_byte() > 2 {
                    strings.push((node.start_byte() + 1, node.end_byte() - 1));
                }
                continue;
            }
            if CLASSES.contains(&kind) {
                let name = node
                    .child_by_field_name("name")
                    .or_else(|| node.child_by_field_name("type"))
                    .map(|n| text[n.byte_range()].to_string())
                    .unwrap_or_default();
                classes.push(def(node, name.clone(), class.clone(), text));
                class = name;
            } else if FUNCTIONS.contains(&kind) {
                funcs.push(def(node, name_of(node, text), class.clone(), text));
            }
            let mut cursor = node.walk();
            let children: Vec<Node> = node.children(&mut cursor).collect();
            for child in children.into_iter().rev() {
                stack.push((child, class.clone()));
            }
        }
        let code = String::from_utf8(code).ok()?;
        let mut mask = code.clone().into_bytes();
        for (a, b) in strings {
            blank(&mut mask, a, b);
        }
        Some(Source {
            path,
            code,
            mask: String::from_utf8(mask).ok()?,
            funcs,
            classes,
        })
    }

    pub fn ends(&self, ext: &[&str]) -> bool {
        self.path
            .rsplit_once('.')
            .is_some_and(|(_, e)| ext.contains(&e))
    }

    pub fn line_of(&self, offset: usize) -> usize {
        self.code.as_bytes()[..offset]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    }

    /// The bracket closing the one at `open`.
    pub fn close(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (i, b) in self.mask.bytes().enumerate().skip(open) {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The arguments of the call whose `(` is at `open`.
    pub fn args(&self, open: usize) -> Vec<&str> {
        let Some(end) = self.close(open) else {
            return Vec::new();
        };
        let mut depth = 0usize;
        let mut from = open + 1;
        let mut out = Vec::new();
        for i in open + 1..end {
            match self.mask.as_bytes()[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    out.push(self.code[from..i].trim());
                    from = i + 1;
                }
                _ => {}
            }
        }
        let last = self.code[from..end].trim();
        if !last.is_empty() {
            out.push(last);
        }
        out
    }

    /// Where the statement around `offset` begins and ends, skipping over
    /// bracketed groups.
    pub fn statement(&self, offset: usize) -> (usize, usize) {
        let bytes = self.mask.as_bytes();
        let mut depth = 0usize;
        let mut start = 0;
        for i in (0..offset).rev() {
            match bytes[i] {
                b')' | b']' | b'}' => depth += 1,
                b'(' | b'[' | b'{' if depth == 0 => {
                    start = i + 1;
                    break;
                }
                b'(' | b'[' | b'{' => depth -= 1,
                b';' | b',' if depth == 0 => {
                    start = i + 1;
                    break;
                }
                _ => {}
            }
        }
        depth = 0;
        let mut end = bytes.len();
        for (i, &b) in bytes.iter().enumerate().skip(offset) {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => {
                    end = i;
                    break;
                }
                b')' | b']' | b'}' => depth -= 1,
                b';' | b',' if depth == 0 => {
                    end = i;
                    break;
                }
                _ => {}
            }
        }
        (start, end)
    }
}

fn blank(bytes: &mut [u8], a: usize, b: usize) {
    for byte in &mut bytes[a..b] {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

fn name_of(node: Node, text: &str) -> String {
    let named = node.child_by_field_name("name").or_else(|| {
        let parent = node.parent()?;
        match parent.kind() {
            "variable_declarator" => parent.child_by_field_name("name"),
            "assignment_expression" => {
                let left = parent.child_by_field_name("left")?;
                left.child_by_field_name("property").or(Some(left))
            }
            "pair" => parent.child_by_field_name("key"),
            _ => None,
        }
    });
    named
        .map(|n| text[n.byte_range()].to_string())
        .unwrap_or_default()
}

fn def(node: Node, name: String, class: String, text: &str) -> Def {
    let mut notes = Vec::new();
    let mut add = |n: Node| {
        let t = text[n.byte_range()].trim();
        let t = t.strip_prefix("#[").map_or(t, |t| t.trim_end_matches(']'));
        notes.push(t.trim_start_matches('@').to_string());
    };
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if matches!(child.kind(), "modifiers" | "attribute_list") {
            let mut inner = child.walk();
            for note in child.children(&mut inner) {
                if matches!(
                    note.kind(),
                    "annotation" | "marker_annotation" | "attribute"
                ) {
                    add(note);
                }
            }
        }
    }
    if let Some(parent) = node.parent() {
        if parent.kind() == "decorated_definition" {
            let mut inner = parent.walk();
            for note in parent.children(&mut inner) {
                if note.kind() == "decorator" {
                    add(note);
                }
            }
        }
    }
    let mut before = node.prev_sibling();
    while let Some(sibling) = before {
        match sibling.kind() {
            "attribute_item" => add(sibling),
            kind if kind.contains("comment") => {}
            _ => break,
        }
        before = sibling.prev_sibling();
    }
    let body = node
        .child_by_field_name("body")
        .map_or(node.end_byte(), |b| b.start_byte());
    Def {
        name,
        class,
        notes,
        header: text[node.start_byte()..body].to_string(),
        line: node
            .child_by_field_name("name")
            .unwrap_or(node)
            .start_position()
            .row
            + 1,
        end_line: node.end_position().row + 1,
    }
}

/// The contents of a string literal.
pub fn literal(expr: &str) -> Option<&str> {
    let t = expr
        .trim()
        .trim_start_matches(['r', 'f', 'b', '@', '$', '#']);
    let quote = t.chars().next().filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let inner = &t[1..];
    inner.find(quote).map(|end| &inner[..end])
}

/// Every string literal in `text`.
pub fn literals(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(['"', '\'', '`']) {
        let quote = rest.as_bytes()[start] as char;
        let inner = &rest[start + 1..];
        let Some(end) = inner.find(quote) else {
            break;
        };
        out.push(&inner[..end]);
        rest = &inner[end + 1..];
    }
    out
}

pub fn join(prefix: &str, path: &str) -> String {
    let parts: Vec<&str> = prefix
        .split('/')
        .chain(path.split('/'))
        .filter(|p| !p.is_empty())
        .collect();
    format!("/{}", parts.join("/"))
}

pub fn short(expr: &str) -> String {
    let flat = expr.split_whitespace().collect::<Vec<_>>().join(" ");
    match flat.char_indices().nth(80) {
        Some((i, _)) => format!("{}…", &flat[..i]),
        None => flat,
    }
}

pub fn stem(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.split('.').next().unwrap_or(name)
}

fn dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// The function a handler expression such as `users.list` or `C::show` names.
pub fn find<'s, 'a>(
    sources: &'s [Source<'a>],
    from: &Source,
    expr: &str,
) -> Option<(&'s Source<'a>, &'s Def)> {
    let mut parts: Vec<&str> = expr
        .split(['.', ':', '@', '\\', '/', '>', '-'])
        .filter(|p| !p.is_empty())
        .collect();
    let name = parts.pop()?;
    let qualifier = parts.last().copied().unwrap_or_default();
    let same = |a: &str, b: &str| {
        a.to_ascii_lowercase()
            .replace('_', "")
            .starts_with(&b.to_ascii_lowercase().replace('_', ""))
    };
    sources
        .iter()
        .filter(|s| s.path.rsplit('.').next() == from.path.rsplit('.').next())
        .flat_map(|s| s.funcs.iter().map(move |f| (s, f)))
        .filter(|(_, f)| f.name == name)
        .min_by_key(|(s, f)| {
            let package = stem(dir(s.path));
            let named = !qualifier.is_empty()
                && (same(&f.class, qualifier)
                    || same(stem(s.path), qualifier)
                    || package == qualifier);
            let shared = s
                .path
                .split('/')
                .zip(from.path.split('/'))
                .take_while(|(a, b)| a == b)
                .count();
            (
                !named,
                s.path != from.path,
                dir(s.path) != dir(from.path),
                std::cmp::Reverse(shared),
            )
        })
}
