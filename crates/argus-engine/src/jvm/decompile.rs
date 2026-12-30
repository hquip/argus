//! Rebuilds readable Java from a parsed class by running each method's
//! bytecode on a stack of expressions. Branches become `if`/`while` where they
//! nest; anything else is left as a comment.

use super::classfile::{self, Annotation, Class, Code, Const, Member, Reader, Value};
use std::collections::{BTreeMap, HashSet};

const STATIC: u16 = 0x0008;
const INTERFACE: u16 = 0x0200;
const ABSTRACT: u16 = 0x0400;
const SYNTHETIC: u16 = 0x1000;
const BRIDGE: u16 = 0x0040;
/// Longer expressions are bound to a variable, so that `dup` cannot blow up.
const MAX_EXPR: usize = 600;
const MAX_OUTPUT: usize = 900 * 1024;

#[derive(Default)]
struct Imports(BTreeMap<String, String>);

impl Imports {
    /// The name to write for an internal name like `java/util/List`.
    fn name(&mut self, internal: &str) -> String {
        if internal.starts_with('[') {
            return self.ty(internal);
        }
        let full = internal.replace('/', ".");
        let simple = full.rsplit('.').next().unwrap_or(&full).to_string();
        match self.0.get(&simple) {
            Some(known) if *known == full => simple,
            Some(_) => full,
            None => {
                self.0.insert(simple.clone(), full);
                simple
            }
        }
    }

    /// The type a descriptor such as `[Ljava/lang/String;` stands for.
    fn ty(&mut self, desc: &str) -> String {
        let dims = desc.len() - desc.trim_start_matches('[').len();
        let base = &desc[dims..];
        let name = match base.as_bytes().first() {
            Some(b'B') => "byte".into(),
            Some(b'C') => "char".into(),
            Some(b'D') => "double".into(),
            Some(b'F') => "float".into(),
            Some(b'I') => "int".into(),
            Some(b'J') => "long".into(),
            Some(b'S') => "short".into(),
            Some(b'Z') => "boolean".into(),
            Some(b'V') => "void".into(),
            Some(b'L') => self.name(base[1..].trim_end_matches(';')),
            _ => self.name(base),
        };
        name + &"[]".repeat(dims.min(255))
    }
}

/// Parameter and return descriptors of a method descriptor.
fn signature(desc: &str) -> (Vec<&str>, &str) {
    let Some((params, ret)) = desc.strip_prefix('(').and_then(|d| d.split_once(')')) else {
        return (Vec::new(), "V");
    };
    let mut out = Vec::new();
    let mut start = 0;
    let mut object = false;
    for (i, ch) in params.char_indices() {
        match ch {
            ';' if object => object = false,
            _ if object => continue,
            'L' => {
                object = true;
                continue;
            }
            '[' => continue,
            _ => {}
        }
        out.push(&params[start..i + ch.len_utf8()]);
        start = i + ch.len_utf8();
    }
    (out, ret)
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn constant(c: &Class, imports: &mut Imports, i: u16) -> (String, String) {
    let (text, ty) = match c.pool.get(i as usize) {
        Some(Const::Int(v)) => (v.to_string(), "int"),
        Some(Const::Float(v)) => (format!("{v:?}f"), "float"),
        Some(Const::Long(v)) => (format!("{v}L"), "long"),
        Some(Const::Double(v)) => (format!("{v:?}"), "double"),
        Some(Const::Str(s)) => (quote(c.utf8(*s)), "String"),
        Some(Const::Utf8(s)) => (quote(s), "String"),
        Some(Const::Class(n)) => (format!("{}.class", imports.name(c.utf8(*n))), "Class"),
        _ => ("null".into(), "Object"),
    };
    (text, ty.into())
}

fn element(c: &Class, imports: &mut Imports, v: &Value) -> String {
    match v {
        Value::Const(i) => constant(c, imports, *i).0,
        Value::Enum(ty, name) => format!("{}.{name}", imports.ty(ty)),
        Value::Class(desc) => format!("{}.class", imports.ty(desc)),
        Value::Annotation(a) => annotation(c, imports, a),
        Value::Array(items) => {
            let items: Vec<_> = items.iter().map(|v| element(c, imports, v)).collect();
            match items.as_slice() {
                [one] => one.clone(),
                _ => format!("{{{}}}", items.join(", ")),
            }
        }
    }
}

fn annotation(c: &Class, imports: &mut Imports, a: &Annotation) -> String {
    let name = imports.ty(&a.desc);
    let args: Vec<_> = a
        .values
        .iter()
        .map(|(key, v)| match key.as_str() {
            "value" if a.values.len() == 1 => element(c, imports, v),
            _ => format!("{key} = {}", element(c, imports, v)),
        })
        .collect();
    if args.is_empty() {
        format!("@{name}")
    } else {
        format!("@{name}({})", args.join(", "))
    }
}

fn modifiers(access: u16, method: bool) -> String {
    let mut out = String::new();
    for (bit, word) in [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (ABSTRACT, "abstract"),
        (STATIC, "static"),
        (0x0010, "final"),
    ] {
        if access & bit != 0 {
            out.push_str(word);
            out.push(' ');
        }
    }
    if method && access & 0x0100 != 0 {
        out.push_str("native ");
    }
    out
}

#[derive(Clone, Default)]
struct Expr {
    text: String,
    ty: String,
    /// Needs parentheses when used as an operand.
    compound: bool,
    /// Takes two stack slots.
    wide: bool,
    /// Copies of one allocation share an id until it is initialised.
    id: usize,
    /// Parts of a string being built, or elements of an array literal.
    parts: Option<Vec<String>>,
    /// Operands of a `long`/`float` comparison awaiting its branch.
    compare: Option<(String, String)>,
    call: bool,
}

impl Expr {
    fn new(text: impl Into<String>, ty: impl Into<String>) -> Expr {
        let ty = ty.into();
        Expr {
            text: text.into(),
            wide: ty == "long" || ty == "double",
            ty,
            ..Default::default()
        }
    }
    fn operand(&self) -> String {
        if self.compound {
            format!("({})", self.text)
        } else {
            self.text.clone()
        }
    }
}

struct Block {
    end: usize,
    /// Offset of the first instruction of the condition, to recognise loops.
    start: usize,
    line: usize,
    /// Condition and first value of a `?:`.
    ternary: Option<(String, Expr)>,
    cond: String,
}

struct Machine<'c, 'a> {
    class: &'c Class<'a>,
    imports: &'c mut Imports,
    code: &'c Code<'a>,
    /// Names and types of parameters by slot.
    params: BTreeMap<usize, (String, String)>,
    this: bool,
    declared: HashSet<String>,
    stack: Vec<Expr>,
    lines: Vec<String>,
    blocks: Vec<Block>,
    next_id: usize,
    statement_start: usize,
}

impl Machine<'_, '_> {
    fn emit(&mut self, text: impl AsRef<str>) {
        self.lines.push(format!(
            "{}{}",
            "    ".repeat(self.blocks.len().min(12)),
            text.as_ref()
        ));
    }

    fn pop(&mut self) -> Expr {
        self.stack
            .pop()
            .unwrap_or_else(|| Expr::new("null", "Object"))
    }

    fn push(&mut self, mut e: Expr) {
        if e.text.len() > MAX_EXPR {
            self.next_id += 1;
            let name = format!("tmp{}", self.next_id);
            self.emit(format!("{} {name} = {};", e.ty, e.text));
            e = Expr::new(name, e.ty);
        }
        self.stack.push(e);
    }

    fn value(&mut self, text: impl Into<String>, ty: impl Into<String>) {
        self.push(Expr::new(text, ty));
    }

    fn binary(&mut self, op: &str, ty: Option<&str>) {
        let (b, a) = (self.pop(), self.pop());
        let ty = ty.map_or_else(|| a.ty.clone(), str::to_string);
        let mut e = Expr::new(format!("{} {op} {}", a.operand(), b.operand()), ty);
        e.compound = true;
        self.push(e);
    }

    /// The name and type of the variable in `slot` at `pc`.
    fn local(&mut self, slot: usize, pc: usize, ty: &str) -> (String, String) {
        let found = self
            .code
            .locals
            .iter()
            .find(|l| l.slot == slot && (l.start..l.end).contains(&pc));
        if let Some(l) = found {
            return (l.name.clone(), self.imports.ty(&l.desc));
        }
        if slot == 0 && self.this {
            return ("this".into(), String::new());
        }
        self.params
            .get(&slot)
            .cloned()
            .unwrap_or_else(|| (format!("var{slot}"), ty.to_string()))
    }

    fn load(&mut self, slot: usize, pc: usize) {
        let (name, ty) = self.local(slot, pc, "Object");
        self.value(name, ty);
    }

    fn store(&mut self, slot: usize, next: usize) {
        let value = self.pop();
        // a variable's table entry starts right after its first store
        let (name, ty) = self.local(slot, next, &value.ty);
        let declare = !self.params.contains_key(&slot) && self.declared.insert(name.clone());
        if declare {
            let ty = if ty.is_empty() || ty == "null" {
                "Object"
            } else {
                &ty
            };
            self.emit(format!("{ty} {name} = {};", value.text));
        } else {
            self.emit(format!("{name} = {};", value.text));
        }
    }

    fn arguments(&mut self, desc: &str) -> Vec<Expr> {
        let (params, _) = signature(desc);
        let mut args: Vec<Expr> = params.iter().map(|_| self.pop()).collect();
        args.reverse();
        for (arg, ty) in args.iter_mut().zip(params) {
            if ty == "Z" && (arg.text == "0" || arg.text == "1") {
                arg.text = (arg.text == "1").to_string();
            }
        }
        args
    }

    fn invoke(&mut self, opcode: u8, index: u16) {
        let class = self.class;
        let (owner, name, desc) = class.member(index);
        let args = self.arguments(desc);
        let list = |args: &[Expr]| {
            args.iter()
                .map(|a| a.text.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let ret = self.imports.ty(signature(desc).1);
        let target = (opcode != 0xb8).then(|| self.pop());
        if name == "<init>" {
            let target = target.unwrap_or_default();
            if target.id != 0 {
                let mut built = Expr::new(
                    format!("new {}({})", target.ty, list(&args)),
                    target.ty.clone(),
                );
                built.call = true;
                if matches!(owner, "java/lang/StringBuilder" | "java/lang/StringBuffer") {
                    built.parts = Some(
                        args.iter()
                            .filter(|a| a.ty != "int")
                            .map(Expr::operand)
                            .collect(),
                    );
                }
                let mut used = false;
                for slot in self.stack.iter_mut().filter(|e| e.id == target.id) {
                    *slot = built.clone();
                    used = true;
                }
                if !used {
                    self.emit(format!("{};", built.text));
                }
            } else {
                let what = if owner == class.name { "this" } else { "super" };
                if !args.is_empty() || what == "this" {
                    self.emit(format!("{what}({});", list(&args)));
                }
            }
            return;
        }
        let builder = matches!(owner, "java/lang/StringBuilder" | "java/lang/StringBuffer");
        if let Some(t) = target.as_ref().filter(|t| builder && t.parts.is_some()) {
            let mut parts = t.parts.clone().unwrap_or_default();
            if name == "append" && args.len() == 1 {
                parts.push(args[0].operand());
                let mut next = t.clone();
                next.text = format!("{}.append({})", t.text, args[0].text);
                next.parts = Some(parts);
                self.push(next);
                return;
            }
            if name == "toString" && !parts.is_empty() {
                let mut joined = Expr::new(parts.join(" + "), "String");
                joined.compound = parts.len() > 1;
                self.push(joined);
                return;
            }
        }
        let call = format!("{name}({})", list(&args));
        let text = match &target {
            None if owner == class.name => call,
            None => format!("{}.{call}", self.imports.name(owner)),
            Some(t) if t.text == "this" && opcode == 0xb7 && owner != class.name => {
                format!("super.{call}")
            }
            Some(t) if t.text == "this" => call,
            Some(t) => format!("{}.{call}", t.operand()),
        };
        if ret == "void" {
            self.emit(format!("{text};"));
        } else {
            let mut e = Expr::new(text, ret);
            e.call = true;
            self.push(e);
        }
    }

    fn dynamic(&mut self, index: u16) {
        let class = self.class;
        let Some(Const::Dynamic(bootstrap, nt)) = class.pool.get(index as usize) else {
            return;
        };
        let (name, desc) = class.name_and_type(*nt);
        let args = self.arguments(desc);
        let ret = self.imports.ty(signature(desc).1);
        let (handle, fixed) = class
            .bootstraps
            .get(*bootstrap as usize)
            .map_or((0, &[][..]), |(h, a)| (*h, a.as_slice()));
        let factory = match class.pool.get(handle as usize) {
            Some(Const::Handle(member)) => class.member(*member).0,
            _ => "",
        };
        if factory.ends_with("StringConcatFactory") {
            let recipe = match fixed.first().and_then(|&i| class.pool.get(i as usize)) {
                Some(Const::Str(s)) => class.utf8(*s).to_string(),
                _ => "\u{1}".repeat(args.len()),
            };
            let mut parts = Vec::new();
            let mut literal = String::new();
            let (mut args, mut constants) = (args.iter(), fixed.iter().skip(1));
            for ch in recipe.chars() {
                let part = match ch {
                    '\u{1}' => args.next().map(Expr::operand),
                    '\u{2}' => constants
                        .next()
                        .map(|&i| constant(class, self.imports, i).0),
                    c => {
                        literal.push(c);
                        continue;
                    }
                };
                if !literal.is_empty() {
                    parts.push(quote(&std::mem::take(&mut literal)));
                }
                parts.extend(part);
            }
            if !literal.is_empty() {
                parts.push(quote(&literal));
            }
            if parts.first().is_some_and(|p| !p.starts_with('"')) {
                parts.insert(0, "\"\"".into());
            }
            let mut e = Expr::new(parts.join(" + "), "String");
            e.compound = true;
            self.push(e);
            return;
        }
        let lambda = factory.ends_with("LambdaMetafactory");
        let text = match fixed.get(1).and_then(|&i| class.pool.get(i as usize)) {
            Some(Const::Handle(member)) if lambda => {
                let (owner, method, _) = class.member(*member);
                format!("{}::{method}", self.imports.name(owner))
            }
            _ => format!(
                "{name}({})",
                args.iter()
                    .map(|a| a.text.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        self.value(text, ret);
    }

    /// Opens `if` around the fall-through code of a jump taken when `taken` holds.
    fn branch(&mut self, pc: usize, target: usize, cond: String, taken: String) {
        let fits = target > pc && self.blocks.last().is_none_or(|b| target <= b.end);
        if !fits {
            self.emit(format!("if ({taken}) {{ /* goto {target} */ }}"));
            return;
        }
        let line = self.lines.len();
        self.emit(format!("if ({cond}) {{"));
        self.blocks.push(Block {
            end: target,
            start: self.statement_start,
            line,
            ternary: None,
            cond,
        });
    }

    fn jump(&mut self, next: usize, target: usize) {
        let Some(block) = self.blocks.last() else {
            self.emit(format!("// goto {target}"));
            return;
        };
        if block.end != next {
            self.emit(format!("// goto {target}"));
        } else if target <= block.start {
            let line = block.line;
            if let Some(open) = self.lines.get_mut(line) {
                *open = open.replacen("if (", "while (", 1);
            }
        } else if target > next
            && self
                .blocks
                .len()
                .checked_sub(2)
                .is_none_or(|i| target <= self.blocks[i].end)
        {
            let Some(mut block) = self.blocks.pop() else {
                return;
            };
            block.end = target;
            match self.stack.pop() {
                Some(value) => {
                    if block.line < self.lines.len() {
                        self.lines.remove(block.line);
                    }
                    block.ternary = Some((block.cond.clone(), value));
                }
                None => self.emit("} else {"),
            }
            self.blocks.push(block);
        } else {
            self.emit(format!("// goto {target}"));
        }
    }

    fn close(&mut self, pc: usize) {
        while self.blocks.last().is_some_and(|b| b.end <= pc) {
            let Some(block) = self.blocks.pop() else {
                break;
            };
            match block.ternary {
                Some((cond, first)) => {
                    let second = self.pop();
                    let mut e = Expr::new(
                        format!("{cond} ? {} : {}", first.operand(), second.operand()),
                        first.ty,
                    );
                    e.compound = true;
                    self.push(e);
                }
                None => self.emit("}"),
            }
        }
    }

    fn convert(&mut self, ty: &str) {
        let a = self.pop();
        let mut e = Expr::new(format!("({ty}) {}", a.operand()), ty);
        e.compound = true;
        self.push(e);
    }

    /// Runs one instruction; `None` when the bytecode ends inside it.
    fn step(&mut self, r: &mut Reader) -> classfile::Parsed<()> {
        const TYPES: [&str; 4] = ["int", "long", "float", "double"];
        const MATH: [&str; 5] = ["+", "-", "*", "/", "%"];
        const COMPARE: [&str; 6] = ["==", "!=", "<", ">=", ">", "<="];
        const NEGATED: [&str; 6] = ["!=", "==", ">=", "<", "<=", ">"];
        let class = self.class;
        let pc = r.pos;
        if self.stack.is_empty() {
            self.statement_start = pc;
        }
        let op = r.u1()?;
        match op {
            0x00 => {}
            0x01 => self.value("null", "null"),
            0x02..=0x08 => self.value((i32::from(op) - 3).to_string(), "int"),
            0x09 | 0x0a => self.value(format!("{}L", op - 0x09), "long"),
            0x0b..=0x0d => self.value(format!("{}.0f", op - 0x0b), "float"),
            0x0e | 0x0f => self.value(format!("{}.0", op - 0x0e), "double"),
            0x10 => {
                let v = r.u1()? as i8;
                self.value(v.to_string(), "int");
            }
            0x11 => {
                let v = r.u2()? as i16;
                self.value(v.to_string(), "int");
            }
            0x12..=0x14 => {
                let i = if op == 0x12 {
                    u16::from(r.u1()?)
                } else {
                    r.u2()?
                };
                let (text, ty) = constant(class, self.imports, i);
                self.value(text, ty);
            }
            0x15..=0x19 => {
                let slot = r.u1()? as usize;
                self.load(slot, pc);
            }
            0x1a..=0x2d => self.load(usize::from((op - 0x1a) % 4), pc),
            0x2e..=0x35 => {
                let (i, a) = (self.pop(), self.pop());
                let ty = a.ty.strip_suffix("[]").unwrap_or("int").to_string();
                self.value(format!("{}[{}]", a.operand(), i.text), ty);
            }
            0x36..=0x3a => {
                let slot = r.u1()? as usize;
                self.store(slot, r.pos);
            }
            0x3b..=0x4e => self.store(usize::from((op - 0x3b) % 4), r.pos),
            0x4f..=0x56 => {
                let (v, i, a) = (self.pop(), self.pop(), self.pop());
                let literal = a.parts.is_some() && a.id != 0;
                if literal && self.stack.iter().any(|e| e.id == a.id) {
                    for slot in self.stack.iter_mut().filter(|e| e.id == a.id) {
                        let parts = slot.parts.get_or_insert_default();
                        parts.push(v.text.clone());
                        slot.text = format!("new {}{{{}}}", slot.ty, parts.join(", "));
                    }
                } else {
                    self.emit(format!("{}[{}] = {};", a.operand(), i.text, v.text));
                }
            }
            0x57 => {
                let e = self.pop();
                if e.call {
                    self.emit(format!("{};", e.text));
                }
            }
            0x58 => {
                let e = self.pop();
                if !e.wide {
                    self.pop();
                }
                if e.call {
                    self.emit(format!("{};", e.text));
                }
            }
            0x59..=0x5e => {
                // dup, dup_x1, dup_x2, dup2, dup2_x1, dup2_x2
                let slots = if op >= 0x5c { 2 } else { 1 };
                let skip = usize::from((op - 0x59) % 3);
                let take = |stack: &mut Vec<Expr>, mut slots: usize| {
                    let mut out = Vec::new();
                    while slots > 0 {
                        let Some(e) = stack.pop() else { break };
                        slots = slots.saturating_sub(if e.wide { 2 } else { 1 });
                        out.insert(0, e);
                    }
                    out
                };
                let top = take(&mut self.stack, slots);
                let under = take(&mut self.stack, skip);
                self.stack.extend(top.iter().cloned());
                self.stack.extend(under);
                self.stack.extend(top);
            }
            0x5f => {
                let (a, b) = (self.pop(), self.pop());
                self.stack.extend([a, b]);
            }
            0x60..=0x73 => self.binary(MATH[usize::from((op - 0x60) / 4)], None),
            0x74..=0x77 => {
                let a = self.pop();
                self.value(format!("-{}", a.operand()), a.ty);
            }
            0x78..=0x83 => self.binary(
                ["<<", ">>", ">>>", "&", "|", "^"][usize::from((op - 0x78) / 2)],
                None,
            ),
            0x84 => {
                let slot = r.u1()? as usize;
                let by = r.u1()? as i8;
                let (name, _) = self.local(slot, pc, "int");
                self.emit(format!("{name} += {by};"));
            }
            0x85..=0x90 => {
                let to = [
                    "long", "float", "double", "int", "float", "double", "int", "long", "double",
                    "int", "long", "float",
                ];
                self.convert(to[usize::from(op - 0x85)]);
            }
            0x91..=0x93 => self.convert(["byte", "char", "short"][usize::from(op - 0x91)]),
            0x94..=0x98 => {
                let (b, a) = (self.pop(), self.pop());
                let mut e = Expr::new("0", TYPES[0]);
                e.compare = Some((a.operand(), b.operand()));
                self.stack.push(e);
            }
            0x99..=0xa6 | 0xc6 | 0xc7 => {
                let target = pc.checked_add_signed(isize::from(r.u2()? as i16))?;
                let (i, a, b) = match op {
                    0x99..=0x9e => {
                        let a = self.pop();
                        let i = usize::from(op - 0x99);
                        match a.compare {
                            Some((x, y)) => (i, x, y),
                            None if a.ty == "boolean" && i < 2 => {
                                let (cond, taken) = (a.operand(), format!("!{}", a.operand()));
                                let (cond, taken) =
                                    if i == 0 { (cond, taken) } else { (taken, cond) };
                                self.branch(pc, target, cond, taken);
                                return Some(());
                            }
                            None => (i, a.operand(), "0".into()),
                        }
                    }
                    0x9f..=0xa6 => {
                        let (b, a) = (self.pop(), self.pop());
                        let i = usize::from(op - 0x9f);
                        (if i >= 6 { i - 6 } else { i }, a.operand(), b.operand())
                    }
                    _ => (usize::from(op - 0xc6), self.pop().operand(), "null".into()),
                };
                let cond = format!("{a} {} {b}", NEGATED[i]);
                let taken = format!("{a} {} {b}", COMPARE[i]);
                self.branch(pc, target, cond, taken);
            }
            0xa7 => {
                let target = pc.checked_add_signed(isize::from(r.u2()? as i16))?;
                self.jump(r.pos, target);
            }
            0xc8 => {
                let target = pc.checked_add_signed(r.u4()? as i32 as isize)?;
                self.jump(r.pos, target);
            }
            0xaa | 0xab => {
                r.take(3 - pc % 4)?;
                r.u4()?;
                let n = if op == 0xaa {
                    let (low, high) = (r.u4()? as i32, r.u4()? as i32);
                    usize::try_from(i64::from(high) - i64::from(low) + 1).ok()?
                } else {
                    (r.u4()? as usize).checked_mul(2)?
                };
                r.take(n.checked_mul(4)?)?;
                let on = self.pop();
                self.emit(format!("// switch ({})", on.text));
            }
            0xac..=0xb0 => {
                let v = self.pop();
                self.emit(format!("return {};", v.text));
                self.stack.clear();
            }
            0xb1 => self.emit("return;"),
            0xb2..=0xb5 => {
                let (owner, name, desc) = class.member(r.u2()?);
                let ty = self.imports.ty(desc);
                let value = (op == 0xb3 || op == 0xb5).then(|| self.pop());
                let object = (op >= 0xb4).then(|| self.pop());
                let path = match &object {
                    Some(o) => format!("{}.{name}", o.operand()),
                    None if owner == class.name => name.to_string(),
                    None => format!("{}.{name}", self.imports.name(owner)),
                };
                match value {
                    Some(v) => self.emit(format!("{path} = {};", v.text)),
                    None => self.value(path, ty),
                }
            }
            0xb6..=0xb8 => {
                let i = r.u2()?;
                self.invoke(op, i);
            }
            0xb9 => {
                let i = r.u2()?;
                r.u2()?;
                self.invoke(op, i);
            }
            0xba => {
                let i = r.u2()?;
                r.u2()?;
                self.dynamic(i);
            }
            0xbb => {
                let ty = self.imports.name(class.class_name(r.u2()?));
                self.next_id += 1;
                let mut e = Expr::new(format!("new {ty}()"), ty);
                e.id = self.next_id;
                self.stack.push(e);
            }
            0xbc..=0xbd => {
                let element = if op == 0xbc {
                    let code = r.u1()?;
                    [
                        "boolean", "char", "float", "double", "byte", "short", "int", "long",
                    ]
                    .get(usize::from(code.wrapping_sub(4)))?
                    .to_string()
                } else {
                    self.imports.name(class.class_name(r.u2()?))
                };
                let size = self.pop();
                let mut e = Expr::new(
                    format!("new {element}[{}]", size.text),
                    format!("{element}[]"),
                );
                // javac fills literals right after allocating them
                if self.code.bytes.get(r.pos) == Some(&0x59) {
                    self.next_id += 1;
                    e.id = self.next_id;
                    e.parts = Some(Vec::new());
                }
                self.push(e);
            }
            0xbe => {
                let a = self.pop();
                self.value(format!("{}.length", a.operand()), "int");
            }
            0xbf => {
                let e = self.pop();
                self.emit(format!("throw {};", e.text));
                self.stack.clear();
            }
            0xc0 => {
                let ty = self.imports.name(class.class_name(r.u2()?));
                self.convert(&ty);
            }
            0xc1 => {
                let ty = self.imports.name(class.class_name(r.u2()?));
                let a = self.pop();
                let mut e = Expr::new(format!("{} instanceof {ty}", a.operand()), "boolean");
                e.compound = true;
                self.push(e);
            }
            0xc2 | 0xc3 => {
                self.pop();
            }
            0xc4 => {
                let inner = r.u1()?;
                let slot = r.u2()? as usize;
                match inner {
                    0x15..=0x19 => self.load(slot, pc),
                    0x36..=0x3a => self.store(slot, r.pos),
                    0x84 => {
                        let by = r.u2()? as i16;
                        let (name, _) = self.local(slot, pc, "int");
                        self.emit(format!("{name} += {by};"));
                    }
                    _ => return None,
                }
            }
            0xc5 => {
                let ty = class.class_name(r.u2()?).to_string();
                let dims = r.u1()?;
                let mut sizes: Vec<_> = (0..dims).map(|_| self.pop().text).collect();
                sizes.reverse();
                let ty = self.imports.ty(&ty);
                let base = ty.trim_end_matches("[]").to_string();
                self.value(format!("new {base}[{}]", sizes.join("][")), ty);
            }
            _ => return None,
        }
        Some(())
    }
}

/// The statements of a method body.
fn body(
    class: &Class,
    imports: &mut Imports,
    code: &Code,
    params: BTreeMap<usize, (String, String)>,
    this: bool,
) -> Vec<String> {
    let declared = params.values().map(|p| p.0.clone()).collect();
    let mut m = Machine {
        class,
        imports,
        code,
        params,
        this,
        declared,
        stack: Vec::new(),
        lines: Vec::new(),
        blocks: Vec::new(),
        next_id: 0,
        statement_start: 0,
    };
    let mut r = Reader::new(code.bytes);
    while r.pos < code.bytes.len() {
        m.close(r.pos);
        if let Some(&(_, caught)) = code.handlers.iter().find(|h| h.0 == r.pos) {
            let ty = match class.class_name(caught) {
                "" => "Throwable".into(),
                name => m.imports.name(name),
            };
            m.emit(format!("// catch ({ty})"));
            m.stack = vec![Expr::new("caught", ty)];
        }
        if m.step(&mut r).is_none() || m.lines.len() > 5_000 {
            m.emit("// 字节码未能完整还原");
            break;
        }
    }
    m.close(usize::MAX);
    if m.lines.last().is_some_and(|l| l == "return;") {
        m.lines.pop();
    }
    m.lines
}

fn method(class: &Class, imports: &mut Imports, m: &Member, simple: &str, out: &mut String) {
    let (params, ret) = signature(&m.desc);
    let is_static = m.access & STATIC != 0;
    let mut slot = usize::from(!is_static);
    let mut slots = BTreeMap::new();
    let mut declared = Vec::new();
    // javac omits synthetic leading parameters from the annotation table
    let unannotated = params.len().saturating_sub(m.parameter_annotations.len());
    for (i, desc) in params.iter().enumerate() {
        let ty = imports.ty(desc);
        let name = m
            .code
            .as_ref()
            .and_then(|c| c.locals.iter().find(|l| l.slot == slot && l.start == 0))
            .map(|l| l.name.clone())
            .or_else(|| m.parameter_names.get(i).filter(|n| !n.is_empty()).cloned())
            .unwrap_or_else(|| format!("arg{i}"));
        let notes: String = i
            .checked_sub(unannotated)
            .and_then(|k| m.parameter_annotations.get(k))
            .into_iter()
            .flatten()
            .map(|a| annotation(class, imports, a) + " ")
            .collect();
        declared.push(format!("{notes}{ty} {name}"));
        slots.insert(slot, (name, ty));
        slot += if matches!(*desc, "J" | "D") { 2 } else { 1 };
    }
    for a in &m.annotations {
        out.push_str(&format!("    {}\n", annotation(class, imports, a)));
    }
    let head = match m.name.as_str() {
        "<clinit>" => "static".to_string(),
        "<init>" => format!(
            "{}{simple}({})",
            modifiers(m.access, true),
            declared.join(", ")
        ),
        name => format!(
            "{}{} {name}({})",
            modifiers(m.access, true),
            imports.ty(ret),
            declared.join(", ")
        ),
    };
    match &m.code {
        Some(code) => {
            out.push_str(&format!("    {head} {{\n"));
            for line in body(class, imports, code, slots, !is_static) {
                out.push_str(&format!("        {line}\n"));
            }
            out.push_str("    }\n\n");
        }
        None => out.push_str(&format!("    {head};\n\n")),
    }
}

/// Java source for a class file, or `None` if it cannot be parsed.
pub(super) fn source(data: &[u8]) -> Option<String> {
    let class = classfile::parse(data)?;
    if class.name.ends_with("module-info") || class.name.ends_with("package-info") {
        return Some(String::new());
    }
    let imports = &mut Imports::default();
    let (package, simple) = class.name.rsplit_once('/').unwrap_or(("", &class.name));
    imports.name(&class.name);

    let mut members = String::new();
    for f in &class.fields {
        if f.access & SYNTHETIC != 0 {
            continue;
        }
        for a in &f.annotations {
            members.push_str(&format!("    {}\n", annotation(&class, imports, a)));
        }
        let value = f.constant.map(|i| {
            let (text, _) = constant(&class, imports, i);
            match f.desc.as_str() {
                "Z" => (text == "1").to_string(),
                _ => text,
            }
        });
        members.push_str(&format!(
            "    {}{} {}{};\n",
            modifiers(f.access, false),
            imports.ty(&f.desc),
            f.name,
            value.map(|v| format!(" = {v}")).unwrap_or_default()
        ));
    }
    if !members.is_empty() {
        members.push('\n');
    }
    for m in &class.methods {
        let lambda = m.name.starts_with("lambda$");
        if m.access & BRIDGE != 0 || (m.access & SYNTHETIC != 0 && !lambda) {
            continue;
        }
        method(&class, imports, m, simple, &mut members);
        if members.len() > MAX_OUTPUT {
            members.push_str("    // 类过大，其余方法省略\n");
            break;
        }
    }

    let mut head = String::new();
    for a in &class.annotations {
        head.push_str(&format!("{}\n", annotation(&class, imports, a)));
    }
    let interface = class.access & INTERFACE != 0;
    let access = if interface {
        class.access & 0x0001
    } else {
        class.access & (0x0001 | 0x0010 | ABSTRACT)
    };
    head.push_str(&modifiers(access, false));
    head.push_str(if interface { "interface " } else { "class " });
    head.push_str(simple);
    if !matches!(class.parent.as_str(), "" | "java/lang/Object") {
        head.push_str(&format!(" extends {}", imports.name(&class.parent)));
    }
    let interfaces: Vec<_> = class.interfaces.iter().map(|i| imports.name(i)).collect();
    if !interfaces.is_empty() {
        let word = if interface { "extends" } else { "implements" };
        head.push_str(&format!(" {word} {}", interfaces.join(", ")));
    }

    let mut out = String::from("// 由 Argus 内置反编译器从字节码还原，行号与原始源码不一致\n");
    let package = package.replace('/', ".");
    if !package.is_empty() {
        out.push_str(&format!("package {package};\n\n"));
    }
    let own = class.name.replace('/', ".");
    let mut wrote = false;
    for full in imports.0.values() {
        let scope = full.rsplit_once('.').map_or("", |p| p.0);
        if *full != own && scope != package && scope != "java.lang" && !scope.is_empty() {
            out.push_str(&format!("import {full};\n"));
            wrote = true;
        }
    }
    if wrote {
        out.push('\n');
    }
    out.push_str(&format!("{head} {{\n{}\n}}\n", members.trim_end()));
    Some(out)
}
