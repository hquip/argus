//! Bounds-checked reader of the JVM class file format.

pub(super) type Parsed<T> = Option<T>;

pub(super) struct Reader<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Parsed<&'a [u8]> {
        let out = self.data.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(out)
    }
    pub fn u1(&mut self) -> Parsed<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u2(&mut self) -> Parsed<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn u4(&mut self) -> Parsed<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
}

pub(super) enum Const {
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    Str(u16),
    Member(u16, u16),
    NameAndType(u16, u16),
    Handle(u16),
    Dynamic(u16, u16),
    Other,
}

pub(super) enum Value {
    Const(u16),
    Enum(String, String),
    Class(String),
    Annotation(Annotation),
    Array(Vec<Value>),
}

pub(super) struct Annotation {
    pub desc: String,
    pub values: Vec<(String, Value)>,
}

pub(super) struct Local {
    pub start: usize,
    pub end: usize,
    pub slot: usize,
    pub name: String,
    pub desc: String,
}

pub(super) struct Code<'a> {
    pub bytes: &'a [u8],
    /// (handler offset, caught class or 0)
    pub handlers: Vec<(usize, u16)>,
    pub locals: Vec<Local>,
}

pub(super) struct Member<'a> {
    pub access: u16,
    pub name: String,
    pub desc: String,
    pub annotations: Vec<Annotation>,
    pub parameter_annotations: Vec<Vec<Annotation>>,
    pub parameter_names: Vec<String>,
    pub constant: Option<u16>,
    pub code: Option<Code<'a>>,
}

pub(super) struct Class<'a> {
    pub pool: Vec<Const>,
    pub access: u16,
    pub name: String,
    pub parent: String,
    pub interfaces: Vec<String>,
    pub fields: Vec<Member<'a>>,
    pub methods: Vec<Member<'a>>,
    pub annotations: Vec<Annotation>,
    /// (method handle, static arguments)
    pub bootstraps: Vec<(u16, Vec<u16>)>,
}

impl Class<'_> {
    pub fn utf8(&self, i: u16) -> &str {
        match self.pool.get(i as usize) {
            Some(Const::Utf8(s)) => s,
            _ => "",
        }
    }
    pub fn class_name(&self, i: u16) -> &str {
        match self.pool.get(i as usize) {
            Some(Const::Class(n)) => self.utf8(*n),
            _ => "",
        }
    }
    /// (owner, name, descriptor) of a field or method reference.
    pub fn member(&self, i: u16) -> (&str, &str, &str) {
        match self.pool.get(i as usize) {
            Some(Const::Member(class, nt)) => {
                let (name, desc) = self.name_and_type(*nt);
                (self.class_name(*class), name, desc)
            }
            _ => ("", "", ""),
        }
    }
    pub fn name_and_type(&self, i: u16) -> (&str, &str) {
        match self.pool.get(i as usize) {
            Some(Const::NameAndType(n, d)) => (self.utf8(*n), self.utf8(*d)),
            _ => ("", ""),
        }
    }
}

/// The JVM's modified UTF-8, which encodes NUL and surrogates its own way.
fn modified_utf8(data: &[u8]) -> String {
    let mut units = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let next = |k: usize| u16::from(*data.get(i + k).unwrap_or(&0) & 0x3f);
        let b = data[i];
        let (unit, len) = match b >> 4 {
            0xc | 0xd => ((u16::from(b & 0x1f) << 6) | next(1), 2),
            0xe => ((u16::from(b & 0x0f) << 12) | (next(1) << 6) | next(2), 3),
            _ => (u16::from(b), 1),
        };
        units.push(unit);
        i += len;
    }
    String::from_utf16_lossy(&units)
}

fn pool(r: &mut Reader) -> Parsed<Vec<Const>> {
    let count = r.u2()? as usize;
    let mut pool = vec![Const::Other];
    while pool.len() < count {
        let tag = r.u1()?;
        let entry = match tag {
            1 => {
                let n = r.u2()? as usize;
                Const::Utf8(modified_utf8(r.take(n)?))
            }
            3 => Const::Int(r.u4()? as i32),
            4 => Const::Float(f32::from_bits(r.u4()?)),
            5 => Const::Long(((u64::from(r.u4()?) << 32) | u64::from(r.u4()?)) as i64),
            6 => Const::Double(f64::from_bits(
                (u64::from(r.u4()?) << 32) | u64::from(r.u4()?),
            )),
            7 => Const::Class(r.u2()?),
            8 => Const::Str(r.u2()?),
            9..=11 => Const::Member(r.u2()?, r.u2()?),
            12 => Const::NameAndType(r.u2()?, r.u2()?),
            15 => {
                r.u1()?;
                Const::Handle(r.u2()?)
            }
            16 => {
                r.u2()?;
                Const::Other
            }
            17 | 18 => Const::Dynamic(r.u2()?, r.u2()?),
            19 | 20 => {
                r.u2()?;
                Const::Other
            }
            _ => return None,
        };
        pool.push(entry);
        if tag == 5 || tag == 6 {
            pool.push(Const::Other);
        }
    }
    Some(pool)
}

fn value(c: &Class, r: &mut Reader, depth: usize) -> Parsed<Value> {
    if depth > 8 {
        return None;
    }
    Some(match r.u1()? {
        b'e' => Value::Enum(c.utf8(r.u2()?).into(), c.utf8(r.u2()?).into()),
        b'c' => Value::Class(c.utf8(r.u2()?).into()),
        b'@' => Value::Annotation(annotation(c, r, depth + 1)?),
        b'[' => {
            let n = r.u2()?;
            Value::Array(
                (0..n)
                    .map(|_| value(c, r, depth + 1))
                    .collect::<Parsed<_>>()?,
            )
        }
        _ => Value::Const(r.u2()?),
    })
}

fn annotation(c: &Class, r: &mut Reader, depth: usize) -> Parsed<Annotation> {
    let desc = c.utf8(r.u2()?).into();
    let n = r.u2()?;
    let values = (0..n)
        .map(|_| Some((c.utf8(r.u2()?).to_string(), value(c, r, depth)?)))
        .collect::<Parsed<_>>()?;
    Some(Annotation { desc, values })
}

fn annotations(c: &Class, r: &mut Reader) -> Parsed<Vec<Annotation>> {
    let n = r.u2()?;
    (0..n).map(|_| annotation(c, r, 0)).collect()
}

fn attributes<'a>(c: &Class, r: &mut Reader<'a>) -> Parsed<Vec<(String, &'a [u8])>> {
    let n = r.u2()?;
    (0..n)
        .map(|_| {
            let name = c.utf8(r.u2()?).to_string();
            let len = r.u4()? as usize;
            Some((name, r.take(len)?))
        })
        .collect()
}

fn code<'a>(c: &Class, data: &'a [u8]) -> Parsed<Code<'a>> {
    let r = &mut Reader::new(data);
    r.u4()?;
    let len = r.u4()? as usize;
    let bytes = r.take(len)?;
    let n = r.u2()?;
    let mut handlers = Vec::new();
    for _ in 0..n {
        r.take(4)?;
        handlers.push((r.u2()? as usize, r.u2()?));
    }
    let mut locals = Vec::new();
    for (name, data) in attributes(c, r)? {
        if name != "LocalVariableTable" {
            continue;
        }
        let r = &mut Reader::new(data);
        for _ in 0..r.u2()? {
            let start = r.u2()? as usize;
            let end = start + r.u2()? as usize;
            let name = c.utf8(r.u2()?).into();
            let desc = c.utf8(r.u2()?).into();
            locals.push(Local {
                start,
                end,
                slot: r.u2()? as usize,
                name,
                desc,
            });
        }
    }
    Some(Code {
        bytes,
        handlers,
        locals,
    })
}

fn members<'a>(c: &Class, r: &mut Reader<'a>) -> Parsed<Vec<Member<'a>>> {
    let n = r.u2()?;
    (0..n)
        .map(|_| {
            let mut m = Member {
                access: r.u2()?,
                name: c.utf8(r.u2()?).into(),
                desc: c.utf8(r.u2()?).into(),
                annotations: Vec::new(),
                parameter_annotations: Vec::new(),
                parameter_names: Vec::new(),
                constant: None,
                code: None,
            };
            for (name, data) in attributes(c, r)? {
                let r = &mut Reader::new(data);
                match name.as_str() {
                    "Code" => m.code = Some(code(c, data)?),
                    "ConstantValue" => m.constant = Some(r.u2()?),
                    "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                        m.annotations.extend(annotations(c, r)?)
                    }
                    "RuntimeVisibleParameterAnnotations" => {
                        for _ in 0..r.u1()? {
                            m.parameter_annotations.push(annotations(c, r)?);
                        }
                    }
                    "MethodParameters" => {
                        for _ in 0..r.u1()? {
                            m.parameter_names.push(c.utf8(r.u2()?).into());
                            r.u2()?;
                        }
                    }
                    _ => {}
                }
            }
            Some(m)
        })
        .collect()
}

pub(super) fn parse(data: &[u8]) -> Parsed<Class<'_>> {
    let r = &mut Reader::new(data);
    if r.u4()? != 0xcafe_babe {
        return None;
    }
    r.take(4)?;
    let mut c = Class {
        pool: pool(r)?,
        access: 0,
        name: String::new(),
        parent: String::new(),
        interfaces: Vec::new(),
        fields: Vec::new(),
        methods: Vec::new(),
        annotations: Vec::new(),
        bootstraps: Vec::new(),
    };
    c.access = r.u2()?;
    c.name = c.class_name(r.u2()?).into();
    c.parent = c.class_name(r.u2()?).into();
    for _ in 0..r.u2()? {
        let name = c.class_name(r.u2()?).to_string();
        c.interfaces.push(name);
    }
    c.fields = members(&c, r)?;
    c.methods = members(&c, r)?;
    for (name, data) in attributes(&c, r)? {
        let r = &mut Reader::new(data);
        match name.as_str() {
            "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                let found = annotations(&c, r)?;
                c.annotations.extend(found);
            }
            "BootstrapMethods" => {
                for _ in 0..r.u2()? {
                    let handle = r.u2()?;
                    let n = r.u2()?;
                    let args = (0..n).map(|_| r.u2()).collect::<Parsed<_>>()?;
                    c.bootstraps.push((handle, args));
                }
            }
            _ => {}
        }
    }
    (!c.name.is_empty()).then_some(c)
}
