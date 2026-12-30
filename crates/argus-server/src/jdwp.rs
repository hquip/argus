//! A small client for the Java Debug Wire Protocol, spoken directly to the JVM's
//! `dt_socket` agent. It only reads state: nothing is ever invoked in the program.

use crate::dap::{clip, StackFrame, Stop, Variable, MAX_CHILDREN, MAX_FRAMES};
use crate::dap::{MAX_VALUE, MAX_VARIABLES};
use std::collections::{HashSet, VecDeque};
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const HANDSHAKE: &[u8] = b"JDWP-Handshake";
const MAX_PACKET: usize = 64 * 1024 * 1024;

const BREAKPOINT: u8 = 2;
const CLASS_PREPARE: u8 = 8;
const VM_START: u8 = 90;
const VM_DEATH: u8 = 99;
const SUSPEND_THREAD: u8 = 1;
const SUSPEND_ALL: u8 = 2;
const ABSENT_INFORMATION: u16 = 101;

/// Packages of the JDK itself, which never hold the audited source.
const JDK: [&str; 4] = ["java.*", "jdk.*", "sun.*", "com.sun.*"];

fn failed(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

fn refused(code: u16) -> io::Error {
    failed(format!("JVM 拒绝了 JDWP 请求（错误码 {code}）"))
}

/// Widths of the identifiers, which each JVM chooses for itself.
#[derive(Clone, Copy)]
struct Sizes {
    field: usize,
    method: usize,
    object: usize,
    class: usize,
    frame: usize,
}

/// A cursor over one packet's data.
struct Data<'a> {
    bytes: &'a [u8],
    sizes: Sizes,
}

impl Data<'_> {
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if n > self.bytes.len() {
            return Err(failed("JDWP 数据不完整"));
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }

    fn number(&mut self, width: usize) -> io::Result<u64> {
        Ok(self
            .take(width)?
            .iter()
            .fold(0, |n, b| (n << 8) | u64::from(*b)))
    }

    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.number(1)? as u8)
    }

    fn int(&mut self) -> io::Result<i32> {
        Ok(self.number(4)? as u32 as i32)
    }

    /// A list length; every element takes at least one byte.
    fn count(&mut self) -> io::Result<usize> {
        let n = usize::try_from(self.int()?).map_err(|_| failed("JDWP 数据无效"))?;
        if n > self.bytes.len() {
            return Err(failed("JDWP 数据不完整"));
        }
        Ok(n)
    }

    fn string(&mut self) -> io::Result<String> {
        let n = self.count()?;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }

    fn object(&mut self) -> io::Result<u64> {
        self.number(self.sizes.object)
    }

    fn class(&mut self) -> io::Result<u64> {
        self.number(self.sizes.class)
    }

    fn value(&mut self, tag: u8) -> io::Result<Value> {
        Ok(match tag {
            b'B' => Value::Primitive("byte", (self.byte()? as i8).to_string()),
            b'Z' => Value::Primitive("boolean", (self.byte()? != 0).to_string()),
            b'C' => {
                let unit = self.number(2)? as u32;
                let c = char::from_u32(unit).unwrap_or('\u{fffd}');
                Value::Primitive("char", format!("'{c}'"))
            }
            b'S' => Value::Primitive("short", (self.number(2)? as i16).to_string()),
            b'I' => Value::Primitive("int", self.int()?.to_string()),
            b'J' => Value::Primitive("long", (self.number(8)? as i64).to_string()),
            b'F' => Value::Primitive("float", f32::from_bits(self.number(4)? as u32).to_string()),
            b'D' => Value::Primitive("double", f64::from_bits(self.number(8)?).to_string()),
            b'V' => Value::Primitive("void", String::new()),
            _ => Value::Reference(tag, self.object()?),
        })
    }

    fn tagged(&mut self) -> io::Result<Value> {
        let tag = self.byte()?;
        self.value(tag)
    }
}

enum Value {
    Primitive(&'static str, String),
    Reference(u8, u64),
}

struct Method {
    id: u64,
    name: String,
}

/// `(code index, line)`, in code order.
type Lines = Vec<(u64, usize)>;

/// `Lshop/Cart$Item;` as `shop.Cart$Item`; arrays and primitives spelled out.
fn type_name(signature: &str) -> String {
    let dimensions = signature.len() - signature.trim_start_matches('[').len();
    let element = &signature[dimensions..];
    let name = match element {
        "B" => "byte".into(),
        "C" => "char".into(),
        "D" => "double".into(),
        "F" => "float".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "S" => "short".into(),
        "Z" => "boolean".into(),
        _ => element
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('/', "."),
    };
    name + &"[]".repeat(dimensions)
}

/// The class's package as a directory, `shop/` for `Lshop/Cart;`.
fn package(signature: &str) -> &str {
    let name = signature.strip_prefix('L').unwrap_or(signature);
    name.rfind('/').map_or("", |i| &name[..=i])
}

/// Whether `path` is the file `relative`, on a directory boundary.
fn ends_in(path: &str, relative: &str) -> bool {
    path.strip_suffix(relative)
        .is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

fn put(out: &mut Vec<u8>, value: u64, width: usize) {
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
}

fn put_string(out: &mut Vec<u8>, text: &str) {
    put(out, text.len() as u64, 4);
    out.extend_from_slice(text.as_bytes());
}

fn read_packet(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if !(11..=MAX_PACKET).contains(&length) {
        return Err(failed("JDWP 报文长度无效"));
    }
    let mut packet = vec![0; length - 4];
    reader.read_exact(&mut packet)?;
    Ok(packet)
}

/// One debugger connection with a breakpoint on one source line. Dropping it
/// removes the breakpoint and lets every suspended thread run on.
pub struct Session {
    socket: TcpStream,
    incoming: Receiver<io::Result<Vec<u8>>>,
    events: VecDeque<Vec<u8>>,
    id: u32,
    sizes: Sizes,
    /// The breakpoint's file, with `/` separators.
    source: String,
    line: usize,
    seen: HashSet<u64>,
    armed: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        // VirtualMachine.Dispose
        let deadline = Instant::now() + Duration::from_secs(3);
        let _ = self.command(1, 6, &[], deadline);
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

impl Session {
    /// Connects and arms the line in loaded classes and in ones loaded later.
    pub fn attach(
        host: &str,
        port: u16,
        source: &str,
        line: usize,
        deadline: Instant,
    ) -> io::Result<Session> {
        let mut last = failed("地址无法解析");
        let mut stream = None;
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let Some(mut socket) = stream else {
            return Err(failed(format!("无法连接调试端口 {host}:{port}：{last}")));
        };
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut answer = [0; HANDSHAKE.len()];
        socket
            .write_all(HANDSHAKE)
            .and_then(|()| socket.read_exact(&mut answer))
            .ok()
            .filter(|()| answer == HANDSHAKE)
            .ok_or_else(|| {
                failed(format!(
                    "{host}:{port} 没有完成 JDWP 握手（不是 JDWP 端口，或已有其他调试器连接）"
                ))
            })?;
        socket.set_read_timeout(None)?;

        let (sender, incoming) = mpsc::channel();
        let mut reader = BufReader::new(socket.try_clone()?);
        std::thread::spawn(move || loop {
            let packet = read_packet(&mut reader);
            let last = packet.is_err();
            if sender.send(packet).is_err() || last {
                break;
            }
        });
        let mut session = Session {
            socket,
            incoming,
            events: VecDeque::new(),
            id: 0,
            sizes: Sizes {
                field: 8,
                method: 8,
                object: 8,
                class: 8,
                frame: 8,
            },
            source: source.replace('\\', "/"),
            line,
            seen: HashSet::new(),
            armed: false,
        };

        // VirtualMachine.IDSizes
        let reply = session.command(1, 7, &[], deadline)?;
        let mut data = session.data(&reply);
        let mut width = || match data.int() {
            Ok(n @ 1..=8) => Ok(n as usize),
            _ => Err(failed("JDWP 标识长度无效")),
        };
        session.sizes = Sizes {
            field: width()?,
            method: width()?,
            object: width()?,
            class: width()?,
            frame: width()?,
        };

        // asked for first, so no class can slip between this and the listing
        let mut request = vec![CLASS_PREPARE, SUSPEND_THREAD];
        put(&mut request, JDK.len() as u64, 4);
        for pattern in JDK {
            request.push(6); // ClassExclude
            put_string(&mut request, pattern);
        }
        session.command(15, 1, &request, deadline)?;

        // VirtualMachine.AllClasses
        let reply = session.command(1, 3, &[], deadline)?;
        let mut data = session.data(&reply);
        let mut loaded = Vec::new();
        for _ in 0..data.count()? {
            let tag = data.byte()?;
            let class = data.class()?;
            let signature = data.string()?;
            data.int()?;
            loaded.push((tag, class, signature));
        }
        for (tag, class, signature) in loaded {
            session.arm(tag, class, &signature, deadline)?;
        }

        // releases a JVM started with `suspend=y`
        session.command(1, 9, &[], deadline)?;
        Ok(session)
    }

    /// Whether any loaded class has code on the line and now breaks there.
    pub fn armed(&self) -> bool {
        self.armed
    }

    fn data<'a>(&self, bytes: &'a [u8]) -> Data<'a> {
        Data {
            bytes,
            sizes: self.sizes,
        }
    }

    fn receive(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
        let left = deadline.saturating_duration_since(Instant::now());
        match self.incoming.recv_timeout(left) {
            Ok(packet) => packet,
            Err(RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
            Err(RecvTimeoutError::Disconnected) => Err(failed("JVM 断开了调试连接")),
        }
    }

    /// Sends a command and returns the reply's error code and data.
    fn exchange(
        &mut self,
        set: u8,
        command: u8,
        data: &[u8],
        deadline: Instant,
    ) -> io::Result<(u16, Vec<u8>)> {
        self.id += 1;
        let mut packet = Vec::with_capacity(11 + data.len());
        put(&mut packet, 11 + data.len() as u64, 4);
        put(&mut packet, u64::from(self.id), 4);
        packet.extend_from_slice(&[0, set, command]);
        packet.extend_from_slice(data);
        self.socket.write_all(&packet)?;
        loop {
            let mut reply = self.receive(deadline)?;
            if reply[4] & 0x80 == 0 {
                if self.events.len() < 1000 {
                    self.events.push_back(reply);
                }
            } else if reply[..4] == self.id.to_be_bytes() {
                let code = u16::from_be_bytes([reply[5], reply[6]]);
                return Ok((code, reply.split_off(7)));
            }
        }
    }

    fn command(
        &mut self,
        set: u8,
        command: u8,
        data: &[u8],
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        match self.exchange(set, command, data, deadline)? {
            (0, reply) => Ok(reply),
            (code, _) => Err(refused(code)),
        }
    }

    /// A command whose only argument is an object or class identifier.
    fn about(
        &mut self,
        set: u8,
        command: u8,
        id: u64,
        width: usize,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        put(&mut data, id, width);
        self.command(set, command, &data, deadline)
    }

    fn signature(&mut self, class: u64, deadline: Instant) -> io::Result<String> {
        let reply = self.about(2, 1, class, self.sizes.class, deadline)?;
        self.data(&reply).string()
    }

    /// `shop/Cart.java`, when the class was compiled with its source file name.
    fn source_file(
        &mut self,
        class: u64,
        signature: &str,
        deadline: Instant,
    ) -> io::Result<Option<String>> {
        let mut data = Vec::new();
        put(&mut data, class, self.sizes.class);
        let (code, reply) = self.exchange(2, 7, &data, deadline)?;
        if code != 0 {
            return Ok(None);
        }
        let name = self.data(&reply).string()?;
        Ok(Some(format!("{}{name}", package(signature))))
    }

    fn methods(&mut self, class: u64, deadline: Instant) -> io::Result<Vec<Method>> {
        let reply = self.about(2, 5, class, self.sizes.class, deadline)?;
        let width = self.sizes.method;
        let mut data = self.data(&reply);
        (0..data.count()?)
            .map(|_| {
                let id = data.number(width)?;
                let name = data.string()?;
                data.string()?;
                data.int()?;
                Ok(Method { id, name })
            })
            .collect()
    }

    /// Empty for native and abstract methods and code without line numbers.
    fn lines(&mut self, class: u64, method: u64, deadline: Instant) -> io::Result<Lines> {
        let mut data = Vec::new();
        put(&mut data, class, self.sizes.class);
        put(&mut data, method, self.sizes.method);
        let (code, reply) = self.exchange(6, 1, &data, deadline)?;
        if code != 0 {
            return Ok(Vec::new());
        }
        let mut data = self.data(&reply);
        data.number(8)?;
        data.number(8)?;
        (0..data.count()?)
            .map(|_| Ok((data.number(8)?, data.int()? as usize)))
            .collect()
    }

    /// Sets the breakpoint in `class` if it was compiled from the source file.
    fn arm(&mut self, tag: u8, class: u64, signature: &str, deadline: Instant) -> io::Result<()> {
        let directory = package(signature);
        let parent = self.source.rfind('/').map_or("", |i| &self.source[..=i]);
        if !signature.starts_with('L') || !ends_in(parent, directory) || !self.seen.insert(class) {
            return Ok(());
        }
        let Some(file) = self.source_file(class, signature, deadline)? else {
            return Ok(());
        };
        if !ends_in(&self.source, &file) {
            return Ok(());
        }
        for method in self.methods(class, deadline)? {
            let lines = self.lines(class, method.id, deadline)?;
            let Some(&(index, _)) = lines.iter().find(|(_, line)| *line == self.line) else {
                continue;
            };
            let mut request = vec![BREAKPOINT, SUSPEND_THREAD];
            put(&mut request, 1, 4);
            request.push(7); // LocationOnly
            request.push(tag);
            put(&mut request, class, self.sizes.class);
            put(&mut request, method.id, self.sizes.method);
            put(&mut request, index, 8);
            self.command(15, 1, &request, deadline)?;
            self.armed = true;
        }
        Ok(())
    }

    /// Runs until a thread reaches the breakpoint, and returns that thread.
    pub fn next_hit(&mut self, deadline: Instant) -> io::Result<u64> {
        loop {
            let packet = match self.events.pop_front() {
                Some(packet) => packet,
                None => self.receive(deadline)?,
            };
            // Event.Composite
            if packet[4] & 0x80 != 0 || packet[5..7] != [64, 100] {
                continue;
            }
            let mut data = self.data(&packet[7..]);
            let policy = data.byte()?;
            let mut hit = None;
            let mut prepared = Vec::new();
            let mut thread = 0;
            for _ in 0..data.count()? {
                let kind = data.byte()?;
                data.int()?;
                if kind == VM_DEATH {
                    return Err(failed("被调试的 JVM 已退出"));
                }
                thread = data.object()?;
                match kind {
                    BREAKPOINT => {
                        data.byte()?;
                        data.class()?;
                        data.number(data.sizes.method)?;
                        data.number(8)?;
                        hit = Some(thread);
                    }
                    CLASS_PREPARE => {
                        let tag = data.byte()?;
                        let class = data.class()?;
                        let signature = data.string()?;
                        data.int()?;
                        prepared.push((tag, class, signature));
                    }
                    VM_START => {}
                    _ => return Err(failed("JVM 发来了无法识别的事件")),
                }
            }
            for (tag, class, signature) in prepared {
                self.arm(tag, class, &signature, deadline)?;
            }
            if let Some(thread) = hit {
                return Ok(thread);
            }
            match policy {
                SUSPEND_THREAD => self.resume(thread, deadline)?,
                SUSPEND_ALL => {
                    self.command(1, 9, &[], deadline)?;
                }
                _ => {}
            }
        }
    }

    pub fn resume(&mut self, thread: u64, deadline: Instant) -> io::Result<()> {
        self.about(11, 3, thread, self.sizes.object, deadline)?;
        Ok(())
    }

    /// The stack of a suspended thread and what its top frame holds.
    pub fn snapshot(&mut self, thread: u64, deadline: Instant) -> io::Result<Stop> {
        let reply = self.about(11, 1, thread, self.sizes.object, deadline)?;
        let name = self.data(&reply).string()?;

        let mut request = Vec::new();
        put(&mut request, thread, self.sizes.object);
        put(&mut request, 0, 4);
        put(&mut request, u64::from(u32::MAX), 4); // every frame
        let reply = self.command(11, 6, &request, deadline)?;
        let width = self.sizes.frame;
        let mut data = self.data(&reply);
        let stack = (0..data.count()?)
            .take(MAX_FRAMES as usize)
            .map(|_| {
                let frame = data.number(width)?;
                data.byte()?;
                let class = data.class()?;
                let method = data.number(data.sizes.method)?;
                Ok((frame, class, method, data.number(8)?))
            })
            .collect::<io::Result<Vec<_>>>()?;

        let mut frames = Vec::new();
        for &(_, class, method, index) in &stack {
            let signature = self.signature(class, deadline)?;
            // generated classes, such as lambda proxies, have no source to show
            let Some(file) = self.source_file(class, &signature, deadline)? else {
                continue;
            };
            let name = self
                .methods(class, deadline)?
                .into_iter()
                .find(|m| m.id == method)
                .map(|m| m.name)
                .unwrap_or_default();
            let line = self
                .lines(class, method, deadline)?
                .into_iter()
                .take_while(|(start, _)| *start <= index)
                .last()
                .map_or(0, |(_, line)| line);
            frames.push(StackFrame {
                function: format!("{}.{name}", type_name(&signature)),
                file: if ends_in(&self.source, &file) {
                    self.source.clone()
                } else {
                    file
                },
                line,
            });
        }
        let variables = match stack.first() {
            Some(&(frame, class, method, index)) => {
                self.locals(thread, frame, class, method, index, deadline)?
            }
            None => Vec::new(),
        };
        Ok(Stop {
            thread: name,
            frames,
            variables,
        })
    }

    fn locals(
        &mut self,
        thread: u64,
        frame: u64,
        class: u64,
        method: u64,
        index: u64,
        deadline: Instant,
    ) -> io::Result<Vec<Variable>> {
        let mut request = Vec::new();
        put(&mut request, class, self.sizes.class);
        put(&mut request, method, self.sizes.method);
        let (code, reply) = self.exchange(6, 2, &request, deadline)?;
        let mut slots = Vec::new();
        let mut note = None;
        match code {
            0 => {
                let mut data = self.data(&reply);
                data.int()?;
                for _ in 0..data.count()? {
                    let start = data.number(8)?;
                    let name = data.string()?;
                    let signature = data.string()?;
                    let length = data.number(4)?;
                    let slot = data.number(4)?;
                    if start <= index && index < start + length && name != "this" {
                        slots.push((name, signature, slot));
                    }
                }
            }
            ABSENT_INFORMATION => {
                note = Some(Variable {
                    name: "（局部变量不可用）".into(),
                    value: "请用 javac -g 重新编译被调试程序".into(),
                    kind: String::new(),
                });
            }
            code => return Err(refused(code)),
        }

        let mut values = Vec::new();
        let mut target = Vec::new();
        put(&mut target, thread, self.sizes.object);
        put(&mut target, frame, self.sizes.frame);
        if !slots.is_empty() {
            let mut request = target.clone();
            put(&mut request, slots.len() as u64, 4);
            for (_, signature, slot) in &slots {
                put(&mut request, *slot, 4);
                request.push(signature.bytes().next().unwrap_or(b'L'));
            }
            let reply = self.command(16, 1, &request, deadline)?;
            let mut data = self.data(&reply);
            let count = data.count()?;
            for (name, signature, _) in slots.into_iter().take(count) {
                values.push((name, type_name(&signature), data.tagged()?));
            }
        }
        // StackFrame.ThisObject; null in static methods
        let reply = self.command(16, 3, &target, deadline)?;
        let this = self.data(&reply).tagged()?;
        if let Value::Reference(tag, id @ 1..) = this {
            values.push(("this".into(), String::new(), Value::Reference(tag, id)));
        }

        let mut variables: Vec<Variable> = note.into_iter().collect();
        let mut nested = Vec::new();
        for (name, declared, value) in values {
            let (variable, children) = self.describe(name, declared, value, deadline)?;
            if let Some(children) = children {
                nested.push((variable.name.clone(), children));
            }
            variables.push(variable);
        }
        // every local comes before any local's fields, so the cap cannot hide one
        for (parent, (tag, id)) in nested {
            if variables.len() >= MAX_VARIABLES {
                break;
            }
            for (name, declared, value) in self.children(tag, id, deadline)? {
                let dot = if name.starts_with('[') { "" } else { "." };
                let name = format!("{parent}{dot}{name}");
                variables.push(self.describe(name, declared, value, deadline)?.0);
            }
        }
        variables.truncate(MAX_VARIABLES);
        Ok(variables)
    }

    fn string(&mut self, id: u64, deadline: Instant) -> io::Result<String> {
        let reply = self.about(10, 1, id, self.sizes.object, deadline)?;
        self.data(&reply).string()
    }

    fn runtime_type(&mut self, id: u64, deadline: Instant) -> io::Result<(u64, String)> {
        let reply = self.about(9, 1, id, self.sizes.object, deadline)?;
        let mut data = self.data(&reply);
        data.byte()?;
        let class = data.class()?;
        Ok((class, self.signature(class, deadline)?))
    }

    /// A value as text, plus the reference to expand if it has parts.
    fn describe(
        &mut self,
        name: String,
        declared: String,
        value: Value,
        deadline: Instant,
    ) -> io::Result<(Variable, Option<(u8, u64)>)> {
        let mut children = None;
        let (value, kind) = match value {
            Value::Primitive(kind, text) => (text, kind.to_string()),
            Value::Reference(_, 0) => ("null".into(), declared),
            Value::Reference(b's', id) => (
                format!("\"{}\"", self.string(id, deadline)?),
                "java.lang.String".into(),
            ),
            Value::Reference(tag, id) => {
                let (_, signature) = self.runtime_type(id, deadline)?;
                let kind = type_name(&signature);
                if kind == "java.lang.StringBuilder" || kind == "java.lang.StringBuffer" {
                    let text = self.built(id, deadline)?;
                    (format!("\"{text}\""), kind)
                } else if tag == b'[' {
                    children = Some((tag, id));
                    let length = self.length(id, deadline)?;
                    (kind.replacen("[]", &format!("[{length}]"), 1), kind)
                } else {
                    children = Some((tag, id));
                    (format!("{kind}@{id}"), kind)
                }
            }
        };
        let variable = Variable {
            name,
            value: clip(&value, MAX_VALUE),
            kind,
        };
        Ok((variable, children))
    }

    fn length(&mut self, array: u64, deadline: Instant) -> io::Result<usize> {
        let reply = self.about(13, 1, array, self.sizes.object, deadline)?;
        Ok(self.data(&reply).int()?.max(0) as usize)
    }

    fn elements(&mut self, array: u64, take: usize, deadline: Instant) -> io::Result<Vec<Value>> {
        let take = self.length(array, deadline)?.min(take);
        let mut request = Vec::new();
        put(&mut request, array, self.sizes.object);
        put(&mut request, 0, 4);
        put(&mut request, take as u64, 4);
        let reply = self.command(13, 2, &request, deadline)?;
        let mut data = self.data(&reply);
        let tag = data.byte()?;
        let primitive = b"BCFDIJSZ".contains(&tag);
        (0..data.count()?)
            .map(|_| {
                if primitive {
                    data.value(tag)
                } else {
                    data.tagged()
                }
            })
            .collect()
    }

    /// Instance fields, inherited ones included: `(name, declared type, value)`.
    fn fields(
        &mut self,
        object: u64,
        deadline: Instant,
    ) -> io::Result<Vec<(String, String, Value)>> {
        let (mut class, _) = self.runtime_type(object, deadline)?;
        let mut fields = Vec::new();
        while class != 0 && fields.len() < MAX_CHILDREN {
            let reply = self.about(2, 4, class, self.sizes.class, deadline)?;
            let width = self.sizes.field;
            let mut data = self.data(&reply);
            for _ in 0..data.count()? {
                let id = data.number(width)?;
                let name = data.string()?;
                let signature = data.string()?;
                let is_static = data.int()? & 0x8 != 0;
                if !is_static && fields.len() < MAX_CHILDREN {
                    fields.push((id, name, type_name(&signature)));
                }
            }
            // ClassType.Superclass
            let reply = self.about(3, 1, class, self.sizes.class, deadline)?;
            class = self.data(&reply).class()?;
        }
        if fields.is_empty() {
            return Ok(Vec::new());
        }
        let mut request = Vec::new();
        put(&mut request, object, self.sizes.object);
        put(&mut request, fields.len() as u64, 4);
        for (id, ..) in &fields {
            put(&mut request, *id, self.sizes.field);
        }
        let reply = self.command(9, 2, &request, deadline)?;
        let mut data = self.data(&reply);
        let count = data.count()?;
        fields
            .into_iter()
            .take(count)
            .map(|(_, name, declared)| Ok((name, declared, data.tagged()?)))
            .collect()
    }

    fn children(
        &mut self,
        tag: u8,
        id: u64,
        deadline: Instant,
    ) -> io::Result<Vec<(String, String, Value)>> {
        if tag != b'[' {
            return self.fields(id, deadline);
        }
        Ok(self
            .elements(id, MAX_CHILDREN, deadline)?
            .into_iter()
            .enumerate()
            .map(|(i, value)| (format!("[{i}]"), String::new(), value))
            .collect())
    }

    /// The text inside a `StringBuilder`, read from its backing array.
    fn built(&mut self, id: u64, deadline: Instant) -> io::Result<String> {
        let (mut array, mut count, mut utf16) = (0, 0, false);
        for (name, _, value) in self.fields(id, deadline)? {
            match (name.as_str(), value) {
                ("value", Value::Reference(_, id)) => array = id,
                ("count", Value::Primitive(_, n)) => count = n.parse().unwrap_or(0),
                ("coder", Value::Primitive(_, n)) => utf16 = n == "1",
                _ => {}
            }
        }
        if array == 0 {
            return Ok(String::new());
        }
        let take = count.min(MAX_VALUE) * if utf16 { 2 } else { 1 };
        let bytes: Vec<u8> = self
            .elements(array, take, deadline)?
            .into_iter()
            .map(|v| match v {
                Value::Primitive(_, n) => n.parse::<i8>().unwrap_or(0) as u8,
                Value::Reference(..) => 0,
            })
            .collect();
        Ok(if utf16 {
            // the JVM keeps these in the machine's byte order, little-endian here
            let units =
                (0..bytes.len() / 2).map(|i| u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]));
            char::decode_utf16(units)
                .map(|c| c.unwrap_or('\u{fffd}'))
                .collect()
        } else {
            bytes.iter().map(|&b| char::from(b)).collect()
        })
    }
}
