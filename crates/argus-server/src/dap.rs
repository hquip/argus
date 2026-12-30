//! A Debug Adapter Protocol client: enough to stop a running program on one
//! line and read what it holds there.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub(crate) const MAX_FRAMES: u64 = 30;
pub(crate) const MAX_VARIABLES: usize = 100;
pub(crate) const MAX_CHILDREN: usize = 20;
pub(crate) const MAX_VALUE: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// `python -m debugpy --listen`.
    Python,
    /// `dlv --headless`.
    Go,
    /// vscode-js-debug's `dapDebugServer.js`.
    Node,
    /// The JVM's own JDWP port; `"adapter": "dap"` in the attach arguments
    /// goes through a DAP adapter such as java-debug instead.
    Java,
}

impl Preset {
    pub fn adapter_id(self) -> &'static str {
        match self {
            Preset::Python => "debugpy",
            Preset::Go => "go",
            Preset::Node => "pwa-node",
            Preset::Java => "java",
        }
    }

    /// The `attach` arguments, before the caller's own are merged in.
    pub fn attach(self) -> Map<String, Value> {
        let value = match self {
            Preset::Python => json!({ "type": "python", "justMyCode": false }),
            Preset::Go => json!({ "mode": "remote" }),
            // where Node's inspector listens, as seen by the adapter
            Preset::Node => json!({
                "type": "pwa-node", "address": "127.0.0.1", "attachSimplePort": 9229
            }),
            // where the JVM's JDWP agent listens, as seen by the adapter
            Preset::Java => json!({ "hostName": "127.0.0.1", "port": 5005 }),
        };
        value.as_object().cloned().unwrap_or_default()
    }
}

fn failed(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

fn read_message(reader: &mut impl BufRead) -> io::Result<Value> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if reader.by_ref().take(1024).read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let length = length
        .filter(|n| *n <= MAX_MESSAGE)
        .ok_or_else(|| failed("DAP 消息长度缺失或过大"))?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|_| failed("DAP 消息不是 JSON"))
}

fn write_message(writer: &mut impl Write, message: &Value) -> io::Result<()> {
    let body = message.to_string();
    write!(writer, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    writer.flush()
}

/// One connection to a debug adapter.
pub struct Client {
    writer: Box<dyn Write + Send>,
    incoming: Receiver<io::Result<Value>>,
    /// Events and responses nobody has asked for yet.
    pending: VecDeque<Value>,
    seq: u64,
    socket: Option<TcpStream>,
    child: Option<Child>,
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(socket) = &self.socket {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Client {
    fn new(reader: impl Read + Send + 'static, writer: impl Write + Send + 'static) -> Client {
        let (sender, incoming) = mpsc::channel();
        // a timeout in the middle of a frame would lose the stream position
        std::thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            loop {
                let message = read_message(&mut reader);
                let last = message.is_err();
                if sender.send(message).is_err() || last {
                    break;
                }
            }
        });
        Client {
            writer: Box::new(writer),
            incoming,
            pending: VecDeque::new(),
            seq: 0,
            socket: None,
            child: None,
        }
    }

    pub fn tcp(host: &str, port: u16, timeout: Duration) -> io::Result<Client> {
        let mut last = failed("地址无法解析");
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => {
                    stream.set_write_timeout(Some(timeout))?;
                    let mut client = Client::new(stream.try_clone()?, stream.try_clone()?);
                    client.socket = Some(stream);
                    return Ok(client);
                }
                Err(e) => last = e,
            }
        }
        Err(failed(format!("无法连接调试端口 {host}:{port}：{last}")))
    }

    /// Runs an adapter that speaks DAP on its standard streams.
    pub fn stdio(mut command: Command) -> io::Result<Client> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(failed("无法读写调试适配器"));
        };
        let mut client = Client::new(output, input);
        client.child = Some(child);
        Ok(client)
    }

    pub fn send(&mut self, command: &str, arguments: Value) -> io::Result<u64> {
        self.seq += 1;
        let message = json!({
            "seq": self.seq, "type": "request", "command": command, "arguments": arguments
        });
        write_message(&mut self.writer, &message)?;
        Ok(self.seq)
    }

    /// The first message `wanted` accepts, keeping the others for later.
    fn wait(&mut self, deadline: Instant, wanted: impl Fn(&Value) -> bool) -> io::Result<Value> {
        if let Some(i) = self.pending.iter().position(&wanted) {
            return Ok(self.pending.remove(i).unwrap_or_default());
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let message = match self.incoming.recv_timeout(left) {
                Ok(message) => message?,
                Err(RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                Err(RecvTimeoutError::Disconnected) => return Err(failed("调试适配器断开连接")),
            };
            if message["type"] == "request" {
                // reverse requests are acknowledged, then handed to whoever waits for them
                self.seq += 1;
                let reply = json!({
                    "seq": self.seq, "type": "response", "request_seq": message["seq"],
                    "command": message["command"], "success": true
                });
                write_message(&mut self.writer, &reply)?;
            }
            if wanted(&message) {
                return Ok(message);
            }
            if self.pending.len() < 1000 {
                self.pending.push_back(message);
            }
        }
    }

    pub fn response(&mut self, seq: u64, deadline: Instant) -> io::Result<Value> {
        let message = self.wait(deadline, |m| {
            m["type"] == "response" && m["request_seq"] == seq
        })?;
        if message["success"] == true {
            return Ok(message["body"].clone());
        }
        let reason = message["body"]["error"]["format"]
            .as_str()
            .or(message["message"].as_str())
            .unwrap_or("未知错误");
        Err(failed(format!(
            "调试器拒绝了 {}：{}",
            message["command"].as_str().unwrap_or_default(),
            clip(reason, 300)
        )))
    }

    pub fn request(
        &mut self,
        command: &str,
        arguments: Value,
        deadline: Instant,
    ) -> io::Result<Value> {
        let seq = self.send(command, arguments)?;
        self.response(seq, deadline)
    }

    pub fn event(&mut self, name: &str, deadline: Instant) -> io::Result<Value> {
        let message = self.wait(deadline, |m| m["type"] == "event" && m["event"] == name)?;
        Ok(message["body"].clone())
    }

    /// `initialize`, `launch` or `attach`, breakpoints and `configurationDone`.
    /// Returns whether the adapter accepted the breakpoint.
    pub fn configure(
        &mut self,
        adapter: &str,
        start: &str,
        arguments: Value,
        source: &str,
        line: usize,
        deadline: Instant,
    ) -> io::Result<bool> {
        self.request(
            "initialize",
            json!({
                "clientID": "argus", "adapterID": adapter, "pathFormat": "path",
                "linesStartAt1": true, "columnsStartAt1": true,
                "supportsStartDebuggingRequest": true
            }),
            deadline,
        )?;
        // some adapters answer this only after `configurationDone`
        let started = self.send(start, arguments)?;
        let early = self.wait(deadline, |m| {
            (m["type"] == "event" && m["event"] == "initialized")
                || (m["type"] == "response" && m["request_seq"] == started && m["success"] == false)
        })?;
        if early["type"] == "response" {
            self.pending.push_front(early);
            self.response(started, deadline)?;
        }
        let set = self.request(
            "setBreakpoints",
            json!({ "source": { "path": source }, "breakpoints": [{ "line": line }] }),
            deadline,
        )?;
        self.request("configurationDone", json!({}), deadline)?;
        self.response(started, deadline)?;
        Ok(set["breakpoints"][0]["verified"] == true)
    }

    /// Adapters that bind breakpoints as scripts load confirm them later.
    pub fn confirmed(&mut self, deadline: Instant) -> bool {
        let soon = deadline.min(Instant::now() + Duration::from_secs(5));
        self.wait(soon, |m| {
            m["event"] == "breakpoint" && m["body"]["breakpoint"]["verified"] == true
        })
        .is_ok()
    }

    /// The connection a multi-session adapter (js-debug) asks to have opened.
    pub fn child_session(&mut self, deadline: Instant) -> io::Result<(String, Value)> {
        let request = self.wait(deadline, |m| {
            m["type"] == "request" && m["command"] == "startDebugging"
        })?;
        let start = request["arguments"]["request"]
            .as_str()
            .unwrap_or("attach")
            .to_string();
        Ok((start, request["arguments"]["configuration"].clone()))
    }

    /// Where `thread` is stopped, with the variables of the top frame.
    pub fn snapshot(&mut self, thread: i64, deadline: Instant) -> io::Result<Stop> {
        let threads = self.request("threads", json!({}), deadline)?;
        let name = threads["threads"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t["id"] == thread)
            .and_then(|t| t["name"].as_str())
            .unwrap_or_default()
            .to_string();
        let trace = self.request(
            "stackTrace",
            json!({ "threadId": thread, "startFrame": 0, "levels": MAX_FRAMES }),
            deadline,
        )?;
        let frames: Vec<StackFrame> = trace["stackFrames"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_FRAMES as usize)
            .map(|f| StackFrame {
                function: f["name"].as_str().unwrap_or_default().into(),
                file: f["source"]["path"].as_str().unwrap_or_default().into(),
                line: f["line"].as_u64().unwrap_or_default() as usize,
            })
            .collect();
        let mut variables = Vec::new();
        let mut nested = Vec::new();
        if let Some(frame) = trace["stackFrames"][0]["id"].as_i64() {
            let scopes = self.request("scopes", json!({ "frameId": frame }), deadline)?;
            for scope in scopes["scopes"].as_array().into_iter().flatten() {
                let title = scope["name"].as_str().unwrap_or_default();
                if scope["expensive"] == true || title.starts_with("Global") {
                    continue;
                }
                let reference = scope["variablesReference"].as_i64().unwrap_or_default();
                for (variable, children) in self.variables(reference, MAX_VARIABLES, deadline)? {
                    if children != 0 && !variable.is_function() {
                        nested.push((variable.name.clone(), children));
                    }
                    variables.push(variable);
                }
            }
        }
        // every local comes before any local's fields, so the cap cannot hide one
        for (parent, reference) in nested {
            if variables.len() >= MAX_VARIABLES {
                break;
            }
            for (mut child, _) in self.variables(reference, MAX_CHILDREN, deadline)? {
                if !child.is_function() && !child.name.starts_with("[[") {
                    child.name = format!("{parent}.{}", child.name);
                    variables.push(child);
                }
            }
        }
        variables.truncate(MAX_VARIABLES);
        Ok(Stop {
            thread: name,
            frames,
            variables,
        })
    }

    /// The variables behind `reference`, each with the reference to its own.
    fn variables(
        &mut self,
        reference: i64,
        limit: usize,
        deadline: Instant,
    ) -> io::Result<Vec<(Variable, i64)>> {
        if reference == 0 {
            return Ok(Vec::new());
        }
        let body = self.request(
            "variables",
            json!({ "variablesReference": reference }),
            deadline,
        )?;
        Ok(body["variables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| {
                let name = v["name"].as_str().unwrap_or_default();
                // debugger bookkeeping, not program state
                if name.starts_with("__") || name.ends_with(" variables") {
                    return None;
                }
                let variable = Variable {
                    name: name.into(),
                    value: clip(v["value"].as_str().unwrap_or_default(), MAX_VALUE),
                    kind: v["type"].as_str().unwrap_or_default().into(),
                };
                Some((
                    variable,
                    v["variablesReference"].as_i64().unwrap_or_default(),
                ))
            })
            .take(limit)
            .collect())
    }

    /// Clears the breakpoint, lets the program run on and leaves it running.
    pub fn detach(&mut self, source: &str, thread: Option<i64>) {
        let deadline = Instant::now() + Duration::from_secs(3);
        let _ = self.request(
            "setBreakpoints",
            json!({ "source": { "path": source }, "breakpoints": [] }),
            deadline,
        );
        if let Some(thread) = thread {
            let _ = self.request("continue", json!({ "threadId": thread }), deadline);
        }
        let _ = self.request(
            "disconnect",
            json!({ "terminateDebuggee": false }),
            deadline,
        );
    }
}

pub fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StackFrame {
    pub function: String,
    pub file: String,
    pub line: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Variable {
    pub name: String,
    pub value: String,
    #[serde(rename = "type")]
    pub kind: String,
}

impl Variable {
    fn is_function(&self) -> bool {
        self.kind.eq_ignore_ascii_case("function")
    }
}

#[derive(Clone, Debug)]
pub struct Stop {
    pub thread: String,
    pub frames: Vec<StackFrame>,
    pub variables: Vec<Variable>,
}
