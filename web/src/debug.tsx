import { useEffect, useRef, useState } from "react";
import { api, formatTime, type BreakpointKind, type DapPreset, type DapRequest, type DebugAction, type DebugSession, type Finding, type RuntimeProof, type Scan } from "./api";
import { CodeView, type Dot } from "./code";
import { useSource } from "./detail";
import { useRole } from "./session";
import { Card, Empty, Icon } from "./ui";

const KINDS: Record<BreakpointKind, string> = { source: "污点源", watch: "观察", sink: "危险点", sanitizer: "净化" };
const STATUS = { tainted: "污点", partial: "部分净化", sanitized: "已净化", clean: "干净" };
const ACTIONS: [DebugAction, string][] = [
  ["continue", "继续"],
  ["step_over", "单步跳过"],
  ["step_into", "步入"],
  ["step_out", "步出"],
  ["step_back", "上一步"],
  ["restart", "重置"],
];
const PRESETS: Record<DapPreset, { label: string; port: number; hint: string }> = {
  python: { label: "Python (debugpy)", port: 5678, hint: "python -m debugpy --listen 127.0.0.1:5678 app.py" },
  go: { label: "Go (Delve)", port: 2345, hint: "dlv exec ./app --headless --accept-multiclient --continue --listen=127.0.0.1:2345" },
  node: { label: "Node.js (js-debug)", port: 8123, hint: "node --inspect=127.0.0.1:9229 app.js，并运行 node dapDebugServer.js 8123 127.0.0.1" },
  java: { label: "Java (JDWP 直连)", port: 5005, hint: "javac -g 编译后，java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005 启动；端口即 JDWP 端口" },
};
const PROOF = { verified_exploitable: "运行时已实锤", not_hit: "未命中", error: "验证失败" };

export function ProofBadge({ proof }: { proof: RuntimeProof }) {
  // without a marker a hit shows only that the line runs
  const reached = proof.status === "verified_exploitable" && !proof.marker;
  return <span className={`proof-badge proof-${reached ? "reached" : proof.status}`}>{reached ? "运行时已命中（未校验标记）" : PROOF[proof.status]}</span>;
}

function Evidence({ proof }: { proof: RuntimeProof }) {
  return (
    <div className="runtime-proof">
      <p>
        <ProofBadge proof={proof} /> {proof.message}
        <span className="muted">
          {formatTime(proof.checked_at)} · {proof.checked_by} · {proof.endpoint}
          {proof.response ? ` · 触发返回 ${proof.response}` : ""}
        </span>
      </p>
      {proof.frames.length > 0 && (
        <>
          <h3>实时调用栈 · {proof.thread}</h3>
          <ol className="live-stack">
            {proof.frames.map((f, i) => (
              <li key={i}>
                <b>{f.function}</b> <span className="loc">{f.file}:{f.line}</span>
              </li>
            ))}
          </ol>
        </>
      )}
      {proof.variables.length > 0 && (
        <>
          <h3>实时变量值</h3>
          <div className="live-vars">
            <table className="table static">
              <thead>
                <tr><th>变量</th><th>类型</th><th>值</th></tr>
              </thead>
              <tbody>
                {proof.variables.map((v, i) => (
                  <tr key={i} className={proof.marker && v.value.includes(proof.marker) ? "marked" : ""}>
                    <td className="mono">{v.name}</td>
                    <td className="mono muted">{v.type}</td>
                    <td className="mono">{v.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

const headerLines = (text: string) =>
  Object.fromEntries(
    text
      .split("\n")
      .filter((l) => l.includes(":"))
      .map((l) => [l.slice(0, l.indexOf(":")).trim(), l.slice(l.indexOf(":") + 1).trim()]),
  );

export function DapPanel({ scan, finding, enabled, onChange }: { scan: Scan; finding: Finding; enabled: boolean; onChange: () => void }) {
  const readOnly = useRole() === "viewer";
  const [open, setOpen] = useState(!!finding.runtime_proof);
  const [preset, setPreset] = useState<DapPreset>(finding.file.endsWith(".go") ? "go" : /\.[cm]?[jt]sx?$/.test(finding.file) ? "node" : finding.file.endsWith(".java") ? "java" : "python");
  const [host, setHost] = useState("127.0.0.1");
  const [port, setPort] = useState("");
  const [root, setRoot] = useState("");
  const [attach, setAttach] = useState("");
  const [marker, setMarker] = useState("");
  const [url, setUrl] = useState("");
  const [method, setMethod] = useState("GET");
  const [headers, setHeaders] = useState("");
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [fresh, setFresh] = useState<RuntimeProof>();
  const proof = fresh ?? finding.runtime_proof;

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const request: DapRequest = { host: host.trim(), port: Number(port || PRESETS[preset].port), preset, source_root: root.trim() };
      if (attach.trim()) request.attach = JSON.parse(attach);
      if (marker) request.marker = marker;
      if (url.trim()) request.trigger = { url: url.trim(), method, headers: headerLines(headers), body: body || undefined };
      setFresh(await api.dapVerify(scan.id, finding.fingerprint, request));
      onChange();
    } catch (err) {
      setError((err as Error).message);
    }
    setBusy(false);
  };

  return (
    <section className="dap-panel">
      <button type="button" className="dap-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        <b>动态验证 (DAP)</b>
        <span className="muted">
          在运行中的程序上对 {finding.file}:{finding.line} 下断点
        </span>
        {proof && <ProofBadge proof={proof} />}
        <span className="dap-caret">{open ? "收起" : "展开"}</span>
      </button>
      {open && (
        <>
          {!enabled && <div className="alert warn">动态验证未开启（默认零执行）。如需启用，请以 ARGUS_DAP_ENABLED=true 启动服务。</div>}
          <form onSubmit={run}>
            <fieldset disabled={!enabled || readOnly || busy}>
              <div className="field-pair">
                <label className="field">
                  语言预设
                  <select value={preset} onChange={(e) => setPreset(e.target.value as DapPreset)}>
                    {Object.entries(PRESETS).map(([k, v]) => (
                      <option key={k} value={k}>{v.label}</option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  调试适配器主机
                  <input value={host} onChange={(e) => setHost(e.target.value)} required />
                </label>
                <label className="field">
                  端口
                  <input type="number" min="1" max="65535" value={port} placeholder={String(PRESETS[preset].port)} onChange={(e) => setPort(e.target.value)} />
                </label>
              </div>
              <small className="muted">启动方式示例：{PRESETS[preset].hint}</small>
              <div className="field-pair">
                <label className="field">
                  被调试进程中的源码根目录
                  <input name="source_root" value={root} onChange={(e) => setRoot(e.target.value)} placeholder="/app" required />
                </label>
                <label className="field">
                  攻击标记（变量中应出现）
                  <input name="marker" value={marker} onChange={(e) => setMarker(e.target.value)} placeholder="ARGUS_MARK" />
                </label>
              </div>
              <div className="trigger">
                <label className="field">
                  触发请求方法
                  <select value={method} onChange={(e) => setMethod(e.target.value)}>
                    {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => <option key={m}>{m}</option>)}
                  </select>
                </label>
                <label className="field">
                  触发请求 URL（可选）
                  <input name="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://127.0.0.1:5000/find?name=ARGUS_MARK" />
                </label>
              </div>
              <div className="field-pair">
                <label className="field">
                  请求头（每行 Name: value）
                  <textarea rows={2} value={headers} onChange={(e) => setHeaders(e.target.value)} />
                </label>
                <label className="field">
                  请求体
                  <textarea rows={2} value={body} onChange={(e) => setBody(e.target.value)} />
                </label>
                <label className="field">
                  附加 attach 参数（JSON，可选）
                  <textarea rows={2} value={attach} onChange={(e) => setAttach(e.target.value)} placeholder={preset === "node" ? '{"attachSimplePort": 9229}' : "{}"} />
                </label>
              </div>
              <button className="btn primary">{busy ? "等待断点命中…" : "下断点并实测"}</button>
              <small className="muted">仅对你有权测试的环境使用；命中期间该请求会被暂停，采集后立即放行。</small>
            </fieldset>
          </form>
          {error && <div className="alert">{error}</div>}
          {proof && <Evidence proof={proof} />}
        </>
      )}
    </section>
  );
}

/** A finding to replay, or a line to start from. */
export type DebugStart = string | { file: string; line: number };

export function Debugger({ scan, start, dap, reload }: { scan: Scan; start?: DebugStart; dap: boolean; reload: () => void }) {
  const readOnly = useRole() === "viewer";
  const traced = (scan.findings ?? []).filter((f) => f.trace.length > 0 && f.category !== "manual");
  const [files, setFiles] = useState<string[]>([]);
  const [session, setSession] = useState<DebugSession>();
  const [fingerprint, setFingerprint] = useState(typeof start === "string" ? start : "");
  const [shown, setShown] = useState<{ file: string; line: number }>();
  const [kind, setKind] = useState<BreakpointKind>("watch");
  const [variable, setVariable] = useState("");
  const [line, setLine] = useState("");
  const [seed, setSeed] = useState("");
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const source = useSource(scan.id, shown?.file);
  const started = useRef(false);

  const apply = async (request: Promise<DebugSession>, follow = true) => {
    setBusy(true);
    setError("");
    try {
      const next = await request;
      setSession(next);
      if (follow) setShown({ file: next.location.file, line: next.location.line });
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  };
  const fromFinding = (value: string) => {
    setFingerprint(value);
    if (value) apply(api.debugStart(scan.id, { fingerprint: value }));
  };

  useEffect(() => {
    if (readOnly || started.current) return;
    started.current = true;
    api.debugFiles(scan.id).then((list) => {
      setFiles(list);
      setShown((s) => s ?? (list[0] ? { file: list[0], line: 1 } : undefined));
    }).catch((e: Error) => setError(e.message));
    if (typeof start === "object") {
      setShown(start);
      setLine(String(start.line));
      apply(api.debugStart(scan.id, { ...start, run_to: true }));
      return;
    }
    const first = start ?? traced[0]?.fingerprint;
    if (first) fromFinding(first);
  });

  if (readOnly) return <Card><Empty>断点调试需要审计员权限</Empty></Card>;

  const here = session?.breakpoints.filter((b) => b.file === shown?.file) ?? [];
  const dots = new Map<number, Dot>(here.map((b) => [b.line, b]));
  const gutter = (n: number) => {
    if (!shown || busy) return;
    const set = here.filter((b) => b.line === n);
    if (!session) {
      setLine(String(n));
    } else if (set.length) {
      apply(
        set.reduce<Promise<DebugSession>>((p, b) => p.then(() => api.debugBreakpoint(session.id, { action: "remove", id: b.id })), Promise.resolve(session)),
        false,
      );
    } else {
      apply(api.debugBreakpoint(session.id, { action: "add", file: shown.file, line: n, kind, variable: variable.trim() || undefined }), false);
    }
  };
  const current = session && shown && session.location.file === shown.file ? session.location.line : undefined;
  const finding = traced.find((f) => f.fingerprint === fingerprint);

  return (
    <div className="debugger">
      <div className="debug-start">
        <label>
          从发现项开始
          <select value={fingerprint} onChange={(e) => fromFinding(e.target.value)}>
            <option value="">选择污点发现项…</option>
            {traced.map((f) => (
              <option key={f.fingerprint} value={f.fingerprint}>{f.title} · {f.file}:{f.line}</option>
            ))}
          </select>
        </label>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!shown || !line) return;
            setFingerprint("");
            apply(api.debugStart(scan.id, { file: shown.file, line: Number(line), variable: seed.trim() || undefined }));
          }}
        >
          <span>自定义起点 <b className="mono">{shown?.file ?? "—"}</b></span>
          <input type="number" min="1" name="line" value={line} onChange={(e) => setLine(e.target.value)} placeholder="行号" aria-label="起始行号" />
          <input name="seed" value={seed} onChange={(e) => setSeed(e.target.value)} placeholder="污点变量名" aria-label="污点变量名" />
          <button className="btn" disabled={busy || !line}>从此处调试</button>
        </form>
      </div>
      {error && <div className="alert">{error}</div>}
      <div className="panes">
        <div className="pane pane-left">
          <h3>扫描文件 · {files.length}</h3>
          <input className="file-filter" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="过滤文件" aria-label="过滤文件" />
          <ul className="file-list">
            {files.filter((f) => f.toLowerCase().includes(filter.toLowerCase())).map((f) => (
              <li key={f}>
                <button className={f === shown?.file ? "on" : ""} title={f} onClick={() => setShown({ file: f, line: 1 })}>{f}</button>
              </li>
            ))}
          </ul>
          <h3>断点 · {session?.breakpoints.length ?? 0}</h3>
          <ul className="bp-list">
            {session?.breakpoints.map((b) => (
              <li key={b.id} className={b.enabled ? "" : "off"}>
                <input type="checkbox" checked={b.enabled} aria-label="启用断点" onChange={() => apply(api.debugBreakpoint(session.id, { action: "toggle", id: b.id }), false)} />
                <span className={`bp-kind bp-${b.kind}`}>{KINDS[b.kind]}</span>
                <button className="proof-link" onClick={() => setShown({ file: b.file, line: b.line })}>{b.file}:{b.line}</button>
                <button className="icon-btn" aria-label="删除断点" onClick={() => apply(api.debugBreakpoint(session.id, { action: "remove", id: b.id }), false)}><Icon name="close" size={12} /></button>
                <small className="muted">
                  {b.variable ? `${b.variable} · ` : ""}命中 {b.hits}
                  {!b.reachable && " · 本次路径未经过"}
                </small>
              </li>
            ))}
          </ul>
        </div>
        <div className="pane pane-code">
          <div className="debug-toolbar">
            {ACTIONS.map(([action, label]) => (
              <button
                key={action}
                className={`btn ${action === "continue" ? "primary" : ""}`}
                disabled={!session || busy || (action === "step_back" ? session.position === 0 : action !== "restart" && session.finished)}
                onClick={() => session && apply(api.debugStep(session.id, action))}
              >
                {label}
              </button>
            ))}
            <span className="muted">{session ? `第 ${session.position + 1} / ${session.total} 步${session.finished ? " · 已结束" : ""}` : "尚未开始"}</span>
          </div>
          <div className="debug-toolbar bp-options">
            <label>
              点击行号下断点，类型
              <select value={kind} onChange={(e) => setKind(e.target.value as BreakpointKind)}>
                {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </label>
            <input value={variable} onChange={(e) => setVariable(e.target.value)} placeholder="变量（可选）" aria-label="断点变量" />
          </div>
          {session?.alert && <div className="alert debug-alert">{session.alert}</div>}
          <div className="viewer">
            <div className="viewer-bar">
              <span>{shown?.file}</span>
              <span className="muted">{session ? `${session.location.function} · ${session.location.file}:${session.location.line}` : ""}</span>
            </div>
            {source === undefined || !shown ? <Empty>加载源码…</Empty> : <CodeView source={source} marks={[]} focus={shown.line} gutter={{ dots, current, onGutter: gutter }} />}
          </div>
        </div>
        <div className="pane pane-right">
          <h3>污点变量表</h3>
          {session?.variables.length ? (
            <table className="var-table">
              <thead>
                <tr><th>变量</th><th>状态</th><th>来源</th><th>模拟</th></tr>
              </thead>
              <tbody>
                {session.variables.map((v) => {
                  const dirty = v.status === "tainted" || v.status === "partial";
                  return (
                    <tr key={v.name}>
                      <td className="mono">{v.name}</td>
                      <td><span className={`taint-${v.status}`}>{STATUS[v.status]}</span></td>
                      <td className="mono muted">{v.origin}</td>
                      <td>
                        <button className="proof-link" disabled={busy} onClick={() => apply(api.debugVariable(session.id, v.name, !dirty), false)}>
                          {dirty ? "净化" : "污染"}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : (
            <p className="muted">当前位置没有污点变量</p>
          )}
          <h3>调用栈 (Call Stack)</h3>
          <ol className="stack-frames">
            {session?.frames.map((f, i) => (
              <li key={i}>
                <button className={i === 0 ? "on" : ""} onClick={() => setShown({ file: f.file, line: f.line })}>
                  <b>{f.function}</b>
                  <span className="loc">{f.file}:{f.line}</span>
                </button>
              </li>
            ))}
          </ol>
          <h3>分支 / 净化状态</h3>
          <ul className="branch-state">
            <li>{session?.in_branch ? "位于条件分支内（按可能执行处理）" : "位于主路径"}</li>
            {session?.variables.filter((v) => v.guard).map((v) => (
              <li key={v.name}><span className="mono">{v.name}</span>：{v.guard}</li>
            ))}
          </ul>
          <h3>执行轨迹 · {session?.history.length ?? 0}</h3>
          <ol className="trace-history">
            {session?.history.slice().reverse().map((h, i) => (
              <li key={i}>
                <button onClick={() => setShown({ file: h.file, line: h.line })}>
                  {h.function} <span className="loc">{h.file}:{h.line}</span>
                </button>
              </li>
            ))}
          </ol>
        </div>
      </div>
      {finding && <DapPanel key={finding.fingerprint} scan={scan} finding={finding} enabled={dap} onChange={reload} />}
    </div>
  );
}
