import { useEffect, useState, type ReactNode } from "react";
import { api, cpgApi, SEVERITIES, SEVERITY_LABEL, type AiAudit, type AuditMode, type Finding, type GraphNode, type GraphQueryResult, type GraphStats, type Severity } from "./api";

type Jump = (to: { file: string; line: number }) => void;

const AUTH: Record<string, string> = { unauthenticated: "未鉴权", protected: "有鉴权", unknown: "鉴权未知" };
const MODES: [AuditMode, string, string][] = [
  ["explain", "解释逻辑", "解释代码逻辑"],
  ["authz_logic", "鉴权/越权", "排查鉴权越权、IDOR 与业务逻辑漏洞"],
  ["poc", "验证 PoC", "生成验证思路与测试 PoC"],
];

const clip = (text: string, n: number) => (text.length > n ? `${text.slice(0, n - 1)}…` : text);

/** The matched data-flow paths, drawn top to bottom from source to sink. */
function PathGraph({ result, onJump }: { result: GraphQueryResult; onJump: Jump }) {
  const paths = result.paths.slice(0, 6);
  const nodes = new Map(result.nodes.map((n) => [n.id, n]));
  const layer = new Map<number, number>();
  const column = new Map<number, number>();
  paths.forEach((path, p) => path.forEach((id, i) => {
    layer.set(id, Math.max(layer.get(id) ?? 0, i));
    if (!column.has(id)) column.set(id, p);
  }));
  const taken = new Set<string>();
  const at = new Map<number, [number, number]>();
  for (const [id, y] of layer) {
    let x = column.get(id)!;
    while (taken.has(`${x},${y}`)) x++;
    taken.add(`${x},${y}`);
    at.set(id, [8 + x * 276, 8 + y * 74]);
  }
  if (!at.size) return null;
  const width = Math.max(...[...at.values()].map((p) => p[0])) + 268;
  const height = Math.max(...[...at.values()].map((p) => p[1])) + 52;
  return (
    <div className="cpg-graph">
      <svg width={width} height={height} role="img" aria-label="匹配路径图">
        <defs>
          <marker id="cpg-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L8 4L0 8z" /></marker>
        </defs>
        {result.edges.map((e) => {
          const a = at.get(e.from);
          const b = at.get(e.to);
          if (!a || !b) return null;
          const [x1, y1, x2, y2] = [a[0] + 130, a[1] + (b[1] > a[1] ? 44 : 0), b[0] + 130, b[1] + (b[1] > a[1] ? 0 : 44)];
          return (
            <g key={`${e.from}-${e.to}-${e.kind}-${e.label}`} className={`cpg-edge ${e.kind}`}>
              <line x1={x1} y1={y1} x2={x2} y2={y2} markerEnd="url(#cpg-arrow)" />
              <text x={(x1 + x2) / 2 + 6} y={(y1 + y2) / 2 + 3}>{e.kind === "ddg" ? clip(e.label, 18) : `${e.kind === "call" ? "调用" : "返回"} ${clip(e.label, 14)}`}</text>
            </g>
          );
        })}
        {[...at].map(([id, [x, y]]) => {
          const n = nodes.get(id);
          if (!n) return null;
          const end = paths.some((p) => p[p.length - 1] === id);
          const start = paths.some((p) => p[0] === id);
          return (
            <g key={id} className={`cpg-node ${end ? "sink" : start ? "source" : ""}`} transform={`translate(${x},${y})`} onClick={() => onJump(n)} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onJump(n)}>
              <title>{`${n.file}:${n.line}\n${n.snippet}`}</title>
              <rect width="260" height="44" rx="7" />
              <text x="9" y="17" className="cpg-loc">{clip(`${n.file.split("/").pop()}:${n.line}`, 36)}</text>
              <text x="9" y="34">{clip(n.snippet, 36)}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function CpgPanel({ scan, version, canQuery, onJump, onClose }: { scan: string; version: unknown; canQuery: boolean; onJump: Jump; onClose: () => void }) {
  const [stats, setStats] = useState<GraphStats>();
  const [query, setQuery] = useState("cpg.route.unauthenticated");
  const [result, setResult] = useState<GraphQueryResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    cpgApi.stats(scan).then(setStats).catch((e: Error) => setError(e.message));
  }, [scan, version]);
  const run = async (text: string) => {
    setQuery(text);
    setBusy(true);
    setError("");
    try {
      setResult(await cpgApi.query(scan, text));
    } catch (e) {
      setResult(undefined);
      setError((e as Error).message);
    }
    setBusy(false);
  };
  const total = (counts: Record<string, number>) => Object.values(counts).reduce((a, b) => a + b, 0);
  const row = (m: GraphNode, i: number) => (
    <button key={`${m.id}-${i}`} className="wb-place" onClick={() => onJump(m)}>
      <b className="mono">{m.file}:{m.line}</b>
      {m.method && <span className="chip">{m.method}</span>}
      {m.detail && <span className="chip">{AUTH[m.detail] ?? m.detail}</span>}
      <code>{m.snippet}</code>
    </button>
  );
  return (
    <section className="cpg" aria-label="CPG 查询">
      <header>
        <b>CPG 查询</b>
        {stats && (
          <span className="muted" title={[...Object.entries(stats.nodes), ...Object.entries(stats.edges)].map(([k, v]) => `${k} ${v}`).join("\n")}>
            {stats.files} 个文件 · {total(stats.nodes)} 节点 · CFG {stats.edges.cfg} · 数据依赖 {stats.edges.ddg} · 控制依赖 {stats.edges.cdg} · 调用 {stats.edges.call}{stats.truncated && " · 已截断"}
          </span>
        )}
        <button className="icon-btn" aria-label="关闭 CPG 查询" onClick={onClose}>×</button>
      </header>
      <div className="cpg-presets">
        {stats?.presets.map((p) => <button key={p.id} className="chip" disabled={!canQuery || busy} onClick={() => run(p.query)}>{p.label}</button>)}
      </div>
      <form onSubmit={(e) => { e.preventDefault(); void run(query); }}>
        <textarea className="mono" rows={2} value={query} spellCheck={false} aria-label="CPG 查询语句" onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void run(query); } }} />
        <button className="btn primary" disabled={!canQuery || busy}>{busy ? "查询中…" : "执行"}</button>
      </form>
      {!canQuery && <p className="muted wb-note">只读角色不能执行查询。</p>}
      {error && <div className="alert">{error}</div>}
      {result && (
        <div className={`cpg-result ${result.paths.length ? "with-graph" : ""}`}>
          <div>
            <p className="wb-note">匹配 {result.total} 项{result.truncated && "（结果已截断）"}</p>
            {result.matches.map(row)}
          </div>
          <PathGraph result={result} onJump={onJump} />
        </div>
      )}
    </section>
  );
}

/** Headings, lists, code fences, bold and inline code; everything else is text. */
function Markdown({ text }: { text: string }) {
  const inline = (line: string) => line.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) =>
    part.startsWith("`") && part.length > 1 ? <code key={i}>{part.slice(1, -1)}</code>
      : part.startsWith("**") && part.length > 4 ? <b key={i}>{part.slice(2, -2)}</b>
        : part);
  const out: ReactNode[] = [];
  let fence: string[] | undefined;
  text.split("\n").forEach((line, i) => {
    if (line.trim().startsWith("```")) {
      if (fence) out.push(<pre key={i}>{fence.join("\n")}</pre>);
      fence = fence ? undefined : [];
      return;
    }
    if (fence) {
      fence.push(line);
      return;
    }
    const heading = /^#{1,6}\s+(.*)/.exec(line);
    const item = /^\s*([-*]|\d+\.)\s+(.*)/.exec(line);
    if (heading) out.push(<h4 key={i}>{inline(heading[1])}</h4>);
    else if (item) out.push(<p key={i} className="md-item"><span>{/\d/.test(item[1]) ? item[1] : "•"}</span>{inline(item[2])}</p>);
    else if (line.trim()) out.push(<p key={i}>{inline(line)}</p>);
  });
  if (fence) out.push(<pre key="open">{(fence as string[]).join("\n")}</pre>);
  return <div className="md">{out}</div>;
}

export function AiAuditPanel({ scan, file, range, symbol, readOnly, onSaved }: { scan: string; file: string; range: [number, number]; symbol: string; readOnly: boolean; onSaved: (f: Finding) => void }) {
  const [mode, setMode] = useState<AuditMode>("authz_logic");
  const [reply, setReply] = useState<AiAudit & { file: string; range: [number, number] }>();
  const [severity, setSeverity] = useState<Severity>("medium");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const run = async () => {
    setBusy(true);
    setError("");
    try {
      const got = await cpgApi.audit(scan, { file, start_line: range[0], end_line: range[1], symbol, mode });
      setReply({ ...got, file, range });
      setSaved(false);
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  };
  const save = async () => {
    if (!reply) return;
    setError("");
    const label = MODES.find((m) => m[0] === reply.mode)![1];
    const where = reply.context.methods[0]?.name ?? reply.file.split("/").pop()!;
    try {
      const finding = await api.addFinding(scan, {
        file: reply.file,
        line: reply.range[0],
        end_line: Math.min(reply.range[1], reply.range[0] + 199),
        title: clip(`AI 审计（${label}）：${where} 第 ${reply.range[0]} 行`, 90),
        severity,
        cwe: "",
        owasp: reply.mode === "authz_logic" ? "A01:2021" : "",
        description: clip(reply.content, 1300),
        remediation: "",
        evidence: [`由模型 ${reply.model} 生成，经审计人员确认后记录`, ...reply.context.routes.slice(0, 5).map((r) => clip(`路由 ${r.name}（${AUTH[r.auth]}）`, 200))],
      });
      setSaved(true);
      onSaved(finding);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const links = (title: string, list: { name: string; file: string; line: number }[]) =>
    list.length > 0 && <p className="wb-note"><span className="muted">{title}</span> {list.map((n) => <code key={`${n.file}:${n.line}`} title={`${n.file}:${n.line}`}>{n.name}</code>)}</p>;
  return (
    <section className="ai-audit" aria-label="AI 审计">
      <div className="ai-modes" role="radiogroup" aria-label="审计模式">
        {MODES.map(([id, label, title]) => <button key={id} role="radio" aria-checked={mode === id} title={title} className={mode === id ? "on" : ""} onClick={() => setMode(id)}>{label}</button>)}
      </div>
      <button className="btn primary" disabled={!file || readOnly || busy} onClick={run}>
        {busy ? "模型分析中…" : file ? `审计所选代码（第 ${range[0]}${range[1] !== range[0] ? `–${range[1]}` : ""} 行）` : "请先打开文件"}
      </button>
      <p className="muted wb-note">附带路由鉴权状态与调用上下游，发送到「设置 / AI 配置」中的模型接口。</p>
      {error && <div className="alert">{error}</div>}
      {reply && (
        <>
          <p className="wb-note mono muted">{reply.file}:{reply.range[0]}-{reply.range[1]} · {reply.model}</p>
          {reply.context.routes.map((r) => <p key={`${r.name}${r.line}`} className="wb-note"><span className={`chip auth-${r.auth}`}>{AUTH[r.auth]}</span> <code>{r.name}</code></p>)}
          {links("上游", reply.context.callers)}
          {links("下游", reply.context.callees)}
          <Markdown text={reply.content} />
          {!readOnly && (
            <div className="ai-save">
              <select aria-label="严重级别" value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
              </select>
              <button className="btn" disabled={saved} onClick={save}>{saved ? "已记录" : "转为手工发现"}</button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
