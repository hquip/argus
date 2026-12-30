import { useEffect, useState } from "react";
import { api, type CallChain, type CallNode, type EntryRoute, type MatchKind, type RouteAuth } from "./api";
import type { Place } from "./workbench";

const ACCESS: Record<EntryRoute["access"], string> = { public: "公开", unknown: "待确认", authenticated: "需登录", "role-restricted": "角色限制" };
const TONE: Record<EntryRoute["access"], RouteAuth> = { public: "unauthenticated", unknown: "unknown", authenticated: "protected", "role-restricted": "protected" };

export const matchTag = (match: MatchKind) => <i className={`wb-match ${match}`}>{match === "exact" ? "精确" : "同名"}</i>;

/** Every HTTP entry point found in the sources, and whether it is guarded. */
export function RouteTable({ scan, version, onJump }: { scan: string; version: unknown; onJump: (to: Place) => void }) {
  const [all, setAll] = useState<EntryRoute[]>();
  const [error, setError] = useState("");
  const [method, setMethod] = useState("");
  const [auth, setAuth] = useState("");
  const [q, setQ] = useState("");
  useEffect(() => {
    api.routes(scan).then(setAll).catch((e: Error) => setError(e.message));
  }, [scan, version]);
  if (error) return <div className="alert">{error}</div>;
  if (!all) return <p className="muted wb-note">解析路由中…</p>;
  const wanted = q.toLowerCase();
  const found = all.filter(
    (r) => (!method || r.method === method) && (!auth || r.access === auth) && `${r.path} ${r.handler} ${r.file}`.toLowerCase().includes(wanted),
  );
  return (
    <div className="wb-routes">
      <div className="wb-route-filters">
        <select aria-label="请求方法" value={method} onChange={(e) => setMethod(e.target.value)}>
          <option value="">全部方法</option>
          {[...new Set(all.map((r) => r.method))].sort().map((m) => <option key={m}>{m}</option>)}
        </select>
        <select aria-label="鉴权状态" value={auth} onChange={(e) => setAuth(e.target.value)}>
          <option value="">全部鉴权状态</option>
          {(Object.keys(ACCESS) as EntryRoute["access"][]).map((a) => <option key={a} value={a}>{ACCESS[a]} · {all.filter((r) => r.access === a).length}</option>)}
        </select>
        <input className="file-filter" value={q} onChange={(e) => setQ(e.target.value)} placeholder="按路径、处理函数或文件过滤" aria-label="过滤路由" />
        <span className="muted">{found.length} / {all.length} 个入口</span>
      </div>
      {!all.length ? (
        <p className="muted wb-note">未在支持的 Web 框架中识别到路由。</p>
      ) : (
        <table>
          <thead><tr><th>方法</th><th>路径</th><th>鉴权</th><th>处理函数</th><th>发现</th></tr></thead>
          <tbody>
            {found.map((r, n) => (
              <tr key={n} tabIndex={0} onClick={() => onJump(r)} onKeyDown={(e) => e.key === "Enter" && onJump(r)}>
                <td><b className="chip">{r.method}</b></td>
                <td className="mono">{r.path}</td>
                <td>
                  <span className={`wb-auth ${TONE[r.access]}`} title={r.evidence || "未发现鉴权注解或中间件"}>{ACCESS[r.access]}</span>
                  {r.chain.map((c, i) => (
                    <button key={i} className="wb-proof" title={c.text} onClick={(e) => { e.stopPropagation(); onJump(c); }}>
                      {c.file.split("/").pop()}:{c.line} <code>{c.text}</code>
                    </button>
                  ))}
                </td>
                <td>
                  <span className="mono">{r.handler}</span>
                  <small className="muted">{r.framework} · {r.file}:{r.line}</small>
                </td>
                <td>{r.findings ? <b className="wb-count">{r.findings}</b> : <span className="muted">0</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted wb-note">静态识别结果，仅供审计定位；网关、过滤器链等处的鉴权可能无法识别。</p>
    </div>
  );
}

function Calls({ nodes, up, onJump }: { nodes: CallNode[]; up: boolean; onJump: (to: Place) => void }) {
  return (
    <ul className="wb-chain">
      {nodes.map((n, i) => (
        <li key={i}>
          <button className="wb-node" onClick={() => onJump(n)}>
            <b>{n.container ? `${n.container}.${n.name}` : n.name}</b>
            <span>{n.file}:{n.line}</span>
          </button>
          <button className="wb-site" title="跳到调用处" onClick={() => onJump({ file: n.call_file, line: n.call_line })}>
            {up ? "在" : "于"}第 {n.call_line} 行调用
          </button>
          {n.children.length > 0 && <Calls nodes={n.children} up={up} onJump={onJump} />}
        </li>
      ))}
    </ul>
  );
}

export function ChainView({ chain, depth, onDepth, onJump }: { chain?: CallChain; depth: number; onDepth: (d: number) => void; onJump: (to: Place) => void }) {
  return (
    <>
      <label className="wb-depth">
        深度
        <select value={depth} onChange={(e) => onDepth(Number(e.target.value))}>
          {[1, 2, 3, 4, 5, 6].map((d) => <option key={d}>{d}</option>)}
        </select>
      </label>
      {!chain && <p className="muted wb-note">点击函数名或代码行，再点“调用链”。</p>}
      {chain && !chain.roots.length && <p className="muted wb-note">此处没有可解析的函数。</p>}
      {chain?.roots.map((r, i) => (
        <div key={i} className="wb-group">
          <h3>上游调用者 · {r.callers.length}</h3>
          <Calls nodes={r.callers} up onJump={onJump} />
          <button className="wb-node current" onClick={() => onJump(r)}>
            <b>{r.container ? `${r.container}.${r.name}` : r.name}</b>
            <span>{r.file}:{r.line}</span>
          </button>
          <h3>下游被调用 · {r.callees.length}</h3>
          <Calls nodes={r.callees} up={false} onJump={onJump} />
        </div>
      ))}
      {chain?.truncated && <p className="muted wb-note">节点过多，仅显示前 200 个。</p>}
      <p className="muted wb-note">仅包含静态可解析的项目内调用。</p>
    </>
  );
}

/** Ctrl+P: type part of a path, pick with the arrows and Enter. */
export function FilePicker({ files, onPick, onClose }: { files: string[]; onPick: (file: string) => void; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  // the typed characters in order, not necessarily adjacent
  const fits = (path: string) => {
    let from = 0;
    return [...q.toLowerCase()].every((c) => (from = path.toLowerCase().indexOf(c, from) + 1) > 0);
  };
  const found = files
    .filter(fits)
    .sort((a, b) => Number(!a.toLowerCase().includes(q.toLowerCase())) - Number(!b.toLowerCase().includes(q.toLowerCase())))
    .slice(0, 50);
  const pick = (file?: string) => {
    if (file) onPick(file);
    onClose();
  };
  return (
    <div className="overlay" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal wb-picker" role="dialog" aria-label="快速打开文件">
        <input
          autoFocus
          value={q}
          placeholder="输入文件名或路径"
          aria-label="文件名"
          onChange={(e) => {
            setQ(e.target.value);
            setAt(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") onClose();
            else if (e.key === "Enter") pick(found[at]);
            else if (e.key === "ArrowDown") setAt((n) => Math.min(n + 1, found.length - 1));
            else if (e.key === "ArrowUp") setAt((n) => Math.max(n - 1, 0));
            else return;
            e.preventDefault();
          }}
        />
        {found.map((f, i) => (
          <button key={f} className={i === at ? "on" : ""} ref={(el) => { if (i === at) el?.scrollIntoView({ block: "nearest" }); }} onClick={() => pick(f)}>{f}</button>
        ))}
        {!found.length && <p className="muted wb-note">没有匹配的文件</p>}
      </div>
    </div>
  );
}
