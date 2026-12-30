import { useCallback, useEffect, useState } from "react";
import { api, formatTime, type EntryRoute, type IastEvent, type ResilienceRun, type Scan } from "./api";
import { useRole } from "./session";
import { Card, Empty } from "./ui";

const SINK_LABEL: Record<string, string> = { sql: "SQL", command: "命令执行", file: "文件访问", http: "出站请求", deserialize: "反序列化" };

const CASE_LABEL: Record<string, string> = {
  baseline: "基线请求",
  empty_string: "空字符串",
  long_string: "超长字符串",
  int_zero: "整数 0",
  int_negative: "整数 -1",
  int_max: "整数上界",
  unicode: "非 ASCII 字符",
  wrong_type: "JSON 类型错误",
  missing_fields: "缺少必填字段",
  content_type: "非预期 Content-Type",
  no_auth: "缺少 Authorization",
};

const ISSUE_LABEL: Record<string, string> = {
  server_error: "5xx 未处理异常",
  stack_trace: "堆栈泄露",
  missing_auth: "缺少鉴权",
  timeout: "超时",
  slow: "响应缓慢",
  no_response: "无有效响应",
  malformed_error: "错误响应格式异常",
};

const KITS = ["Python", "Node.js", "Java"] as const;

function snippet(kit: (typeof KITS)[number], scan: string) {
  const env = `export ARGUS_URL=${location.origin}\nexport ARGUS_SCAN_ID=${scan}\n`;
  if (kit === "Python") return `${env}# agents/iast/python/argus_iast.py\nfrom argus_iast import ArgusIAST\napp.wsgi_app = ArgusIAST(app.wsgi_app)`;
  if (kit === "Node.js") return `${env}// agents/iast/node/argus-iast.js\nconst argus = require('./argus-iast');\napp.use(express.json());\napp.use(argus.middleware());\nargus.observe(db, ['query', 'execute'], 'sql');`;
  return `${env}// agents/iast/java/：将 ArgusIastFilter 注册到 /*\nConnection db = ArgusIast.wrap(dataSource.getConnection());`;
}

type Props = { scan: Scan; onOpen: (file: string, line: number) => void; onObserved: () => void };

export function DynamicVerification({ scan, onOpen, onObserved }: Props) {
  return (
    <div className="stack dynamic">
      <Telemetry scan={scan} onOpen={onOpen} onObserved={onObserved} />
      <Resilience scan={scan} />
    </div>
  );
}

function Telemetry({ scan, onOpen, onObserved }: Props) {
  const [events, setEvents] = useState<IastEvent[]>();
  const [error, setError] = useState("");
  const [kit, setKit] = useState<(typeof KITS)[number]>("Python");
  const [copied, setCopied] = useState(false);
  const refresh = useCallback(async () => {
    try {
      const found = await api.iastEvents(scan.id);
      setEvents(found);
      setError("");
      const known = new Set(scan.findings?.filter((f) => f.iast_observed).map((f) => f.fingerprint));
      if (found.some((e) => e.matches.some((m) => !known.has(m.fingerprint)))) onObserved();
    } catch (e) {
      setError((e as Error).message);
    }
  }, [scan, onObserved]);
  useEffect(() => {
    refresh();
  }, [refresh]);
  const copy = () => {
    navigator.clipboard.writeText(snippet(kit, scan.id)).then(
      () => setCopied(true),
      () => setError("浏览器拒绝访问剪贴板"),
    );
  };

  return (
    <Card title="IAST 运行时遥测">
      <p className="muted">在本机或预发测试环境挂载中间件，发送正常请求即可回传“请求 → 危险操作”记录。只接收参数名称，不接收参数值。</p>
      <div className="dyn-row">
        <div className="segmented">
          {KITS.map((k) => (
            <button key={k} className={kit === k ? "on" : ""} onClick={() => { setKit(k); setCopied(false); }}>{k}</button>
          ))}
        </div>
        <button className="btn" onClick={copy}>{copied ? "已复制" : "复制接入代码"}</button>
        <button className="btn" onClick={refresh}>刷新事件</button>
      </div>
      <pre className="dyn-snippet">{snippet(kit, scan.id)}</pre>
      {error && <div className="alert">{error}</div>}
      {events && !events.length && <Empty>尚未收到运行时事件</Empty>}
      {!!events?.length && (
        <div className="dyn-scroll">
          <table className="table dyn-events">
            <thead>
              <tr><th>请求</th><th>危险操作</th><th>位置</th><th>参数名</th><th>服务</th><th>静态发现</th></tr>
            </thead>
            <tbody>
              {events.map((e, i) => (
                <tr key={i}>
                  <td className="mono">{e.method} {e.route}<small>{e.observed_at}</small></td>
                  <td>{SINK_LABEL[e.sink_kind] ?? e.sink_kind}<small>{e.count} 次</small></td>
                  <td className="mono" title={e.stack_trace.join("\n")}>{e.file}{e.line ? `:${e.line}` : ""}</td>
                  <td className="mono">{e.param_names.join(", ") || "—"}</td>
                  <td>{e.service_name || "—"}</td>
                  <td>
                    {!e.matches.length && <span className="muted">未关联</span>}
                    {e.matches.map((m) => (
                      <div key={m.fingerprint} className="dyn-match">
                        <span className="tag observed">运行时观测已关联</span>
                        <button className="dyn-link" onClick={() => onOpen(m.file, m.line)}>{m.title} · {m.file}:{m.line}</button>
                        <small>{m.basis === "location" ? "按代码行" : "按路由"}</small>
                      </div>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

const routeKey = (r: { method: string; path: string }) => `${r.method} ${r.path}`;

function Resilience({ scan }: { scan: Scan }) {
  const role = useRole();
  const [routes, setRoutes] = useState<EntryRoute[]>();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [base, setBase] = useState("http://127.0.0.1:8000");
  const [authorization, setAuthorization] = useState("");
  const [runs, setRuns] = useState<ResilienceRun[]>([]);
  const [shown, setShown] = useState(0);
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api.routes(scan.id).then((found) => {
      const unique = [...new Map(found.filter((r) => r.path.startsWith("/")).map((r) => [routeKey(r), r])).values()];
      setRoutes(unique);
      // requests that may change data are opted into by hand
      setPicked(new Set(unique.filter((r) => r.method === "GET").map(routeKey)));
    }).catch((e) => setError((e as Error).message));
    api.resilienceRuns(scan.id).then(setRuns).catch((e) => setError((e as Error).message));
  }, [scan.id]);

  const toggle = (key: string) => {
    const next = new Set(picked);
    if (!next.delete(key)) next.add(key);
    setPicked(next);
  };
  const start = async () => {
    setBusy(true);
    setError("");
    try {
      const run = await api.resilienceRun(scan.id, {
        base_url: base,
        authorization,
        routes: (routes ?? []).filter((r) => picked.has(routeKey(r))).map(({ method, path }) => ({ method, path })),
      });
      setRuns((all) => [run, ...all]);
      setShown(0);
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  };
  const run = runs[shown];
  const results = run?.results.filter((r) => !onlyIssues || r.issues.length) ?? [];

  return (
    <Card title="API 边界与健壮性测试">
      <p className="muted">仅向本机或内网测试环境发送无攻击内容的边界输入（空值、超长、极值、类型错误、缺字段、缺鉴权等）。POST / PUT / DELETE 会真实执行，请只对可丢弃数据的测试环境运行。</p>
      <form className="dyn-row" onSubmit={(e) => { e.preventDefault(); start(); }}>
        <label className="field dyn-field">目标地址<input value={base} onChange={(e) => setBase(e.target.value)} placeholder="http://127.0.0.1:8000" /></label>
        <label className="field dyn-field">Authorization（可选，不保存）<input type="password" autoComplete="off" value={authorization} onChange={(e) => setAuthorization(e.target.value)} placeholder="Bearer …" /></label>
        <button className="btn primary" disabled={busy || role === "viewer" || !picked.size || !base.trim()} >
          {busy ? "测试中…" : `运行测试（${picked.size} 条路由）`}
        </button>
      </form>
      {routes && !routes.length && <Empty>静态分析未提取到路由</Empty>}
      {!!routes?.length && (
        <fieldset className="dyn-routes">
          <legend>
            路由
            <button className="dyn-link" onClick={() => setPicked(new Set(routes.map(routeKey)))}>全选</button>
            <button className="dyn-link" onClick={() => setPicked(new Set())}>清空</button>
          </legend>
          {routes.map((r) => (
            <label key={routeKey(r)} title={`${r.file}:${r.line}`}>
              <input type="checkbox" checked={picked.has(routeKey(r))} onChange={() => toggle(routeKey(r))} />
              <span className="mono">{r.method} {r.path}</span>
              {r.auth === "protected" && <span className="tag">需鉴权</span>}
            </label>
          ))}
        </fieldset>
      )}
      {error && <div className="alert">{error}</div>}
      {run && (
        <>
          <div className="dyn-row">
            <select value={shown} onChange={(e) => setShown(Number(e.target.value))} aria-label="历史记录">
              {runs.map((r, i) => <option key={i} value={i}>{formatTime(r.created_at)} · {r.base_url} · {r.issues} 个问题</option>)}
            </select>
            <span className="dyn-summary">{run.routes} 条路由 · {run.requests} 次请求 · <b>{run.issues}</b> 个问题{run.truncated && " · 已达上限，部分用例未执行"}</span>
            <label className="dyn-only"><input type="checkbox" checked={onlyIssues} onChange={(e) => setOnlyIssues(e.target.checked)} />只看问题</label>
          </div>
          <div className="dyn-scroll">
            <table className="table dyn-results">
              <thead>
                <tr><th>路由</th><th>用例</th><th>状态码</th><th>耗时</th><th>健壮性问题</th></tr>
              </thead>
              <tbody>
                {results.map((r, i) => (
                  <tr key={i}>
                    <td className="mono">{r.method} {r.route}</td>
                    <td title={r.target}>{CASE_LABEL[r.case] ?? r.case}</td>
                    <td className={`mono${r.status && r.status >= 500 ? " danger" : ""}`}>{r.status ?? "—"}</td>
                    <td className="mono">{r.latency_ms} ms</td>
                    <td>
                      {r.issues.map((issue) => <span key={issue} className={`tag issue-${issue}`}>{ISSUE_LABEL[issue] ?? issue}</span>)}
                      {!r.issues.length && <span className="muted">—</span>}
                      {r.excerpt && <details><summary>响应摘录</summary><pre>{r.excerpt}</pre></details>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!results.length && <Empty>没有发现健壮性问题</Empty>}
        </>
      )}
    </Card>
  );
}
