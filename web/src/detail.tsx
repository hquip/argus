import { useCallback, useEffect, useMemo, useState } from "react";
import { AiCard } from "./ai";
import { api, CATEGORY_LABEL, SEVERITIES, SEVERITY_LABEL, STATUSES, STATUS_LABEL, type Category, type Finding, type Scan, type Severity, type Status } from "./api";
import { CodeView, type Mark } from "./code";
import { useLoad } from "./pages";
import { useTheme } from "./theme";
import { Card, Empty, Icon, SeverityBadge, StateBadge } from "./ui";

const KIND_LABEL = { source: "污点源", propagate: "传播", call: "跨函数", sink: "危险点" };

function Detail({ scan, finding, onTriage, onAssessed }: { scan: Scan; finding: Finding; onTriage: (status: Status, note: string) => void; onAssessed: () => void }) {
  const [asking, setAsking] = useState(false);
  const [aiError, setAiError] = useState("");
  const assess = async () => {
    setAsking(true);
    setAiError("");
    try {
      await api.aiTriage(scan.id, finding.fingerprint);
      onAssessed();
    } catch (e) {
      setAiError((e as Error).message);
    }
    setAsking(false);
  };
  const [step, setStep] = useState(finding.trace.length - 1);
  const [note, setNote] = useState(finding.note);
  const [sources, setSources] = useState<Record<string, string>>({});
  const light = useTheme() === "light";
  const current = finding.trace[step];
  const file = current?.file ?? finding.file;
  const focus = current?.line ?? finding.line;

  useEffect(() => {
    if (sources[file] !== undefined) return;
    api
      .source(scan.id, file)
      .then((r) => setSources((s) => ({ ...s, [file]: r.content })))
      .catch((e: Error) => setSources((s) => ({ ...s, [file]: e.message })));
  }, [scan.id, file, sources]);

  const marks: Mark[] = finding.trace.length
    ? finding.trace.map((t, i) => ({ line: t.line, kind: t.kind, step: i + 1, file: t.file })).filter((m) => m.file === file)
    : [{ line: finding.line, kind: "sink", step: 0 }];

  return (
    <div className="detail">
      <div className="detail-head">
        <div className="badges">
          <SeverityBadge severity={finding.severity} />
          <span className="chip">{CATEGORY_LABEL[finding.category]}</span>
          <span className="chip">{finding.cwe}</span>
          <span className="chip">OWASP {finding.owasp}</span>
        </div>
        <h2>{finding.title}</h2>
        <p>{finding.message}</p>
        <div className="triage">
          <div className="segmented" role="group" aria-label="处理状态">
            {STATUSES.map((s) => (
              <button key={s} className={finding.status === s ? `on st-${s}` : ""} onClick={() => onTriage(s, note)}>
                {STATUS_LABEL[s]}
              </button>
            ))}
          </div>
          <input
            value={note}
            maxLength={600}
            placeholder="处理备注（回车保存）"
            onChange={(e) => setNote(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && onTriage(finding.status, note)}
          />
          <button className="btn ai-btn" disabled={asking} onClick={assess}>
            <Icon name="ai" /> {asking ? "研判中…" : finding.ai ? "重新研判" : "AI 研判"}
          </button>
        </div>
      </div>

      {aiError && (
        <div className="alert">
          {aiError} <a href="#/settings">前往 AI 配置</a>
        </div>
      )}
      {finding.ai && <AiCard ai={finding.ai} />}

      <div className={`evidence ${finding.trace.length ? "" : "solo"}`}>
        {finding.trace.length > 0 && (
          <div className="flow">
            <h3>数据流 · {finding.trace.length} 步</h3>
            <ol>
              {finding.trace.map((t, i) => (
                <li key={i} className={`k-${t.kind} ${i === step ? "on" : ""}`}>
                  {light ? (
                    <button onClick={() => setStep(i)}>
                      <b>{i + 1}</b>
                      <span className="flow-body">
                        <span className="flow-top">
                          <span className="flow-kind">{KIND_LABEL[t.kind]}</span>
                          <span className="loc">{t.file}:{t.line}</span>
                        </span>
                        <span className="flow-note">{t.note}</span>
                        <code>{t.code}</code>
                      </span>
                    </button>
                  ) : (
                    <button onClick={() => setStep(i)} title={`${t.note}\n${t.code}`}>
                      <span className="flow-top">
                        <b>{i + 1}</b>
                        <span className="flow-kind">{KIND_LABEL[t.kind]}</span>
                      </span>
                      <span className="flow-note">{t.note}</span>
                      <span className="loc">{t.file}:{t.line}</span>
                    </button>
                  )}
                </li>
              ))}
            </ol>
          </div>
        )}
        <div className="viewer">
          <div className="viewer-bar">
            <span>{file}</span>
            <span className="muted">第 {focus} 行</span>
          </div>
          {sources[file] === undefined ? <Empty>加载源码…</Empty> : <CodeView source={sources[file]} marks={marks} focus={focus} />}
        </div>
      </div>

      <div className="fix">
        <h3>修复建议</h3>
        <p>{finding.remediation}</p>
        <small className="muted">规则 {finding.rule_id} · 指纹 {finding.fingerprint}</small>
      </div>
    </div>
  );
}

function Findings({ scan, reload }: { scan: Scan; reload: () => void }) {
  const all = scan.findings ?? [];
  const [severity, setSeverity] = useState<Severity | "">("");
  const [category, setCategory] = useState<Category | "">("");
  const [status, setStatus] = useState<Status | "">("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string>("");
  const [error, setError] = useState("");

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return all.filter(
      (f) =>
        (!severity || f.severity === severity) &&
        (!category || f.category === category) &&
        (!status || f.status === status) &&
        (!q || `${f.title} ${f.file} ${f.rule_id} ${f.cwe}`.toLowerCase().includes(q)),
    );
  }, [all, severity, category, status, query]);

  // taint findings carry the richest evidence, so lead with the first of them
  const current = shown.find((f) => f.fingerprint === selected) ?? shown.find((f) => f.category === "taint") ?? shown[0];
  useEffect(() => {
    if (current && current.fingerprint !== selected) setSelected(current.fingerprint);
  }, [current, selected]);

  const triage = async (finding: Finding, next: Status, note: string) => {
    try {
      await api.triage(scan.id, [finding.fingerprint], next, note);
      setError("");
      reload();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <>
      <div className="filters">
        <div className="pills">
          <button className={!severity ? "on" : ""} onClick={() => setSeverity("")}>
            全部 <b>{all.length}</b>
          </button>
          {SEVERITIES.map((s) => (
            <button key={s} className={severity === s ? "on" : ""} onClick={() => setSeverity(severity === s ? "" : s)}>
              <i className={`dot bg-${s}`} />
              {SEVERITY_LABEL[s]} <b>{all.filter((f) => f.severity === s).length}</b>
            </button>
          ))}
        </div>
        <select value={category} onChange={(e) => setCategory(e.target.value as Category | "")} aria-label="检测来源">
          <option value="">全部来源</option>
          {Object.entries(CATEGORY_LABEL).map(([k, v]) => (
            <option key={k} value={k}>{v}</option>
          ))}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value as Status | "")} aria-label="状态">
          <option value="">全部状态</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>{STATUS_LABEL[s]}</option>
          ))}
        </select>
        <label className="search">
          <Icon name="search" />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="搜索标题、文件、CWE" />
        </label>
      </div>
      {error && <div className="alert">{error}</div>}
      <div className="split">
        <div className="list">
          {shown.map((f) => (
            <button key={f.fingerprint} className={`item ${f.fingerprint === current?.fingerprint ? "on" : ""} ${f.status}`} onClick={() => setSelected(f.fingerprint)}>
              <i className={`bar bg-${f.severity}`} />
              <span className="item-title">{f.title}</span>
              <span className="item-loc">{f.file}:{f.line}</span>
              <span className="item-meta">
                <span className={`sevtext sev-${f.severity}`}>{SEVERITY_LABEL[f.severity]}</span>
                <span>{CATEGORY_LABEL[f.category]}</span>
                {f.status !== "open" && <span className={`tag st-${f.status}`}>{STATUS_LABEL[f.status]}</span>}
              </span>
            </button>
          ))}
          {!shown.length && <Empty>{all.length ? "没有符合筛选条件的问题" : "未发现问题"}</Empty>}
        </div>
        {current ? <Detail key={current.fingerprint} scan={scan} finding={current} onTriage={(s, n) => triage(current, s, n)} onAssessed={reload} /> : <div className="detail" />}
      </div>
    </>
  );
}

function Dependencies({ scan }: { scan: Scan }) {
  const deps = [...(scan.dependencies ?? [])].sort((a, b) => b.advisories.length - a.advisories.length);
  if (!deps.length) return <Card><Empty>未识别到依赖清单</Empty></Card>;
  return (
    <Card>
      <table className="table static">
        <thead>
          <tr><th>依赖</th><th>版本</th><th>生态</th><th>清单</th><th>是否导入</th><th>已知漏洞</th></tr>
        </thead>
        <tbody>
          {deps.map((d) => (
            <tr key={`${d.manifest}:${d.name}:${d.version}`}>
              <td className="mono">{d.name}</td>
              <td className="mono">{d.version}</td>
              <td>{d.ecosystem}</td>
              <td className="muted mono">{d.manifest}:{d.line}</td>
              <td>{d.imported === null ? <span className="muted">未知</span> : d.imported ? "已导入" : "未直接导入"}</td>
              <td>
                {d.advisories.length ? d.advisories.map((a) => <span key={a} className="chip danger">{a}</span>) : <span className="muted">无</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

export function ScanDetail({ id }: { id: string }) {
  const load = useCallback(() => api.scan(id), [id]);
  const { data: scan, error, reload } = useLoad(load, (s) => s.state === "queued" || s.state === "running");
  const [tab, setTab] = useState<"findings" | "deps">("findings");
  const [batching, setBatching] = useState(false);
  const [batch, setBatch] = useState<{ error: boolean; text: string }>();
  const assessAll = async () => {
    setBatching(true);
    setBatch(undefined);
    try {
      const r = await api.aiTriageBatch(id);
      const text = r.done || r.failed
        ? `已研判 ${r.done} 项${r.failed ? `，失败 ${r.failed} 项（${r.error}）` : ""}，剩余 ${r.remaining} 项严重/高危待研判`
        : "没有待研判的严重/高危问题";
      setBatch({ error: r.failed > 0, text });
      reload();
    } catch (e) {
      setBatch({ error: true, text: (e as Error).message });
    }
    setBatching(false);
  };
  if (!scan) return <Empty>{error || "加载中…"}</Empty>;
  return (
    <div className="stack">
      <div className="scan-head">
        <a href="#/scans" className="icon-btn" aria-label="返回"><Icon name="back" /></a>
        <div>
          <h2>{scan.project}</h2>
          <p>
            <StateBadge state={scan.state} />
            {scan.state === "done" && (
              <span>
                {scan.files} 个文件 · {scan.lines.toLocaleString()} 行 · {Object.keys(scan.languages).join("、")} · 用时 {(scan.duration_ms / 1000).toFixed(2)} 秒
              </span>
            )}
          </p>
        </div>
        {scan.state === "done" && (
          <button className="btn" disabled={batching} onClick={assessAll} title="研判尚未处理的严重/高危代码问题，每次最多 10 项">
            <Icon name="ai" /> {batching ? "批量研判中…" : "AI 批量研判"}
          </button>
        )}
        {scan.state === "done" && (
          <a className="btn" href={`/api/scans/${scan.id}/sarif`} download>
            <Icon name="download" /> 导出 SARIF
          </a>
        )}
      </div>
      {batch && (
        <div className={`alert ${batch.error ? "" : "warn"}`} role="status">
          {batch.text} {batch.error && <a href="#/settings">前往 AI 配置</a>}
        </div>
      )}
      {scan.warnings?.map((w) => <div key={w} className="alert warn">{w}</div>)}
      {scan.state === "failed" && <div className="alert">{scan.error}</div>}
      {(scan.state === "queued" || scan.state === "running") && (
        <div className="hero">
          <div className="spinner" />
          <h2>正在分析代码…</h2>
          <p>解析语法树、构建函数摘要、追踪数据流、检查密钥与依赖。</p>
        </div>
      )}
      {scan.state === "done" && (
        <>
          <div className="tabs">
            <button className={tab === "findings" ? "on" : ""} onClick={() => setTab("findings")}>发现 <b>{scan.total}</b></button>
            <button className={tab === "deps" ? "on" : ""} onClick={() => setTab("deps")}>依赖 <b>{scan.dependencies?.length ?? 0}</b></button>
          </div>
          {tab === "findings" ? <Findings scan={scan} reload={reload} /> : <Dependencies scan={scan} />}
        </>
      )}
    </div>
  );
}
