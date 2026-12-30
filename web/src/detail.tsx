import { useCallback, useEffect, useMemo, useState } from "react";
import { WorkspaceExport, WorkspaceMerge } from "./workspace";
import { ReportExport } from "./report";
import { AiCard } from "./ai";
import { api, formatTime, ticketLabel, CATEGORY_LABEL, SEVERITIES, SEVERITY_LABEL, STATUSES, STATUS_LABEL, type Category, type RetestState, RETEST_LABEL, RETEST_STATES, type Dependency, type Evidence, type Finding, type Incremental, type Scan, type Severity, type Status, type Tracker } from "./api";
import { CodeView, type Mark } from "./code";
import { SymbolicPanel } from "./symbolic";
import { DapPanel, Debugger, ProofBadge, type DebugStart } from "./debug";
import { useLoad } from "./pages";
import { useTheme } from "./theme";
import { Card, Empty, Icon, ReachBadge, SeverityBadge, StateBadge } from "./ui";
import { useRole } from "./session";
import { Compliance, WaiverPanel } from "./governance";
import { PrReviewBar, TicketBatch, TicketPanel, useIntegrations } from "./integrations";
import { EvidencePanel } from "./evidence";
import { FindingForm, reveal, Workbench } from "./workbench";
import { AuditChecklist } from "./checklist";
import { DynamicVerification } from "./dynamic";
import { Gadgets } from "./gadgets";

const KIND_LABEL = { source: "污点源", propagate: "传播", call: "跨函数", sink: "危险点", manual: "取证" };

/** Source text by file, fetched the first time a file is shown. */
export function useSource(scanId: string, file: string | undefined) {
  const [sources, setSources] = useState<Record<string, string>>({});
  useEffect(() => {
    if (!file || sources[file] !== undefined) return;
    api
      .source(scanId, file)
      .then((r) => setSources((s) => ({ ...s, [file]: r.content })))
      .catch((e: Error) => setSources((s) => ({ ...s, [file]: e.message })));
  }, [scanId, file, sources]);
  return file ? sources[file] : undefined;
}

function EvidenceLinks({ items, onOpen }: { items: Evidence[]; onOpen: (e: Evidence) => void }) {
  return (
    <span className="proof-links">
      {items.map((e) => (
        <button key={`${e.file}:${e.line}`} className="proof-link" title={e.code} onClick={() => onOpen(e)}>
          {e.file}:{e.line}
        </button>
      ))}
    </span>
  );
}

function CallChain({ steps, onOpen }: { steps: Evidence[]; onOpen: (e: Evidence) => void }) {
  return (
    <ol className="call-chain" aria-label="调用链">
      {steps.map((s, i) => (
        <li key={i}>
          <button className="proof-link" title={s.code} onClick={() => onOpen(s)}>
            {s.function && <b>{s.function}</b>}
            <span>{s.file}:{s.line}</span>
          </button>
        </li>
      ))}
    </ol>
  );
}

type Runtime = { dap: boolean; onDebug: (fingerprint: string) => void };

function RetestBar({ scan, finding, readOnly, onSaved }: { scan: Scan; finding: Finding; readOnly: boolean; onSaved: () => void }) {
  const [note, setNote] = useState(finding.retest?.note ?? "");
  const [error, setError] = useState("");
  const current = finding.retest?.status ?? "pending";
  const save = async (status: RetestState) => {
    try {
      await api.retest(scan.id, finding.fingerprint, status, note);
      setError("");
      onSaved();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  return (
    <div className="triage retest">
      <span className="retest-title">复测闭环</span>
      <fieldset className="segmented" disabled={readOnly} aria-label="复测状态">
        {RETEST_STATES.map((s) => (
          <button key={s} className={current === s ? `on rt-${s}` : ""} aria-pressed={current === s} onClick={() => save(s)}>
            {RETEST_LABEL[s]}
          </button>
        ))}
      </fieldset>
      <input value={note} maxLength={600} disabled={readOnly} placeholder="复测说明（回车保存）" onChange={(e) => setNote(e.target.value)} onKeyDown={(e) => e.key === "Enter" && save(current)} />
      {finding.retest && <small className="muted">{finding.retest.verifier} · {formatTime(finding.retest.at)}</small>}
      {error && <small className="danger">{error}</small>}
    </div>
  );
}

function Detail({ scan, finding, trackers, onTriage, onAssessed, dap, onDebug }: { scan: Scan; finding: Finding; trackers: Tracker[]; onTriage: (status: Status, note: string) => void; onAssessed: () => void } & Runtime) {
  const code = finding.category === "taint" || finding.category === "pattern";
  const role = useRole();
  const readOnly = role === "viewer";
  const [editing, setEditing] = useState(false);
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
  const light = useTheme() === "light";
  const [opened, setOpened] = useState<Pick<Evidence, "file" | "line">>();
  const current = finding.trace[step];
  const file = opened?.file ?? current?.file ?? finding.file;
  const focus = opened?.line ?? current?.line ?? finding.line;
  const source = useSource(scan.id, file);
  const evidence = finding.evidence ?? [];

  const marks: Mark[] = opened
    ? [{ line: opened.line, kind: "source", step: 0 }]
    : finding.trace.length
      ? finding.trace.map((t, i) => ({ line: t.line, kind: t.kind, step: i + 1, file: t.file })).filter((m) => m.file === file)
      : [{ line: finding.line, kind: "sink", step: 0 }];

  return (
    <div className="detail">
      <div className="detail-head">
        <div className="badges">
          <SeverityBadge severity={finding.severity} />
          <span className="chip">{CATEGORY_LABEL[finding.category]}</span>
          {finding.cwe && <span className="chip">{finding.cwe}</span>}
          {finding.owasp && <span className="chip">OWASP {finding.owasp}</span>}
          {finding.incremental && <span className="chip inc">增量</span>}
          {finding.runtime_proof && <ProofBadge proof={finding.runtime_proof} />}
        </div>
        <h2>{finding.title}</h2>
        <p>{finding.message}</p>
        <div className="triage">
          <fieldset className="segmented" disabled={readOnly} aria-label="处理状态">
            {STATUSES.map((s) => (
              <button key={s} className={finding.status === s ? `on st-${s}` : ""} onClick={() => onTriage(s, note)}>
                {STATUS_LABEL[s]}
              </button>
            ))}
          </fieldset>
          <input
            value={note}
            maxLength={600}
            placeholder="处理备注（回车保存）"
            onChange={(e) => setNote(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && onTriage(finding.status, note)}
          />
          {finding.trace.length > 0 && finding.category !== "manual" && !readOnly && (
            <button className="btn debug-btn" onClick={() => onDebug(finding.fingerprint)}>
              <Icon name="bug" /> 断点调试
            </button>
          )}
          <button className="btn ai-btn" disabled={asking || readOnly} onClick={assess}>
            <Icon name="ai" /> {asking ? "研判中…" : finding.ai ? "重新研判" : "AI 研判"}
          </button>
        </div>
        <RetestBar scan={scan} finding={finding} readOnly={readOnly} onSaved={onAssessed} />
      </div>

      {aiError && (
        <div className="alert">
          {aiError} <a href="#/settings">前往 AI 配置</a>
        </div>
      )}
      {finding.ai && <AiCard ai={finding.ai} />}
      {finding.iast_observed && <p><span className="tag observed">运行时观测已关联</span> <span className="muted">QA 环境的 IAST 遥测到达过该发现，详见“动态验证 / IAST”。</span></p>}
      {finding.infeasible && <p className="contradiction">符号执行：记录的传播路径不可达（{finding.infeasible}）</p>}
      {finding.category !== "dependency" && (
        <SymbolicPanel scan={scan.id} fingerprint={finding.fingerprint} onJump={(to) => setOpened(to)} />
      )}
      {finding.category === "manual" && !readOnly && (
        <div className="manual-actions">
          <button className="btn" onClick={() => setEditing(true)}>编辑手工发现</button>
          {role === "admin" && (
            <button
              className="btn"
              onClick={() => confirm(`删除手工发现「${finding.title}」及其证据截图？`) && api.removeFinding(scan.id, finding.fingerprint).then(onAssessed, (e: Error) => setAiError(e.message))}
            >
              删除
            </button>
          )}
        </div>
      )}
      {editing && (
        <FindingForm
          scan={scan.id}
          file={finding.file}
          range={[finding.line, finding.line + finding.snippet.split("\n").length - 1]}
          existing={finding}
          onClose={() => setEditing(false)}
          onDone={() => {
            setEditing(false);
            onAssessed();
          }}
        />
      )}
      <EvidencePanel scan={scan.id} fingerprint={finding.fingerprint} />
      <TicketPanel scan={scan} finding={finding} trackers={trackers} onChange={onAssessed} />
      <WaiverPanel scan={scan} finding={finding} onChange={onAssessed} />

      {finding.rule_id === "authz/idor" && (
        <div className="reach-panel">
          <span className="muted">鉴权链</span>
          <EvidenceLinks items={evidence} onOpen={setOpened} />
          {evidence.map((e, i) => <code key={i}>{e.code}</code>)}
          {opened && <button className="proof-link" onClick={() => setOpened(undefined)}>返回数据流</button>}
        </div>
      )}

      {finding.reachability && (
        <div className="reach-panel">
          <ReachBadge value={finding.reachability} />
          {evidence.length ? (
            <>
              <span className="muted">引用位置</span>
              <EvidenceLinks items={evidence} onOpen={setOpened} />
              {opened && <button className="proof-link" onClick={() => setOpened(undefined)}>返回清单</button>}
            </>
          ) : (
            <span className="muted">{finding.reachability === "unreachable" ? "直接依赖，项目代码中未发现对它的调用" : "无法判断项目代码是否用到该依赖"}</span>
          )}
          {!!finding.call_chain?.length && <CallChain steps={finding.call_chain} onOpen={setOpened} />}
        </div>
      )}

      <div className={`evidence ${finding.trace.length ? "" : "solo"}`}>
        {finding.trace.length > 0 && (
          <div className="flow">
            <h3>{finding.category === "manual" ? "取证步骤" : "数据流"} · {finding.trace.length} 步</h3>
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
                        {t.function && <span className="flow-func">{t.function}</span>}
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
                      {t.function && <span className="flow-func">{t.function}</span>}
                      <span className="loc">{t.file}:{t.line}</span>
                      <code className="flow-code">{t.code}</code>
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
          {source === undefined ? <Empty>加载源码…</Empty> : <CodeView source={source} marks={marks} focus={focus} />}
        </div>
      </div>

      {code && <DapPanel scan={scan} finding={finding} enabled={dap} onChange={onAssessed} />}

      <div className="fix">
        <h3>修复建议</h3>
        <p>{finding.remediation}</p>
        <small className="muted">规则 {finding.rule_id} · 指纹 {finding.fingerprint}</small>
      </div>
    </div>
  );
}

type ReachFilter = { hide: boolean; setHide: (hide: boolean) => void };

function HideUnreachable({ hide, setHide, count }: ReachFilter & { count: number }) {
  return (
    <label className="check reach-toggle">
      <input type="checkbox" checked={hide} onChange={(e) => setHide(e.target.checked)} />
      隐藏不可达依赖 <b>{count}</b>
    </label>
  );
}

function Findings({ scan, trackers, reload, hide, setHide, dap, onDebug }: { scan: Scan; trackers: Tracker[]; reload: () => void } & ReachFilter & Runtime) {
  const all = scan.findings ?? [];
  const [severity, setSeverity] = useState<Severity | "">("");
  const [category, setCategory] = useState<Category | "">("");
  const [status, setStatus] = useState<Status | "">("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string>("");
  const [error, setError] = useState("");
  const [onlyNew, setOnlyNew] = useState(false);
  const [onlyWaived, setOnlyWaived] = useState(false);
  const waived = all.filter((f) => f.waiver?.status === "approved").length;
  const fresh = onlyNew && !!scan.diff;

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return all.filter(
      (f) =>
        (!severity || f.severity === severity) &&
        !(hide && f.reachability === "unreachable") &&
        (!fresh || f.diff === "new") &&
        (!onlyWaived || !waived || f.waiver?.status === "approved") &&
        (!category || f.category === category) &&
        (!status || f.status === status) &&
        (!q || `${f.title} ${f.file} ${f.rule_id} ${f.cwe}`.toLowerCase().includes(q)),
    );
  }, [all, severity, category, status, query, hide, fresh, onlyWaived, waived]);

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
          {scan.diff && (
            <button className={onlyNew ? "on new-pill" : "new-pill"} aria-pressed={onlyNew} onClick={() => setOnlyNew(!onlyNew)}>
              仅看新增 <b>{scan.diff.new.length}</b>
            </button>
          )}
          <button className={onlyWaived && waived ? "on" : ""} aria-pressed={onlyWaived} disabled={!waived} onClick={() => setOnlyWaived(!onlyWaived)}>
            已豁免 <b>{waived}</b>
          </button>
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
        <HideUnreachable hide={hide} setHide={setHide} count={all.filter((f) => f.reachability === "unreachable").length} />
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
                {f.diff === "new" && <span className="tag diff-new">新增</span>}
                {f.incremental && <span className="tag inc">增量</span>}
                {f.reachability && <ReachBadge value={f.reachability} />}
                {f.runtime_proof?.status === "verified_exploitable" && <span className="tag proof-tag">实测命中</span>}
                {f.waiver && <span className={`waiver-state ws-${f.waiver.status}`}>{f.waiver.status === "approved" ? "已豁免" : "待审批"}</span>}
                {f.linked_tickets?.map((t) => <span key={t.provider} className="tag ticket-tag">{ticketLabel(t)}</span>)}
                {f.iast_observed && <span className="tag observed">运行时观测已关联</span>}
                {f.infeasible && <span className="tag infeasible" title={f.infeasible}>路径不可达</span>}
                {f.retest && f.retest.status !== "pending" && <span className={`tag rt-${f.retest.status}`}>{RETEST_LABEL[f.retest.status]}</span>}
                {f.status !== "open" && <span className={`tag st-${f.status}`}>{STATUS_LABEL[f.status]}</span>}
              </span>
            </button>
          ))}
          {!shown.length && <Empty>{all.length ? "没有符合筛选条件的问题" : "未发现问题"}</Empty>}
        </div>
        {current ? <Detail key={current.fingerprint} scan={scan} finding={current} trackers={trackers} onTriage={(s, n) => triage(current, s, n)} onAssessed={reload} dap={dap} onDebug={onDebug} /> : <div className="detail" />}
      </div>
    </>
  );
}

function Dependencies({ scan, hide, setHide }: { scan: Scan } & ReachFilter) {
  const [opened, setOpened] = useState<Evidence>();
  const source = useSource(scan.id, opened?.file);
  const reach = (d: Dependency) => d.reachability ?? "unknown";
  const all = scan.dependencies ?? [];
  const deps = all.filter((d) => !(hide && reach(d) === "unreachable")).sort((a, b) => b.advisories.length - a.advisories.length);
  if (!all.length) return <Card><Empty>未识别到依赖清单</Empty></Card>;
  return (
    <>
      <div className="filters">
        <HideUnreachable hide={hide} setHide={setHide} count={all.filter((d) => reach(d) === "unreachable").length} />
        {scan.state === "done" && (
          <span className="sbom-actions">
            <a className="btn" href={`/api/scans/${scan.id}/sbom.cdx.json`} download>
              <Icon name="download" /> SBOM · CycloneDX
            </a>
            <a className="btn" href={`/api/scans/${scan.id}/sbom.spdx.json`} download>
              <Icon name="download" /> SBOM · SPDX
            </a>
          </span>
        )}
      </div>
      <Card>
        <table className="table static">
          <thead>
            <tr><th>依赖</th><th>版本</th><th>生态</th><th>清单</th><th>可达性</th><th>调用链 / 引用位置</th><th>已知漏洞</th></tr>
          </thead>
          <tbody>
            {deps.map((d) => (
              <tr key={`${d.manifest}:${d.name}:${d.version}`}>
                <td className="mono">{d.name}</td>
                <td className="mono">{d.version}</td>
                <td>{d.ecosystem}</td>
                <td className="muted mono">{d.manifest}:{d.line}</td>
                <td><ReachBadge value={reach(d)} /></td>
                <td>
                  {d.call_chain?.length ? <CallChain steps={d.call_chain} onOpen={setOpened} /> : d.evidence?.length ? <EvidenceLinks items={d.evidence} onOpen={setOpened} /> : <span className="muted">—</span>}
                </td>
                <td>
                  {d.advisories.length ? d.advisories.map((a) => <span key={a} className="chip danger">{a}</span>) : <span className="muted">无</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      {opened && (
        <div className="viewer dep-viewer" ref={(el) => el?.scrollIntoView({ block: "nearest" })}>
          <div className="viewer-bar">
            <span>{opened.file}</span>
            <button className="proof-link" onClick={() => setOpened(undefined)}>关闭</button>
          </div>
          {source === undefined ? <Empty>加载源码…</Empty> : <CodeView source={source} marks={[{ line: opened.line, kind: "source", step: 0 }]} focus={opened.line} />}
        </div>
      )}
    </>
  );
}

function IncrementalSummary({ scan, scope }: { scan: Scan; scope: Incremental }) {
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<string>();
  const source = useSource(scan.id, file);
  const changed = scope.changed_files.length + scope.deleted_files.length;
  const rows = [
    ...scope.changed_files.map((f) => [f, "变更"]),
    ...scope.dependent_files.map((f) => [f, "调用方"]),
    ...scope.deleted_files.map((f) => [f, "已删除"]),
  ];
  return (
    <div className="compare incremental-summary">
      <b>增量扫描：变更 {changed} 文件</b>
      <span>受影响的调用方 {scope.dependent_files.length} 文件</span>
      <span className="muted mono">
        {scope.base} → {scope.head || "工作区"}
        {scan.commit ? ` @ ${scan.commit.slice(0, 8)}` : ""}
      </span>
      {scope.diff_only && <span className="muted">仅变更引入或影响的问题</span>}
      <button className="proof-link" disabled={!rows.length} onClick={() => setOpen(!open)}>
        {open ? "收起文件" : "查看文件"}
      </button>
      {open && (
        <ul className="fixed-list changed-files">
          {rows.map(([path, kind]) => (
            <li key={path}>
              <span className="muted">{kind}</span>{" "}
              {kind === "已删除" ? <span className="mono">{path}</span> : <button className="proof-link" onClick={() => setFile(path)}>{path}</button>}
            </li>
          ))}
        </ul>
      )}
      {open && file && <div className="viewer dep-viewer">{source === undefined ? <Empty>加载源码…</Empty> : <CodeView source={source} marks={[]} focus={1} />}</div>}
    </div>
  );
}

function Comparison({ scan }: { scan: Scan }) {
  const [open, setOpen] = useState(false);
  const { diff, gate } = scan;
  return (
    <div className="compare">
      {gate && (
        <span className={`gate ${gate.passed ? "passed" : "failed"}`}>
          质量门禁{gate.passed ? "通过" : `未通过：${gate.reasons.join("；")}`}
          {!!gate.waived && `（已豁免 ${gate.waived} 项）`}
        </span>
      )}
      {diff ? (
        <span className="diff-summary">
          <span>对比{diff.baseline === scan.id ? "基线（本次扫描）" : <a href={`#/scans/${diff.baseline}`}>基线</a>}：</span>
          <b className="diff-new">新增 {diff.new.length}</b>
          <b>存量 {diff.existing.length}</b>
          <button className="proof-link" disabled={!diff.fixed.length} onClick={() => setOpen(!open)}>
            已消除 {diff.fixed.length}
          </button>
        </span>
      ) : (
        <span className="muted">该项目尚未设置基线</span>
      )}
      {open && diff && (
        <ul className="fixed-list">
          {diff.fixed.map((f) => (
            <li key={f.fingerprint}>
              <span className={`sevtext sev-${f.severity}`}>{SEVERITY_LABEL[f.severity]}</span> {f.title}
              <span className="muted mono"> {f.file && `${f.file}:${f.line}`}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ScanDetail({ id }: { id: string }) {
  const role = useRole();
  const integrations = useIntegrations();
  const [baselineError, setBaselineError] = useState("");
  const load = useCallback(() => api.scan(id), [id]);
  const { data: scan, error, reload } = useLoad(load, (s) => s.state === "queued" || s.state === "running");
  const [tab, setTab] = useState<"findings" | "deps" | "compliance" | "debug" | "workbench" | "checklist" | "dynamic" | "gadgets">("findings");
  const [debugging, setDebugging] = useState<DebugStart>();
  const [dap, setDap] = useState(false);
  useEffect(() => {
    api.meta().then((m) => setDap(m.dap_enabled)).catch(() => {});
  }, []);
  const debug = (start: DebugStart) => {
    setDebugging(start);
    setTab("debug");
  };
  const [hide, setHide] = useState(false);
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
  const toggleBaseline = async (on: boolean) => {
    try {
      await api.setBaseline(id, on);
      setBaselineError("");
      reload();
    } catch (e) {
      setBaselineError((e as Error).message);
    }
  };
  if (!scan) return <Empty>{error || "加载中…"}</Empty>;
  const isBaseline = scan.diff?.baseline === scan.id;
  return (
    <div className="stack">
      <div className="scan-head">
        <a href="#/scans" className="icon-btn" aria-label="返回"><Icon name="back" /></a>
        <div>
          <h2>{scan.project}</h2>
          <p>
            <StateBadge state={scan.state} />
            {!!scan.decompiled_classes && (
              <b className="chip decompiled" title={`${scan.decompiled_classes} 个 class，由 ${scan.decompiler_used} 还原`}>反编译源码</b>
            )}
            {scan.state === "done" && (
              <span>
                {scan.files} 个文件 · {scan.lines.toLocaleString()} 行 · {Object.keys(scan.languages).join("、")} · 用时 {(scan.duration_ms / 1000).toFixed(2)} 秒
              </span>
            )}
          </p>
        </div>
        {scan.state === "done" && role !== "viewer" && !scan.incremental && (
          <button className="btn" onClick={() => toggleBaseline(!isBaseline)}>
            {isBaseline ? "取消基线" : "设为基线"}
          </button>
        )}
        {scan.state === "done" && role !== "viewer" && (
          <button className="btn" disabled={batching} onClick={assessAll} title="研判尚未处理的严重/高危代码问题，每次最多 10 项">
            <Icon name="ai" /> {batching ? "批量研判中…" : "AI 批量研判"}
          </button>
        )}
        {scan.state === "done" && role !== "viewer" && <TicketBatch scan={scan} trackers={integrations.trackers} onChange={reload} />}
        {scan.state === "done" && <WorkspaceExport scan={scan} />}
        {scan.state === "done" && role !== "viewer" && <WorkspaceMerge scan={scan} onDone={reload} />}
        {scan.state === "done" && (
          <a className="btn" href={`/api/scans/${scan.id}/sarif`} download>
            <Icon name="download" /> 导出 SARIF
          </a>
        )}
        {scan.state === "done" && <ReportExport scan={scan} />}
      </div>
      {baselineError && <div className="alert">{baselineError}</div>}
      {scan.state === "done" && scan.incremental && <IncrementalSummary scan={scan} scope={scan.incremental} />}
      {scan.state === "done" && <Comparison scan={scan} />}
      {scan.state === "done" && <PrReviewBar scan={scan} enabled={integrations.pr_review} onChange={reload} />}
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
          <h2>{scan.state === "queued" ? "排队等待中…" : `${scan.stage ?? "分析代码"}…`}</h2>
          <p>解析语法树、构建函数摘要、追踪数据流、检查密钥与依赖。</p>
          {scan.worker && <p className="muted mono">执行节点 {scan.worker}</p>}
        </div>
      )}
      {scan.state === "done" && (
        <>
          <div className="tabs">
            <button className={tab === "findings" ? "on" : ""} onClick={() => setTab("findings")}>发现 <b>{scan.total}</b></button>
            <button className={tab === "deps" ? "on" : ""} onClick={() => setTab("deps")}>依赖 <b>{scan.dependencies?.length ?? 0}</b></button>
            <button className={tab === "compliance" ? "on" : ""} onClick={() => setTab("compliance")}>合规</button>
            <button className={tab === "workbench" ? "on" : ""} onClick={() => setTab("workbench")}>代码工作台</button>
            <button className={tab === "checklist" ? "on" : ""} onClick={() => setTab("checklist")}>审计清单</button>
            <button className={tab === "dynamic" ? "on" : ""} onClick={() => setTab("dynamic")}>动态验证 / IAST</button>
            <button className={tab === "gadgets" ? "on" : ""} onClick={() => setTab("gadgets")}>反序列化链</button>
            <button className={tab === "debug" ? "on" : ""} onClick={() => setTab("debug")}>断点审计</button>
          </div>
          {tab === "gadgets" ? <Gadgets scanId={scan.id} onOpen={(file, line) => { reveal(scan.id, { file, line }); setTab("workbench"); }} /> : tab === "dynamic" ? <DynamicVerification scan={scan} onObserved={reload} onOpen={(file, line) => { reveal(scan.id, { file, line }); setTab("workbench"); }} /> : tab === "checklist" ? <AuditChecklist scanId={scan.id} onOpen={(file, line) => { reveal(scan.id, { file, line }); setTab("workbench"); }} /> : tab === "workbench" ? <Workbench scan={scan} reload={reload} onDebug={debug} /> : tab === "debug" ? <Debugger scan={scan} start={debugging} dap={dap} reload={reload} /> : tab === "compliance" ? <Compliance scanId={scan.id} /> : tab === "findings" ? <Findings scan={scan} trackers={integrations.trackers} reload={reload} hide={hide} setHide={setHide} dap={dap} onDebug={debug} /> : <Dependencies scan={scan} hide={hide} setHide={setHide} />}
        </>
      )}
    </div>
  );
}
