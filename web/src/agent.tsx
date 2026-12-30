import { useState } from "react";
import { api, cpgApi, SEVERITIES, SEVERITY_LABEL, type AgentGoal, type AgentReport, type AgentStep, type Finding, type Severity } from "./api";
import { AiAuditPanel } from "./cpg";

const GOALS: [AgentGoal, string, string][] = [
  ["authz_idor", "鉴权/越权", "缺失鉴权、水平与垂直越权"],
  ["business_logic", "业务逻辑", "状态机、竞态与流程校验缺陷"],
  ["deep_triage", "深度研判", "跨文件根因与修复补丁建议"],
];

const VERDICT: Record<AgentReport["verdict"], string> = { vulnerable: "存在问题", suspected: "疑似", not_found: "未发现", inconclusive: "无法定论" };

const clip = (text: string, n: number) => (text.length > n ? `${text.slice(0, n - 1)}…` : text);

type Props = Parameters<typeof AiAuditPanel>[0] & { finding?: Finding; onJump: (to: { file: string; line: number }) => void };

export function AiPanel({ finding, onJump, ...props }: Props) {
  const [agent, setAgent] = useState(false);
  return (
    <>
      <div className="ai-modes ai-kind" role="tablist" aria-label="审计方式">
        <button role="tab" aria-selected={!agent} className={agent ? "" : "on"} onClick={() => setAgent(false)}>快速审计</button>
        <button role="tab" aria-selected={agent} className={agent ? "on" : ""} onClick={() => setAgent(true)}>多轮自主审计 (Agent)</button>
      </div>
      <div hidden={agent}><AiAuditPanel {...props} /></div>
      <div hidden={!agent}><AgentPanel {...props} finding={finding} onJump={onJump} /></div>
    </>
  );
}

/** `path:12` or `path:12-30` inside a step, as a place to open. */
function placeOf(step: AgentStep) {
  const { path, start_line } = step.args as { path?: string; start_line?: number };
  return step.ok && step.tool === "read_file_slice" && path ? { file: path, line: Number(start_line) || 1 } : undefined;
}

function Trace({ steps, onJump }: { steps: AgentStep[]; onJump: Props["onJump"] }) {
  return (
    <ol className="agent-steps">
      {steps.map((s, i) => {
        const place = placeOf(s);
        return (
          <li key={i}>
            <details>
              <summary>
                <span className="turn">第 {s.turn} 轮</span>
                <code>{s.tool}</code>
                <span className={s.ok ? "muted" : "failed"}>{s.summary}</span>
              </summary>
              <p className="mono muted">{JSON.stringify(s.args)}</p>
              {place && <button className="proof-link" onClick={() => onJump(place)}>{place.file}:{place.line}</button>}
              <pre>{s.output || "（无输出）"}</pre>
            </details>
          </li>
        );
      })}
    </ol>
  );
}

function AgentPanel({ scan, file, range, symbol, readOnly, onSaved, finding, onJump }: Props) {
  const [goal, setGoal] = useState<AgentGoal>("authz_idor");
  const [turns, setTurns] = useState(6);
  const [steps, setSteps] = useState<AgentStep[]>([]);
  const [report, setReport] = useState<AgentReport & { file: string; line: number }>();
  const [severity, setSeverity] = useState<Severity>("medium");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);

  const run = async () => {
    setBusy(true);
    setError("");
    setReport(undefined);
    setSteps([]);
    setSaved(false);
    const run_id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
    let live = true;
    const timer = setInterval(() => {
      cpgApi.agentSteps(scan, run_id).then((p) => live && p.steps.length && setSteps(p.steps), () => {});
    }, 1000);
    try {
      const got = await cpgApi.agent(scan, {
        goal,
        file,
        start_line: file ? range[0] : 0,
        end_line: file ? range[1] : 0,
        symbol,
        finding: goal === "deep_triage" ? finding?.fingerprint ?? "" : "",
        max_turns: turns,
        run_id,
      });
      setSteps(got.steps);
      setReport({ ...got, file, line: range[0] });
    } catch (e) {
      setError((e as Error).message);
    }
    live = false;
    clearInterval(timer);
    setBusy(false);
  };

  const target = report && (report.evidence_locations[0] ?? (report.file ? { file: report.file, line: report.line } : undefined));
  const save = async () => {
    if (!report || !target) return;
    setError("");
    const label = GOALS.find((g) => g[0] === report.goal)![1];
    try {
      const made = await api.addFinding(scan, {
        file: target.file,
        line: target.line,
        end_line: target.line,
        title: clip(`AI Agent 审计（${label}）：${target.file.split("/").pop()} 第 ${target.line} 行`, 90),
        severity,
        cwe: "",
        owasp: report.goal === "authz_idor" ? "A01:2021" : "",
        description: clip(report.summary || "模型未给出说明", 1300),
        remediation: clip(report.remediation_patch, 1300),
        evidence: [
          `由模型 ${report.model} 经 ${report.turns} 轮工具调用生成，经审计人员确认后记录`,
          ...report.evidence_locations.slice(0, 8).map((l) => clip(`${l.file}:${l.line} ${l.note}`, 200)),
        ],
      });
      setSaved(true);
      onSaved(made);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <section className="ai-audit" aria-label="多轮自主审计">
      <div className="ai-modes" role="radiogroup" aria-label="审计目标">
        {GOALS.map(([id, label, title]) => <button key={id} role="radio" aria-checked={goal === id} title={title} className={goal === id ? "on" : ""} onClick={() => setGoal(id)}>{label}</button>)}
      </div>
      <label className="agent-turns">
        最多轮次
        <input type="number" min={1} max={12} value={turns} onChange={(e) => setTurns(Math.min(12, Math.max(1, Number(e.target.value) || 1)))} />
      </label>
      <button className="btn primary" disabled={readOnly || busy} onClick={run}>
        {busy ? `Agent 审计中…已调用 ${steps.length} 次工具` : "开始自主审计"}
      </button>
      <p className="muted wb-note">
        {file ? `起点：${file} 第 ${range[0]} 行。` : "起点：整个仓库。"}
        {goal === "deep_triage" && finding && `针对发现：${finding.title}。`}
        模型只能调用只读审计工具；读到的代码会脱敏后发送到已配置的模型接口。
      </p>
      {error && <div className="alert">{error}</div>}
      {steps.length > 0 && <Trace steps={steps} onJump={onJump} />}
      {report && (
        <>
          <p className="agent-verdict">
            <span className={`verdict-chip v-${report.verdict}`}>{VERDICT[report.verdict]}</span>
            <span>置信度 {report.confidence}</span>
            <span className="muted">{report.model} · {report.turns}/{report.max_turns} 轮</span>
          </p>
          {report.truncated && <p className="muted wb-note">已达到轮次上限，结论可能不完整。</p>}
          {report.summary && <p className="agent-summary">{report.summary}</p>}
          {report.evidence_locations.length > 0 && (
            <ul className="agent-evidence">
              {report.evidence_locations.map((l, i) => (
                <li key={i}>
                  <button className="proof-link" onClick={() => onJump(l)}>{l.file}:{l.line}</button>
                  <span>{l.note}</span>
                </li>
              ))}
            </ul>
          )}
          {report.remediation_patch && (
            <>
              <b>修复建议</b>
              <pre className="agent-patch">{report.remediation_patch}</pre>
            </>
          )}
          {!readOnly && (report.verdict === "vulnerable" || report.verdict === "suspected") && target && (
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
