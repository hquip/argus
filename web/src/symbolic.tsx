import { useEffect, useState } from "react";
import { api, type SymbolicReport } from "./api";

const VERDICT: Record<SymbolicReport["feasibility"], string> = {
  sat: "可达 SAT",
  unsat: "不可达 UNSAT",
  unknown: "未知",
};

const KIND: Record<string, string> = { if: "分支", guard: "守卫", switch: "分派", loop: "循环", assign: "赋值", call: "传参" };

export function SymbolicPanel({ scan, fingerprint, onJump }: { scan: string; fingerprint: string; onJump: (to: { file: string; line: number }) => void }) {
  const [report, setReport] = useState<SymbolicReport>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    setReport(undefined);
    setError("");
    setCopied(false);
  }, [scan, fingerprint]);

  const run = async () => {
    setBusy(true);
    setError("");
    try {
      setReport(await api.symbolic(scan, fingerprint));
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  };
  const witness = Object.entries(report?.witness ?? {});
  const copy = () => {
    navigator.clipboard.writeText(witness.map(([k, v]) => `${k} = ${v}`).join("\n")).then(
      () => setCopied(true),
      () => setError("浏览器拒绝访问剪贴板"),
    );
  };

  return (
    <section className="symbolic">
      <header>
        <b>符号执行 / 路径可达性</b>
        {report && <span className={`verdict ${report.feasibility}`}>{VERDICT[report.feasibility]}</span>}
        <button className="btn" disabled={busy} onClick={run}>
          {busy ? "求解中…" : report ? "重新分析" : "分析"}
        </button>
      </header>
      {error && <div className="alert">{error}</div>}
      {report && (
        <>
          {report.contradiction && <p className="contradiction">矛盾条件：{report.contradiction}</p>}
          {report.constraints.length > 0 && (
            <ul>
              {report.constraints.map((c, i) => (
                <li key={i}>
                  <button onClick={() => onJump(c)} title={`${c.file}:${c.line}`}>
                    <span className="line">{c.line}</span>
                    <span className="kind">{KIND[c.kind] ?? c.kind}</span>
                    <code>{c.text}</code>
                    {!c.modeled && <span className="opaque">未建模</span>}
                  </button>
                </li>
              ))}
            </ul>
          )}
          {witness.length > 0 && (
            <div className="witness">
              <div>
                <span>到达该行的示例取值</span>
                <button className="btn" onClick={copy}>{copied ? "已复制" : "复制"}</button>
              </div>
              <pre>{witness.map(([k, v]) => `${k} = ${v}`).join("\n")}</pre>
            </div>
          )}
          {report.notes.map((n) => (
            <p key={n} className="muted">{n}</p>
          ))}
          <p className="muted">静态分析沿记录的传播路径求解，不执行代码；其它路径需另行确认。</p>
        </>
      )}
    </section>
  );
}
