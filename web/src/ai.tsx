import { useState } from "react";
import { type AiOpinion, type Verdict } from "./api";

const VERDICT: Record<Verdict, string> = { true_positive: "确认漏洞", false_positive: "疑似误报", needs_review: "需人工复核" };

export function AiCard({ ai }: { ai: AiOpinion }) {
  const [copied, setCopied] = useState("");
  const copy = () =>
    Promise.resolve()
      .then(() => navigator.clipboard.writeText(ai.suggested_patch))
      .then(
        () => setCopied("已复制"),
        () => setCopied("复制失败，请手动选择"),
      );
  return (
    <section className={`ai-card ${ai.verdict}`} aria-label="AI 研判结果">
      <header>
        <b className="verdict">{VERDICT[ai.verdict]}</b>
        <span>置信度 {ai.confidence}%</span>
        <small className="muted">
          {ai.model} · {new Date(ai.created_at * 1000).toLocaleString()}
        </small>
      </header>
      <h3>研判说明</h3>
      <p>{ai.summary}</p>
      <h3>修复建议</h3>
      <p>{ai.remediation}</p>
      {ai.suggested_patch && (
        <>
          <div className="patch-bar">
            <h3>建议补丁</h3>
            <button className="btn" onClick={copy}>{copied || "复制补丁"}</button>
          </div>
          <pre className="patch">
            {ai.suggested_patch.split("\n").map((line, i) => (
              <span key={i} className={/^(\+\+\+|---) /.test(line) ? "" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : ""}>
                {line + "\n"}
              </span>
            ))}
          </pre>
        </>
      )}
      <small className="muted">AI 结论仅供参考，应用补丁前请人工审查。</small>
    </section>
  );
}
