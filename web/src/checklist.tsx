import { useEffect, useState } from "react";
import { api, type Checklist, type ChecklistItem, type Review } from "./api";
import { Empty, SeverityBadge } from "./ui";
import { useRole } from "./session";

const REVIEW: Record<Review, string> = { pending: "待审", passed: "通过", risk: "存在风险", not_applicable: "不适用" };

export function AuditChecklist({ scanId, onOpen }: { scanId: string; onOpen: (file: string, line: number) => void }) {
  const readOnly = useRole() === "viewer";
  const [list, setList] = useState<Checklist>();
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Review>();

  useEffect(() => {
    api.checklist(scanId).then(setList).catch((e: Error) => setError(e.message));
  }, [scanId]);

  if (!list) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;

  const save = (item: ChecklistItem, status: Review, note: string) => {
    setError("");
    api.saveChecklist(scanId, [{ id: item.id, status, note }]).then(setList).catch((e: Error) => setError(e.message));
  };
  const count = (status: Review) => list.items.filter((i) => i.status === status).length;
  const shown = list.items.filter((i) => !filter || i.status === filter);
  const categories = [...new Set(shown.map((i) => i.category))];

  return (
    <div className="checklist">
      <div className="checklist-progress">
        <b>手工审计清单</b>
        <progress max={list.total} value={list.reviewed} aria-label="审计完成度" />
        <span>{list.percent}% · 已审 {list.reviewed}/{list.total}{list.risks > 0 && <em> · 风险 {list.risks}</em>}</span>
      </div>
      <div className="pills">
        <button className={filter ? "" : "on"} onClick={() => setFilter(undefined)}>全部<b>{list.total}</b></button>
        {(Object.keys(REVIEW) as Review[]).map((r) => (
          <button key={r} className={filter === r ? "on" : ""} onClick={() => setFilter(filter === r ? undefined : r)}>{REVIEW[r]}<b>{count(r)}</b></button>
        ))}
      </div>
      {error && <div className="alert">{error}</div>}
      {categories.map((category) => {
        const all = list.items.filter((i) => i.category === category);
        return (
          <section key={category}>
            <h3>{category} <span className="muted">{all.filter((i) => i.status !== "pending").length}/{all.length}</span></h3>
            {shown.filter((i) => i.category === category).map((item) => (
              <div key={item.id} className={`check-item ${item.status}`} data-item={item.id}>
                <div className="check-head">
                  <div>
                    <b>{item.title}</b>
                    <p className="muted">{item.hint}</p>
                  </div>
                  <div className="segmented" role="group" aria-label={`${item.title} 状态`}>
                    {(Object.keys(REVIEW) as Review[]).map((r) => (
                      <button key={r} className={item.status === r ? "on" : ""} aria-pressed={item.status === r} disabled={readOnly} onClick={() => save(item, r, item.note)}>{REVIEW[r]}</button>
                    ))}
                  </div>
                </div>
                <textarea
                  key={item.note}
                  defaultValue={item.note}
                  rows={item.note.includes("\n") ? 3 : 1}
                  readOnly={readOnly}
                  placeholder="审计笔记（离开输入框时保存）"
                  aria-label={`${item.title} 审计笔记`}
                  onBlur={(e) => e.target.value !== item.note && save(item, item.status, e.target.value)}
                />
                {item.updated_by && <small className="muted">{item.updated_by} · {new Date(item.updated_at * 1000).toLocaleString()}</small>}
                {item.finding_count > 0 && (
                  <details>
                    <summary>相关发现 {item.finding_count}</summary>
                    {item.findings.map((f) => (
                      <button key={f.fingerprint} className="related" onClick={() => onOpen(f.file, f.line)}>
                        <SeverityBadge severity={f.severity} />
                        <span>{f.title}</span>
                        <code>{f.file}:{f.line}</code>
                      </button>
                    ))}
                  </details>
                )}
              </div>
            ))}
          </section>
        );
      })}
    </div>
  );
}
