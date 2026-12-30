import { useState } from "react";
import type { Scan } from "./api";
import { Icon } from "./ui";

const FORMATS = [
  ["docx", "Word (.docx)", "可编辑的正式报告，含证据截图"],
  ["pdf", "PDF (.pdf)", "定稿归档，直接下载"],
  ["html", "HTML (.html)", "浏览器内查看或打印"],
] as const;

export function ReportExport({ scan }: { scan: Scan }) {
  const [open, setOpen] = useState(false);
  const [format, setFormat] = useState<(typeof FORMATS)[number][0]>("docx");
  const [exclude, setExclude] = useState(true);
  const [checklist, setChecklist] = useState(true);
  const [routes, setRoutes] = useState(true);
  const href = `/api/scans/${scan.id}/report.${format}?exclude_false_positives=${exclude}&checklist=${checklist}&routes=${routes}`;
  return (
    <>
      <button className="btn" onClick={() => setOpen(true)}><Icon name="download" /> 导出报告</button>
      {open && (
        <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && setOpen(false)}>
          <div className="modal report-modal" role="dialog" aria-label="导出报告">
            <header>
              <h2>导出审计报告</h2>
              <button className="icon-btn" onClick={() => setOpen(false)} aria-label="关闭"><Icon name="close" /></button>
            </header>
            <div className="formats" role="radiogroup" aria-label="报告格式">
              {FORMATS.map(([key, label, hint]) => (
                <button key={key} role="radio" aria-checked={format === key} className={format === key ? "on" : ""} onClick={() => setFormat(key)}>
                  <b>{label}</b>
                  <small>{hint}</small>
                </button>
              ))}
            </div>
            <label className="check">
              <input type="checkbox" checked={exclude} onChange={(e) => setExclude(e.target.checked)} />
              排除误报
            </label>
            <label className="check">
              <input type="checkbox" checked={checklist} onChange={(e) => setChecklist(e.target.checked)} />
              包含手工审计清单
            </label>
            <label className="check">
              <input type="checkbox" checked={routes} onChange={(e) => setRoutes(e.target.checked)} />
              包含接口入口概览
            </label>
            <footer>
              <small className="muted">报告含源码片段，请按涉密资料保管</small>
              <a className="btn primary" href={href} {...(format === "html" ? { target: "_blank", rel: "noreferrer" } : { download: true })} onClick={() => setOpen(false)}>
                导出
              </a>
            </footer>
          </div>
        </div>
      )}
    </>
  );
}
