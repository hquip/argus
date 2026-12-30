import { useState } from "react";
import { api, type ImportSummary, type Scan } from "./api";
import { Icon } from "./ui";

const KINDS = [["findings", "发现项"], ["triage", "研判"], ["bookmarks", "书签"], ["evidence", "证据截图"], ["waivers", "豁免"], ["checklist", "审计清单"], ["retests", "复测记录"]] as const;

export function ImportResult({ summary }: { summary: ImportSummary }) {
  return (
    <div className="import-summary" role="status">
      <table>
        <thead><tr><th /><th>新增</th><th>更新</th><th>跳过</th></tr></thead>
        <tbody>
          {KINDS.map(([key, label]) => (
            <tr key={key}><th>{label}</th><td>{summary[key].added}</td><td>{summary[key].updated}</td><td>{summary[key].skipped}</td></tr>
          ))}
        </tbody>
      </table>
      {summary.notes.map((note, i) => <p key={i} className="muted">{note}</p>)}
    </div>
  );
}

export function WorkspaceExport({ scan }: { scan: Scan }) {
  const [open, setOpen] = useState(false);
  const [source, setSource] = useState(true);
  return (
    <>
      <button className="btn" onClick={() => setOpen(true)}><Icon name="download" /> 导出工作区</button>
      {open && (
        <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && setOpen(false)}>
          <div className="modal" role="dialog" aria-label="导出工作区">
            <header>
              <h2>导出工作区</h2>
              <button className="icon-btn" onClick={() => setOpen(false)} aria-label="关闭"><Icon name="close" /></button>
            </header>
            <div className="note">打包扫描结果、研判、豁免、书签笔记、审计清单和证据截图，可在另一台离线 Argus 上还原或合并。</div>
            <label className="check">
              <input type="checkbox" checked={source} onChange={(e) => setSource(e.target.checked)} />
              包含源码快照 <span className="muted">不包含时，还原后无法在代码工作台查看文件</span>
            </label>
            <footer>
              <small className="muted">压缩包未加密，请按涉密资料保管</small>
              <a className="btn primary" href={`/api/scans/${scan.id}/workspace/export?include_source=${source}`} download onClick={() => setOpen(false)}>下载 .zip</a>
            </footer>
          </div>
        </div>
      )}
    </>
  );
}

export function WorkspaceMerge({ scan, onDone }: { scan: Scan; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [summary, setSummary] = useState<ImportSummary>();
  const merge = async () => {
    setBusy(true);
    setError("");
    try {
      setSummary(await api.importWorkspace(file!, scan.id));
      onDone();
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  };
  return (
    <>
      <button className="btn" onClick={() => { setOpen(true); setFile(undefined); setSummary(undefined); setError(""); }}><Icon name="upload" /> 导入工作区</button>
      {open && (
        <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && setOpen(false)}>
          <div className="modal" role="dialog" aria-label="合并工作区">
            <header>
              <h2>合并其他审计员的工作区</h2>
              <button className="icon-btn" onClick={() => setOpen(false)} aria-label="关闭"><Icon name="close" /></button>
            </header>
            <label className="field">
              工作区压缩包（合并到当前扫描，不覆盖已有内容）
              <input type="file" accept=".zip" onChange={(e) => { setFile(e.target.files?.[0]); setSummary(undefined); }} />
            </label>
            {error && <div className="alert">{error}</div>}
            {summary && <ImportResult summary={summary} />}
            <footer>
              <small className="muted">另存为新扫描请用“新建扫描 → 导入工作区”</small>
              <button className="btn primary" disabled={!file || busy} onClick={merge}>{busy ? "合并中…" : "合并"}</button>
            </footer>
          </div>
        </div>
      )}
    </>
  );
}
