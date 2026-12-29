import { useEffect, useState } from "react";
import { api, formatTime, STATE_LABEL, type Project } from "./api";
import { useRole } from "./session";
import { Card, Empty } from "./ui";

export function Projects() {
  const role = useRole();
  const [projects, setProjects] = useState<Project[]>();
  const [error, setError] = useState("");
  const load = () => api.projects().then((r) => setProjects(r.projects), (e: Error) => setError(e.message));
  useEffect(() => {
    load();
  }, []);
  const mark = async (id: string, on: boolean) => {
    try {
      await api.setBaseline(id, on);
      setError("");
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  if (!projects) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;
  if (!projects.length) return <Card><Empty>还没有项目。扫描后会按仓库自动归组。</Empty></Card>;
  return (
    <div className="stack">
      {error && <div className="alert">{error}</div>}
      {projects.map((p) => (
        <Card key={p.id} title={p.name}>
          <p className="project-stats">
            <span>未关闭 <b>{p.open}</b></span>
            {p.diff ? (
              <>
                <span className="diff-new">新增 <b>{p.diff.new}</b></span>
                <span>存量 <b>{p.diff.existing}</b></span>
                <span>已消除 <b>{p.diff.fixed}</b></span>
              </>
            ) : (
              <span className="muted">设置基线后显示新增 / 存量 / 已消除</span>
            )}
          </p>
          <table className="table static">
            <thead><tr><th>扫描</th><th>状态</th><th>来源</th><th>发现</th><th>基线</th></tr></thead>
            <tbody>
              {p.scans.slice(0, 5).map((s) => (
                <tr key={s.id}>
                  <td><a href={`#/scans/${s.id}`}>{formatTime(s.created_at)}</a></td>
                  <td>{STATE_LABEL[s.state]}</td>
                  <td className="muted">{s.source}</td>
                  <td>{s.total}</td>
                  <td>
                    {p.baseline === s.id && <span className="tag baseline">基线</span>}
                    {role !== "viewer" && s.state === "done" && (
                      <button className="proof-link" onClick={() => mark(s.id, p.baseline !== s.id)}>
                        {p.baseline === s.id ? "取消" : "设为基线"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {p.baseline && !p.scans.slice(0, 5).some((s) => s.id === p.baseline) && (
                <tr><td colSpan={4}><a href={`#/scans/${p.baseline}`}>更早的扫描</a></td><td><span className="tag baseline">基线</span></td></tr>
              )}
            </tbody>
          </table>
        </Card>
      ))}
    </div>
  );
}
