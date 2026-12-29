import { useCallback, useEffect, useState } from "react";
import { api, CATEGORY_LABEL, formatTime, SEVERITIES, SEVERITY_LABEL, STATUSES, STATUS_LABEL, type Category, type Overview, type Scan } from "./api";
import { Card, Empty, Icon, SeverityCounts, StateBadge } from "./ui";

/** Loads data and keeps polling while `busy` says work is still in progress. */
export function useLoad<T>(load: () => Promise<T>, busy: (data: T) => boolean) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    let timer: number | undefined;
    const run = () =>
      load()
        .then((d) => {
          if (!live) return;
          setData(d);
          setError("");
          if (busy(d)) timer = window.setTimeout(run, 1200);
        })
        .catch((e: Error) => live && setError(e.message));
    run();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [load, tick]); // eslint-disable-line
  return { data, error, reload };
}

const pending = (s: Scan) => s.state === "queued" || s.state === "running";

function Donut({ counts }: { counts: Overview["severity"] }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);
  let offset = 0;
  return (
    <div className="donut">
      <svg viewBox="0 0 42 42">
        <circle cx="21" cy="21" r="15.915" className="track" />
        {SEVERITIES.map((s) => {
          const share = total ? ((counts[s] ?? 0) / total) * 100 : 0;
          const ring = (
            <circle key={s} cx="21" cy="21" r="15.915" className={`ring ring-${s}`} strokeDasharray={`${share} ${100 - share}`} strokeDashoffset={25 - offset} />
          );
          offset += share;
          return share ? ring : null;
        })}
        <text x="21" y="21.5" className="donut-n">{total}</text>
        <text x="21" y="26.5" className="donut-l">未关闭</text>
      </svg>
      <ul>
        {SEVERITIES.map((s) => (
          <li key={s}>
            <i className={`dot bg-${s}`} />
            {SEVERITY_LABEL[s]}
            <b>{counts[s] ?? 0}</b>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Bars({ rows }: { rows: { label: string; value: number; tone?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="bars">
      {rows.map((r) => (
        <li key={r.label}>
          <span>{r.label}</span>
          <svg viewBox="0 0 100 6" preserveAspectRatio="none">
            <rect className="track" width="100" height="6" rx="1" />
            <rect className={`fill ${r.tone ?? ""}`} width={(r.value / max) * 100} height="6" rx="1" />
          </svg>
          <b>{r.value}</b>
        </li>
      ))}
    </ul>
  );
}

export function ScanTable({ scans, onDelete }: { scans: Scan[]; onDelete?: (s: Scan) => void }) {
  if (!scans.length) return <Empty>还没有扫描记录。点击右上角「新建扫描」开始。</Empty>;
  return (
    <table className="table">
      <thead>
        <tr>
          <th>项目</th>
          <th>状态</th>
          <th>未关闭问题（严重 / 高 / 中 / 低）</th>
          <th>语言</th>
          <th>时间</th>
          {onDelete && <th />}
        </tr>
      </thead>
      <tbody>
        {scans.map((s) => (
          <tr key={s.id} onClick={() => (location.hash = `#/scans/${s.id}`)}>
            <td>
              <a href={`#/scans/${s.id}`} className="project">{s.project}</a>
              <small>{{ git: "Git 仓库", upload: "压缩包", path: "本地目录", demo: "演示项目" }[s.source]}</small>
            </td>
            <td>
              <StateBadge state={s.state} />
              {s.error && <small className="danger">{s.error}</small>}
            </td>
            <td>{s.state === "done" ? <SeverityCounts counts={s.active} /> : "—"}</td>
            <td className="muted">{Object.keys(s.languages).join("、") || "—"}</td>
            <td className="muted nowrap">{formatTime(s.created_at)}</td>
            {onDelete && (
              <td>
                <button
                  className="icon-btn"
                  aria-label="删除"
                  onClick={(e) => {
                    e.stopPropagation();
                    onDelete(s);
                  }}
                >
                  <Icon name="trash" />
                </button>
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Dashboard({ onNew }: { onNew: () => void }) {
  const { data, error } = useLoad(api.overview, (d) => d.recent.some(pending));
  if (!data) return <Empty>{error || "加载中…"}</Empty>;
  if (!data.scans)
    return (
      <div className="hero">
        <div className="hero-mark"><Icon name="shield" size={40} /></div>
        <h2>开始第一次代码审计</h2>
        <p>支持 Go、Java、Python、JavaScript/TypeScript 的跨函数污点分析、模式规则、密钥与依赖风险检测。</p>
        <button className="btn primary" onClick={onNew}>
          <Icon name="plus" /> 新建扫描
        </button>
      </div>
    );
  const open = SEVERITIES.reduce((n, s) => n + (data.severity[s] ?? 0), 0);
  const stats = [
    { label: "未关闭问题", value: open, hint: `待确认 ${data.status.open ?? 0} · 已确认 ${data.status.confirmed ?? 0}`, tone: "accent" },
    { label: "严重", value: data.severity.critical ?? 0, hint: "建议立即处理", tone: "critical" },
    { label: "高危", value: data.severity.high ?? 0, hint: "建议本迭代修复", tone: "high" },
    { label: "项目", value: data.projects, hint: `累计 ${data.scans} 次扫描`, tone: "plain" },
  ];
  return (
    <div className="stack">
      <div className="stats">
        {stats.map((s) => (
          <div key={s.label} className={`stat tone-${s.tone}`}>
            <span>{s.label}</span>
            <strong>{s.value}</strong>
            <small>{s.hint}</small>
          </div>
        ))}
      </div>
      <div className="grid-3">
        <Card title="严重级别分布">
          <Donut counts={data.severity} />
        </Card>
        <Card title="检测来源">
          <Bars rows={(Object.keys(CATEGORY_LABEL) as Category[]).map((c) => ({ label: CATEGORY_LABEL[c], value: data.category[c] ?? 0 }))} />
          <h3>处理进度</h3>
          <Bars rows={STATUSES.map((s) => ({ label: STATUS_LABEL[s], value: data.status[s] ?? 0, tone: `st-${s}` }))} />
        </Card>
        <Card title="高频问题类型">
          <Bars rows={data.top.map((t) => ({ label: t.title, value: t.count, tone: `fill-${t.severity}` }))} />
        </Card>
      </div>
      <Card title="最近扫描" extra={<a href="#/scans">查看全部</a>}>
        <ScanTable scans={data.recent} />
      </Card>
    </div>
  );
}

export function Scans() {
  const { data, error, reload } = useLoad(api.scans, (d) => d.some(pending));
  const remove = async (s: Scan) => {
    if (!window.confirm(`删除 ${s.project} 的这次扫描记录？`)) return;
    await api.remove(s.id);
    reload();
  };
  return <Card>{data ? <ScanTable scans={data} onDelete={remove} /> : <Empty>{error || "加载中…"}</Empty>}</Card>;
}
