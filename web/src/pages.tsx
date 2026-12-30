import { useCallback, useEffect, useState } from "react";
import { api, CATEGORY_LABEL, formatTime, SEVERITIES, SEVERITY_LABEL, STATUSES, STATUS_LABEL, type Category, type Overview, type Scan } from "./api";
import { useTheme } from "./theme";
import { AssetDashboard } from "./assets";
import { Card, Empty, Icon, SeverityBar, SeverityCounts, StateBadge } from "./ui";
import { useRole } from "./session";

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

function Rows({ rows }: { rows: { label: string; value: number; tone?: string }[] }) {
  return (
    <ul className="rows">
      {rows.map((r) => (
        <li key={r.label}>
          {r.tone && <i className={`dot bg-${r.tone}`} />}
          <span>{r.label}</span>
          <b>{r.value}</b>
        </li>
      ))}
    </ul>
  );
}

function Breakdown({ counts }: { counts: Overview["severity"] }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] ?? 0));
  return (
    <ul className="breakdown">
      {SEVERITIES.map((s) => (
        <li key={s}>
          <span><i className={`dot bg-${s}`} />{SEVERITY_LABEL[s]}</span>
          <svg viewBox="0 0 100 6" preserveAspectRatio="none">
            <rect className="track" width="100" height="6" />
            <rect className={`seg-${s}`} width={((counts[s] ?? 0) / max) * 100} height="6" />
          </svg>
          <b>{counts[s] ?? 0}</b>
        </li>
      ))}
    </ul>
  );
}

export function ScanTable({ scans, onDelete }: { scans: Scan[]; onDelete?: (s: Scan) => void }) {
  if (!scans.length) return <Empty>还没有扫描记录。点击右上角「新建扫描」开始。</Empty>;
  const light = useTheme() === "light";
  const languages = light || !!onDelete;
  return (
    <table className="table">
      <thead>
        <tr>
          <th>项目</th>
          <th>状态</th>
          <th>{light ? "未关闭问题（严重 / 高 / 中 / 低）" : "严重 / 高 / 中 / 低"}</th>
          {languages && <th>语言</th>}
          <th>时间</th>
          {onDelete && <th />}
        </tr>
      </thead>
      <tbody>
        {scans.map((s) => (
          <tr key={s.id} onClick={() => (location.hash = `#/scans/${s.id}`)}>
            <td>
              <a href={`#/scans/${s.id}`} className="project">{s.project}</a>
              {s.incremental && <span className="chip inc">增量</span>}
              <small>{{ git: "Git 仓库", upload: "压缩包", path: "本地目录", demo: "演示项目", import: "工作区导入" }[s.source]}</small>
            </td>
            <td>
              <StateBadge state={s.state} />
              {s.error && <small className="danger">{s.error}</small>}
            </td>
            <td>{s.state === "done" ? <SeverityCounts counts={s.active} /> : "—"}</td>
            {languages && <td className="muted">{Object.keys(s.languages).join("、") || "—"}</td>}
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
  const light = useTheme() === "light";
  if (!data) return <Empty>{error || "加载中…"}</Empty>;
  if (!data.scans)
    return (
      <div className="hero">
        <div className="hero-mark"><Icon name="shield" size={40} /></div>
        <h2>开始第一次代码审计</h2>
        <p>支持 Go、Java、Python、JavaScript/TypeScript、PHP、C/C++、C#、Rust、Kotlin 的跨函数污点分析、模式规则、密钥与依赖风险检测。</p>
        <button className="btn primary" onClick={onNew}>
          <Icon name="plus" /> 新建扫描
        </button>
      </div>
    );
  const open = SEVERITIES.reduce((n, s) => n + (data.severity[s] ?? 0), 0);
  if (!light) {
    const facts = [
      { label: "项目", value: data.projects },
      { label: "扫描次数", value: data.scans },
      { label: "代码行数", value: Object.values(data.languages).reduce<number>((n, v) => n + (v ?? 0), 0) },
      ...STATUSES.map((s) => ({ label: STATUS_LABEL[s], value: data.status[s] ?? 0 })),
    ];
    return (
      <div className="stack">
        <AssetDashboard />
        <section className="card lead">
          <div className="lead-main">
            <div className="total">
              <span>未关闭问题</span>
              <strong>{open}</strong>
              <small>{(data.severity.critical ?? 0) + (data.severity.high ?? 0)} 项为严重或高危</small>
            </div>
            <Breakdown counts={data.severity} />
          </div>
          <dl className="facts">
            {facts.map((f) => (
              <div key={f.label}>
                <dt>{f.label}</dt>
                <dd>{f.value.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        </section>
        <div className="columns">
          <Card title="最近扫描" extra={<a href="#/scans">查看全部</a>}>
            <ScanTable scans={data.recent} />
          </Card>
          <div className="stack">
            <Card title="高频问题类型">
              <Rows rows={data.top.map((t) => ({ label: t.title, value: t.count, tone: t.severity }))} />
            </Card>
            <Card title="检测来源">
              <Rows rows={(Object.keys(CATEGORY_LABEL) as Category[]).map((c) => ({ label: CATEGORY_LABEL[c], value: data.category[c] ?? 0 }))} />
            </Card>
          </div>
        </div>
      </div>
    );
  }
  const stats = [
    { label: "未关闭问题", value: open, hint: `待确认 ${data.status.open ?? 0} · 已确认 ${data.status.confirmed ?? 0}` },
    { label: "严重 + 高危", value: (data.severity.critical ?? 0) + (data.severity.high ?? 0), hint: "建议优先处理" },
    { label: "项目", value: data.projects, hint: `累计 ${data.scans} 次扫描` },
    { label: "代码行数", value: Object.values(data.languages).reduce<number>((n, v) => n + (v ?? 0), 0), hint: Object.keys(data.languages).join(" · ") },
  ];
  return (
    <div className="stack">
        <AssetDashboard />
      <section className="summary">
        <div className="stats">
          {stats.map((s) => (
            <div key={s.label}>
              <span>{s.label}</span>
              <strong>{s.value.toLocaleString()}</strong>
              <small>{s.hint}</small>
            </div>
          ))}
        </div>
        <SeverityBar counts={data.severity} />
      </section>
      <div className="grid-3">
        <Card title="高频问题类型">
          <Bars rows={data.top.map((t) => ({ label: t.title, value: t.count, tone: `fill-${t.severity}` }))} />
        </Card>
        <Card title="检测来源">
          <Bars rows={(Object.keys(CATEGORY_LABEL) as Category[]).map((c) => ({ label: CATEGORY_LABEL[c], value: data.category[c] ?? 0 }))} />
        </Card>
        <Card title="处理进度">
          <Bars rows={STATUSES.map((s) => ({ label: STATUS_LABEL[s], value: data.status[s] ?? 0, tone: `st-${s}` }))} />
        </Card>
      </div>
      <Card title="最近扫描" extra={<a href="#/scans">查看全部</a>}>
        <ScanTable scans={data.recent} />
      </Card>
    </div>
  );
}

export function Scans() {
  const admin = useRole() === "admin";
  const { data, error, reload } = useLoad(api.scans, (d) => d.some(pending));
  const remove = async (s: Scan) => {
    if (!window.confirm(`删除 ${s.project} 的这次扫描记录？`)) return;
    await api.remove(s.id);
    reload();
  };
  return <Card>{data ? <ScanTable scans={data} onDelete={admin ? remove : undefined} /> : <Empty>{error || "加载中…"}</Empty>}</Card>;
}
