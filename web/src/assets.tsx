import { api, CATEGORY_LABEL, formatTime, SEVERITIES, SEVERITY_LABEL, type Category, type Metrics } from "./api";
import { useLoad } from "./pages";
import { Card, Empty } from "./ui";

const W = 720;
const H = 220;
const LEFT = 36;
const BOTTOM = 22;

function Trend({ points }: { points: Metrics["trend"] }) {
  const max = Math.max(4, ...points.flatMap((p) => SEVERITIES.map((s) => p[s])));
  const x = (i: number) => (points.length > 1 ? LEFT + (i * (W - LEFT - 10)) / (points.length - 1) : (W + LEFT) / 2);
  const y = (v: number) => 8 + (1 - v / max) * (H - BOTTOM - 8);
  const day = (at: number) => new Date(at * 1000).toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
  return (
    <>
      <div className="trend-legend">
        {SEVERITIES.map((s) => (
          <span key={s}><i className={`dot bg-${s}`} />{SEVERITY_LABEL[s]} <b>{points[points.length - 1]?.[s] ?? 0}</b></span>
        ))}
      </div>
      <svg className="trend" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="未整改漏洞趋势">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}>
            <line className="grid" x1={LEFT} x2={W - 10} y1={y(max * f)} y2={y(max * f)} />
            <text x={LEFT - 6} y={y(max * f) + 3} textAnchor="end">{Math.round(max * f)}</text>
          </g>
        ))}
        {SEVERITIES.map((s) => (
          <g key={s} className={`line-${s}`}>
            <polyline points={points.map((p, i) => `${x(i)},${y(p[s])}`).join(" ")} />
            {points.map((p, i) => (
              <circle key={p.scan_id} cx={x(i)} cy={y(p[s])} r="2.5">
                <title>{`${formatTime(p.at)} ${p.project} · ${SEVERITY_LABEL[s]} ${p[s]}`}</title>
              </circle>
            ))}
          </g>
        ))}
        {points.length > 0 && <text x={x(0)} y={H - 6} textAnchor={points.length > 1 ? "start" : "middle"}>{day(points[0].at)}</text>}
        {points.length > 1 && <text x={W - 10} y={H - 6} textAnchor="end">{day(points[points.length - 1].at)}</text>}
      </svg>
    </>
  );
}

export function AssetDashboard() {
  const { data } = useLoad(api.metrics, () => false);
  if (!data) return null;
  const kpis = [
    ["项目总数", data.projects, ""],
    ["扫描总数", data.scans, ""],
    ["未整改严重 / 高危", `${data.open_critical} / ${data.open_high}`, "各项目最新扫描"],
    ["整改闭环率", `${data.closure_rate}%`, `已整改 ${data.closed} / ${data.tracked}`],
    ["清单平均进度", `${data.checklist_progress}%`, "手工审计清单"],
  ];
  const most = Math.max(1, ...data.cwes.map((c) => c.count));
  return (
    <div className="assets">
      <section className="kpis">
        {kpis.map(([label, value, hint]) => (
          <div key={label} className="card">
            <span>{label}</span>
            <strong>{value}</strong>
            <small>{hint || "\u00a0"}</small>
          </div>
        ))}
      </section>
      <div className="asset-columns">
        <Card title="漏洞趋势（全部项目未整改）">
          <Trend points={data.trend} />
        </Card>
        <Card title="Top CWE / 检测类别">
          {!data.cwes.length && <Empty>没有未整改的问题</Empty>}
          <ul className="cwe-bars">
            {data.cwes.map((c) => (
              <li key={c.name}>
                <span>{c.name}</span>
                <svg viewBox="0 0 100 6" preserveAspectRatio="none"><rect width={(c.count / most) * 100} height="6" /></svg>
                <b>{c.count}</b>
              </li>
            ))}
          </ul>
          <p className="categories">
            {Object.entries(data.categories).map(([k, v]) => (
              <span key={k} className="chip">{CATEGORY_LABEL[k as Category] ?? k} {v}</span>
            ))}
          </p>
        </Card>
      </div>
      <Card title="项目风险排行">
        <table className="table ranking">
          <thead>
            <tr><th>#</th><th>项目</th>{SEVERITIES.map((s) => <th key={s}>{SEVERITY_LABEL[s]}</th>)}<th>风险分</th><th>整改</th><th>清单进度</th></tr>
          </thead>
          <tbody>
            {data.ranking.map((r, i) => (
              <tr key={r.project} onClick={() => (location.hash = `#/scans/${r.scan_id}`)}>
                <td className="muted">{i + 1}</td>
                <td><a href={`#/scans/${r.scan_id}`} className="project">{r.project}</a></td>
                {SEVERITIES.map((s) => <td key={s} className={r[s] ? `n-${s}` : "muted"}>{r[s]}</td>)}
                <td><b>{r.score}</b></td>
                <td>{r.closed} / {r.tracked}</td>
                <td>{r.checklist}%</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
