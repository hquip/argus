import type { ReactNode } from "react";
import { SEVERITIES, SEVERITY_LABEL, STATE_LABEL, type Counts, type ScanState, type Severity, REACH_LABEL, type Reachability } from "./api";

const PATHS = {
  dashboard: "M4 4h7v9H4zM13 4h7v5h-7zM13 11h7v9h-7zM4 15h7v5H4z",
  scans: "M4 7V5a1 1 0 0 1 1-1h2M17 4h2a1 1 0 0 1 1 1v2M20 17v2a1 1 0 0 1-1 1h-2M7 20H5a1 1 0 0 1-1-1v-2M4 12h16",
  plus: "M12 5v14M5 12h14",
  git: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9",
  upload: "M12 16V4M7 9l5-5 5 5M4 20h16",
  folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  flask: "M9 3h6M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3M7.5 15h9",
  download: "M12 4v12M7 11l5 5 5-5M4 20h16",
  trash: "M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
  close: "M6 6l12 12M18 6L6 18",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  back: "M15 6l-6 6 6 6",
  rules: "M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01",
  settings: "M4 6h10M18 6h2M4 12h2M10 12h10M4 18h12M20 18h0M16 4v4M8 10v4M18 16v4",
  bug: "M8 8a4 4 0 0 1 8 0v7a4 4 0 0 1-8 0zM8 12H3M21 12h-5M8 8L5 5M16 8l3-3M8 16l-3 3M16 16l3 3",
  ai: "M12 3l2 6 6 2-6 2-2 6-2-6-6-2 6-2z",
  sun: "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z",
};

export function Icon({ name, size = 16 }: { name: keyof typeof PATHS; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={PATHS[name]} />
    </svg>
  );
}

export const SeverityBadge = ({ severity }: { severity: Severity }) => (
  <span className={`badge sev-${severity}`}>{SEVERITY_LABEL[severity]}</span>
);

export const StateBadge = ({ state }: { state: ScanState }) => (
  <span className={`state state-${state}`}>
    <i />
    {STATE_LABEL[state]}
  </span>
);

export function SeverityCounts({ counts }: { counts: Counts }) {
  return (
    <span className="sevcounts">
      {SEVERITIES.map((s) => (
        <span key={s} className={`count sev-${s} ${counts[s] ? "" : "zero"}`} title={SEVERITY_LABEL[s]}>
          {counts[s] ?? 0}
        </span>
      ))}
    </span>
  );
}

export const Card = ({ title, extra, children, className = "" }: { title?: ReactNode; extra?: ReactNode; children: ReactNode; className?: string }) => (
  <section className={`card ${className}`}>
    {title && (
      <header>
        <h2>{title}</h2>
        {extra}
      </header>
    )}
    {children}
  </section>
);

export function SeverityBar({ counts }: { counts: Counts }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);
  let x = 0;
  return (
    <div className="sevbar">
      <svg viewBox="0 0 1000 8" preserveAspectRatio="none" role="img" aria-label="严重级别分布">
        <rect className="track" width="1000" height="8" />
        {SEVERITIES.map((s) => {
          const width = total ? ((counts[s] ?? 0) / total) * 1000 : 0;
          const part = <rect key={s} className={`seg-${s}`} x={x} width={Math.max(0, width - 2)} height="8" />;
          x += width;
          return part;
        })}
      </svg>
      <ul>
        {SEVERITIES.map((s) => (
          <li key={s}>
            <i className={`dot bg-${s}`} />
            {SEVERITY_LABEL[s]}
            <b>{counts[s] ?? 0}</b>
            <small>{total ? Math.round(((counts[s] ?? 0) / total) * 100) : 0}%</small>
          </li>
        ))}
      </ul>
    </div>
  );
}

export const Empty = ({ children }: { children: ReactNode }) => <div className="empty">{children}</div>;

export function ReachBadge({ value }: { value: Reachability }) {
  return <span className={`reach reach-${value}`}>{REACH_LABEL[value]}</span>;
}
