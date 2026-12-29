import type { ReactNode } from "react";
import { SEVERITIES, SEVERITY_LABEL, STATE_LABEL, type Counts, type ScanState, type Severity } from "./api";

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

export const Empty = ({ children }: { children: ReactNode }) => <div className="empty">{children}</div>;
