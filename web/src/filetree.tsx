import { useMemo, useState } from "react";

interface Folder {
  folders: Map<string, Folder>;
  files: { name: string; path: string }[];
  findings: number;
}

const folder = (): Folder => ({ folders: new Map(), files: [], findings: 0 });

function build(paths: string[], findings: Map<string, number>) {
  const root = folder();
  for (const path of paths) {
    const parts = path.split("/");
    let at = root;
    for (const part of parts.slice(0, -1)) {
      let next = at.folders.get(part);
      if (!next) at.folders.set(part, (next = folder()));
      at = next;
      at.findings += findings.get(path) ?? 0;
    }
    at.files.push({ name: parts[parts.length - 1], path });
  }
  return root;
}

const ancestors = (path: string) => path.split("/").slice(0, -1).map((_, i, parts) => `${parts.slice(0, i + 1).join("/")}/`);

/** Letters and hue of each file type's badge. */
const KINDS: Record<string, [string, string]> = {
  java: ["J", "blue"], class: ["J", "gray"], jar: ["J", "amber"], war: ["J", "amber"], kt: ["K", "purple"], kts: ["K", "purple"],
  go: ["Go", "cyan"], py: ["Py", "green"], rs: ["Rs", "orange"], php: ["P", "purple"], cs: ["C#", "green"],
  c: ["C", "blue"], h: ["H", "purple"], cpp: ["C+", "blue"], cc: ["C+", "blue"], hpp: ["H+", "purple"],
  js: ["JS", "amber"], jsx: ["JS", "amber"], mjs: ["JS", "amber"], cjs: ["JS", "amber"], ts: ["TS", "blue"], tsx: ["TS", "blue"],
  json: ["{}", "amber"], yaml: ["Y", "red"], yml: ["Y", "red"], toml: ["T", "gray"], xml: ["<>", "orange"], html: ["<>", "orange"], jsp: ["<>", "orange"], vue: ["V", "green"],
  md: ["M", "blue"], tf: ["TF", "purple"], sql: ["Q", "cyan"], sh: ["$", "green"], properties: ["=", "gray"], conf: ["=", "gray"], txt: ["≡", "gray"],
};

export function FileIcon({ name }: { name: string }) {
  const lower = name.toLowerCase();
  const [letters, hue] = /^(dockerfile|containerfile)|\.dockerfile$/.test(lower)
    ? ["D", "cyan"]
    : KINDS[lower.slice(lower.lastIndexOf(".") + 1)] ?? ["≡", "gray"];
  return (
    <svg className={`ft-icon ft-${hue}`} width="16" height="16" viewBox="0 0 16 16" aria-hidden>
      <rect x="1" y="1" width="14" height="14" rx="3.5" />
      <text x="8" y="11.2" textAnchor="middle" fontSize={letters.length > 1 ? 7.5 : 9.5}>{letters}</text>
    </svg>
  );
}

const Stroke = ({ d, className }: { d: string; className?: string }) => (
  <svg className={className} width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <path d={d} />
  </svg>
);

const FOLDER = "M2 4.5c0-.6.4-1 1-1h3.2l1.6 1.6H13c.6 0 1 .4 1 1v5.4c0 .6-.4 1-1 1H3c-.6 0-1-.4-1-1z";

type Shared = { closed: Set<string>; toggle: (dir: string) => void; active: string; open: (path: string) => void; findings: Map<string, number>; bookmarks: Map<string, number> };

function Level({ at, prefix, depth, ...shared }: Shared & { at: Folder; prefix: string; depth: number }) {
  const { closed, toggle, active, open, findings, bookmarks } = shared;
  const indent = { paddingLeft: 6 + depth * 16 };
  const guide = { "--guide": `${13 + depth * 16}px` } as React.CSSProperties;
  return (
    <>
      {[...at.folders].sort(([a], [b]) => a.localeCompare(b)).map(([first, child]) => {
        let name = first;
        let inner = child;
        // a chain of folders holding only the next one takes a single row
        while (!inner.files.length && inner.folders.size === 1) {
          const [[next, below]] = inner.folders;
          name += `/${next}`;
          inner = below;
        }
        const dir = `${prefix}${name}/`;
        const shut = closed.has(dir);
        return (
          <li key={dir}>
            <button className="ft-row ft-dir" style={indent} aria-expanded={!shut} title={dir} onClick={() => toggle(dir)}>
              <Stroke className="ft-chevron" d={shut ? "M6 4l4 4-4 4" : "M4 6l4 4 4-4"} />
              <Stroke className="ft-folder" d={FOLDER} />
              <span>{name}</span>
              {shut && inner.findings > 0 && <em className="ft-dot" title={`${inner.findings} 个发现项`} />}
            </button>
            {!shut && (
              <ul className="ft-children" style={guide}>
                <Level {...shared} at={inner} prefix={dir} depth={depth + 1} />
              </ul>
            )}
          </li>
        );
      })}
      {[...at.files].sort((a, b) => a.name.localeCompare(b.name)).map((f) => (
        <li key={f.path}>
          <button className={`ft-row ft-file ${f.path === active ? "on" : ""}`} style={{ paddingLeft: indent.paddingLeft + 20 }} title={f.path} data-path={f.path} onClick={() => open(f.path)}>
            <FileIcon name={f.name} />
            <span>{f.name}</span>
            {bookmarks.has(f.path) && <Stroke className="ft-mark" d="M5 3h6v10l-3-2.5L5 13z" />}
            {findings.has(f.path) && <b className="ft-count" title="发现项">{findings.get(f.path)}</b>}
          </button>
        </li>
      ))}
    </>
  );
}

export function FileTree({ files, active, open, findings, bookmarks, closed, setClosed }: {
  files: string[];
  active: string;
  open: (path: string) => void;
  findings: Map<string, number>;
  bookmarks: Map<string, number>;
  closed: Set<string>;
  setClosed: (change: (closed: Set<string>) => Set<string>) => void;
}) {
  const [filter, setFilter] = useState("");
  const [list, setList] = useState<HTMLUListElement | null>(null);
  const shown = filter ? files.filter((f) => f.toLowerCase().includes(filter.toLowerCase())) : files;
  const root = useMemo(() => build(shown, findings), [files, filter, findings]);

  const locate = () => {
    setFilter("");
    setClosed((c) => new Set([...c].filter((dir) => !active.startsWith(dir))));
    requestAnimationFrame(() => list?.querySelector(`[data-path="${CSS.escape(active)}"]`)?.scrollIntoView({ block: "center" }));
  };

  return (
    <div className="ft">
      <div className="ft-head">
        <b>项目文件</b>
        <span className="muted">{files.length}</span>
        <button className="ft-tool" aria-label="定位当前文件" title="定位当前文件" disabled={!active} onClick={locate}>
          <Stroke d="M8 3.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zM8 1.5v4M8 10.5v4M1.5 8h4M10.5 8h4" />
        </button>
        <button className="ft-tool" aria-label="全部展开" title="全部展开" onClick={() => setClosed(() => new Set())}>
          <Stroke d="M5 6l3-3 3 3M5 10l3 3 3-3" />
        </button>
        <button className="ft-tool" aria-label="全部折叠" title="全部折叠" onClick={() => setClosed(() => new Set(files.flatMap(ancestors)))}>
          <Stroke d="M5 3l3 3 3-3M5 13l3-3 3 3" />
        </button>
      </div>
      <input className="file-filter" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="快速过滤文件" aria-label="快速过滤文件" />
      <ul className="wb-tree" ref={setList}>
        <Level at={root} prefix="" depth={0} closed={filter ? new Set() : closed} toggle={(dir) => setClosed((c) => {
          const next = new Set(c);
          if (!next.delete(dir)) next.add(dir);
          return next;
        })} active={active} open={open} findings={findings} bookmarks={bookmarks} />
      </ul>
    </div>
  );
}
