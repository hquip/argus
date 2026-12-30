import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api, CATEGORY_LABEL, SEVERITIES, SEVERITY_LABEL, type Bookmark, type CallChain, type CodeSymbol, type Finding, type MatchKind, type Navigation, type Scan, type SearchHits, type Severity } from "./api";
import { CodeView, type Reader } from "./code";
import type { DebugStart } from "./debug";
import { EvidencePanel } from "./evidence";
import { useRole } from "./session";
import { ChainView, FilePicker, matchTag, RouteTable } from "./panorama";
import { Icon, SeverityBadge } from "./ui";

const OWASP = [
  "A01:2021 访问控制失效", "A02:2021 加密机制失效", "A03:2021 注入", "A04:2021 不安全设计", "A05:2021 安全配置错误",
  "A06:2021 自带缺陷和过时的组件", "A07:2021 身份识别和身份验证错误", "A08:2021 软件和数据完整性故障",
  "A09:2021 安全日志和监控故障", "A10:2021 服务端请求伪造",
];

export type Place = { file: string; line: number };
type View = { tabs: string[]; active: string; focus: number; selected: [number, number]; history: Place[]; at: number; split?: Place };

const EMPTY: View = { tabs: [], active: "", focus: 1, selected: [1, 1], history: [], at: -1 };

const show = (v: View, { file, line }: Place): View => ({ ...v, tabs: v.tabs.includes(file) ? v.tabs : [...v.tabs, file], active: file, focus: line, selected: [line, line] });

/** Moves to a place, remembering where from. */
function visit(v: View, to: Place): View {
  const history = v.history.slice(0, v.at + 1);
  if (v.active) history[history.length - 1] = { file: v.active, line: v.selected[0] };
  const last = history[history.length - 1];
  if (last?.file !== to.file || last.line !== to.line) history.push(to);
  const trimmed = history.slice(-100);
  return { ...show(v, to), history: trimmed, at: trimmed.length - 1 };
}

/** Back (-1) or forward (+1) through the places visited. */
function travel(v: View, step: number): View {
  const at = v.at + step;
  if (!v.history[at]) return v;
  const history = [...v.history];
  if (v.active) history[v.at] = { file: v.active, line: v.selected[0] };
  return { ...show(v, history[at]), history, at };
}

/** Open files per scan, kept while the other tabs of the scan are shown. */
const views = new Map<string, View>();

interface Folder {
  folders: Map<string, Folder>;
  files: { name: string; path: string }[];
  findings: number;
  bookmarks: number;
}

const folder = (): Folder => ({ folders: new Map(), files: [], findings: 0, bookmarks: 0 });

function tree(paths: string[], findings: Map<string, number>, bookmarks: Map<string, number>) {
  const root = folder();
  for (const path of paths) {
    const parts = path.split("/");
    let at = root;
    for (const part of parts.slice(0, -1)) {
      let next = at.folders.get(part);
      if (!next) at.folders.set(part, (next = folder()));
      at = next;
      at.findings += findings.get(path) ?? 0;
      at.bookmarks += bookmarks.get(path) ?? 0;
    }
    at.files.push({ name: parts[parts.length - 1], path });
  }
  return root;
}

const count = (items: { file: string }[]) => {
  const out = new Map<string, number>();
  for (const i of items) out.set(i.file, (out.get(i.file) ?? 0) + 1);
  return out;
};

function Counts({ findings, bookmarks }: { findings?: number; bookmarks?: number }) {
  return (
    <>
      {!!findings && <b className="wb-count" title="发现项">{findings}</b>}
      {!!bookmarks && <b className="wb-count marked" title="书签">{bookmarks}</b>}
    </>
  );
}

type TreeProps = { at: Folder; prefix: string; closed: Set<string>; toggle: (dir: string) => void; active: string; open: (path: string) => void; findings: Map<string, number>; bookmarks: Map<string, number> };

function Tree(props: TreeProps) {
  const { at, prefix, closed, toggle, active, open, findings, bookmarks } = props;
  return (
    <ul className="wb-tree">
      {[...at.folders].sort(([a], [b]) => a.localeCompare(b)).map(([name, inner]) => {
        const dir = `${prefix}${name}/`;
        const shut = closed.has(dir);
        return (
          <li key={dir}>
            <button className="wb-dir" aria-expanded={!shut} title={dir} onClick={() => toggle(dir)}>
              <i>{shut ? "▸" : "▾"}</i>
              <span>{name}</span>
              <Counts findings={inner.findings} bookmarks={inner.bookmarks} />
            </button>
            {!shut && <Tree {...props} at={inner} prefix={dir} />}
          </li>
        );
      })}
      {at.files.sort((a, b) => a.name.localeCompare(b.name)).map((f) => (
        <li key={f.path}>
          <button className={`wb-file ${f.path === active ? "on" : ""}`} title={f.path} onClick={() => open(f.path)}>
            <span>{f.name}</span>
            <Counts findings={findings.get(f.path)} bookmarks={bookmarks.get(f.path)} />
          </button>
        </li>
      ))}
    </ul>
  );
}

function Search({ scan, onJump }: { scan: string; onJump: (to: Place) => void }) {
  const [q, setQ] = useState("");
  const [regex, setRegex] = useState(false);
  const [sensitive, setSensitive] = useState(false);
  const [glob, setGlob] = useState("");
  const [found, setFound] = useState<SearchHits>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      setFound(await api.search(scan, { q, regex, case_sensitive: sensitive, path_glob: glob }));
    } catch (e) {
      setFound(undefined);
      setError((e as Error).message);
    }
    setBusy(false);
  };
  return (
    <>
      <form className="wb-search" onSubmit={run}>
        <input name="q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="搜索全部源码" aria-label="搜索内容" />
        <input name="glob" value={glob} onChange={(e) => setGlob(e.target.value)} placeholder="路径过滤，如 src/**/*.py" aria-label="路径过滤" />
        <label><input type="checkbox" checked={regex} onChange={(e) => setRegex(e.target.checked)} /> 正则</label>
        <label><input type="checkbox" checked={sensitive} onChange={(e) => setSensitive(e.target.checked)} /> 区分大小写</label>
        <button className="btn" disabled={busy || !q}>搜索</button>
      </form>
      {error && <div className="alert">{error}</div>}
      {found && (
        <p className="muted wb-note">
          {found.total} 处匹配 · {found.files.length} 个文件{found.truncated && "（仅显示前 500 处）"}
        </p>
      )}
      {found?.files.map((f) => (
        <div key={f.file} className="wb-group">
          <h4 title={f.file}>{f.file}</h4>
          {f.hits.map((h) => {
            const chars = [...h.snippet];
            return (
              <button key={h.line} className="wb-hit" onClick={() => onJump({ file: f.file, line: h.line })}>
                <b>{h.line}</b>
                <code>
                  {chars.slice(0, h.start).join("").trimStart()}
                  <mark>{chars.slice(h.start, h.end).join("")}</mark>
                  {chars.slice(h.end).join("")}
                </code>
              </button>
            );
          })}
        </div>
      ))}
    </>
  );
}

function Symbols({ scan, onJump }: { scan: string; onJump: (to: Place) => void }) {
  const [all, setAll] = useState<CodeSymbol[]>();
  const [q, setQ] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    api.symbols(scan).then(setAll).catch((e: Error) => setError(e.message));
  }, [scan]);
  const wanted = q.toLowerCase();
  const found = all?.filter((s) => `${s.container}.${s.name}`.toLowerCase().includes(wanted)) ?? [];
  return (
    <>
      <input className="file-filter" value={q} onChange={(e) => setQ(e.target.value)} placeholder="按名称查找函数与类型" aria-label="查找符号" />
      {error && <div className="alert">{error}</div>}
      {!all && !error && <p className="muted wb-note">解析中…</p>}
      {all && <Places title="符号" items={found.slice(0, 200).map((s) => ({ ...s, tag: s.container, match: undefined }))} onJump={onJump} />}
      {found.length > 200 && <p className="muted wb-note">共 {found.length} 个，仅显示前 200 个，请继续输入。</p>}
    </>
  );
}

function Places({ title, items, onJump }: { title: string; items: { file: string; line: number; tag: string; snippet: string; match?: MatchKind }[]; onJump: (to: Place) => void }) {
  return (
    <>
      <h3>{title} · {items.length}</h3>
      {items.map((i, n) => (
        <button key={n} className="wb-place" onClick={() => onJump(i)}>
          <span>{i.file}:{i.line}</span>
          {i.match && matchTag(i.match)}
          {i.tag && <em>{i.tag}</em>}
          <code>{i.snippet}</code>
        </button>
      ))}
    </>
  );
}

export function FindingForm({ scan, file, range, existing, onDone, onClose }: { scan: string; file: string; range: [number, number]; existing?: Finding; onDone: (f: Finding) => void; onClose: () => void }) {
  const [form, setForm] = useState({
    line: String(range[0]),
    end_line: String(range[1]),
    title: existing?.title ?? "",
    severity: (existing?.severity ?? "high") as Severity,
    cwe: existing?.cwe ?? "",
    owasp: existing?.owasp ?? "",
    description: existing?.message ?? "",
    remediation: existing?.remediation ?? "",
    evidence: existing?.trace.map((s) => s.note).join("\n") ?? "",
  });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const field = (name: keyof typeof form) => ({ name, value: form[name], onChange: (e: { target: { value: string } }) => setForm((f) => ({ ...f, [name]: e.target.value })) });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const body = { ...form, file, line: Number(form.line), end_line: Number(form.end_line), evidence: form.evidence.split("\n").filter((s) => s.trim()) };
      onDone(await (existing ? api.updateFinding(scan, existing.fingerprint, body) : api.addFinding(scan, body)));
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  };
  return (
    <div className="overlay" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <form className="modal wb-form" onSubmit={submit} role="dialog" aria-label={existing ? "编辑手工发现" : "记录手工发现"}>
        <header>
          <h2>{existing ? "编辑手工发现" : "记录手工发现"}</h2>
          <button type="button" className="icon-btn" aria-label="关闭" onClick={onClose}><Icon name="close" /></button>
        </header>
        <p className="mono muted">{file}</p>
        <div className="wb-row">
          <label>起始行<input type="number" min="1" required {...field("line")} /></label>
          <label>结束行<input type="number" min="1" required {...field("end_line")} /></label>
          <label>
            严重级别
            <select {...field("severity")}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
            </select>
          </label>
        </div>
        <label>标题<input required maxLength={100} {...field("title")} /></label>
        <div className="wb-row">
          <label>CWE<input placeholder="CWE-89" pattern="CWE-[0-9]{1,6}" {...field("cwe")} /></label>
          <label>
            OWASP
            <select {...field("owasp")}>
              <option value="">未归类</option>
              {OWASP.map((o) => <option key={o} value={o.slice(0, 8)}>{o}</option>)}
            </select>
          </label>
        </div>
        <label>问题描述<textarea required rows={3} maxLength={1300} {...field("description")} /></label>
        <label>修复建议<textarea rows={2} maxLength={1300} {...field("remediation")} /></label>
        <label>取证步骤（每行一步，可选）<textarea rows={3} {...field("evidence")} /></label>
        {error && <div className="alert">{error}</div>}
        <div className="wb-actions">
          <button type="button" className="btn" onClick={onClose}>取消</button>
          <button className="btn primary" disabled={busy}>{existing ? "保存修改" : "保存发现"}</button>
        </div>
      </form>
    </div>
  );
}

export function Workbench({ scan, reload, onDebug }: { scan: Scan; reload: () => void; onDebug: (start: DebugStart) => void }) {
  const role = useRole();
  const readOnly = role === "viewer";
  const [files, setFiles] = useState<string[]>([]);
  const [sources, setSources] = useState<Record<string, string>>({});
  const [view, setView] = useState<View>(() => views.get(scan.id) ?? EMPTY);
  const [left, setLeft] = useState<"files" | "search" | "symbols">("files");
  const [right, setRight] = useState<"marks" | "nav" | "chain">("marks");
  const [filter, setFilter] = useState("");
  const [closed, setClosed] = useState(new Set<string>());
  const [bookmarks, setBookmarks] = useState<Bookmark[]>([]);
  const [word, setWord] = useState("");
  const [found, setFound] = useState<Navigation>();
  const [outline, setOutline] = useState<CodeSymbol[]>();
  const [label, setLabel] = useState("");
  const [note, setNote] = useState("");
  const [recording, setRecording] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [routing, setRouting] = useState(false);
  const [routed, setRouted] = useState(false);
  const [picking, setPicking] = useState(false);
  const [editing, setEditing] = useState<Finding>();
  const [chain, setChain] = useState<CallChain>();
  const [depth, setDepth] = useState(3);
  const searchBox = useRef<HTMLDivElement>(null);
  const { tabs, active, focus, selected, split } = view;
  const findings = scan.findings ?? [];
  const source = sources[active];
  const fail = useCallback((e: Error) => setError(e.message), []);

  useEffect(() => {
    views.set(scan.id, view);
  }, [scan.id, view]);

  const jump = useCallback(({ file, line }: Place) => {
    setView((v) => visit(v, { file, line }));
    setRouting(false);
    setOutline(undefined);
    setError("");
  }, []);

  useEffect(() => {
    api.files(scan.id).then((list) => {
      setFiles(list);
      const first = scan.findings?.[0]?.file ?? list[0];
      if (!views.get(scan.id)?.active && first) jump({ file: first, line: 1 });
    }).catch(fail);
    api.bookmarks(scan.id).then(setBookmarks).catch(fail);
  }, [scan.id, jump, fail]);

  useEffect(() => {
    for (const path of [active, split?.file]) {
      if (!path || sources[path] !== undefined) continue;
      api.file(scan.id, path).then((r) => setSources((s) => ({ ...s, [path]: r.content }))).catch(fail);
    }
  }, [scan.id, active, split?.file, sources, fail]);

  const close = (file: string) =>
    setView((v) => {
      const at = v.tabs.indexOf(file);
      const rest = v.tabs.filter((t) => t !== file);
      return v.active === file ? { ...v, tabs: rest, active: rest[Math.min(at, rest.length - 1)] ?? "", focus: 1, selected: [1, 1] } : { ...v, tabs: rest };
    });

  const navigate = (symbol: string, line: number, goto: boolean) => {
    setWord(symbol);
    setRight("nav");
    setError("");
    api.navigate(scan.id, active, line, symbol).then((n) => {
      setFound(n);
      const to = n.definitions[0];
      if (goto && to) jump(to);
    }).catch(fail);
  };

  const trace = (symbol: string, line: number, levels: number) => {
    setRight("chain");
    setError("");
    api.callgraph(scan.id, active, line, symbol, levels).then(setChain).catch(fail);
  };

  const keys = useRef<(e: KeyboardEvent) => void>(() => {});
  keys.current = (e) => {
    if (recording || editing) return;
    const command = e.ctrlKey || e.metaKey;
    const key = e.key.toLowerCase();
    let run: (() => void) | undefined;
    if (command && !e.shiftKey && key === "p") run = () => setPicking(true);
    else if (command && e.shiftKey && key === "f")
      run = () => {
        setLeft("search");
        requestAnimationFrame(() => searchBox.current?.querySelector<HTMLInputElement>('input[name="q"]')?.select());
      };
    else if (e.key === "F12" && word) run = () => navigate(word, selected[0], true);
    else if (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight")) run = () => setView((v) => travel(v, e.key === "ArrowLeft" ? -1 : 1));
    if (!run) return;
    e.preventDefault();
    run();
  };
  useEffect(() => {
    const listen = (e: KeyboardEvent) => keys.current(e);
    window.addEventListener("keydown", listen);
    return () => window.removeEventListener("keydown", listen);
  }, []);

  const findingCounts = useMemo(() => count(scan.findings ?? []), [scan.findings]);
  const bookmarkCounts = useMemo(() => count(bookmarks), [bookmarks]);
  const shown = filter ? files.filter((f) => f.toLowerCase().includes(filter.toLowerCase())) : files;
  const root = tree(shown, findingCounts, bookmarkCounts);

  const badges: Reader["badges"] = new Map();
  for (const f of findings) {
    if (f.file !== active) continue;
    const at = badges.get(f.line);
    // findings are listed most severe first
    badges.set(f.line, { severity: at?.severity ?? f.severity, title: at ? `${at.title}\n${f.title}` : f.title });
  }
  for (const b of bookmarks) {
    if (b.file !== active) continue;
    const at = badges.get(b.line);
    badges.set(b.line, { ...at, bookmark: true, title: [at?.title, `书签：${b.label || b.note || b.line}`].filter(Boolean).join("\n") });
  }
  const reader: Reader = {
    badges,
    selected,
    word,
    onLine: (line, extend) =>
      setView((v) => ({ ...v, selected: extend ? [Math.min(v.selected[0], line), Math.max(v.selected[0], line)] : [line, line] })),
    onWord: (w, line) => {
      setView((v) => ({ ...v, selected: [line, line] }));
      navigate(w, line, false);
    },
  };

  const here = findings.filter((f) => f.file === active && f.line >= selected[0] && f.line <= selected[1]);
  const pinned = bookmarks.find((b) => b.file === active && b.line === selected[0]);
  useEffect(() => {
    setLabel(pinned?.label ?? "");
    setNote(pinned?.note ?? "");
  }, [pinned?.id, pinned?.label, pinned?.note, active, selected[0]]);

  const pin = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      const saved = await api.addBookmark(scan.id, { file: active, line: selected[0], label, note });
      setBookmarks((all) => [...all.filter((b) => b.id !== saved.id), saved]);
    } catch (e) {
      fail(e as Error);
    }
  };
  const unpin = (id: string) => api.removeBookmark(scan.id, id).then(() => setBookmarks((all) => all.filter((b) => b.id !== id))).catch(fail);

  const removeFinding = (f: Finding) => {
    if (!confirm(`删除手工发现「${f.title}」及其证据截图？`)) return;
    api.removeFinding(scan.id, f.fingerprint).then(() => { setNotice(`已删除手工发现「${f.title}」`); reload(); }).catch(fail);
  };

  const range = selected[0] === selected[1] ? `第 ${selected[0]} 行` : `第 ${selected[0]}–${selected[1]} 行`;

  return (
    <div className="workbench">
      <div className="pane wb-left">
        <div className="wb-switch">
          <button className={left === "files" ? "on" : ""} onClick={() => setLeft("files")}>文件 · {files.length}</button>
          <button className={left === "search" ? "on" : ""} onClick={() => setLeft("search")}><Icon name="search" size={12} /> 全库搜索</button>
          <button className={left === "symbols" ? "on" : ""} onClick={() => setLeft("symbols")}>符号</button>
        </div>
        <div hidden={left !== "files"}>
          <input className="file-filter" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="快速过滤文件" aria-label="快速过滤文件" />
          <Tree
            at={root}
            prefix=""
            closed={filter ? new Set() : closed}
            toggle={(dir) => setClosed((c) => {
              const next = new Set(c);
              if (!next.delete(dir)) next.add(dir);
              return next;
            })}
            active={active}
            open={(path) => jump({ file: path, line: 1 })}
            findings={findingCounts}
            bookmarks={bookmarkCounts}
          />
        </div>
        <div hidden={left !== "search"} ref={searchBox}>
          <Search scan={scan.id} onJump={jump} />
        </div>
        {left === "symbols" && <Symbols scan={scan.id} onJump={jump} />}
      </div>

      <div className="pane wb-center">
        <div className="wb-tabs" role="tablist">
          {tabs.map((t) => (
            <span key={t} className={t === active ? "on" : ""}>
              <button role="tab" aria-selected={t === active} title={t} onClick={() => jump({ file: t, line: 1 })}>{t.split("/").pop()}</button>
              <button className="wb-close" aria-label={`关闭 ${t}`} onClick={() => close(t)}>×</button>
            </span>
          ))}
        </div>
        <div className="wb-toolbar">
          <button className="btn" aria-label="后退" title="后退 (Alt+←)" disabled={view.at <= 0} onClick={() => setView((v) => travel(v, -1))}>←</button>
          <button className="btn" aria-label="前进" title="前进 (Alt+→)" disabled={view.at >= view.history.length - 1} onClick={() => setView((v) => travel(v, 1))}>→</button>
          <span className="mono muted" title={active}>{active || "未打开文件"}{active && ` · ${range}`}</span>
          <button className="btn" disabled={!word} title="先在代码中点击一个标识符 (F12)" onClick={() => navigate(word, selected[0], true)}>转到定义</button>
          <button className="btn" disabled={!word} title="先在代码中点击一个标识符" onClick={() => navigate(word, selected[0], false)}>查找引用</button>
          <button className="btn" disabled={!active} onClick={() => { setRight("nav"); api.symbols(scan.id, active).then(setOutline).catch(fail); }}>文件大纲</button>
          <button className="btn" disabled={!active} title="所点标识符或所在函数的调用链" onClick={() => trace(word, selected[0], depth)}>调用链</button>
          <button className={`btn ${split ? "on" : ""}`} aria-pressed={!!split} disabled={!active} onClick={() => setView((v) => ({ ...v, split: v.split ? undefined : { file: v.active, line: v.selected[0] } }))}>分屏</button>
          <button className={`btn ${routing ? "on" : ""}`} aria-pressed={routing} onClick={() => { setRouted(true); setRouting((r) => !r); }}>路由入口</button>
          <button className="btn" title="快速打开文件 (Ctrl/⌘+P)" onClick={() => setPicking(true)}>打开文件</button>
          <button className="btn" disabled={!active || readOnly} onClick={() => { setNotice(""); setRecording(true); }}>记录发现</button>
          <button className="btn primary" disabled={!active || readOnly} onClick={() => onDebug({ file: active, line: selected[0] })}><Icon name="bug" /> 从此行启动污点断点</button>
        </div>
        {error && <div className="alert">{error}</div>}
        {notice && <div className="alert warn" role="status">{notice}</div>}
        <div hidden={!routing}>{routed && <RouteTable scan={scan.id} version={scan.findings} onJump={jump} />}</div>
        {!routing && <div className={`wb-panes ${split ? "split" : ""}`}>
          {source === undefined ? (
            <p className="muted wb-note">{active ? "加载中…" : "从左侧选择文件"}</p>
          ) : (
            <div className="viewer">
              <CodeView key={active} source={source} marks={[]} focus={focus} reader={reader} />
            </div>
          )}
          {split && (
            <div className="wb-split">
              <div>
                <select aria-label="分屏文件" value={split.file} onChange={(e) => setView((v) => ({ ...v, split: { file: e.target.value, line: 1 } }))}>
                  {files.map((f) => <option key={f}>{f}</option>)}
                </select>
                <button className="btn" onClick={() => setView((v) => ({ ...v, split: { file: v.active, line: v.selected[0] } }))}>载入左侧当前位置</button>
              </div>
              {sources[split.file] !== undefined && (
                <div className="viewer">
                  <CodeView key={split.file} source={sources[split.file]} marks={[]} focus={split.line} />
                </div>
              )}
            </div>
          )}
        </div>}
      </div>

      <div className="pane wb-right">
        <div className="wb-switch">
          <button className={right === "marks" ? "on" : ""} onClick={() => setRight("marks")}>书签与笔记 · {bookmarks.length}</button>
          <button className={right === "nav" ? "on" : ""} onClick={() => setRight("nav")}>代码导航</button>
          <button className={right === "chain" ? "on" : ""} onClick={() => setRight("chain")}>调用链</button>
        </div>
        {right === "marks" ? (
          <>
            {active && !readOnly && (
              <form className="wb-pin" onSubmit={pin}>
                <b>{range.split("–")[0]}{selected[0] !== selected[1] && " 行"}</b>
                <input name="label" value={label} maxLength={60} onChange={(e) => setLabel(e.target.value)} placeholder="标签" aria-label="书签标签" />
                <textarea name="note" value={note} rows={3} maxLength={1300} onChange={(e) => setNote(e.target.value)} placeholder="审计笔记" aria-label="审计笔记" />
                <button className="btn">{pinned ? "更新书签" : "添加书签"}</button>
              </form>
            )}
            {here.length > 0 && (
              <>
                <h3>所选行的发现 · {here.length}</h3>
                {here.map((f) => (
                  <div key={f.fingerprint} className="wb-finding">
                    <SeverityBadge severity={f.severity} /> <span className="chip">{CATEGORY_LABEL[f.category]}</span>
                    <p>{f.title}</p>
                    {f.category === "manual" && !readOnly && (
                      <div className="wb-actions">
                        <button className="btn" onClick={() => setEditing(f)}>编辑</button>
                        {role === "admin" && <button className="btn" onClick={() => removeFinding(f)}>删除</button>}
                      </div>
                    )}
                    <EvidencePanel scan={scan.id} fingerprint={f.fingerprint} />
                  </div>
                ))}
              </>
            )}
            <h3>项目书签</h3>
            {!bookmarks.length && <p className="muted wb-note">点击行号选择代码行，再添加书签。</p>}
            {[...bookmarks].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line).map((b) => (
              <div key={b.id} className="wb-mark">
                <button className="proof-link" onClick={() => jump(b)}>{b.file}:{b.line}</button>
                {!readOnly && <button className="icon-btn" aria-label="删除书签" onClick={() => unpin(b.id)}><Icon name="close" size={12} /></button>}
                {b.label && <b>{b.label}</b>}
                {b.note && <p>{b.note}</p>}
                <small className="muted">{b.author}</small>
              </div>
            ))}
          </>
        ) : right === "chain" ? (
          <ChainView
            chain={chain}
            depth={depth}
            onDepth={(d) => { setDepth(d); if (active) trace(word, selected[0], d); }}
            onJump={jump}
          />
        ) : outline ? (
          <>
            <Places title="文件大纲" items={outline.map((s) => ({ ...s, tag: s.container, match: undefined }))} onJump={(p) => setView((v) => visit(v, { file: v.active, line: p.line }))} />
            <button className="btn" onClick={() => setOutline(undefined)}>返回引用结果</button>
          </>
        ) : found ? (
          <>
            <p className="wb-note">标识符 <b className="mono">{found.symbol}</b>（“精确”经调用图解析，其余仅名称相同）</p>
            <Places title="定义" items={found.definitions.map((d) => ({ ...d, tag: d.container }))} onJump={jump} />
            <Places title="引用与调用者" items={found.references.map((r) => ({ ...r, tag: [r.call ? "调用" : "引用", r.caller].filter(Boolean).join(" · ") }))} onJump={jump} />
            {found.truncated && <p className="muted wb-note">仅显示前 500 处引用。</p>}
          </>
        ) : (
          <p className="muted wb-note">点击代码中的函数、类或变量名，查看定义、引用与调用者。</p>
        )}
      </div>

      {picking && <FilePicker files={files} onPick={(file) => jump({ file, line: 1 })} onClose={() => setPicking(false)} />}
      {editing && (
        <FindingForm
          scan={scan.id}
          file={editing.file}
          range={[editing.line, editing.line + editing.snippet.split("\n").length - 1]}
          existing={editing}
          onClose={() => setEditing(undefined)}
          onDone={(f) => {
            setEditing(undefined);
            setNotice(`已更新手工发现「${f.title}」`);
            reload();
          }}
        />
      )}
      {recording && (
        <FindingForm
          scan={scan.id}
          file={active}
          range={selected}
          onClose={() => setRecording(false)}
          onDone={(f) => {
            setRecording(false);
            setNotice(`已记录手工发现「${f.title}」，已计入发现列表、质量门禁与报告`);
            reload();
          }}
        />
      )}
    </div>
  );
}
