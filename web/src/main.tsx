import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, type Meta, type Scan } from "./api";
import { ScanDetail } from "./detail";
import { Dashboard, Scans } from "./pages";
import { Icon } from "./ui";
import "./style.css";

const SOURCES = [
  { id: "git", label: "Git 仓库", icon: "git" },
  { id: "upload", label: "上传压缩包", icon: "upload" },
  { id: "path", label: "本地目录", icon: "folder" },
  { id: "demo", label: "演示项目", icon: "flask" },
] as const;

function NewScan({ meta, onClose }: { meta?: Meta; onClose: () => void }) {
  const [source, setSource] = useState<(typeof SOURCES)[number]["id"]>("git");
  const [value, setValue] = useState("");
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ready = source === "demo" || (source === "upload" ? !!file : !!value.trim());

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    setError("");
    try {
      const scan: Scan = source === "upload" ? await api.upload(file!) : await api.create(source, value);
      onClose();
      location.hash = `#/scans/${scan.id}`;
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };

  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <form className="modal" onSubmit={submit}>
        <header>
          <h2>新建扫描</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭"><Icon name="close" /></button>
        </header>
        <div className="sources">
          {SOURCES.map((s) => (
            <button type="button" key={s.id} className={source === s.id ? "on" : ""} onClick={() => { setSource(s.id); setValue(""); setError(""); }}>
              <Icon name={s.icon} size={20} />
              {s.label}
            </button>
          ))}
        </div>
        {source === "git" && (
          <label className="field">
            仓库地址
            <input autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder="https://github.com/org/repo.git" />
            <small>浅克隆默认分支。私有仓库请使用本机已配置好的 SSH 凭据。</small>
          </label>
        )}
        {source === "path" && (
          <label className="field">
            服务器上的目录
            <input autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder={meta?.allow_paths[0] ?? "/path/to/project"} />
            <small>仅允许扫描：{meta?.allow_paths.join("、") || "（未配置）"}</small>
          </label>
        )}
        {source === "upload" && (
          <label
            className="drop"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              setFile(e.dataTransfer.files[0]);
            }}
          >
            <Icon name="upload" size={26} />
            <b>{file ? file.name : "拖入或点击选择压缩包"}</b>
            <small>.zip / .tar.gz / .tar，最大 64 MB</small>
            <input type="file" accept=".zip,.tar,.gz,.tgz" onChange={(e) => setFile(e.target.files?.[0])} />
          </label>
        )}
        {source === "demo" && (
          <div className="note">内置一个故意包含漏洞的 Go / Java / Python / TypeScript 示例项目，用来快速体验。</div>
        )}
        {error && <div className="alert">{error}</div>}
        <footer>
          <small className="muted">
            {meta?.online ? "依赖名称与版本会发送至 api.osv.dev 查询漏洞" : "离线模式：不访问外部服务"}
          </small>
          <button className="btn primary" disabled={!ready || busy}>{busy ? "提交中…" : "开始扫描"}</button>
        </footer>
      </form>
    </div>
  );
}

function App() {
  const [hash, setHash] = useState(location.hash);
  const [modal, setModal] = useState(false);
  const [meta, setMeta] = useState<Meta>();
  useEffect(() => {
    const change = () => setHash(location.hash);
    window.addEventListener("hashchange", change);
    api.meta().then(setMeta).catch(() => {});
    return () => window.removeEventListener("hashchange", change);
  }, []);
  const id = hash.match(/^#\/scans\/([\w-]+)/)?.[1];
  const scans = hash.startsWith("#/scans");
  return (
    <div className="app">
      <aside>
        <a href="#/" className="brand">
          <img src="/favicon.svg" alt="" width="30" height="30" />
          <span>Argus<small>代码审计平台</small></span>
        </a>
        <nav>
          <a href="#/" className={scans ? "" : "on"}><Icon name="dashboard" /> 总览</a>
          <a href="#/scans" className={scans ? "on" : ""}><Icon name="scans" /> 扫描任务</a>
        </nav>
        <footer>
          <span><i className={`dot ${meta ? "bg-ok" : "bg-critical"}`} />{meta ? "引擎就绪" : "连接中"}</span>
          <small>v{meta?.version ?? "—"} · {meta?.online ? "OSV 在线" : "离线"}</small>
        </footer>
      </aside>
      <main>
        <header className="topbar">
          <h1>{id ? "扫描结果" : scans ? "扫描任务" : "安全总览"}</h1>
          <button className="btn primary" onClick={() => setModal(true)}><Icon name="plus" /> 新建扫描</button>
        </header>
        {id ? <ScanDetail key={id} id={id} /> : scans ? <Scans /> : <Dashboard onNew={() => setModal(true)} />}
      </main>
      {modal && <NewScan meta={meta} onClose={() => setModal(false)} />}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
