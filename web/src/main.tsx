import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, ROLE_LABEL, type Me, type Meta, type Scan } from "./api";
import { ChangePassword } from "./admin";
import { Login } from "./login";
import { Projects } from "./projects";
import { RoleContext } from "./session";
import { ScanDetail } from "./detail";
import { Dashboard, Scans } from "./pages";
import { Rules } from "./rules";
import { Settings } from "./settings";
import { ThemeContext, useThemeState } from "./theme";
import { Icon } from "./ui";
import "./themes/shared.css";
import "./themes/light.css";
import "./themes/dark.css";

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
          <div className="note">内置一个故意包含漏洞的示例项目（Go、Java、Python、TypeScript、PHP、C/C++、C#、Rust、Kotlin），用来快速体验。</div>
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

function App({ me }: { me: Me }) {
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
  const rules = hash.startsWith("#/rules");
  const settings = hash.startsWith("#/settings");
  const projects = hash.startsWith("#/projects");
  const role = me.user?.role ?? "viewer";
  const admin = role === "admin";
  const overview = !scans && !rules && !settings && !projects;
  const title = projects ? "项目" : settings ? "设置" : rules ? "规则中心" : scans ? "扫描任务" : "安全总览";
  const [theme, toggleTheme] = useThemeState();
  const light = theme === "light";
  const themeLabel = light ? "切换到深色主题" : "切换到浅色主题";
  const themeToggle = (
    <button type="button" className="icon-btn theme-toggle" onClick={toggleTheme} title={themeLabel} aria-label={themeLabel}>
      <Icon name={light ? "moon" : "sun"} />
    </button>
  );
  const account = me.auth && me.user && (
    <span className="account">
      {me.user.username} · {ROLE_LABEL[me.user.role]}
      <button type="button" className="proof-link" onClick={() => api.logout().finally(() => location.reload())}>退出</button>
    </span>
  );
  const newScan = role !== "viewer" && (
    <button className="btn primary" onClick={() => setModal(true)}><Icon name="plus" /> 新建扫描</button>
  );
  const engine = meta ? "引擎就绪" : "连接中";
  return (
    <ThemeContext value={theme}>
      <div className="app">
        {light ? (
          <header className="nav">
            <a href="#/" className="brand">
              <img src="/favicon.svg" alt="" width="22" height="22" />
              Argus
            </a>
            <nav>
              <a href="#/" className={overview ? "on" : ""}>总览</a>
              <a href="#/scans" className={scans ? "on" : ""}>扫描任务</a>
              <a href="#/projects" className={projects ? "on" : ""}>项目</a>
              <a href="#/rules" className={rules ? "on" : ""}>规则中心</a>
              {(admin || me.auth) && <a href="#/settings" className={settings ? "on" : ""}>设置</a>}
            </nav>
            <span className="engine">
              <i className={`dot ${meta ? "bg-ok" : "bg-critical"}`} />
              {engine} · v{meta?.version ?? "—"} · {meta?.online ? "OSV 在线" : "离线"}
            </span>
            {account}
            {themeToggle}
            {newScan}
          </header>
        ) : (
          <aside>
            <a href="#/" className="brand" title="Argus">
              <img src="/favicon-dark.svg" alt="Argus" width="28" height="28" />
            </a>
            <nav>
              <a href="#/" className={overview ? "on" : ""} title="总览"><Icon name="dashboard" size={18} /><span>总览</span></a>
              <a href="#/scans" className={scans ? "on" : ""} title="扫描任务"><Icon name="scans" size={18} /><span>扫描</span></a>
              <a href="#/projects" className={projects ? "on" : ""} title="项目"><Icon name="folder" size={18} /><span>项目</span></a>
              <a href="#/rules" className={rules ? "on" : ""} title="规则中心"><Icon name="rules" size={18} /><span>规则</span></a>
              {(admin || me.auth) && <a href="#/settings" className={settings ? "on" : ""} title="设置"><Icon name="settings" size={18} /><span>设置</span></a>}
            </nav>
            <footer title={`${engine} · ${meta?.online ? "OSV 在线" : "离线"}`}>
              <i className={`dot ${meta ? "ready" : ""}`} />
              <small>v{meta?.version ?? "—"}</small>
            </footer>
          </aside>
        )}
        <main>
          {light ? (
            !id && <h1>{title}</h1>
          ) : (
            <header className="topbar">
              <h1>
                <span>Argus</span>
                <em>/</em>
                {id ? <><a href="#/scans">扫描任务</a><em>/</em>扫描结果</> : title}
              </h1>
              <div className="actions">
                {account}
                {themeToggle}
                {newScan}
              </div>
            </header>
          )}
          {id ? <ScanDetail key={id} id={id} /> : rules ? <Rules /> : projects ? <Projects /> : settings ? (admin ? <Settings tab={hash.split("/")[2] ?? "ai"} /> : <div className="stack settings"><ChangePassword /></div>) : scans ? <Scans /> : <Dashboard onNew={() => setModal(true)} />}
        </main>
        {modal && <NewScan meta={meta} onClose={() => setModal(false)} />}
      </div>
    </ThemeContext>
  );
}

function Root() {
  const [me, setMe] = useState<Me>();
  const [theme] = useThemeState();
  useEffect(() => {
    const check = () => api.me().then(setMe).catch(() => {});
    check();
    window.addEventListener("argus:signed-out", check);
    return () => window.removeEventListener("argus:signed-out", check);
  }, []);
  if (!me) return null;
  if (!me.user) return <Login theme={theme} />;
  return (
    <RoleContext value={me.user.role}>
      <App me={me} />
    </RoleContext>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
