import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, ROLE_LABEL, type Me, type Meta } from "./api";
import { ChangePassword } from "./admin";
import { TenantSwitcher } from "./governance";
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
  { id: "workspace", label: "导入工作区", icon: "scans" },
] as const;

function NewScan({ meta, onClose }: { meta?: Meta; onClose: () => void }) {
  const [source, setSource] = useState<(typeof SOURCES)[number]["id"]>("git");
  const [value, setValue] = useState("");
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [incremental, setIncremental] = useState(false);
  const [base, setBase] = useState("");
  const [head, setHead] = useState("");
  const [diffOnly, setDiffOnly] = useState(false);
  const diffable = source === "git" || source === "path";
  const range = diffable && incremental ? { base_ref: base.trim(), head_ref: source === "git" && head.trim() ? head.trim() : undefined, diff_only: diffOnly } : undefined;
  const ready = (source === "demo" || (source === "upload" || source === "workspace" ? !!file : !!value.trim())) && (!range || !!range.base_ref);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    setError("");
    try {
      const id = source === "workspace"
        ? (await api.importWorkspace(file!)).scan_id
        : (source === "upload" ? await api.upload(file!) : await api.create(source, value, range)).id;
      onClose();
      location.hash = `#/scans/${id}`;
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
            <button type="button" key={s.id} className={source === s.id ? "on" : ""} onClick={() => { setSource(s.id); setValue(""); setFile(undefined); setError(""); }}>
              <Icon name={s.icon} size={20} />
              {s.label}
            </button>
          ))}
        </div>
        {source === "git" && (
          <label className="field">
            仓库地址
            <input autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder="https://github.com/org/repo.git" />
            <small>{incremental ? "克隆完整历史以便对比。" : "浅克隆默认分支。"}私有仓库请使用本机已配置好的 SSH 凭据。</small>
          </label>
        )}
        {source === "path" && (
          <label className="field">
            服务器上的目录或 jar / war / class / zip 文件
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
            <b>{file ? file.name : "拖入或点击选择压缩包或 Java 产物"}</b>
            <small>.zip / .tar.gz / .tar / .jar / .war / .class，最大 64 MB；字节码会自动反编译</small>
            <input type="file" accept=".zip,.tar,.gz,.tgz,.jar,.war,.class" onChange={(e) => setFile(e.target.files?.[0])} />
          </label>
        )}
        {source === "workspace" && (
          <label className="drop">
            <Icon name="upload" size={26} />
            <b>{file ? file.name : "选择导出的工作区 .zip"}</b>
            <small>还原为一次新扫描，无需重新扫描。合并到已有扫描请在扫描详情页操作。</small>
            <input type="file" accept=".zip" onChange={(e) => setFile(e.target.files?.[0])} />
          </label>
        )}
        {source === "demo" && (
          <div className="note">内置一个故意包含漏洞的示例项目（Go、Java、Python、TypeScript、PHP、C/C++、C#、Rust、Kotlin），用来快速体验。</div>
        )}
        {diffable && (
          <fieldset className="incremental">
            <label className="check">
              <input type="checkbox" checked={incremental} onChange={(e) => setIncremental(e.target.checked)} />
              增量扫描 <span className="muted">只分析 Git 变更及调用到它的文件</span>
            </label>
            {incremental && (
              <>
                <div className="refs">
                  <label className="field">
                    对比基线（分支或提交）
                    <input value={base} onChange={(e) => setBase(e.target.value)} placeholder="main" />
                  </label>
                  {source === "git" && (
                    <label className="field">
                      目标分支（可选）
                      <input value={head} onChange={(e) => setHead(e.target.value)} placeholder="默认分支" />
                    </label>
                  )}
                </div>
                <label className="check">
                  <input type="checkbox" checked={diffOnly} onChange={(e) => setDiffOnly(e.target.checked)} />
                  仅报告由变更引入或影响的问题
                </label>
                {source === "path" && <small className="muted">比较工作区（含未提交与未跟踪的文件）与基线的合并基点。</small>}
              </>
            )}
          </fieldset>
        )}
        {error && <div className="alert">{error}</div>}
        <footer>
          <small className="muted">
            {source === "workspace" ? "导入在本机完成，不重新扫描" : meta?.osv_db ? "依赖漏洞使用本地离线库匹配" : meta?.online ? "依赖名称与版本会发送至 api.osv.dev 查询漏洞" : "离线模式：不访问外部服务"}
          </small>
          <button className="btn primary" disabled={!ready || busy}>{busy ? "提交中…" : source === "workspace" ? "导入" : "开始扫描"}</button>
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
      {me.user.display ?? me.user.username} · {ROLE_LABEL[me.user.role]}
      <button type="button" className="proof-link" onClick={() => api.logout().finally(() => location.reload())}>退出</button>
    </span>
  );
  const newScan = role !== "viewer" && (
    <button className="btn primary" onClick={() => setModal(true)}><Icon name="plus" /> 新建扫描</button>
  );
  const engine = meta ? "引擎就绪" : "连接中";
  const osv = meta?.osv_db ? "OSV 离线库" : meta?.online ? "OSV 在线" : "离线";
  const airgap = meta?.airgap && <span className="airgap" title="不访问任何公网主机，仅允许本机和内网地址">严格离线模式</span>;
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
              {engine} · v{meta?.version ?? "—"} · {osv}
            </span>
            {airgap}
            <TenantSwitcher />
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
            <footer title={`${engine} · ${osv}`}>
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
                {airgap}
                <TenantSwitcher />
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
