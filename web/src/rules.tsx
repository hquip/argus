import { useCallback, useState } from "react";
import { api, SEVERITIES, SEVERITY_LABEL, type Finding, type Rule, type RuleImport, type RuleKind, type Severity } from "./api";
import { useLoad } from "./pages";
import { Empty, Icon, SeverityBadge } from "./ui";
import { useRole } from "./session";

const LANGUAGES: Record<string, string> = {
  go: "Go",
  java: "Java",
  python: "Python",
  javascript: "JavaScript/TypeScript",
  php: "PHP",
  c: "C",
  cpp: "C++",
  csharp: "C#",
  rust: "Rust",
  kotlin: "Kotlin",
  dockerfile: "Dockerfile",
  xml: "XML",
  config: "配置文件",
  html: "页面模板",
  generic: "任意文本",
  kubernetes: "Kubernetes",
  terraform: "Terraform",
};
const KINDS: Record<RuleKind, string> = { pattern: "模式规则", taint: "污点规则", secret: "密钥检测", iac: "配置审计" };
const SOURCES = { builtin: "内置", custom: "自定义", semgrep: "Semgrep" };

const TEMPLATES = {
  pattern: {
    yaml: `id: custom/no-debug-print
title: 调试输出残留
kind: pattern
severity: low
cwe: CWE-489
owasp: A05:2021
languages: [python]
pattern: '\\bprint\\s*\\('
pattern-not: '# noqa'
remediation: 使用日志框架替代 print。
`,
    language: "python",
    code: `def handler(user):
    print(user.password)
    print("ok")  # noqa
`,
  },
  taint: {
    yaml: `id: custom/audit-log-injection
title: 外部输入写入审计日志
kind: taint
severity: medium
cwe: CWE-117
languages: [python]
sinks: [audit.write]
sanitizers: [scrub]
argument: 0
remediation: 写入日志前清除换行等控制字符。
`,
    language: "python",
    code: `from flask import request

def handler():
    name = request.args.get("name")
    audit.write(name)
    audit.write(scrub(name))
`,
  },
};

type Draft = keyof typeof TEMPLATES;
const isDraft = (id: string): id is Draft => id in TEMPLATES;

export function Rules() {
  const admin = useRole() === "admin";
  const load = useCallback(() => api.rules(), []);
  const { data, error, reload } = useLoad(load, () => false);
  const [severity, setSeverity] = useState<Severity>();
  const [language, setLanguage] = useState("");
  const [source, setSource] = useState("");
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState("");
  const [framework, setFramework] = useState("");
  const [imported, setImported] = useState<RuleImport>();
  const [failure, setFailure] = useState("");
  const [selected, setSelected] = useState<string>();

  const rules = data?.rules ?? [];
  const text = query.trim().toLowerCase();
  const matching = rules.filter(
    (r) =>
      (!language || r.languages.includes(language)) &&
      (!source || r.source === source) &&
      (!kind || r.kind === kind) &&
      (!framework || r.framework === framework) &&
      (!text || [r.id, r.title, r.cwe, r.owasp, r.framework].join(" ").toLowerCase().includes(text)),
  );
  const shown = matching.filter((r) => !severity || r.severity === severity);
  const draft = selected && isDraft(selected) ? selected : undefined;
  const rule = draft ? undefined : (shown.find((r) => r.id === selected) ?? shown[0]);

  if (!data) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;
  const enabled = rules.filter((r) => r.enabled).length;
  const custom = rules.filter((r) => r.source === "custom").length;
  const semgrep = rules.filter((r) => r.source === "semgrep").length;
  const frameworks = [...new Set(rules.map((r) => r.framework))].sort();
  const importPack = (file: File) => {
    setImported(undefined);
    setFailure("");
    api.importSemgrep(file)
      .then((report) => {
        setImported(report);
        setSelected(report.imported[0]);
        setSource("semgrep");
        reload();
      })
      .catch((e: Error) => setFailure(e.message));
  };

  return (
    <div className="stack rules">
      <div className="rules-head">
        <span className="muted">
          共 {rules.length} 条规则 · 启用 {enabled} · 自定义 {custom} · Semgrep {semgrep}
        </span>
        {admin && (
          <label className="btn">
            <Icon name="download" /> 导入 Semgrep 规则
            <input
              type="file"
              accept=".yml,.yaml,.zip"
              hidden
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) importPack(file);
              }}
            />
          </label>
        )}
        {admin && <button className="btn" onClick={() => setSelected("pattern")}><Icon name="plus" /> 模式规则</button>}
        {admin && <button className="btn" onClick={() => setSelected("taint")}><Icon name="plus" /> 污点规则</button>}
      </div>
      {(error || failure) && <div className="alert">{error || failure}</div>}
      {imported && (
        <div className="alert warn import-report" role="status">
          <b>已导入 {imported.imported.length} 条规则（更新 {imported.updated}），跳过 {imported.skipped.length} 条</b>
          {imported.skipped.length > 0 && (
            <ul>
              {imported.skipped.map((s, i) => <li key={i}><code>{s.id || s.file}</code> {s.reason}</li>)}
            </ul>
          )}
        </div>
      )}
      <div className="filters">
        <div className="pills">
          <button className={severity ? "" : "on"} onClick={() => setSeverity(undefined)}>全部<b>{matching.length}</b></button>
          {SEVERITIES.map((s) => (
            <button key={s} className={severity === s ? "on" : ""} onClick={() => setSeverity(severity === s ? undefined : s)}>
              <i className={`dot bg-${s}`} />
              {SEVERITY_LABEL[s]}
              <b>{matching.filter((r) => r.severity === s).length}</b>
            </button>
          ))}
        </div>
        <select value={framework} onChange={(e) => setFramework(e.target.value)} aria-label="框架分类">
          <option value="">全部框架 / 分类</option>
          {frameworks.map((f) => <option key={f} value={f}>{f}（{rules.filter((r) => r.framework === f).length}）</option>)}
        </select>
        <select value={language} onChange={(e) => setLanguage(e.target.value)} aria-label="语言">
          <option value="">全部语言</option>
          {Object.entries(LANGUAGES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="来源">
          <option value="">全部来源</option>
          {Object.entries(SOURCES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="类型">
          <option value="">全部类型</option>
          {Object.entries(KINDS).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <label className="search">
          <Icon name="search" />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="搜索名称、ID、CWE…" />
        </label>
      </div>
      <div className="split">
        <div className="list">
          {shown.map((r) => (
            <button key={r.id} className={`item ${rule?.id === r.id ? "on" : ""} ${r.enabled ? "" : "off"}`} onClick={() => setSelected(r.id)}>
              <i className={`bar bg-${r.severity}`} />
              <span className="item-title">{r.title}</span>
              <span className="item-loc">{r.id}</span>
              <span className="item-meta">
                <span>{r.framework} · {KINDS[r.kind]}</span>
                {r.source === "semgrep" && <span className="tag semgrep">Semgrep</span>}
                {!r.enabled ? <span className="tag">停用</span> : r.source === "custom" && <span className="tag">自定义</span>}
              </span>
            </button>
          ))}
          {!shown.length && <Empty>没有符合条件的规则</Empty>}
        </div>
        <div className="detail">
          {draft || rule ? (
            <RuleDetail
              key={draft ? `new:${draft}` : rule!.id}
              rule={rule}
              draft={draft}
              onChanged={(id) => {
                setSelected(id);
                reload();
              }}
            />
          ) : (
            <Empty>选择一条规则查看详情</Empty>
          )}
        </div>
      </div>
    </div>
  );
}

function RuleDetail({ rule, draft, onChanged }: { rule?: Rule; draft?: Draft; onChanged: (id?: string) => void }) {
  const role = useRole();
  const admin = role === "admin";
  const editable = !rule || (admin && rule.source !== "builtin");
  const languages = rule?.languages.length ? rule.languages : Object.keys(LANGUAGES);
  const [yaml, setYaml] = useState(rule?.yaml ?? TEMPLATES[draft!].yaml);
  const [language, setLanguage] = useState(draft ? TEMPLATES[draft].language : languages.includes("python") ? "python" : languages[0]);
  const [code, setCode] = useState(draft ? TEMPLATES[draft].code : "");
  const [findings, setFindings] = useState<Finding[]>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ error: boolean; text: string }>();

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setMessage(undefined);
    try {
      await action();
    } catch (err) {
      setMessage({ error: true, text: (err as Error).message });
    }
    setBusy(false);
  };
  const save = () =>
    run(async () => {
      const saved = rule ? await api.updateRule(rule.id, yaml) : await api.createRule(yaml);
      setMessage({ error: false, text: "已保存" });
      onChanged(saved.id);
    });
  const test = () =>
    run(async () => {
      setFindings(undefined);
      const target = editable ? { yaml } : { id: rule.id };
      setFindings((await api.testRule({ ...target, language, code })).findings);
    });

  return (
    <>
      <div className="detail-head">
        {rule ? (
          <>
            <div className="badges">
              <SeverityBadge severity={rule.severity} />
              <span className="chip">{KINDS[rule.kind]}</span>
              <span className="chip">{SOURCES[rule.source]}</span>
              {rule.framework !== SOURCES[rule.source] && <span className="chip">{rule.framework}</span>}
              {rule.cwe && <span className="chip">{rule.cwe}</span>}
              {rule.owasp && <span className="chip">OWASP {rule.owasp}</span>}
            </div>
            <div className="rule-title">
              <h2>{rule.title}</h2>
              <div className="segmented" role="group" aria-label="启用状态">
                {[true, false].map((on) => (
                  <button
                    key={String(on)}
                    className={rule.enabled === on ? "on" : ""}
                    aria-pressed={rule.enabled === on}
                    disabled={busy || !admin}
                    onClick={() => run(async () => { await api.toggleRule(rule.id, on); onChanged(rule.id); })}
                  >
                    {on ? "启用" : "停用"}
                  </button>
                ))}
              </div>
            </div>
            <p className="mono">{rule.id}</p>
            {rule.remediation && <p>{rule.remediation}</p>}
            <div>
              {rule.languages.length
                ? rule.languages.map((l) => <span key={l} className="chip">{LANGUAGES[l] ?? l}</span>)
                : <span className="chip">所有文本文件</span>}
            </div>
          </>
        ) : (
          <h2>新建{KINDS[draft!]}</h2>
        )}
      </div>

      <div className="editor">
        <h3>{editable ? "规则定义 (YAML)" : "规则定义 (只读)"}</h3>
        {editable ? (
          <textarea value={yaml} onChange={(e) => setYaml(e.target.value)} spellCheck={false} rows={13} aria-label="规则 YAML" />
        ) : (
          <pre>{rule.yaml}</pre>
        )}
        {editable && (
          <div className="editor-actions">
            <button className="btn primary" disabled={busy} onClick={save}>{rule ? "保存修改" : "创建规则"}</button>
            {rule && (
              <button
                className="btn"
                disabled={busy}
                onClick={() => confirm(`删除规则 ${rule.id}？`) && run(async () => { await api.removeRule(rule.id); onChanged(); })}
              >
                <Icon name="trash" /> 删除
              </button>
            )}
          </div>
        )}
      </div>

      {role !== "viewer" && <div className="editor">
        <div className="editor-head">
          <h3>在线测试</h3>
          <select value={language} onChange={(e) => setLanguage(e.target.value)} aria-label="测试语言">
            {languages.map((l) => <option key={l} value={l}>{LANGUAGES[l] ?? l}</option>)}
          </select>
        </div>
        <textarea value={code} onChange={(e) => setCode(e.target.value)} spellCheck={false} rows={8} placeholder="粘贴要测试的代码片段…" aria-label="测试代码" />
        <div className="editor-actions">
          <button className="btn" disabled={busy || !code.trim()} onClick={test}><Icon name="flask" /> 运行测试</button>
          {findings && <span className="muted">{findings.length ? `命中 ${findings.length} 处` : "未命中"}</span>}
        </div>
        {findings?.map((f) => (
          <div className="hit" key={f.fingerprint || `${f.line}:${f.snippet}`}>
            <b>第 {f.line} 行</b>
            <code>{f.snippet}</code>
            {f.trace.length > 1 && <small>数据流：{f.trace.map((s) => `第 ${s.line} 行`).join(" → ")}</small>}
          </div>
        ))}
      </div>}
      {message && <div className={`alert ${message.error ? "" : "warn"}`} role="status">{message.text}</div>}
    </>
  );
}
