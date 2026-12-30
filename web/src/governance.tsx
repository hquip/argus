import { useCallback, useEffect, useState } from "react";
import {
  api, formatDate, formatTime, ROLE_LABEL, SCOPE_LABEL, SEVERITY_LABEL, VERDICT_LABEL, WAIVER_LABEL,
  type Assessment, type Finding, type Role, type Scan, type SsoMapping, type SsoSettings, type Standard,
  type Tenants as TenantList, type Waiver, type WaiverScope,
} from "./api";
import { useRole } from "./session";
import { Card, Empty, Icon } from "./ui";

export function useTenants() {
  const [list, setList] = useState<TenantList>();
  const reload = useCallback(() => {
    api.tenants().then(setList).catch(() => {});
  }, []);
  useEffect(() => {
    reload();
    window.addEventListener("argus:tenants", reload);
    return () => window.removeEventListener("argus:tenants", reload);
  }, [reload]);
  return list;
}

export function TenantSwitcher() {
  const list = useTenants();
  if (!list || list.tenants.length < 2) return null;
  const change = async (id: string) => {
    await api.switchTenant(id);
    // everything on screen belongs to the tenant being left
    location.hash = "#/";
    location.reload();
  };
  return (
    <select className="tenant-switcher" aria-label="当前租户" title="当前租户" value={list.current} onChange={(e) => change(e.target.value)}>
      {list.tenants.filter((t) => !t.disabled).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
    </select>
  );
}

function useMessage() {
  const [message, setMessage] = useState<{ error: boolean; text: string }>();
  const run = async (action: () => Promise<unknown>, done: string) => {
    try {
      await action();
      setMessage({ error: false, text: done });
      return true;
    } catch (e) {
      setMessage({ error: true, text: (e as Error).message });
      return false;
    }
  };
  const banner = message && <div className={`alert ${message.error ? "" : "warn"}`} role="status">{message.text}</div>;
  return { run, banner };
}

export function TenantAdmin() {
  const list = useTenants();
  const [form, setForm] = useState({ id: "", name: "" });
  const [names, setNames] = useState<Record<string, string>>({});
  const { run, banner } = useMessage();
  const change = async (action: () => Promise<unknown>, done: string) => {
    if (await run(action, done)) window.dispatchEvent(new Event("argus:tenants"));
  };
  if (!list) return <Empty>加载中…</Empty>;
  if (!list.manage) return <div className="alert warn">只有平台管理员可以管理租户。</div>;
  return (
    <>
      {banner}
      <Card title="租户">
        <p className="muted">每个租户的项目、扫描、规则、豁免、集成设置和审计日志彼此隔离。停用后数据保留，但无法访问。</p>
        <table className="table static">
          <thead><tr><th>标识</th><th>名称</th><th>状态</th><th /></tr></thead>
          <tbody>
            {list.tenants.map((t) => (
              <tr key={t.id}>
                <td className="mono">{t.id}</td>
                <td>
                  <form className="inline-form compact" onSubmit={(e) => { e.preventDefault(); change(() => api.updateTenant(t.id, { name: names[t.id] ?? t.name }), "名称已更新"); }}>
                    <input aria-label={`${t.id} 的名称`} value={names[t.id] ?? t.name} onChange={(e) => setNames({ ...names, [t.id]: e.target.value })} />
                    {names[t.id] !== undefined && names[t.id] !== t.name && <button className="proof-link">保存</button>}
                  </form>
                </td>
                <td>{t.disabled ? <span className="muted">已停用</span> : "启用"}{t.id === list.current && <span className="chip">当前</span>}</td>
                <td>
                  {t.id !== "default" && (
                    <button className="proof-link" onClick={() => change(() => api.updateTenant(t.id, { disabled: !t.disabled }), t.disabled ? "租户已启用" : "租户已停用")}>
                      {t.disabled ? "启用" : "停用"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            change(async () => {
              await api.createTenant(form);
              setForm({ id: "", name: "" });
            }, "租户已创建，可在顶栏切换");
          }}
        >
          <input placeholder="标识（小写字母、数字、-）" aria-label="租户标识" value={form.id} onChange={(e) => setForm({ ...form, id: e.target.value })} />
          <input className="grow" placeholder="名称" aria-label="租户名称" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <button className="btn primary" disabled={!form.id || !form.name}>创建租户</button>
        </form>
      </Card>
    </>
  );
}

function Mappings({ source, rows, onChange }: { source: string; rows: SsoMapping[]; onChange: (rows: SsoMapping[]) => void }) {
  const set = (i: number, patch: Partial<SsoMapping>) => onChange(rows.map((r, j) => (i === j ? { ...r, ...patch } : r)));
  return (
    <div className="mappings">
      <b>{source} → 角色</b>
      {rows.map((r, i) => (
        <div className="inline-form" key={i}>
          <input className="grow" aria-label={`${source}值`} placeholder={`${source}值`} value={r.value} onChange={(e) => set(i, { value: e.target.value })} />
          <select aria-label="映射到的角色" value={r.role} onChange={(e) => set(i, { role: e.target.value as Role })}>
            {(Object.keys(ROLE_LABEL) as Role[]).map((k) => <option key={k} value={k}>{ROLE_LABEL[k]}</option>)}
          </select>
          <button type="button" className="proof-link" onClick={() => onChange(rows.filter((_, j) => j !== i))}>移除</button>
        </div>
      ))}
      <div><button type="button" className="btn" onClick={() => onChange([...rows, { value: "", role: "viewer" }])}>添加映射</button></div>
    </div>
  );
}

export function SsoAdmin() {
  const [saved, setSaved] = useState<SsoSettings>();
  const [form, setForm] = useState<SsoSettings>();
  const [secrets, setSecrets] = useState({ client: "", bind: "", clearClient: false, clearBind: false });
  const [auth, setAuth] = useState(true);
  const [error, setError] = useState("");
  const { run, banner } = useMessage();
  const show = (s: SsoSettings) => {
    setSaved(s);
    setForm({ ...s, public_url: s.public_url || location.origin });
    setSecrets({ client: "", bind: "", clearClient: false, clearBind: false });
  };
  useEffect(() => {
    api.sso().then(show, (e: Error) => setError(e.message));
    api.me().then((m) => setAuth(m.auth)).catch(() => {});
  }, []);
  if (!form || !saved) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;
  const { oidc, saml, ldap } = form;
  const setOidc = (p: Partial<SsoSettings["oidc"]>) => setForm({ ...form, oidc: { ...oidc, ...p } });
  const setSaml = (p: Partial<SsoSettings["saml"]>) => setForm({ ...form, saml: { ...saml, ...p } });
  const setLdap = (p: Partial<SsoSettings["ldap"]>) => setForm({ ...form, ldap: { ...ldap, ...p } });
  const secret = (key: string, value: string, clear: boolean) => (clear ? { [key]: "" } : value ? { [key]: value } : {});
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const { client_secret_set: _a, ...o } = oidc;
    const { bind_password_set: _b, ...l } = ldap;
    const { endpoints: _c, ...rest } = form;
    run(async () => {
      show(await api.saveSso({
        ...rest,
        oidc: { ...o, ...secret("client_secret", secrets.client, secrets.clearClient) },
        ldap: { ...l, ...secret("bind_password", secrets.bind, secrets.clearBind) },
      }));
    }, "单点登录配置已保存");
  };
  const field = (label: string, value: string, onChange: (v: string) => void, placeholder = "") => (
    <label className="field">
      <span>{label}</span>
      <input value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
  const secretField = (label: string, set: boolean, key: "client" | "bind", clear: "clearClient" | "clearBind") => (
    <>
      <label className="field">
        <span>{label}</span>
        <input type="password" autoComplete="new-password" value={secrets[key]} disabled={secrets[clear]} placeholder={set ? "已配置，留空表示保持不变" : ""} onChange={(e) => setSecrets({ ...secrets, [key]: e.target.value })} />
      </label>
      {set && <label className="check"><input type="checkbox" checked={secrets[clear]} onChange={(e) => setSecrets({ ...secrets, [clear]: e.target.checked })} /> 清除已保存的{label}</label>}
    </>
  );
  const enable = (name: string, on: boolean, onChange: (on: boolean) => void) => (
    <label className="check"><input type="checkbox" checked={on} onChange={(e) => onChange(e.target.checked)} /> 启用 {name}</label>
  );
  return (
    <>
      {!auth && <div className="alert warn">当前未启用登录。用 ARGUS_AUTH_ENABLED=true 启动后，单点登录才会生效。</div>}
      <form className="sso" onSubmit={submit}>
        <Card title="通用">
          {field("访问地址（用户打开 Argus 的网址）", form.public_url, (v) => setForm({ ...form, public_url: v }))}
          <label className="field">
            <span>未匹配任何映射时</span>
            <select value={form.default_role ?? ""} onChange={(e) => setForm({ ...form, default_role: (e.target.value || null) as Role | null })}>
              <option value="">拒绝登录</option>
              {(Object.keys(ROLE_LABEL) as Role[]).map((k) => <option key={k} value={k}>授予{ROLE_LABEL[k]}</option>)}
            </select>
          </label>
        </Card>
        <Card title="OpenID Connect">
          {enable("OIDC", oidc.enabled, (enabled) => setOidc({ enabled }))}
          {field("Issuer", oidc.issuer, (issuer) => setOidc({ issuer }), "https://idp.example.com/realms/main")}
          {field("Client ID", oidc.client_id, (client_id) => setOidc({ client_id }))}
          {secretField("Client Secret", oidc.client_secret_set, "client", "clearClient")}
          {field("Scopes", oidc.scopes, (scopes) => setOidc({ scopes }), "openid profile email")}
          {field("角色 Claim", oidc.role_claim, (role_claim) => setOidc({ role_claim }), "groups")}
          <Mappings source="Claim " rows={oidc.mapping} onChange={(mapping) => setOidc({ mapping })} />
          {saved.endpoints && <p className="muted">回调地址：<code>{saved.endpoints.oidc_redirect_uri}</code></p>}
        </Card>
        <Card title="SAML 2.0">
          {enable("SAML", saml.enabled, (enabled) => setSaml({ enabled }))}
          {field("IdP Entity ID", saml.idp_entity_id, (idp_entity_id) => setSaml({ idp_entity_id }))}
          {field("IdP 登录地址（HTTP-Redirect）", saml.idp_sso_url, (idp_sso_url) => setSaml({ idp_sso_url }), "https://idp.example.com/sso/saml")}
          <label className="field">
            <span>IdP 签名证书（PEM）</span>
            <textarea rows={4} spellCheck={false} value={saml.idp_certificate} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setSaml({ idp_certificate: e.target.value })} />
          </label>
          {field("角色属性名", saml.role_attribute, (role_attribute) => setSaml({ role_attribute }), "groups")}
          <Mappings source="属性" rows={saml.mapping} onChange={(mapping) => setSaml({ mapping })} />
          {saved.endpoints && <p className="muted">ACS：<code>{saved.endpoints.saml_acs}</code><br />SP 元数据：<code>{saved.endpoints.saml_metadata}</code></p>}
        </Card>
        <Card title="LDAP">
          {enable("LDAP", ldap.enabled, (enabled) => setLdap({ enabled }))}
          {field("服务器地址", ldap.url, (url) => setLdap({ url }), "ldaps://ldap.example.com")}
          <label className="check"><input type="checkbox" checked={ldap.start_tls} onChange={(e) => setLdap({ start_tls: e.target.checked })} /> 使用 StartTLS</label>
          {field("绑定 DN（服务账号）", ldap.bind_dn, (bind_dn) => setLdap({ bind_dn }), "cn=argus,ou=services,dc=example,dc=com")}
          {secretField("绑定口令", ldap.bind_password_set, "bind", "clearBind")}
          {field("Base DN", ldap.base_dn, (base_dn) => setLdap({ base_dn }), "ou=people,dc=example,dc=com")}
          {field("用户过滤器", ldap.user_filter, (user_filter) => setLdap({ user_filter }), "(uid={username})")}
          {field("组属性", ldap.group_attribute, (group_attribute) => setLdap({ group_attribute }), "memberOf")}
          <Mappings source="组" rows={ldap.mapping} onChange={(mapping) => setLdap({ mapping })} />
        </Card>
        {saved.endpoints && <p className="muted">本租户的登录页：<code>{saved.endpoints.login_page}</code></p>}
        {banner}
        <div className="editor-actions"><button className="btn primary">保存单点登录配置</button></div>
      </form>
    </>
  );
}

export function WaiverQueue() {
  const [waivers, setWaivers] = useState<Waiver[]>();
  const [comment, setComment] = useState<Record<string, string>>({});
  const { run, banner } = useMessage();
  const load = useCallback(() => api.waivers().then((r) => setWaivers(r.waivers)), []);
  useEffect(() => {
    load().catch(() => setWaivers([]));
  }, [load]);
  const decide = async (id: string, approve: boolean, done: string) => {
    await run(() => api.decideWaiver(id, approve, comment[id] ?? ""), done);
    await load().catch(() => {});
  };
  if (!waivers) return <Empty>加载中…</Empty>;
  const pending = waivers.filter((w) => w.status === "pending");
  const rest = waivers.filter((w) => w.status !== "pending");
  const what = (w: Waiver) => (
    <>
      <a href={`#/scans/${w.scan}`}>{w.project}</a>
      <small>{w.scope === "project" ? "项目内全部问题" : w.scope === "rule" ? `规则 ${w.rule_id}` : w.title}</small>
    </>
  );
  return (
    <>
      {banner}
      <Card title={`待审批 · ${pending.length}`}>
        {pending.length ? (
          <table className="table static waivers">
            <thead><tr><th>项目 / 对象</th><th>范围</th><th>理由</th><th>申请人</th><th>到期日</th><th>审批</th></tr></thead>
            <tbody>
              {pending.map((w) => (
                <tr key={w.id}>
                  <td>{what(w)}</td>
                  <td>{SCOPE_LABEL[w.scope]}</td>
                  <td>{w.reason}</td>
                  <td>{w.requested_by}<small>{formatTime(w.requested_at)}</small></td>
                  <td className="nowrap">{formatDate(w.expires_at)}</td>
                  <td>
                    <div className="inline-form compact">
                      <input aria-label="审批意见" placeholder="审批意见" value={comment[w.id] ?? ""} onChange={(e) => setComment({ ...comment, [w.id]: e.target.value })} />
                      <button className="btn primary" onClick={() => decide(w.id, true, "已批准")}>批准</button>
                      <button className="btn" onClick={() => decide(w.id, false, "已驳回")}>驳回</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty>没有待审批的豁免申请</Empty>}
      </Card>
      <Card title="豁免记录">
        {rest.length ? (
          <table className="table static waivers">
            <thead><tr><th>项目 / 对象</th><th>范围</th><th>状态</th><th>理由</th><th>处理人</th><th>到期日</th><th /></tr></thead>
            <tbody>
              {rest.map((w) => (
                <tr key={w.id}>
                  <td>{what(w)}</td>
                  <td>{SCOPE_LABEL[w.scope]}</td>
                  <td><span className={`waiver-state ws-${w.status}`}>{WAIVER_LABEL[w.status]}</span></td>
                  <td>{w.reason}{w.comment && <small>审批意见：{w.comment}</small>}</td>
                  <td>{w.decided_by ?? "—"}</td>
                  <td className="nowrap">{formatDate(w.expires_at)}</td>
                  <td>{w.status === "approved" && <button className="proof-link" onClick={() => confirm("撤销该豁免？") && decide(w.id, false, "已撤销")}>撤销</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty>暂无记录</Empty>}
      </Card>
    </>
  );
}

export function WaiverPanel({ scan, finding, onChange }: { scan: Scan; finding: Finding; onChange: () => void }) {
  const role = useRole();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ scope: "finding" as WaiverScope, reason: "", expires_at: "" });
  const { run, banner } = useMessage();
  const waiver = finding.waiver;
  const today = new Date().toISOString().slice(0, 10);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (await run(() => api.requestWaiver(scan.id, { fingerprint: finding.fingerprint, ...form }), "豁免申请已提交，等待管理员审批")) {
      setOpen(false);
      onChange();
    }
  };
  return (
    <div className="waiver-panel">
      {waiver ? (
        <p>
          <span className={`waiver-state ws-${waiver.status}`}>{waiver.status === "approved" ? "已豁免" : "豁免待审批"}</span>
          <span className="muted">{SCOPE_LABEL[waiver.scope]} · 有效期至 {formatDate(waiver.expires_at)}（UTC）{waiver.status === "approved" && " · 不计入质量门禁"}</span>
          {role === "admin" && <a href="#/settings/waivers">前往审批</a>}
        </p>
      ) : role !== "viewer" && !open && (
        <button className="btn" onClick={() => setOpen(true)}><Icon name="shield" /> 申请豁免</button>
      )}
      {open && !waiver && (
        <form className="waiver-form" onSubmit={submit}>
          <select aria-label="豁免范围" value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value as WaiverScope })}>
            {Object.entries(SCOPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <label>到期日 <input type="date" required min={today} value={form.expires_at} onChange={(e) => setForm({ ...form, expires_at: e.target.value })} /></label>
          <input className="grow" aria-label="豁免理由" placeholder="豁免理由（补偿措施、整改计划等）" maxLength={500} required value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
          <button className="btn primary" disabled={!form.reason.trim() || !form.expires_at}>提交申请</button>
          <button type="button" className="proof-link" onClick={() => setOpen(false)}>取消</button>
        </form>
      )}
      {banner}
    </div>
  );
}

const STANDARDS: Record<Standard, string> = { owasp: "OWASP Top 10:2021", mlps2: "等保 2.0" };

export function Compliance({ scanId }: { scanId: string }) {
  const [standard, setStandard] = useState<Standard>("owasp");
  const [data, setData] = useState<Assessment>();
  const [error, setError] = useState("");
  const [open, setOpen] = useState("");
  useEffect(() => {
    setData(undefined);
    setOpen("");
    api.compliance(scanId, standard).then(setData, (e: Error) => setError(e.message));
  }, [scanId, standard]);
  return (
    <>
      <div className="filters">
        <div className="pills">
          {(Object.keys(STANDARDS) as Standard[]).map((s) => (
            <button key={s} className={standard === s ? "on" : ""} onClick={() => setStandard(s)}>{STANDARDS[s]}</button>
          ))}
        </div>
        <span className="sbom-actions">
          <a className="btn" href={`/api/scans/${scanId}/compliance-report.html?standard=${standard}`} target="_blank" rel="noreferrer">
            <Icon name="download" /> 导出合规报告
          </a>
        </span>
      </div>
      {error && <div className="alert">{error}</div>}
      {!data ? !error && <Empty>加载中…</Empty> : (
        <Card title={data.title}>
          <p className="verdicts">
            {(["pass", "warning", "fail", "manual"] as const).map((v) => <span key={v} className={`verdict-${v}`}>{VERDICT_LABEL[v]} <b>{data.summary[v]}</b></span>)}
            {data.summary.unmapped > 0 && <span className="muted">未归类问题 {data.summary.unmapped}</span>}
          </p>
          <p className="muted">依据静态扫描结果自动映射：未处置的严重/高危问题判为不通过，中低危或已豁免问题判为警告。不能替代正式合规测评。</p>
          <table className="table static compliance">
            <thead><tr><th>控制项</th><th>名称</th><th>结论</th><th>不通过项</th><th>警告项</th><th /></tr></thead>
            <tbody>
              {data.controls.flatMap((c) => [
                <tr key={c.id}>
                  <td className="mono">{c.id}</td>
                  <td>{c.name}</td>
                  <td><span className={`verdict-${c.status}`}>{VERDICT_LABEL[c.status]}</span></td>
                  <td>{c.fail}</td>
                  <td>{c.warning}</td>
                  <td>{c.findings.length > 0 && <button className="proof-link" aria-expanded={open === c.id} onClick={() => setOpen(open === c.id ? "" : c.id)}>{open === c.id ? "收起" : "查看问题"}</button>}</td>
                </tr>,
                open === c.id && (
                  <tr key={`${c.id}-findings`}>
                    <td />
                    <td colSpan={5}>
                      <ul className="control-findings">
                        {c.findings.map((f) => (
                          <li key={f.fingerprint}>
                            <span className={`sevtext sev-${f.severity}`}>{SEVERITY_LABEL[f.severity]}</span> {f.title}
                            <span className="muted mono"> {f.location}</span>
                            {f.waived && <span className="waiver-state ws-approved">已豁免</span>}
                          </li>
                        ))}
                      </ul>
                    </td>
                  </tr>
                ),
              ])}
            </tbody>
          </table>
        </Card>
      )}
    </>
  );
}
