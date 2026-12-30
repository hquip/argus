import { useEffect, useState } from "react";
import { api, formatTime, ROLE_LABEL, type AuditEntry, type GatePolicy, type Role, type User, type WebhookTarget, type Webhooks } from "./api";
import { useTenants } from "./governance";
import { Card, Empty } from "./ui";

type Message = { error: boolean; text: string };

function useAction() {
  const [message, setMessage] = useState<Message>();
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
  const banner = message?.text && <div className={`alert ${message.error ? "" : "warn"}`} role="status">{message.text}</div>;
  return { run, banner };
}

const ROLES = Object.keys(ROLE_LABEL) as Role[];

export function Users() {
  const [users, setUsers] = useState<User[]>([]);
  const [form, setForm] = useState({ username: "", password: "", role: "reviewer" as Role });
  const [auth, setAuth] = useState(true);
  const { run, banner } = useAction();
  const tenants = useTenants()?.tenants ?? [];
  const [joined, setJoined] = useState<string[]>([]);
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((t) => t !== id) : [...list, id]);
  const checks = (selected: string[], onToggle: (id: string) => void) => (
    <span className="tenant-checks">
      {tenants.map((t) => (
        <label className="check" key={t.id}>
          <input type="checkbox" checked={selected.includes(t.id)} onChange={() => onToggle(t.id)} /> {t.name}
        </label>
      ))}
    </span>
  );
  useEffect(() => {
    api.users().then((r) => setUsers(r.users)).catch(() => {});
    api.me().then((m) => setAuth(m.auth)).catch(() => {});
  }, []);
  const change = async (action: () => Promise<unknown>, done: string) => {
    if (await run(action, done)) {
      const r = await api.users().catch(() => null);
      if (r) setUsers(r.users);
    }
  };

  return (
    <>
      {!auth && <div className="alert warn">当前未启用登录（所有访问者都是管理员）。用 ARGUS_AUTH_ENABLED=true 启动后，这里的账号与角色才会生效。</div>}
      {banner}
      <Card title="用户与角色">
        <p className="muted">管理员：全部操作；审计员：发起扫描、处理发现、设置基线；只读：仅查看。</p>
        <table className="table static">
          <thead><tr><th>用户</th><th>角色</th>{tenants.length > 1 && <th>可访问租户</th>}<th>创建时间</th><th /></tr></thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.username}>
                <td className="mono">
                  {u.display ?? u.username}
                  {u.source && <span className="chip">{u.source.toUpperCase()}</span>}
                  {u.platform && tenants.length > 1 && <span className="chip">平台管理员</span>}
                </td>
                <td>
                  <select value={u.role} aria-label={`${u.username} 的角色`} onChange={(e) => change(() => api.updateUser(u.username, { role: e.target.value as Role }), "角色已更新")}>
                    {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                  </select>
                </td>
                {tenants.length > 1 && (
                  <td>
                    {u.platform ? <span className="muted">全部</span> : checks(u.tenants.length ? u.tenants : ["default"], (id) => change(() => api.updateUser(u.username, { tenants: toggle(u.tenants.length ? u.tenants : ["default"], id) }), "租户已更新"))}
                  </td>
                )}
                <td className="muted">{formatTime(u.created_at)}</td>
                <td><button className="proof-link" onClick={() => confirm(`删除用户 ${u.username}？`) && change(() => api.removeUser(u.username), "用户已删除")}>删除</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {!users.length && <Empty>还没有账号</Empty>}
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            change(async () => {
              await api.createUser({ ...form, tenants: joined });
              setJoined([]);
              setForm({ ...form, username: "", password: "" });
            }, "用户已创建");
          }}
        >
          <input placeholder="用户名" aria-label="新用户名" autoComplete="off" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} />
          <input type="password" autoComplete="new-password" placeholder="初始口令（至少 8 位）" aria-label="初始口令" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
          <select value={form.role} aria-label="角色" onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
            {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
          </select>
          <button className="btn primary" disabled={!form.username || !form.password}>添加用户</button>
          {tenants.length > 1 && (
            <span className="tenant-join">
              <span className="muted">可访问租户（管理员不选则为平台管理员，其他角色不选则为默认租户）</span>
              {checks(joined, (id) => setJoined(toggle(joined, id)))}
            </span>
          )}
        </form>
      </Card>
      {auth && <ChangePassword />}
    </>
  );
}

export function ChangePassword() {
  const [own, setOwn] = useState({ current: "", password: "" });
  const { run, banner } = useAction();
  return (
    <Card title="修改我的口令">
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            await api.changePassword(own.current, own.password);
            location.reload();
          }, "口令已修改");
        }}
      >
        <input type="password" autoComplete="current-password" placeholder="当前口令" aria-label="当前口令" value={own.current} onChange={(e) => setOwn({ ...own, current: e.target.value })} />
        <input type="password" autoComplete="new-password" placeholder="新口令（至少 8 位）" aria-label="新口令" value={own.password} onChange={(e) => setOwn({ ...own, password: e.target.value })} />
        <button className="btn" disabled={!own.current || !own.password}>修改并重新登录</button>
      </form>
      {banner}
    </Card>
  );
}

const ACTION_LABEL: Record<string, string> = {
  login: "登录", "login.failed": "登录失败", logout: "退出", "scan.create": "发起扫描", "scan.completed": "扫描完成",
  "scan.failed": "扫描失败", "scan.delete": "删除扫描", triage: "处理发现", "ai.triage": "AI 研判", "rule.edit": "修改规则",
  "rule.delete": "删除规则", "rule.import": "导入规则", "checklist.update": "审计清单", "finding.retest": "复测", "ai.audit": "AI 审计", "settings.ai": "AI 配置", "settings.gate": "门禁策略", "settings.webhooks": "Webhook 配置",
  "webhook.notify": "发送通知", "user.bootstrap": "初始化管理员", "user.create": "创建用户", "user.update": "修改用户",
  "user.delete": "删除用户", "user.password": "修改口令", "baseline.set": "设置基线", "baseline.clear": "取消基线",
  "waiver.requested": "申请豁免", "waiver.approved": "批准豁免", "waiver.rejected": "驳回豁免", "waiver.expired": "豁免过期",
  "settings.sso": "单点登录配置", "tenant.create": "创建租户", "tenant.update": "修改租户",
  "settings.integrations": "集成配置", "pr.review": "推送 PR 评论", "ticket.create": "创建工单", "osv.import": "导入漏洞库",
};

export function AuditLog() {
  const [log, setLog] = useState<{ entries: AuditEntry[]; total: number; intact: boolean }>();
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    api.audit().then(setLog, (e: Error) => setError(e.message));
  }, []);
  if (!log) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;
  const q = query.trim().toLowerCase();
  const shown = log.entries.filter((e) => !q || `${e.actor} ${ACTION_LABEL[e.action] ?? e.action} ${e.action} ${e.target} ${e.detail}`.toLowerCase().includes(q));
  return (
    <Card title="审计日志">
      <p className={log.intact ? "gate passed" : "gate failed"}>
        {log.intact ? "哈希链完整" : "哈希链校验失败：记录可能被篡改"} · 共 {log.total} 条{log.total > log.entries.length && `，显示最新 ${log.entries.length} 条`}
      </p>
      <input className="audit-search" placeholder="按用户、动作、对象过滤" aria-label="过滤审计日志" value={query} onChange={(e) => setQuery(e.target.value)} />
      <table className="table static audit">
        <thead><tr><th>时间</th><th>用户</th><th>动作</th><th>对象</th><th>详情</th></tr></thead>
        <tbody>
          {shown.map((e) => (
            <tr key={e.seq}>
              <td className="muted">{formatTime(e.at)}</td>
              <td>{e.actor}</td>
              <td>{ACTION_LABEL[e.action] ?? e.action}</td>
              <td className="mono">{e.target}</td>
              <td className="muted">{e.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

const FORMATS: Record<WebhookTarget["format"], string> = { generic: "通用 JSON", feishu: "飞书", dingtalk: "钉钉", slack: "Slack" };

export function GateAndWebhooks() {
  const [gate, setGate] = useState<GatePolicy>();
  const [hooks, setHooks] = useState<Webhooks>();
  const [secret, setSecret] = useState("");
  const gateAction = useAction();
  const hookAction = useAction();
  useEffect(() => {
    api.gate().then(setGate).catch(() => {});
    api.webhooks().then(setHooks).catch(() => {});
  }, []);
  if (!gate || !hooks) return <Empty>加载中…</Empty>;
  const target = (i: number, patch: Partial<WebhookTarget>) =>
    setHooks({ ...hooks, outbound: hooks.outbound.map((t, j) => (i === j ? { ...t, ...patch } : t)) });
  return (
    <>
      <Card title="质量门禁">
        <form onSubmit={(e) => { e.preventDefault(); gateAction.run(() => api.saveGate(gate), "门禁策略已保存"); }}>
          <label className="check">
            <input type="checkbox" checked={gate.new_only} onChange={(e) => setGate({ ...gate, new_only: e.target.checked })} /> 只统计相对基线的新增问题
          </label>
          <div className="limits">
            {([["max_critical", "严重上限"], ["max_high", "高危上限"], ["max_medium", "中危上限"]] as const).map(([key, label]) => (
              <label className="field" key={key}>
                {label}
                <input type="number" min={0} placeholder="不限" value={gate[key] ?? ""} onChange={(e) => setGate({ ...gate, [key]: e.target.value === "" ? null : Number(e.target.value) })} />
              </label>
            ))}
          </div>
          <div className="editor-actions"><button className="btn primary">保存门禁</button></div>
        </form>
        {gateAction.banner}
      </Card>
      <Card title="Webhook">
        <p className="muted">
          Git 推送 / 合并请求回调地址：<code>{location.origin}{hooks.inbound ?? "/api/webhooks/git"}</code>（GitHub 用 HMAC-SHA256 签名，GitLab 用 Secret Token）。
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            hookAction.run(async () => {
              setHooks(await api.saveWebhooks({ outbound: hooks.outbound, ...(secret ? { secret } : {}) }));
              setSecret("");
            }, "Webhook 配置已保存");
          }}
        >
          <label className="field">
            回调密钥
            <input type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={hooks.secret_set ? "已配置，留空表示保持不变" : "至少 16 个字符"} />
          </label>
          <b>扫描完成后通知</b>
          {hooks.outbound.map((t, i) => (
            <div className="inline-form" key={i}>
              <select value={t.format} aria-label="消息格式" onChange={(e) => target(i, { format: e.target.value as WebhookTarget["format"] })}>
                {Object.entries(FORMATS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
              <input className="grow" value={t.url} aria-label="通知地址" placeholder="https://…" onChange={(e) => target(i, { url: e.target.value })} />
              <label className="check"><input type="checkbox" checked={t.enabled} onChange={(e) => target(i, { enabled: e.target.checked })} /> 启用</label>
              <button type="button" className="proof-link" onClick={() => setHooks({ ...hooks, outbound: hooks.outbound.filter((_, j) => j !== i) })}>移除</button>
            </div>
          ))}
          <div className="editor-actions">
            <button type="button" className="btn" onClick={() => setHooks({ ...hooks, outbound: [...hooks.outbound, { url: "", format: "generic", enabled: true }] })}>添加通知地址</button>
            <button className="btn primary">保存 Webhook</button>
          </div>
        </form>
        {hookAction.banner}
      </Card>
    </>
  );
}
