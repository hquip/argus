import { useEffect, useState } from "react";
import {
  api, formatTime, SEVERITIES, SEVERITY_LABEL, TRACKER_LABEL, ticketLabel,
  type Finding, type Integrations, type IntegrationSettings, type OsvStatus, type PrProvider, type Scan, type Severity, type Tracker,
} from "./api";
import { useRole } from "./session";
import { Card, Empty, Icon } from "./ui";

type Message = { error: boolean; text: string };

function useAction() {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message>();
  const run = async (action: () => Promise<string>) => {
    setBusy(true);
    setMessage(undefined);
    try {
      setMessage({ error: false, text: await action() });
    } catch (e) {
      setMessage({ error: true, text: (e as Error).message });
    }
    setBusy(false);
  };
  const banner = message?.text && <div className={`alert ${message.error ? "" : "warn"}`} role="status">{message.text}</div>;
  return { busy, run, banner };
}

export function useIntegrations() {
  const [available, setAvailable] = useState<Integrations>({ pr_review: false, trackers: [] });
  useEffect(() => {
    api.integrations().then(setAvailable).catch(() => {});
  }, []);
  return available;
}

function Field({ label, value, onChange, type = "text", placeholder }: { label: string; value: string | number; onChange: (v: string) => void; type?: string; placeholder?: string }) {
  return (
    <label className="field">
      <span>{label}</span>
      <input type={type} autoComplete={type === "password" ? "new-password" : "off"} value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

const Enabled = ({ checked, onChange, children }: { checked: boolean; onChange: (v: boolean) => void; children: string }) => (
  <label className="check">
    <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} /> {children}
  </label>
);

const kept = (set?: boolean) => (set ? "已配置，留空表示保持不变" : "");

export function IntegrationsAdmin() {
  const [form, setForm] = useState<IntegrationSettings>();
  const [error, setError] = useState("");
  const { busy, run, banner } = useAction();
  useEffect(() => {
    api.integrationSettings().then(setForm, (e: Error) => setError(e.message));
  }, []);
  if (!form) return error ? <div className="alert">{error}</div> : <Empty>加载中…</Empty>;
  const { pr, jira, zentao } = form;
  const setPr = (patch: Partial<IntegrationSettings["pr"]>) => setForm({ ...form, pr: { ...pr, ...patch } });
  const setJira = (patch: Partial<IntegrationSettings["jira"]>) => setForm({ ...form, jira: { ...jira, ...patch } });
  const setZentao = (patch: Partial<IntegrationSettings["zentao"]>) => setForm({ ...form, zentao: { ...zentao, ...patch } });
  return (
    <form
      className="integrations"
      onSubmit={(e) => {
        e.preventDefault();
        run(async () => {
          setForm(await api.saveIntegrationSettings(form));
          return "集成配置已保存";
        });
      }}
    >
      <Card title="PR / MR 行内评论">
        <p className="muted">
          Git Webhook 触发的 PR 扫描完成后，自动在变更行发表评论并附质量门禁汇总；也可在扫描页手动推送。凭据按租户加密保存（需设置 ARGUS_MASTER_KEY）。
        </p>
        <Enabled checked={pr.enabled} onChange={(enabled) => setPr({ enabled })}>启用 PR 评论</Enabled>
        <label className="field">
          <span>最低评论级别</span>
          <select value={pr.min_severity} onChange={(e) => setPr({ min_severity: e.target.value as Severity })}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}及以上</option>)}
          </select>
        </label>
        {(["github", "gitlab"] as const).map((key) => {
          const name = key === "github" ? "GitHub" : "GitLab";
          const set = (patch: object) => setPr({ [key]: { ...pr[key], ...patch } });
          return (
            <div className="field-pair" key={key}>
              <Field label={`${name} API 地址`} value={pr[key].api_url} onChange={(api_url) => set({ api_url })} />
              <Field label={`${name} 访问令牌`} type="password" value={pr[key].token ?? ""} placeholder={kept(pr[key].token_set)} onChange={(token) => set({ token: token || undefined })} />
            </div>
          );
        })}
      </Card>
      <Card title="Jira">
        <Enabled checked={jira.enabled} onChange={(enabled) => setJira({ enabled })}>启用 Jira 工单</Enabled>
        <div className="field-pair">
          <Field label="Jira 地址" value={jira.base_url} placeholder="https://example.atlassian.net" onChange={(base_url) => setJira({ base_url })} />
          <label className="field">
            <span>REST API 版本</span>
            <select value={jira.api_version === 2 ? 2 : 3} onChange={(e) => setJira({ api_version: Number(e.target.value) })}>
              <option value={3}>v3 · Cloud</option>
              <option value={2}>v2 · Server / Data Center</option>
            </select>
          </label>
          <Field label="项目键" value={jira.project_key} placeholder="SEC" onChange={(project_key) => setJira({ project_key })} />
          <Field label="问题类型" value={jira.issue_type} placeholder="Bug" onChange={(issue_type) => setJira({ issue_type })} />
          <Field label="邮箱 / 用户名" value={jira.user} placeholder="留空则以 PAT 作为 Bearer 令牌" onChange={(user) => setJira({ user })} />
          <Field label="API Token / PAT" type="password" value={jira.token ?? ""} placeholder={kept(jira.token_set)} onChange={(token) => setJira({ token: token || undefined })} />
        </div>
      </Card>
      <Card title="禅道 (ZenTao)">
        <Enabled checked={zentao.enabled} onChange={(enabled) => setZentao({ enabled })}>启用禅道工单</Enabled>
        <div className="field-pair">
          <Field label="禅道地址" value={zentao.base_url} placeholder="https://zentao.example.com" onChange={(base_url) => setZentao({ base_url })} />
          <Field label="产品 ID" type="number" value={zentao.product_id || ""} onChange={(v) => setZentao({ product_id: Math.max(0, Math.trunc(Number(v))) })} />
          <Field label="账号" value={zentao.account} placeholder="留空则下方填写 API Token" onChange={(account) => setZentao({ account })} />
          <Field label="口令 / Token" type="password" value={zentao.password ?? ""} placeholder={kept(zentao.password_set)} onChange={(password) => setZentao({ password: password || undefined })} />
        </div>
      </Card>
      <small className="muted">修改任一地址后，需要重新填写对应的凭据。</small>
      <div className="editor-actions">
        <button className="btn primary" disabled={busy}>保存集成配置</button>
      </div>
      {banner}
    </form>
  );
}

const MODE_LABEL = { local: "本地离线库", online: "在线 OSV", skipped: "离线跳过" };

export function OsvCard() {
  const [status, setStatus] = useState<OsvStatus>();
  const { busy, run, banner } = useAction();
  useEffect(() => {
    api.osvStatus().then(setStatus).catch(() => {});
  }, []);
  if (!status) return null;
  const db = status.database;
  const facts = [
    ["SCA 模式", MODE_LABEL[status.mode]],
    ["公告数", db ? db.advisories.toLocaleString() : "—"],
    ["更新时间", db ? formatTime(db.created_at) : "—"],
    ["生态", db ? db.ecosystems.join("、") || "—" : "—"],
  ];
  return (
    <Card title="离线漏洞库">
      <dl className="runtime-facts osv-facts">
        {facts.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {status.error && <div className="alert">{status.error}</div>}
      <p className="muted">
        在可联网的机器上运行 <code>argus osv sync --output osv.db</code> 生成离线包后在此上传；也支持 OSV 的 all.zip 转储。
      </p>
      {status.manage && (
        <label className={`btn upload-btn ${busy ? "busy" : ""}`}>
          <Icon name="upload" /> {busy ? "导入中…" : "上传并导入"}
          <input
            type="file"
            accept=".db,.zip"
            disabled={busy}
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (file)
                run(async () => {
                  const next = await api.importOsv(file);
                  setStatus({ ...next, manage: true });
                  return `已导入 ${next.database?.advisories ?? 0} 条公告`;
                });
            }}
          />
        </label>
      )}
      {banner}
    </Card>
  );
}

function TicketDialog({ trackers, title, note, onClose, onCreate }: { trackers: Tracker[]; title: string; note: string; onClose: () => void; onCreate: (t: Tracker) => Promise<string> }) {
  const [tracker, setTracker] = useState(trackers[0]);
  const { busy, run, banner } = useAction();
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <form
        className="modal"
        role="dialog"
        aria-label={title}
        onSubmit={(e) => {
          e.preventDefault();
          run(() => onCreate(tracker));
        }}
      >
        <header>
          <h2>{title}</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭"><Icon name="close" /></button>
        </header>
        <p className="muted">{note}</p>
        <label className="field">
          <span>工单系统</span>
          <select value={tracker} onChange={(e) => setTracker(e.target.value as Tracker)}>
            {trackers.map((t) => <option key={t} value={t}>{TRACKER_LABEL[t]}</option>)}
          </select>
        </label>
        {banner}
        <footer>
          <button type="button" className="btn" onClick={onClose}>关闭</button>
          <button className="btn primary" disabled={busy}>{busy ? "创建中…" : "创建"}</button>
        </footer>
      </form>
    </div>
  );
}

export function TicketPanel({ scan, finding, trackers, onChange }: { scan: Scan; finding: Finding; trackers: Tracker[]; onChange: () => void }) {
  const readOnly = useRole() === "viewer";
  const [open, setOpen] = useState(false);
  const linked = finding.linked_tickets ?? [];
  const free = trackers.filter((t) => !linked.some((x) => x.provider === t));
  if (!linked.length && (readOnly || !free.length)) return null;
  return (
    <div className="ticket-panel">
      {linked.map((t) => (
        <a key={t.provider} className="ticket" href={t.url} target="_blank" rel="noreferrer" title={`${t.created_by} · ${formatTime(t.created_at)}`}>
          {ticketLabel(t)}
        </a>
      ))}
      {!readOnly && free.length > 0 && <button className="btn" onClick={() => setOpen(true)}><Icon name="plus" /> 一键创建工单</button>}
      {open && (
        <TicketDialog
          trackers={free.length ? free : trackers}
          title="创建工单"
          note={`${finding.title} · ${finding.file}:${finding.line}`}
          onClose={() => setOpen(false)}
          onCreate={async (tracker) => {
            const ticket = await api.createTicket(scan.id, finding.fingerprint, tracker);
            setOpen(false);
            onChange();
            return `已创建 ${ticketLabel(ticket)}`;
          }}
        />
      )}
    </div>
  );
}

export function TicketBatch({ scan, trackers, onChange }: { scan: Scan; trackers: Tracker[]; onChange: () => void }) {
  const [open, setOpen] = useState(false);
  const confirmed = (scan.findings ?? []).filter((f) => f.status === "confirmed").length;
  if (!trackers.length) return null;
  return (
    <>
      <button className="btn" disabled={!confirmed} title="为已确认且尚无工单的问题创建工单，每次最多 50 项" onClick={() => setOpen(true)}>
        <Icon name="plus" /> 批量建单 <b>{confirmed}</b>
      </button>
      {open && (
        <TicketDialog
          trackers={trackers}
          title="批量创建工单"
          note={`为 ${confirmed} 项已确认问题创建工单，已有工单的会跳过。`}
          onClose={() => setOpen(false)}
          onCreate={async (tracker) => {
            const r = await api.createTickets(scan.id, tracker);
            onChange();
            const text = `新建 ${r.created.length}，已有 ${r.existing}，失败 ${r.failed.length}，未处理 ${r.remaining}`;
            if (r.failed.length) throw new Error(`${text}：${r.failed[0].error}`);
            return text;
          }}
        />
      )}
    </>
  );
}

export function PrReviewBar({ scan, enabled, onChange }: { scan: Scan; enabled: boolean; onChange: () => void }) {
  const readOnly = useRole() === "viewer";
  const [form, setForm] = useState({ provider: "github" as PrProvider, repo: "", number: "" });
  const { busy, run, banner } = useAction();
  const pr = scan.pr;
  if (!pr && !(scan.incremental && enabled)) return null;
  const review = pr?.review;
  return (
    <form
      className="compare pr-bar"
      onSubmit={(e) => {
        e.preventDefault();
        run(async () => {
          try {
            await api.prReview(scan.id, pr ? undefined : { ...form, number: Number(form.number) });
            return "";
          } finally {
            onChange();
          }
        });
      }}
    >
      {pr ? (
        <>
          <b>{pr.provider === "github" ? "GitHub PR" : "GitLab MR"} {pr.repo}#{pr.number}</b>
          <span className={`pr-state ${review ? (review.ok ? "ok" : "bad") : ""}`}>{review ? (review.ok ? "评论已推送" : "推送失败") : "未推送评论"}</span>
          {review && <span className="muted">{formatTime(review.at)} · {review.message}</span>}
        </>
      ) : (
        !readOnly && (
          <>
            <select aria-label="代码平台" value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value as PrProvider })}>
              <option value="github">GitHub</option>
              <option value="gitlab">GitLab</option>
            </select>
            <input aria-label="仓库" required placeholder={form.provider === "github" ? "owner/repo" : "项目 ID 或 group/name"} value={form.repo} onChange={(e) => setForm({ ...form, repo: e.target.value })} />
            <input aria-label="PR 编号" required type="number" min={1} placeholder="PR / MR 编号" value={form.number} onChange={(e) => setForm({ ...form, number: e.target.value })} />
          </>
        )
      )}
      {!readOnly && enabled && <button className="btn" disabled={busy}>{busy ? "推送中…" : "推送 PR 评论"}</button>}
      {banner}
    </form>
  );
}
