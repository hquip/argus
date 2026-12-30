import { useEffect, useState } from "react";
import { api, type AiSettings } from "./api";
import { AuditLog, GateAndWebhooks, Users } from "./admin";
import { SsoAdmin, TenantAdmin, WaiverQueue } from "./governance";
import { RuntimeStatus } from "./runtime";
import { IntegrationsAdmin, OsvCard } from "./integrations";
import { Card, Empty } from "./ui";

function AiSettingsCard() {
  const [saved, setSaved] = useState<AiSettings>();
  const [form, setForm] = useState({ base_url: "", model: "", api_key: "", enabled: false, timeout: "60" });
  const [clearKey, setClearKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ error: boolean; text: string }>();

  const show = (s: AiSettings) => {
    setSaved(s);
    setClearKey(false);
    setForm({ base_url: s.base_url, model: s.model, api_key: "", enabled: s.enabled, timeout: String(s.timeout) });
  };
  useEffect(() => {
    api.aiSettings().then(show, (e: Error) => setMessage({ error: true, text: e.message }));
  }, []);

  // an empty key field keeps the stored key
  const body = () => ({
    base_url: form.base_url,
    model: form.model,
    enabled: form.enabled,
    timeout: Number(form.timeout),
    ...(clearKey ? { api_key: "" } : form.api_key ? { api_key: form.api_key } : {}),
  });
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

  if (!saved) return message ? <div className="alert">{message.text}</div> : <Empty>加载中…</Empty>;
  return (
      <Card title="AI 配置">
        <p className="muted">
          支持任意 OpenAI 兼容接口（OpenAI、DeepSeek、Ollama、vLLM 或企业内部模型）。研判时会把发现信息和相关代码片段发送到该接口。
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              show(await api.saveAiSettings(body()));
              return "配置已保存";
            });
          }}
        >
          <label className="field">
            <span>接口地址 (Base URL)</span>
            <input value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} placeholder="https://api.openai.com/v1 或 http://127.0.0.1:11434/v1" />
          </label>
          <label className="field">
            <span>模型名称</span>
            <input value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} placeholder="例如 deepseek-chat、qwen2.5-coder" />
          </label>
          <label className="field">
            <span>API Key</span>
            <input
              type="password"
              autoComplete="off"
              value={form.api_key}
              disabled={clearKey}
              onChange={(e) => setForm({ ...form, api_key: e.target.value })}
              placeholder={saved.api_key_set ? "已配置，留空表示保持不变" : "本地模型可留空"}
            />
          </label>
          {saved.api_key_set && (
            <label className="check">
              <input type="checkbox" checked={clearKey} onChange={(e) => setClearKey(e.target.checked)} /> 清除已保存的 API Key
            </label>
          )}
          <small className="muted">更换接口的主机或端口后，需要重新填写 API Key。</small>
          <label className="field">
            <span>超时时间（秒）</span>
            <input type="number" min={1} max={600} value={form.timeout} onChange={(e) => setForm({ ...form, timeout: e.target.value })} />
          </label>
          <label className="check">
            <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> 启用 AI 研判
          </label>
          <div className="editor-actions">
            <button className="btn primary" disabled={busy}>保存配置</button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  const r = await api.testAiSettings(body());
                  return `连接成功：${r.model} 回复“${r.reply}”`;
                })
              }
            >
              测试连接
            </button>
            {busy && <span className="muted">请稍候…</span>}
          </div>
        </form>
        {message && <div className={`alert ${message.error ? "" : "warn"}`} role="status">{message.text}</div>}
      </Card>
  );
}

const TABS = [
  { id: "ai", label: "AI 配置" },
  { id: "gate", label: "门禁与 Webhook" },
  { id: "integrations", label: "集成联动" },
  { id: "waivers", label: "豁免审批" },
  { id: "users", label: "用户与角色" },
  { id: "tenants", label: "租户" },
  { id: "sso", label: "单点登录" },
  { id: "audit", label: "审计日志" },
  { id: "runtime", label: "运行状态" },
] as const;

export function Settings({ tab }: { tab: string }) {
  const current = TABS.find((t) => t.id === tab)?.id ?? "ai";
  return (
    <div className={`stack settings ${["audit", "waivers", "users"].includes(current) ? "wide" : ""}`}>
      <div className="tabs">
        {TABS.map((t) => (
          <button key={t.id} className={current === t.id ? "on" : ""} onClick={() => (location.hash = `#/settings/${t.id}`)}>
            {t.label}
          </button>
        ))}
      </div>
      {current === "ai" ? <AiSettingsCard /> : current === "runtime" ? <><RuntimeStatus /><OsvCard /></> : current === "integrations" ? <IntegrationsAdmin /> : current === "gate" ? <GateAndWebhooks /> : current === "users" ? <Users /> : current === "waivers" ? <WaiverQueue /> : current === "tenants" ? <TenantAdmin /> : current === "sso" ? <SsoAdmin /> : <AuditLog />}
    </div>
  );
}
