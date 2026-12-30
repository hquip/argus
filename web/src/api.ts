export type Severity = "critical" | "high" | "medium" | "low";
export type Category = "taint" | "pattern" | "secret" | "dependency" | "iac";
export type Status = "open" | "confirmed" | "false_positive" | "fixed";
export type ScanState = "queued" | "running" | "done" | "failed";
export type Counts = Partial<Record<string, number>>;

export interface TraceStep {
  file: string;
  line: number;
  code: string;
  kind: "source" | "propagate" | "call" | "sink";
  note: string;
  /** `Class.method` containing the step. */
  function?: string;
}

export interface Finding {
  incremental?: boolean;
  fingerprint: string;
  rule_id: string;
  category: Category;
  title: string;
  severity: Severity;
  cwe: string;
  owasp: string;
  file: string;
  line: number;
  message: string;
  remediation: string;
  snippet: string;
  trace: TraceStep[];
  reachability?: Reachability | null;
  evidence?: Evidence[];
  call_chain?: Evidence[];
  ai?: AiOpinion | null;
  /** Against the project baseline, when there is one. */
  diff?: "new" | "existing";
  status: Status;
  note: string;
  waiver?: { id: string; status: WaiverState; scope: WaiverScope; expires_at: number } | null;
}

export type WaiverScope = "finding" | "rule" | "project";
export type WaiverState = "pending" | "approved" | "rejected" | "expired";

export interface Waiver {
  id: string;
  project: string;
  scan: string;
  rule_id: string;
  title: string;
  scope: WaiverScope;
  reason: string;
  expires_at: number;
  status: WaiverState;
  requested_by: string;
  requested_at: number;
  decided_by: string | null;
  comment: string;
}

export interface Tenants {
  tenants: { id: string; name: string; disabled: boolean }[];
  current: string;
  manage: boolean;
}

export interface SsoMapping {
  value: string;
  role: Role;
}

export interface SsoSettings {
  public_url: string;
  default_role: Role | null;
  oidc: { enabled: boolean; issuer: string; client_id: string; client_secret?: string; client_secret_set: boolean; scopes: string; role_claim: string; mapping: SsoMapping[] };
  saml: { enabled: boolean; idp_entity_id: string; idp_sso_url: string; idp_certificate: string; role_attribute: string; mapping: SsoMapping[] };
  ldap: { enabled: boolean; url: string; start_tls: boolean; bind_dn: string; bind_password?: string; bind_password_set: boolean; base_dn: string; user_filter: string; group_attribute: string; mapping: SsoMapping[] };
  endpoints?: { oidc_redirect_uri: string; saml_acs: string; saml_metadata: string; login_page: string };
}

export type SsoUpdate = Omit<SsoSettings, "endpoints" | "oidc" | "ldap"> & {
  oidc: Omit<SsoSettings["oidc"], "client_secret_set">;
  ldap: Omit<SsoSettings["ldap"], "bind_password_set">;
};

export type Standard = "owasp" | "mlps2";
export type ControlVerdict = "pass" | "warning" | "fail" | "manual";

export interface Assessment {
  title: string;
  summary: Record<ControlVerdict | "unmapped", number>;
  controls: {
    id: string;
    name: string;
    status: ControlVerdict;
    fail: number;
    warning: number;
    findings: { fingerprint: string; title: string; severity: Severity; location: string; waived: boolean }[];
  }[];
}

export type Reachability = "reachable" | "unreachable" | "unknown";

export interface Evidence {
  file: string;
  line: number;
  code: string;
  function?: string;
}

export interface Dependency {
  ecosystem: string;
  name: string;
  version: string;
  manifest: string;
  line: number;
  reachability?: Reachability;
  evidence?: Evidence[];
  call_chain?: Evidence[];
  license?: string;
  advisories: string[];
}

export type Role = "admin" | "reviewer" | "viewer";
export const ROLE_LABEL: Record<Role, string> = { admin: "管理员", reviewer: "审计员", viewer: "只读" };

export interface Me {
  auth: boolean;
  user: { username: string; role: Role; platform?: boolean; display?: string | null } | null;
}

export interface User {
  username: string;
  role: Role;
  created_at: number;
  tenants: string[];
  source: string | null;
  display: string | null;
  platform: boolean;
}

export interface AuditEntry {
  seq: number;
  at: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
}

export interface GatePolicy {
  new_only: boolean;
  max_critical: number | null;
  max_high: number | null;
  max_medium: number | null;
}

export interface WebhookTarget {
  url: string;
  format: "generic" | "feishu" | "dingtalk" | "slack";
  enabled: boolean;
}

export interface Webhooks {
  outbound: WebhookTarget[];
  secret_set: boolean;
  /** Path that Git platforms post to for this tenant. */
  inbound?: string;
}

export interface Project {
  id: string;
  name: string;
  baseline: string | null;
  latest: string | null;
  open: number;
  diff: { new: number; existing: number; fixed: number } | null;
  scans: { id: string; state: ScanState; created_at: number; source: string; total: number }[];
}

export interface Incremental {
  base: string;
  head: string;
  changed_files: string[];
  deleted_files: string[];
  dependent_files: string[];
  diff_only: boolean;
}

export interface Range {
  base_ref: string;
  head_ref?: string;
  diff_only: boolean;
}

export interface WorkerStatus {
  mode: "local" | "distributed";
  storage: { records: "file" | "postgres"; objects: "local" | "s3" };
  concurrency: number;
  workers: { id: string; version: string; concurrency: number; active: string[]; completed: number; failed: number; started_at: number; last_seen: number }[];
  queue: { pending: number; running: number };
}

export interface Scan {
  incremental?: Incremental | null;
  commit?: string | null;
  worker?: string | null;
  stage?: string | null;
  gate?: { passed: boolean; reasons: string[]; waived?: number } | null;
  diff?: {
    baseline: string;
    new: string[];
    existing: string[];
    fixed: { fingerprint: string; severity: Severity; title: string; file: string; line: number }[];
  };
  id: string;
  project: string;
  source: string;
  state: ScanState;
  created_at: number;
  error: string | null;
  languages: Counts;
  files: number;
  lines: number;
  duration_ms: number;
  total: number;
  active: Counts;
  status: Counts;
  findings?: Finding[];
  dependencies?: Dependency[];
  warnings?: string[];
}

export interface Overview {
  projects: number;
  scans: number;
  severity: Counts;
  category: Counts;
  status: Counts;
  languages: Counts;
  top: { title: string; count: number; severity: Severity }[];
  recent: Scan[];
}

export type RuleKind = "pattern" | "taint" | "secret" | "iac";

export interface Rule {
  id: string;
  title: string;
  kind: RuleKind;
  severity: Severity;
  cwe: string;
  owasp: string;
  languages: string[];
  remediation: string;
  yaml: string;
  source: "builtin" | "custom";
  enabled: boolean;
}

export type Verdict = "true_positive" | "false_positive" | "needs_review";

export interface AiOpinion {
  verdict: Verdict;
  confidence: number;
  summary: string;
  remediation: string;
  suggested_patch: string;
  model: string;
  created_at: number;
}

export interface AiSettings {
  base_url: string;
  model: string;
  enabled: boolean;
  timeout: number;
  api_key_set: boolean;
}

export type AiSettingsUpdate = Partial<Omit<AiSettings, "api_key_set">> & { api_key?: string };

export interface Meta {
  version: string;
  online: boolean;
  allow_paths: string[];
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("X-Argus", "1");
  if (typeof init.body === "string") headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers });
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith("/api/auth/")) window.dispatchEvent(new Event("argus:signed-out"));
    const body = await response.json().catch(() => null);
    throw new Error(body?.error ?? `请求失败 (${response.status})`);
  }
  const text = response.status === 204 ? "" : await response.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const api = {
  meta: () => request<Meta>("/api/meta"),
  tenants: () => request<Tenants>("/api/tenants"),
  createTenant: (body: { id: string; name: string }) => request<void>("/api/tenants", { method: "POST", body: JSON.stringify(body) }),
  updateTenant: (id: string, body: { name?: string; disabled?: boolean }) =>
    request<void>(`/api/tenants/${id}`, { method: "PUT", body: JSON.stringify(body) }),
  switchTenant: (id: string) => request<void>("/api/auth/tenant", { method: "PUT", body: JSON.stringify({ id }) }),
  sso: () => request<SsoSettings>("/api/settings/sso"),
  saveSso: (body: SsoUpdate) => request<SsoSettings>("/api/settings/sso", { method: "PUT", body: JSON.stringify(body) }),
  ssoProviders: (tenant: string) =>
    request<{ oidc: boolean; saml: boolean; ldap: boolean }>(`/api/auth/sso/providers?tenant=${encodeURIComponent(tenant)}`),
  ldapLogin: (username: string, password: string, tenant: string) =>
    request<void>("/api/auth/sso/ldap/login", { method: "POST", body: JSON.stringify({ username, password, tenant }) }),
  waivers: () => request<{ waivers: Waiver[] }>("/api/waivers"),
  requestWaiver: (scan: string, body: { fingerprint: string; scope: WaiverScope; reason: string; expires_at: string }) =>
    request<Waiver>(`/api/scans/${scan}/waivers`, { method: "POST", body: JSON.stringify(body) }),
  decideWaiver: (id: string, approve: boolean, comment: string) =>
    request<Waiver>(`/api/waivers/${id}/decision`, { method: "POST", body: JSON.stringify({ approve, comment }) }),
  compliance: (scan: string, standard: Standard) => request<Assessment>(`/api/scans/${scan}/compliance?standard=${standard}`),
  me: () => request<Me>("/api/auth/me"),
  login: (username: string, password: string) =>
    request<void>("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  logout: () => request<void>("/api/auth/logout", { method: "POST" }),
  changePassword: (current: string, password: string) =>
    request<void>("/api/auth/password", { method: "PUT", body: JSON.stringify({ current, password }) }),
  users: () => request<{ users: User[] }>("/api/users"),
  createUser: (body: { username: string; password: string; role: Role; tenants?: string[] }) =>
    request<void>("/api/users", { method: "POST", body: JSON.stringify(body) }),
  updateUser: (name: string, body: { role?: Role; password?: string; tenants?: string[] }) =>
    request<void>(`/api/users/${name}`, { method: "PUT", body: JSON.stringify(body) }),
  removeUser: (name: string) => request<void>(`/api/users/${name}`, { method: "DELETE" }),
  audit: () => request<{ entries: AuditEntry[]; total: number; intact: boolean }>("/api/audit"),
  gate: () => request<GatePolicy>("/api/settings/gate"),
  saveGate: (body: GatePolicy) => request<GatePolicy>("/api/settings/gate", { method: "PUT", body: JSON.stringify(body) }),
  webhooks: () => request<Webhooks>("/api/settings/webhooks"),
  saveWebhooks: (body: { outbound: WebhookTarget[]; secret?: string }) =>
    request<Webhooks>("/api/settings/webhooks", { method: "PUT", body: JSON.stringify(body) }),
  projects: () => request<{ projects: Project[] }>("/api/projects"),
  setBaseline: (id: string, on: boolean) => request<void>(`/api/scans/${id}/baseline`, { method: on ? "PUT" : "DELETE" }),
  overview: () => request<Overview>("/api/overview"),
  scans: () => request<Scan[]>("/api/scans"),
  scan: (id: string) => request<Scan>(`/api/scans/${id}`),
  remove: (id: string) => request<void>(`/api/scans/${id}`, { method: "DELETE" }),
  create: (source: string, value = "", range?: Range) =>
    request<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ source, value, ...range }) }),
  workers: () => request<WorkerStatus>("/api/workers"),
  upload: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<Scan>("/api/uploads", { method: "POST", body: form });
  },
  source: (id: string, path: string) =>
    request<{ content: string }>(`/api/scans/${id}/source?path=${encodeURIComponent(path)}`),
  rules: () => request<{ rules: Rule[] }>("/api/rules"),
  createRule: (yaml: string) => request<Rule>("/api/rules", { method: "POST", body: JSON.stringify({ yaml }) }),
  updateRule: (id: string, yaml: string) =>
    request<Rule>(`/api/rules/${id}`, { method: "PUT", body: JSON.stringify({ yaml }) }),
  removeRule: (id: string) => request<void>(`/api/rules/${id}`, { method: "DELETE" }),
  toggleRule: (id: string, enabled: boolean) =>
    request<Rule>(`/api/rules/${id}/toggle`, { method: "PUT", body: JSON.stringify({ enabled }) }),
  testRule: (body: { yaml?: string; id?: string; language: string; code: string }) =>
    request<{ findings: Finding[] }>("/api/rules/test", { method: "POST", body: JSON.stringify(body) }),
  aiSettings: () => request<AiSettings>("/api/settings/ai"),
  saveAiSettings: (body: AiSettingsUpdate) =>
    request<AiSettings>("/api/settings/ai", { method: "PUT", body: JSON.stringify(body) }),
  testAiSettings: (body: AiSettingsUpdate) =>
    request<{ model: string; reply: string }>("/api/settings/ai/test", { method: "POST", body: JSON.stringify(body) }),
  aiTriage: (scan: string, fingerprint: string) =>
    request<AiOpinion>(`/api/scans/${scan}/findings/${fingerprint}/ai-triage`, { method: "POST" }),
  aiTriageBatch: (scan: string) =>
    request<{ done: number; failed: number; remaining: number; error: string | null }>(`/api/scans/${scan}/ai-triage`, {
      method: "POST",
      body: "{}",
    }),
  triage: (id: string, fingerprints: string[], status: Status, note?: string) =>
    request<void>(`/api/scans/${id}/triage`, {
      method: "PUT",
      body: JSON.stringify({ fingerprints, status, note }),
    }),
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
export const SEVERITY_LABEL: Record<Severity, string> = { critical: "严重", high: "高危", medium: "中危", low: "低危" };
export const REACH_LABEL: Record<Reachability, string> = { reachable: "可达", unreachable: "不可达", unknown: "未知" };
export const CATEGORY_LABEL: Record<Category, string> = { taint: "污点分析", pattern: "模式规则", secret: "密钥泄露", dependency: "依赖风险", iac: "配置审计" };
export const STATUSES: Status[] = ["open", "confirmed", "false_positive", "fixed"];
export const STATUS_LABEL: Record<Status, string> = { open: "待确认", confirmed: "确认", false_positive: "误报", fixed: "已修复" };
export const STATE_LABEL: Record<ScanState, string> = { queued: "排队中", running: "扫描中", done: "完成", failed: "失败" };

export const SCOPE_LABEL: Record<WaiverScope, string> = { finding: "仅此问题", rule: "项目内同一规则", project: "整个项目" };
export const WAIVER_LABEL: Record<WaiverState, string> = { pending: "待审批", approved: "生效中", rejected: "已驳回", expired: "已过期" };
export const VERDICT_LABEL: Record<ControlVerdict, string> = { pass: "通过", warning: "警告", fail: "不通过", manual: "需人工评估" };
export const formatDate = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 10);

export const formatTime = (seconds: number) =>
  new Date(seconds * 1000).toLocaleString("zh-CN", { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
