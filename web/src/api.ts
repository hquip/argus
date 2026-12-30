export type Severity = "critical" | "high" | "medium" | "low";
export type Category = "taint" | "pattern" | "secret" | "dependency" | "iac" | "manual";
export type Status = "open" | "confirmed" | "false_positive" | "fixed";
export type ScanState = "queued" | "running" | "done" | "failed";
export type Counts = Partial<Record<string, number>>;

export interface TraceStep {
  file: string;
  line: number;
  code: string;
  kind: "source" | "propagate" | "call" | "sink" | "manual";
  note: string;
  /** `Class.method` containing the step. */
  function?: string;
}

export interface SymbolicReport {
  feasibility: "sat" | "unsat" | "unknown";
  constraints: { file: string; line: number; text: string; kind: string; modeled: boolean }[];
  contradiction?: string;
  witness: Record<string, string>;
  notes: string[];
}

export interface Finding {
  infeasible?: string;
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
  linked_tickets?: Ticket[] | null;
  /** Against the project baseline, when there is one. */
  diff?: "new" | "existing";
  status: Status;
  note: string;
  retest?: Retest | null;
  waiver?: { id: string; status: WaiverState; scope: WaiverScope; expires_at: number } | null;
  runtime_proof?: RuntimeProof | null;
  iast_observed?: boolean;
}

export interface IastEvent {
  route: string;
  method: string;
  sink_kind: string;
  file: string;
  line: number;
  stack_trace: string[];
  param_names: string[];
  observed_at: string;
  service_name: string;
  count: number;
  matches: { fingerprint: string; title: string; file: string; line: number; basis: "location" | "route" }[];
}

export interface ResilienceRun {
  created_at: number;
  actor: string;
  base_url: string;
  routes: number;
  requests: number;
  issues: number;
  truncated: boolean;
  results: { method: string; route: string; case: string; target: string; status: number | null; latency_ms: number; issues: string[]; excerpt: string }[];
}

export type RetestState = "pending" | "submitted" | "passed" | "failed";
export const RETEST_STATES: RetestState[] = ["pending", "submitted", "passed", "failed"];
export const RETEST_LABEL: Record<RetestState, string> = { pending: "待整改", submitted: "已提交修复", passed: "复测通过", failed: "复测未通过" };
export interface Retest {
  status: RetestState;
  note: string;
  verifier: string;
  at: number;
}

export interface Metrics {
  projects: number;
  scans: number;
  open_critical: number;
  open_high: number;
  closed: number;
  tracked: number;
  closure_rate: number;
  checklist_progress: number;
  trend: (Record<Severity, number> & { at: number; scan_id: string; project: string })[];
  ranking: (Record<Severity, number> & { project: string; scan_id: string; score: number; closed: number; tracked: number; checklist: number })[];
  cwes: { name: string; count: number }[];
  categories: Partial<Record<Category, number>>;
}

export type DapPreset = "python" | "go" | "node" | "java";

export interface RuntimeProof {
  status: "verified_exploitable" | "not_hit" | "error";
  message: string;
  checked_at: number;
  checked_by: string;
  preset: DapPreset;
  endpoint: string;
  source: string;
  line: number;
  marker: string | null;
  thread: string;
  frames: { function: string; file: string; line: number }[];
  variables: { name: string; value: string; type: string }[];
  response: string | null;
}

export interface DapRequest {
  host: string;
  port: number;
  preset: DapPreset;
  source_root: string;
  attach?: Record<string, unknown>;
  marker?: string;
  trigger?: { url: string; method: string; headers: Record<string, string>; body?: string };
}

export type BreakpointKind = "source" | "watch" | "sink" | "sanitizer";

export interface Breakpoint {
  id: number;
  file: string;
  line: number;
  kind: BreakpointKind;
  variable: string | null;
  enabled: boolean;
  hits: number;
  reachable: boolean;
}

export interface DebugLocation {
  file: string;
  line: number;
  function: string;
}

export interface DebugSession {
  id: string;
  entry: { file: string; line: number };
  location: DebugLocation & { kind: "entry" | "statement" };
  position: number;
  total: number;
  finished: boolean;
  frames: DebugLocation[];
  variables: { name: string; status: "tainted" | "partial" | "sanitized" | "clean"; origin: string; guard: string }[];
  in_branch: boolean;
  alert: string | null;
  breakpoints: Breakpoint[];
  history: DebugLocation[];
}

export type DebugAction = "continue" | "step_over" | "step_into" | "step_out" | "step_back" | "restart";

export type BreakpointChange =
  | { action: "add"; file: string; line: number; kind: BreakpointKind; variable?: string }
  | { action: "remove" | "toggle"; id: number };

export type Tracker = "jira" | "zentao";
export type PrProvider = "github" | "gitlab";

export interface Ticket {
  provider: Tracker;
  key: string;
  url: string;
  created_at: number;
  created_by: string;
}

export interface PrRef {
  provider: PrProvider;
  repo: string;
  number: number;
  review?: { at: number; ok: boolean; comments: number; message: string };
}

export interface Integrations {
  pr_review: boolean;
  trackers: Tracker[];
}

interface Forge {
  api_url: string;
  token?: string | null;
  token_set?: boolean;
}

export interface IntegrationSettings {
  pr: { enabled: boolean; min_severity: Severity; github: Forge; gitlab: Forge };
  jira: { enabled: boolean; base_url: string; project_key: string; issue_type: string; api_version: number; user: string; token?: string | null; token_set?: boolean };
  zentao: { enabled: boolean; base_url: string; product_id: number; account: string; password?: string | null; password_set?: boolean };
}

export interface OsvStatus {
  mode: "local" | "online" | "skipped";
  database?: { version: number; created_at: number; advisories: number; ecosystems: string[] };
  error?: string;
  manage: boolean;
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
  airgap: boolean;
  mode: "local" | "distributed";
  storage: { records: "file" | "postgres"; objects: "local" | "s3" };
  concurrency: number;
  workers: { id: string; version: string; concurrency: number; active: string[]; completed: number; failed: number; started_at: number; last_seen: number }[];
  queue: { pending: number; running: number };
}

export interface Scan {
  decompiled_classes?: number;
  decompiler_used?: string | null;
  incremental?: Incremental | null;
  pr?: PrRef | null;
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

export type Review = "pending" | "passed" | "risk" | "not_applicable";

export interface ChecklistItem {
  id: string;
  category: string;
  title: string;
  hint: string;
  status: Review;
  note: string;
  updated_by: string;
  updated_at: number;
  findings: { fingerprint: string; title: string; severity: Severity; file: string; line: number }[];
  finding_count: number;
}

export interface Checklist {
  items: ChecklistItem[];
  total: number;
  reviewed: number;
  risks: number;
  percent: number;
}

export interface RuleImport {
  imported: string[];
  updated: number;
  skipped: { file: string; id: string; reason: string }[];
}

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
  source: "builtin" | "custom" | "semgrep";
  framework: string;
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
  airgap: boolean;
  version: string;
  online: boolean;
  osv_db: boolean;
  dap_enabled: boolean;
  allow_paths: string[];
}

export interface GraphNode {
  id: number;
  kind: string;
  name: string;
  file: string;
  line: number;
  snippet: string;
  method: string;
  detail: string;
}
export interface GraphQueryResult {
  matches: GraphNode[];
  paths: number[][];
  nodes: GraphNode[];
  edges: { from: number; to: number; kind: "ddg" | "call" | "return"; label: string }[];
  total: number;
  truncated: boolean;
}
export interface GraphStats {
  files: number;
  nodes: Record<string, number>;
  edges: Record<string, number>;
  presets: { id: string; label: string; query: string }[];
  truncated: boolean;
}
export type AuditMode = "explain" | "authz_logic" | "poc";
export interface AiAudit {
  mode: AuditMode;
  model: string;
  content: string;
  context: {
    methods: { name: string; file: string; line: number }[];
    routes: { name: string; auth: string; file: string; line: number }[];
    callers: { name: string; file: string; line: number }[];
    callees: { name: string; file: string; line: number }[];
  };
}

export type AgentGoal = "authz_idor" | "business_logic" | "deep_triage";
export interface AgentStep {
  turn: number;
  tool: string;
  args: Record<string, unknown>;
  summary: string;
  ok: boolean;
  output: string;
}
export interface AgentReport {
  goal: AgentGoal;
  model: string;
  turns: number;
  max_turns: number;
  truncated: boolean;
  steps: AgentStep[];
  verdict: "vulnerable" | "suspected" | "not_found" | "inconclusive";
  confidence: number;
  summary: string;
  evidence_locations: { file: string; line: number; note: string }[];
  remediation_patch: string;
}

export const cpgApi = {
  agent: (scan: string, body: { goal: AgentGoal; file: string; start_line: number; end_line: number; symbol: string; finding: string; max_turns: number; run_id: string }) =>
    request<AgentReport>(`/api/scans/${scan}/workbench/ai-agent`, { method: "POST", body: JSON.stringify(body) }),
  agentSteps: (scan: string, run: string) => request<{ steps: AgentStep[] }>(`/api/scans/${scan}/workbench/ai-agent/${run}`),
  stats: (scan: string) => request<GraphStats>(`/api/scans/${scan}/cpg/stats`),
  query: (scan: string, query: string) => request<GraphQueryResult>(`/api/scans/${scan}/cpg/query`, { method: "POST", body: JSON.stringify({ query }) }),
  audit: (scan: string, body: { file: string; start_line: number; end_line: number; symbol: string; mode: AuditMode }) =>
    request<AiAudit>(`/api/scans/${scan}/workbench/ai-audit`, { method: "POST", body: JSON.stringify(body) }),
};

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

export interface MergeCount {
  added: number;
  updated: number;
  skipped: number;
}

export interface ImportSummary {
  mode: "new" | "merge";
  scan_id: string;
  project: string;
  findings: MergeCount;
  triage: MergeCount;
  bookmarks: MergeCount;
  evidence: MergeCount;
  waivers: MergeCount;
  retests: MergeCount;
  checklist: MergeCount;
  notes: string[];
}

export interface SearchHits {
  files: { file: string; hits: { line: number; start: number; end: number; snippet: string }[] }[];
  total: number;
  truncated: boolean;
}

export interface CodeSymbol {
  name: string;
  kind: "function" | "type";
  file: string;
  line: number;
  container: string;
  snippet: string;
  match: MatchKind;
}

export interface Navigation {
  symbol: string;
  definitions: CodeSymbol[];
  references: { file: string; line: number; call: boolean; caller: string; snippet: string; match: MatchKind }[];
  truncated: boolean;
}

export type MatchKind = "exact" | "name_match";

export type RouteAuth = "protected" | "unauthenticated" | "unknown";

export interface EntryRoute {
  method: string;
  path: string;
  handler: string;
  framework: string;
  file: string;
  line: number;
  registered_file: string;
  registered_line: number;
  auth: RouteAuth;
  evidence: string;
  findings: number;
  access: "public" | "authenticated" | "role-restricted" | "unknown";
  chain: { file: string; line: number; text: string }[];
}

export interface CallNode {
  name: string;
  container: string;
  file: string;
  line: number;
  call_file: string;
  call_line: number;
  children: CallNode[];
}

export interface CallChain {
  roots: { name: string; container: string; file: string; line: number; callers: CallNode[]; callees: CallNode[] }[];
  truncated: boolean;
}

export interface Evidence {
  id: string;
  name: string;
  mime: string;
  size: number;
  author: string;
  created_at: number;
}

export interface Bookmark {
  id: string;
  file: string;
  line: number;
  label: string;
  note: string;
  author: string;
  created_at: number;
}

export interface ManualFinding {
  file: string;
  line: number;
  end_line: number;
  title: string;
  severity: Severity;
  cwe: string;
  owasp: string;
  description: string;
  remediation: string;
  evidence: string[];
}

export type GadgetChain = {
  from_source: boolean;
  entry: string;
  sink: string;
  category: string;
  severity: Severity;
  steps: { class: string; method: string; origin: string; line?: number }[];
  remediation: string;
};

export const api = {
  gadgets: (scan: string) => request<{ chains: GadgetChain[] }>(`/api/scans/${scan}/gadgets`),
  gadgetSource: (scan: string, step: { origin: string; class: string; method: string }, call: string) =>
    request<{ path: string; line: number }>(`/api/scans/${scan}/gadgets/source?${new URLSearchParams({ origin: step.origin, class: step.class, method: step.method, call })}`),
  files: (scan: string) => request<string[]>(`/api/scans/${scan}/files`),
  file: (scan: string, path: string) => request<{ content: string }>(`/api/scans/${scan}/file?${new URLSearchParams({ path })}`),
  search: (scan: string, q: { q: string; regex: boolean; case_sensitive: boolean; path_glob: string }) =>
    request<SearchHits>(`/api/scans/${scan}/search?${new URLSearchParams(Object.entries(q).map(([k, v]) => [k, String(v)]))}`),
  symbols: (scan: string, file?: string) => request<CodeSymbol[]>(`/api/scans/${scan}/symbols${file ? `?${new URLSearchParams({ file })}` : ""}`),
  navigate: (scan: string, file: string, line: number, symbol: string) =>
    request<Navigation>(`/api/scans/${scan}/navigate?${new URLSearchParams({ file, line: String(line), symbol })}`),
  bookmarks: (scan: string) => request<Bookmark[]>(`/api/scans/${scan}/bookmarks`),
  addBookmark: (scan: string, body: { file: string; line: number; label: string; note: string }) =>
    request<Bookmark>(`/api/scans/${scan}/bookmarks`, { method: "POST", body: JSON.stringify(body) }),
  removeBookmark: (scan: string, bookmark: string) =>
    request<void>(`/api/scans/${scan}/bookmarks?${new URLSearchParams({ bookmark })}`, { method: "DELETE" }),
  addFinding: (scan: string, body: ManualFinding) =>
    request<Finding>(`/api/scans/${scan}/findings/manual`, { method: "POST", body: JSON.stringify(body) }),
  updateFinding: (scan: string, fingerprint: string, body: ManualFinding) =>
    request<Finding>(`/api/scans/${scan}/findings/manual/${fingerprint}`, { method: "PUT", body: JSON.stringify(body) }),
  removeFinding: (scan: string, fingerprint: string) =>
    request<void>(`/api/scans/${scan}/findings/manual/${fingerprint}`, { method: "DELETE" }),
  routes: (scan: string) => request<EntryRoute[]>(`/api/scans/${scan}/routes`),
  callgraph: (scan: string, file: string, line: number, symbol: string, depth: number) =>
    request<CallChain>(`/api/scans/${scan}/callgraph?${new URLSearchParams({ file, line: String(line), symbol, depth: String(depth) })}`),
  evidence: (scan: string, fingerprint: string) => request<Evidence[]>(`/api/scans/${scan}/findings/${fingerprint}/evidence`),
  addEvidence: (scan: string, fingerprint: string, file: File) =>
    request<Evidence>(`/api/scans/${scan}/findings/${fingerprint}/evidence?${new URLSearchParams({ name: file.name })}`, { method: "POST", body: file }),
  evidenceUrl: (scan: string, fingerprint: string, id: string) => `/api/scans/${scan}/findings/${fingerprint}/evidence/${id}`,
  removeEvidence: (scan: string, fingerprint: string, id: string) =>
    request<void>(`/api/scans/${scan}/findings/${fingerprint}/evidence/${id}`, { method: "DELETE" }),
  meta: () => request<Meta>("/api/meta"),
  iastEvents: (scan: string) => request<IastEvent[]>(`/api/scans/${scan}/iast/events`),
  resilienceRuns: (scan: string) => request<ResilienceRun[]>(`/api/scans/${scan}/resilience/runs`),
  resilienceRun: (scan: string, body: { base_url: string; authorization: string; routes: { method: string; path: string }[] }) =>
    request<ResilienceRun>(`/api/scans/${scan}/resilience/run`, { method: "POST", body: JSON.stringify(body) }),
  debugFiles: (scan: string) => request<string[]>(`/api/scans/${scan}/debug/files`),
  debugStart: (scan: string, start: { fingerprint: string } | { file: string; line: number; variable?: string; run_to?: boolean }) =>
    request<DebugSession>(`/api/scans/${scan}/debug/sessions`, { method: "POST", body: JSON.stringify(start) }),
  debugStep: (sid: string, action: DebugAction) =>
    request<DebugSession>(`/api/debug/${sid}/step`, { method: "POST", body: JSON.stringify({ action }) }),
  debugBreakpoint: (sid: string, change: BreakpointChange) =>
    request<DebugSession>(`/api/debug/${sid}/breakpoints`, { method: "POST", body: JSON.stringify(change) }),
  debugVariable: (sid: string, name: string, tainted: boolean) =>
    request<DebugSession>(`/api/debug/${sid}/variables`, { method: "POST", body: JSON.stringify({ name, tainted }) }),
  dapVerify: (scan: string, fingerprint: string, body: DapRequest) =>
    request<RuntimeProof>(`/api/scans/${scan}/findings/${fingerprint}/dap-verify`, { method: "POST", body: JSON.stringify(body) }),
  integrations: () => request<Integrations>("/api/integrations"),
  integrationSettings: () => request<IntegrationSettings>("/api/settings/integrations"),
  saveIntegrationSettings: (body: IntegrationSettings) =>
    request<IntegrationSettings>("/api/settings/integrations", { method: "PUT", body: JSON.stringify(body) }),
  prReview: (scan: string, pr?: PrRef) =>
    request<{ comments: number; issues: number }>(`/api/scans/${scan}/pr-review`, { method: "POST", body: pr && JSON.stringify(pr) }),
  createTicket: (scan: string, fingerprint: string, provider: Tracker) =>
    request<Ticket>(`/api/scans/${scan}/findings/${fingerprint}/tickets`, { method: "POST", body: JSON.stringify({ provider }) }),
  createTickets: (scan: string, provider: Tracker) =>
    request<{ created: Ticket[]; existing: number; failed: { fingerprint: string; error: string }[]; remaining: number }>(`/api/scans/${scan}/tickets`, {
      method: "POST",
      body: JSON.stringify({ provider }),
    }),
  osvStatus: () => request<OsvStatus>("/api/settings/osv-db"),
  importOsv: (file: File) => request<OsvStatus>("/api/settings/osv-db/import", { method: "POST", body: file }),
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
  metrics: () => request<Metrics>("/api/dashboard/metrics"),
  retest: (scan: string, fingerprint: string, status: RetestState, note: string) =>
    request<Retest>(`/api/scans/${scan}/findings/${fingerprint}/retest`, { method: "PUT", body: JSON.stringify({ status, note }) }),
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
  importWorkspace: (file: File, target?: string) =>
    request<ImportSummary>(`/api/workspace/import?${target ? `mode=merge&target=${target}` : "mode=new"}`, { method: "POST", body: file }),
  source: (id: string, path: string) =>
    request<{ content: string }>(`/api/scans/${id}/source?path=${encodeURIComponent(path)}`),
  checklist: (id: string) => request<Checklist>(`/api/scans/${id}/checklist`),
  saveChecklist: (id: string, items: { id: string; status: Review; note: string }[]) =>
    request<Checklist>(`/api/scans/${id}/checklist`, { method: "PUT", body: JSON.stringify({ items }) }),
  importSemgrep: (file: File) =>
    request<RuleImport>(`/api/rules/import/semgrep?name=${encodeURIComponent(file.name)}`, { method: "POST", body: file }),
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
  symbolic: (scan: string, fingerprint: string) =>
    request<SymbolicReport>(`/api/scans/${scan}/findings/${fingerprint}/symbolic`, { method: "POST" }),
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
export const CATEGORY_LABEL: Record<Category, string> = { taint: "污点分析", pattern: "模式规则", secret: "密钥泄露", dependency: "依赖风险", iac: "配置审计", manual: "手工审计" };
export const STATUSES: Status[] = ["open", "confirmed", "false_positive", "fixed"];
export const STATUS_LABEL: Record<Status, string> = { open: "待确认", confirmed: "确认", false_positive: "误报", fixed: "已修复" };
export const STATE_LABEL: Record<ScanState, string> = { queued: "排队中", running: "扫描中", done: "完成", failed: "失败" };

export const TRACKER_LABEL: Record<Tracker, string> = { jira: "Jira", zentao: "禅道" };
export const ticketLabel = (t: Ticket) => (t.provider === "jira" ? t.key : `禅道 #${t.key}`);
export const SCOPE_LABEL: Record<WaiverScope, string> = { finding: "仅此问题", rule: "项目内同一规则", project: "整个项目" };
export const WAIVER_LABEL: Record<WaiverState, string> = { pending: "待审批", approved: "生效中", rejected: "已驳回", expired: "已过期" };
export const VERDICT_LABEL: Record<ControlVerdict, string> = { pass: "通过", warning: "警告", fail: "不通过", manual: "需人工评估" };
export const formatDate = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 10);

export const formatTime = (seconds: number) =>
  new Date(seconds * 1000).toLocaleString("zh-CN", { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
