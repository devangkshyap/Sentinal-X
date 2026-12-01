import { io, type Socket } from "socket.io-client";

const API_URL = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");
let runtimeApiKey = "";
const inFlightGets = new Map<string, Promise<Response>>();
const readCache = new Map<string, { expiresAt: number; staleUntil: number; value: unknown }>();
const READ_CACHE_TTL_MS = 60_000;
const STALE_CACHE_TTL_MS = 30 * 60_000;
const CACHE_STORAGE_PREFIX = "sentinal.apiCache.v1:";
const MAX_PERSISTED_CACHE_CHARS = 1_500_000;
let readCacheGeneration = 0;

function readStorageCacheEntry(key: string): { expiresAt: number; staleUntil: number; value: unknown } | null {
  try {
    if (typeof localStorage === "undefined") return null;
    const raw = localStorage.getItem(`${CACHE_STORAGE_PREFIX}${key}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { expiresAt?: number; staleUntil?: number; value?: unknown };
    if (!parsed || typeof parsed.staleUntil !== "number" || typeof parsed.expiresAt !== "number") {
      localStorage.removeItem(`${CACHE_STORAGE_PREFIX}${key}`);
      return null;
    }
    return { expiresAt: parsed.expiresAt, staleUntil: parsed.staleUntil, value: parsed.value };
  } catch {
    return null;
  }
}

function writeCacheEntry(key: string, value: unknown) {
  const now = Date.now();
  const entry = {
    expiresAt: now + READ_CACHE_TTL_MS,
    staleUntil: now + STALE_CACHE_TTL_MS,
    value,
  };
  readCache.set(key, entry);
  try {
    if (typeof localStorage !== "undefined") {
      const serialized = JSON.stringify(entry);
      if (serialized.length <= MAX_PERSISTED_CACHE_CHARS) {
        localStorage.setItem(`${CACHE_STORAGE_PREFIX}${key}`, serialized);
      }
    }
  } catch {
    // Ignore storage quota or serialization errors; in-memory cache remains active.
  }
}

function getFreshOrStaleCacheEntry(key: string): { expiresAt: number; staleUntil: number; value: unknown } | null {
  let cached = readCache.get(key) || null;
  if (!cached) {
    cached = readStorageCacheEntry(key);
    if (cached) readCache.set(key, cached);
  }
  if (!cached) return null;
  if (cached.staleUntil <= Date.now()) {
    readCache.delete(key);
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.removeItem(`${CACHE_STORAGE_PREFIX}${key}`);
      }
    } catch {
      // Ignore storage errors.
    }
    return null;
  }
  return cached;
}

export function clearApiReadCache() {
  readCacheGeneration += 1;
  readCache.clear();
  inFlightGets.clear();
  try {
    if (typeof localStorage !== "undefined") {
      const keysToRemove: string[] = [];
      for (let index = 0; index < localStorage.length; index += 1) {
        const key = localStorage.key(index);
        if (key && key.startsWith(CACHE_STORAGE_PREFIX)) keysToRemove.push(key);
      }
      keysToRemove.forEach(key => localStorage.removeItem(key));
    }
  } catch {
    // Ignore storage errors.
  }
}

export function peekApiReadCache<T>(path: string): T | null {
  const cached = getFreshOrStaleCacheEntry(path);
  return cached ? (cached.value as T) : null;
}

export const setRuntimeApiKey = (value: string) => {
  if (runtimeApiKey !== value) clearApiReadCache();
  runtimeApiKey = value;
};

const currentApiKey = () => runtimeApiKey;
const BACKEND_UNAVAILABLE_MESSAGE = API_URL
  ? `Cannot reach the Sentinal backend at ${API_URL}. Start it from the backend folder with: python api_server.py`
  : "Cannot reach the Sentinal backend. Start the project with: .\\dev.ps1";

export type DashboardSummary = {
  generated_at: string;
  totals: {
    scans: number;
    findings: number;
    unique_findings: number;
    total_occurrences: number;
    confirmed_vulnerabilities: number;
    suspected_findings: number;
    findings_requiring_review: number;
    security_observations: number;
    rejected_findings: number;
    affected_assets: number;
    completed_scans: number;
    running_scans: number;
    failed_scans: number;
    queued_scans: number;
  };
  severity_distribution: Record<string, number>;
  validation_status_distribution: Record<string, number>;
  url_coverage?: {
    discovered_url_count: number;
    eligible_url_count: number;
    attempted_url_count: number;
    navigated_url_count: number;
    successfully_tested_url_count: number;
    skipped_url_count: number;
    failed_url_count: number;
    eligible_testing_coverage_percent: number;
  };
  module_execution?: {
    statuses: Record<string, number>;
    timeout_count: number;
    failure_count: number;
  };
  overall_assessment_status?: string;
  risk_assessment: {
    security_score?: number | null;
    overall_risk?: string;
    risk_level?: string;
    risk_distribution?: Record<string, number>;
    top_risks?: Array<Record<string, unknown>>;
  } | null;
  scan_type_distribution: Array<{ type: string; count: number }>;
  scan_engine_counts: Record<string, number>;
  nuclei: {
    available: boolean;
    scans: number;
    findings: number;
  };
  scan_trend: {
    period_days: number;
    buckets: Array<{ date: string; scan_count: number; finding_count: number }>;
    has_history: boolean;
  };
  recent_scans: Array<{
    scan_id: string;
    target: string;
    status: string;
    type: string;
    profile: string;
    started_at: string;
    completed_at: string;
    finding_count: number;
    security_score?: number | null;
    report_ready: boolean;
    duration_seconds?: number | null;
    source_type?: string | null;
    repository?: string;
  }>;
  top_vulnerabilities: FindingRecord[];
  attack_surface: {
    total_targets: number;
    domains: number;
    subdomains: number;
    endpoints: number;
    apis: number;
    forms: number;
    websocket_endpoints: number;
    technologies: number;
    findings: number;
    critical_exposure: number;
    scans: number;
    targets: Array<{ target: string; type: string; status: string; scan_id: string }>;
  };
  compliance: {
    framework_count: number;
    assessed_frameworks: number;
    failed_controls: number;
    partial_controls: number;
    finding_linked: boolean;
    status: string;
  };
  ai: {
    status: string;
    model: string;
    insights: Array<Record<string, unknown>>;
  };
  system_health: {
    database: string;
    backend_api: string;
    scanner_engine: string;
    nuclei: string;
    semgrep: string;
    ai_assistant: string;
  };
  capabilities: { scan_profiles: string[]; sast: boolean; nuclei: boolean };
};

export type ScanStatus = {
  scan_id: string;
  status: string;
  current_stage?: string;
  current_phase?: string;
  warnings?: string[];
  event_seq?: number;
  target: string;
  mode?: string;
  scan_type?: string;
  profile?: string;
  started_at?: string;
  completed_at?: string;
  total_vulnerabilities?: number;
  severity?: Record<string, number>;
  report_ready?: boolean;
  error?: string;
  scanner_engines?: string[];
  url_telemetry?: URLTelemetry;
  raw_secprobebe_finding_count?: number;
  raw_secprobe_finding_count?: number;
  raw_nuclei_finding_count?: number;
  nuclei_summary?: {
    enabled?: boolean;
    available?: boolean;
    version?: string;
    raw_count?: number;
    findings?: number;
    errors?: string[];
  };
  source_type?: "github" | "local";
  repository?: string;
  repository_metadata?: {
    source_type?: string;
    repository_url?: string;
    repository?: string;
    branch?: string;
    commit?: string;
    files_scanned?: string;
    repository_size_bytes?: string;
  };
};

export type URLTelemetry = {
  discovered_url_count?: number;
  attempted_url_count?: number;
  navigated_url_count?: number;
  successfully_tested_url_count?: number;
  skipped_url_count?: number;
  failed_url_count?: number;
  partial_failure_url_count?: number;
  skip_reasons?: Record<string, number>;
  failure_reasons?: Record<string, number>;
  check_outcomes?: Record<string, Record<string, {
    attempted: number;
    completed: number;
    failed: number;
    failure_reasons: Record<string, number>;
  }>>;
  definitions?: Record<string, string>;
};

export type FindingRecord = Record<string, unknown> & {
  finding_id?: string;
  id?: string;
  type?: string;
  title?: string;
  vuln_type?: string;
  severity?: string;
  url?: string;
  target_url?: string;
  normalized_endpoint?: string;
  method?: string;
  param?: string;
  parameter_name?: string;
  description?: string;
  evidence?: unknown;
  discovery_evidence?: unknown;
  remediation?: string;
  cwe?: string | number;
  owasp?: string;
  owasp_category?: string;
  cvss_score?: number | null;
  cvss_vector?: string;
  cvss_assessment_status?: string;
  cvss_assessment_reason?: string;
  validation_status?: string;
  finding_status?: string;
  occurrence_count?: number;
  risk_score?: number;
  risk_level?: string;
  priority?: string;
  risk_factors?: Record<string, unknown>;
  fingerprint?: string;
  scan_id?: string;
  ai_analysis?: AIAnalysis;
};

export type AIAnalysis = {
  status: "available" | "disabled" | "unavailable" | "not_requested";
  reason?: string;
  cache_key?: string;
  summary?: string;
  technical_explanation?: string;
  business_impact?: string;
  exploit_scenario?: string;
  remediation?: string;
  developer_fix?: string;
  validation_steps?: string[];
  references?: string[];
  false_positive_assessment?: string;
  ai_confidence?: number;
  executive_summary?: string;
  security_posture?: string;
  key_risks?: string[];
  recommended_actions?: string[];
  priority_actions?: string[];
  overall_observations?: string[];
};

export type AIAnalystStatus = {
  status: "disabled" | "ready" | "error";
  enabled: boolean;
  reason?: string;
  model?: string;
  provider?: "gemini" | "ollama";
};

export type AIReportAnswer = {
  status: "available" | "disabled" | "unavailable";
  reason?: string;
  answer_source?: "ollama" | "saved_evidence";
  answer?: string;
  supporting_findings?: string[];
  limitations?: string;
  recorded_cvss?: Array<{
    finding_name: string;
    score: number;
    severity: string;
    vector: string;
    components: Array<{ metric: string; value: string }>;
  }>;
};

export type AIAnalysisResponse = AIAnalysis & {
  finding?: {
    fingerprint?: string;
    finding_id?: string;
    ai_analysis: AIAnalysis;
  };
};

export type RiskAssessment = {
  security_score: number | null;
  overall_risk: string;
  risk_distribution: Record<string, number>;
  priority_distribution: Record<string, number>;
  top_risks: Array<{
    finding_id?: string;
    finding_name: string;
    risk_score: number;
    risk_level: string;
    priority: string;
    severity?: string;
    cvss_score?: number | null;
    occurrence_count?: number;
  }>;
  score_breakdown: Record<string, unknown>;
};

export type IntegrationsStatus = {
  encryption_configured: boolean;
  github: {
    status: "connected" | "configured" | "disconnected" | "configuration_required";
    credential_source: "encrypted_store" | "server_environment" | null;
    identity: string | null;
  };
  webhook: {
    status: "connected" | "configured" | "disconnected";
    configuration_required?: boolean;
    events: string[];
    timeout_seconds: number;
    retries: number;
    last_delivery: null | {
      ok: boolean;
      status_code: number | null;
      attempts: number;
      event: string;
      timestamp: string;
    };
  };
};

export type GitHubRepositoryInfo = {
  repository: {
    full_name: string;
    description: string;
    default_branch: string;
    private: boolean;
    html_url: string;
    updated_at: string;
  };
  commits: Array<{
    sha: string;
    message: string;
    author: string;
    date: string;
    url: string;
  }>;
};

export type ScanOverview = {
  service?: { status?: string; name?: string };
  active_scans?: {
    total?: number;
    status_counts?: Record<string, number>;
    recent?: ScanStatus[];
  };
  totals?: {
    scans?: number;
    completed_scans?: number;
    failed_scans?: number;
    running_scans?: number;
    findings?: number;
  };
  risk?: { severity?: Record<string, number>; total_findings?: number };
};

export type ScanDetail = ScanStatus & {
  events?: ScanProgressEvent[];
  findings?: FindingRecord[];
  canonical_findings?: FindingRecord[];
  ai_analysis?: AIAnalysis;
  urls?: string[];
  forms?: Array<Record<string, unknown>>;
  endpoints?: Array<Record<string, unknown>>;
  websockets?: Array<Record<string, unknown>>;
  summary?: Record<string, unknown>;
  module_metrics?: Record<string, {
    status?: string;
    execution_count?: number;
    started_at?: string;
    completed_at?: string;
    duration_seconds?: number;
    findings?: number;
    findings_generated?: number;
    errors?: number;
    timeouts?: number;
    timed_out?: boolean;
    skipped_reason?: string;
  }>;
  scan_performance?: Record<string, unknown> & {
    total_scan_seconds?: number;
    http_request_count?: number;
    max_concurrent_requests?: number;
    browser_launch_count?: number;
    api_request_count?: number;
    stage_seconds?: Record<string, number>;
    url_telemetry?: URLTelemetry;
  };
  api_imports?: Record<string, unknown>;
  nuclei_summary?: ScanStatus["nuclei_summary"];
  risk_assessment?: RiskAssessment;
  attack_paths?: AttackPath[];
  last_heartbeat_at?: string;
};

export type AttackSurfaceNode = Record<string, unknown> & {
  id: string;
  type: string;
  label: string;
  value?: string;
  scan_id: string;
  severity?: string;
};

export type AttackSurfaceSnapshot = {
  nodes: AttackSurfaceNode[];
  graph_nodes: AttackSurfaceNode[];
  relationships: Array<{
    source: string;
    target: string;
    type: string;
    label: string;
  }>;
  summary: {
    total_targets: number;
    domains: number;
    subdomains: number;
    endpoints: number;
    apis: number;
    forms: number;
    websocket_endpoints: number;
    technologies: number;
    findings: number;
    critical_exposure: number;
    scans: number;
  };
  filters: {
    targets: string[];
    scans: string[];
    types: string[];
    severities: string[];
    technologies: string[];
  };
  generated_at: string;
};

export type AttackPath = {
  path_id: string;
  title: string;
  description?: string;
  entry_point?: { url?: string; method?: string; parameter?: string };
  nodes?: Array<{ node_id?: string; type?: string; label?: string }>;
  finding_ids?: string[];
  evidence?: Array<{ finding_id?: string; excerpt?: string; source_engine?: string }>;
  status?: string;
  confidence?: number;
  risk_score?: number | null;
  risk_level?: string;
  priority?: string;
  impact?: string;
  remediation_summary?: string;
};

export type ThreatMapNode = {
  id: string;
  type: "target" | "domain" | "host" | "service" | "endpoint" | "finding";
  label: string;
  value?: string;
  scan_id?: string;
  severity?: string;
  risk_score?: number;
  url?: string;
};

export type ThreatMapRelationship = {
  source: string;
  target: string;
  type: string;
  label?: string;
};

export type ThreatMapData = {
  targets: ThreatMapNode[];
  hosts: ThreatMapNode[];
  services: ThreatMapNode[];
  endpoints: ThreatMapNode[];
  findings: ThreatMapNode[];
  relationships: ThreatMapRelationship[];
  count: number;
  generated_at?: string;
  scan_count?: number;
};

export type ScanDiffReport = {
  scan_id: string;
  baseline_scan_id: string | null;
  target: string;
  baseline_started_at: string | null;
  candidate_started_at: string | null;
  summary: {
    new_count: number;
    resolved_count: number;
    persistent_count: number;
  };
  new_findings: FindingRecord[];
  resolved_findings: FindingRecord[];
  persistent_findings: FindingRecord[];
  message?: string;
};

export type ComplianceStatus =
  | "PASS"
  | "FAIL"
  | "PARTIAL"
  | "NOT_ASSESSED"
  | "POTENTIAL_CONTROL_GAP"
  | "PARTIAL_ASSESSMENT"
  | "PARTIALLY_ASSESSED"
  | "EVIDENCE_IDENTIFIED";

export type ComplianceAffectedFinding = {
  finding_id: string;
  fingerprint: string;
  title: string;
  severity: string;
  cwe: string;
  owasp: string;
  url: string;
  evidence: string;
  remediation: string;
};

export type ComplianceControl = {
  framework_id: string;
  control_id: string;
  control: string;
  description: string;
  status: ComplianceStatus;
  severity: string;
  affected_findings: ComplianceAffectedFinding[];
};

export type ComplianceFramework = {
  id: string;
  name: string;
  mapping_status: "IMPLEMENTED" | "PARTIAL_IMPLEMENTATION" | "NOT_IMPLEMENTED";
  coverage_note?: string;
  overall_status: ComplianceStatus;
  controls_assessed: number;
  potential_control_gaps?: number;
  partial_assessments?: number;
  passed: number;
  failed: number;
  partial: number;
  not_assessed: number;
  message: string;
  controls: ComplianceControl[];
};

export type ComplianceReport = {
  scan_id: string;
  target: string;
  finding_count: number;
  frameworks: ComplianceFramework[];
};

export type ScanProgressEvent = {
  scan_id: string;
  message: string;
  type: string;
  seq?: number;
  stage?: string;
  timestamp: string;
  workflow_id?: string;
  workflow_name?: string;
  workflow_status?: string;
  workflow_step_index?: number;
  workflow_step_total?: number;
  workflow_step_status?: string;
  workflow_step_name?: string;
  url_telemetry?: URLTelemetry;
};

export function scanProgressPhase(
  event: ScanProgressEvent,
): "started" | "completed" | "failed" | null {
  const message = event.message.trim();
  if (/^(?:Scan complete!|SAST complete\b)/i.test(message)) return "completed";
  if (/^(?:Error:|SAST error:)/i.test(message)) return "failed";
  if (/^(?:Starting scan of\b|Starting SAST scan:)/i.test(message)) return "started";
  return null;
}

export type ScanCreated = { scan_id: string; status: string; message?: string };
export type WorkflowStep = {
  name: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS";
  url: string;
  headers?: Record<string, unknown>;
  params?: Record<string, unknown>;
  body?: unknown;
  json?: unknown;
  body_format?: "json" | "graphql" | "xml" | "form";
  extract?: Record<string, unknown>;
  assertions?: Array<Record<string, unknown>>;
  safe?: boolean;
};
export type WorkflowDefinition = {
  workflow_id: string;
  tenant_id?: string;
  type: "sequence";
  name: string;
  continue_on_error?: boolean;
  steps: WorkflowStep[];
  created_at?: string;
  updated_at?: string;
};
export type WorkflowProgress = {
  type?: string;
  message?: string;
  scan_id?: string;
  workflow_id?: string;
  workflow_name?: string;
  workflow_status?: string;
  workflow_step_index?: number;
  workflow_step_total?: number;
  workflow_step_status?: string;
  workflow_step_name?: string;
  timestamp?: string;
};
export type WorkflowHistoryItem = {
  scan_id: string;
  workflow_id: string;
  workflow_name: string;
  target: string;
  status: string;
  workflow_status: string;
  started_at: string;
  completed_at: string;
  total_vulnerabilities?: number | null;
  workflow_progress?: WorkflowProgress | null;
  workflow_results?: Array<Record<string, unknown>>;
  error?: string;
};
export type NucleiStatus = { ok?: boolean; version?: string; error?: string };
export type NucleiRunResult = {
  ok?: boolean;
  available?: boolean;
  raw_count?: number;
  findings?: FindingRecord[];
  errors?: string[];
  scan_id?: string;
};

export class ApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = "ApiError";
  }
}

async function readErrorDetail(response: Response): Promise<string> {
  const contentType = response.headers.get("content-type") || "";

  try {
    if (contentType.includes("application/json")) {
      const body = await response.clone().json() as { error?: string; message?: string; detail?: string };
      const detail = body.error || body.message || body.detail;
      if (detail) return String(detail);
    }

    const plainText = await response.clone().text();
    const trimmed = plainText.trim();
    if (trimmed) {
      const strippedHtml = trimmed.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      if (strippedHtml) return strippedHtml;
      return trimmed;
    }
  } catch {
    // The backend may reject the request before returning a useful payload.
  }

  return response.statusText || `Backend request failed (${response.status}).`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method || "GET").toUpperCase();
  const deduplicate = !init || (
    method === "GET"
    && !init.body
    && !init.headers
  );
  const cacheable = deduplicate
    && method === "GET"
    && path !== "/api/overview"
    && path !== "/api/ai/status"
    && !path.startsWith("/api/scan/");
  if (method !== "GET") clearApiReadCache();
  const cacheGeneration = readCacheGeneration;
  if (cacheable) {
    const cached = getFreshOrStaleCacheEntry(path);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.value as T;
    }
  }

  let responsePromise = deduplicate ? inFlightGets.get(path) : undefined;
  if (!responsePromise) {
    responsePromise = fetch(`${API_URL}${path}`, {
      ...init,
      headers: {
        ...(init?.body && !(init.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
        ...(currentApiKey() ? { "X-API-KEY": currentApiKey() } : {}),
        ...init?.headers,
      },
    }).catch(() => {
      throw new ApiError(BACKEND_UNAVAILABLE_MESSAGE);
    });
    if (deduplicate) {
      inFlightGets.set(path, responsePromise);
      void responsePromise.then(
        () => {
          if (inFlightGets.get(path) === responsePromise) inFlightGets.delete(path);
        },
        () => {
          if (inFlightGets.get(path) === responsePromise) inFlightGets.delete(path);
        },
      );
    }
  }

  const response = deduplicate
    ? (await responsePromise).clone()
    : await responsePromise;
  if (!response.ok) {
    const detail = await readErrorDetail(response);
    throw new ApiError(detail, response.status);
  }
  const result = await response.json() as T;
  if (deduplicate && method === "GET" && cacheGeneration === readCacheGeneration) {
    writeCacheEntry(path, result);
  }
  return result;
}

export const api = {
  integrationsStatus: () =>
    request<IntegrationsStatus>("/api/integrations/status"),
  connectGitHub: (token: string) =>
    request<{ status: string; login: string }>("/api/integrations/github/connect", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  disconnectGitHub: () =>
    request<{ status: string }>("/api/integrations/github/connect", {
      method: "DELETE",
    }),
  testGitHub: () =>
    request<{ status: string; login: string }>("/api/integrations/github/test", {
      method: "POST",
    }),
  githubRepository: (repository: string) =>
    request<GitHubRepositoryInfo>(
      `/api/integrations/github/repository?repository=${encodeURIComponent(repository)}`,
    ),
  connectWebhook: (payload: {
    url: string;
    secret: string;
    events: string[];
    timeout_seconds: number;
    retries: number;
  }) =>
    request<{ status: string; events: string[] }>(
      "/api/integrations/webhook/connect",
      { method: "POST", body: JSON.stringify(payload) },
    ),
  disconnectWebhook: () =>
    request<{ status: string }>("/api/integrations/webhook/connect", {
      method: "DELETE",
    }),
  testWebhook: () =>
    request<{ status: string; attempts: number; http_status: number }>(
      "/api/integrations/webhook/test",
      { method: "POST" },
    ),
  createTerminalSession: () =>
    request<{
      session_id: string;
      status: string;
      workspace: string;
      expires_in_seconds: number;
      network_mode: "disabled" | "restricted";
      allowed_target_count: number;
    }>(
      "/api/terminal/sessions",
      { method: "POST" },
    ),
  terminateTerminalSession: (sessionId: string) =>
    request<{ session_id: string; status: string }>(
      `/api/terminal/sessions/${encodeURIComponent(sessionId)}`,
      { method: "DELETE" },
    ),
  health: () => request<{ status?: string }>("/health"),
  overview: () => request<ScanOverview>("/api/overview"),
  dashboardSummary: (days = 30) =>
    request<DashboardSummary>(`/api/dashboard/summary?days=${days}`),
  recentReports: (limit?: number) => {
    const query = limit === undefined ? "" : `?limit=${encodeURIComponent(String(limit))}`;
    return request<{ scans: ScanStatus[] }>(`/api/reports/recent${query}`);
  },
  attackSurface: (filters: {
    target?: string;
    type?: string;
    severity?: string;
    scan_id?: string;
    technology?: string;
  } = {}) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value) query.set(key, value);
    }
    return request<AttackSurfaceSnapshot>(
      `/api/attack-surface${query.size ? `?${query.toString()}` : ""}`,
    );
  },
  nucleiStatus: () => request<NucleiStatus>("/api/integrations/nuclei/status"),
  runNuclei: (payload: {
    scan_id: string;
    severity: string[];
    policy_profile: "safe";
    policy_acknowledged: boolean;
    allow_private_targets: false;
  }) =>
    request<NucleiRunResult>("/api/integrations/nuclei/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  createScan: (payload: {
    url: string;
    depth: number;
    timeout: number;
    nuclei?: boolean;
    safety_mode: "safe" | "lab";
    allow_private_targets?: boolean;
    profile?: "quick" | "standard" | "deep" | "api" | "full";
    sequence_workflows?: Array<Record<string, unknown>>;
    auth?: Record<string, unknown>;
    workflow_id?: string;
    workflow_variables?: Record<string, unknown>;
  }) =>
    request<ScanCreated>("/api/scan", { method: "POST", body: JSON.stringify(payload) }),
  workflows: () => request<{ workflows: WorkflowDefinition[] }>("/api/workflows"),
  createWorkflow: (payload: Omit<WorkflowDefinition, "workflow_id" | "tenant_id" | "created_at" | "updated_at">) =>
    request<{ workflow: WorkflowDefinition }>("/api/workflows", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateWorkflow: (workflowId: string, payload: Omit<WorkflowDefinition, "workflow_id" | "tenant_id" | "created_at" | "updated_at">) =>
    request<{ workflow: WorkflowDefinition }>(`/api/workflows/${encodeURIComponent(workflowId)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteWorkflow: (workflowId: string) =>
    request<{ workflow_id: string; status: string }>(`/api/workflows/${encodeURIComponent(workflowId)}`, {
      method: "DELETE",
    }),
  workflowHistory: () => request<{ history: WorkflowHistoryItem[] }>("/api/workflows/history"),
  runWorkflow: (workflowId: string, payload: {
    url: string;
    depth: number;
    timeout: number;
    safety_mode: "safe" | "lab";
    allow_private_targets: boolean;
    profile: "quick" | "standard" | "deep" | "api" | "full";
    workflow_variables: Record<string, unknown>;
    auth?: Record<string, unknown>;
  }) =>
    request<ScanCreated>("/api/scan", {
      method: "POST",
      body: JSON.stringify({ ...payload, workflow_id: workflowId }),
    }),
  createApiScan: (form: FormData) =>
    request<ScanCreated>("/api/api/scan", { method: "POST", body: form }),
  createSastScan: (payload: {
    source_type: "github" | "local";
    repository?: string;
    branch?: string;
    local_path?: string;
  }) =>
    request<ScanCreated>("/api/scan/repo", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  attackPaths: (scanId: string) =>
    request<{ scan_id: string; attack_paths: AttackPath[]; count: number }>(
      `/api/scan/${encodeURIComponent(scanId)}/attack-paths`,
    ),
  threatMap: (params?: Record<string, string | number | undefined>) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params || {})) {
      if (value !== undefined && value !== null && value !== "") query.set(key, String(value));
    }
    const suffix = query.size ? `?${query.toString()}` : "";
    return request<ThreatMapData>(`/api/threat-map${suffix}`);
  },
  scan: (scanId: string) => request<ScanDetail>(`/api/scan/${encodeURIComponent(scanId)}`),
  scanRisk: (scanId: string) =>
    request<RiskAssessment & { scan_id: string }>(`/api/scan/${encodeURIComponent(scanId)}/risk`),
  scanCompliance: (scanId: string) =>
    request<ComplianceReport>(`/api/scan/${encodeURIComponent(scanId)}/compliance`),
  scanDiff: (scanId: string, baselineScanId?: string) => {
    const query = baselineScanId ? `?baseline_scan_id=${encodeURIComponent(baselineScanId)}` : "";
    return request<ScanDiffReport>(`/api/scan/${encodeURIComponent(scanId)}/diff${query}`);
  },
  updateFindingStatus: (
    findingId: string,
    status: "open" | "triaged" | "fixed" | "false_positive" | "risk_accepted",
  ) =>
    request<{ status: string; finding_id: string; new_status: string }>(
      `/api/v1/findings/${encodeURIComponent(findingId)}/status`,
      {
        method: "PATCH",
        body: JSON.stringify({ status }),
      },
    ),
  aiAnalystStatus: () => request<AIAnalystStatus>("/api/ai/status"),
  updateAIAnalystConfig: (enabled: boolean) =>
    request<AIAnalystStatus>("/api/ai/config", {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    }),
  analyzeFinding: (scanId: string, findingFingerprint: string) =>
    request<AIAnalysisResponse>(
      `/api/scan/${encodeURIComponent(scanId)}/ai/analyze`,
      {
        method: "POST",
        body: JSON.stringify({ finding_fingerprint: findingFingerprint }),
      },
    ),
  analyzeScan: (scanId: string) =>
    request<AIAnalysisResponse>(
      `/api/scan/${encodeURIComponent(scanId)}/ai/analyze`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  askAIReportQuestion: (scanId: string, question: string) =>
    request<AIReportAnswer>(
      `/api/scan/${encodeURIComponent(scanId)}/ai/ask`,
      { method: "POST", body: JSON.stringify({ question }) },
    ),
  scanAI: (scanId: string) =>
    request<{
      scan_id: string;
      ai_analysis: AIAnalysis;
      findings: Array<{
        fingerprint?: string;
        finding_id?: string;
        ai_analysis: AIAnalysis;
      }>;
    }>(`/api/scan/${encodeURIComponent(scanId)}/ai`),
  findings: async (maxItems?: number) => {
    const cacheKey = `__findings__:${maxItems ?? "all"}`;
    const cacheGeneration = readCacheGeneration;
    const cached = getFreshOrStaleCacheEntry(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.value as FindingRecord[];
    }
    const all: FindingRecord[] = [];
    let page = 1;
    let hasNext = true;
    const pageSize = maxItems === undefined
      ? 200
      : Math.min(Math.max(1, Math.floor(maxItems)), 200);
    while (hasNext) {
      const result = await request<{
        data: FindingRecord[];
        pagination: { has_next: boolean };
      }>(`/api/v1/findings?page=${page}&limit=${pageSize}`);
      all.push(...result.data);
      hasNext = result.pagination.has_next
        && (maxItems === undefined || all.length < maxItems);
      page += 1;
    }
    if (cacheGeneration === readCacheGeneration) {
      writeCacheEntry(cacheKey, all);
    }
    return all;
  },
  scanFindings: (scanId: string) =>
    request<{ findings: FindingRecord[]; count: number }>(`/api/corpus/${encodeURIComponent(scanId)}/findings`),
  download: async (
    scanId: string,
    format: "pdf" | "json" | "sarif" | "junit",
    profile: "technical" | "executive" = "technical",
  ) => {
    const encodedScanId = encodeURIComponent(scanId);
    const route = format === "pdf"
      ? `download/${encodedScanId}${profile === "executive" ? "?profile=executive" : ""}`
      : format === "json"
        ? `download-json/${encodedScanId}`
        : `download/${encodedScanId}/${format}`;
    let response: Response;
    try {
      response = await fetch(`${API_URL}/api/${route}`, {
        headers: currentApiKey() ? { "X-API-KEY": currentApiKey() } : {},
      });
    } catch {
      throw new ApiError(BACKEND_UNAVAILABLE_MESSAGE);
    }
    if (!response.ok) {
      let detail = `Report download failed (${response.status}).`;
      try {
        const body = await response.json() as { error?: string; message?: string };
        detail = body.error || body.message || detail;
      } catch {
        // Keep the HTTP status message when the backend response is not JSON.
      }
      throw new ApiError(detail, response.status);
    }
    const blob = await response.blob();
    const disposition = response.headers.get("content-disposition") || "";
    const filename = disposition.match(/filename="?([^";]+)"?/i)?.[1] || `scan-${scanId}.${format}`;
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  },
};

export function connectTerminal(): Socket {
  return io(API_URL, {
    transports: ["websocket", "polling"],
    auth: currentApiKey() ? { api_key: currentApiKey() } : {},
    reconnection: false,
  });
}

export function mergeScanEvents(
  existing: ScanProgressEvent[],
  incoming: ScanProgressEvent,
  limit = 100,
): ScanProgressEvent[] {
  const filtered = existing.filter(item => {
    if (incoming.seq != null && item.seq != null) {
      return item.seq !== incoming.seq;
    }
    return item.timestamp !== incoming.timestamp || item.type !== incoming.type || item.message !== incoming.message;
  });
  const combined = [...filtered, incoming];
  combined.sort((left, right) => {
    if (left.seq != null && right.seq != null) return left.seq - right.seq;
    return String(left.timestamp || "").localeCompare(String(right.timestamp || ""));
  });
  return combined.slice(-limit);
}

type ProgressSubscription = {
  onProgress: (event: ScanProgressEvent) => void;
  onConnection: (connected: boolean) => void;
};

let sharedProgressSocket: Socket | null = null;
let sharedProgressConnected = false;
const progressSubscriptions = new Set<ProgressSubscription>();

function ensureSharedProgressSocket(): Socket {
  if (sharedProgressSocket) return sharedProgressSocket;
  const socket = io(API_URL, {
    transports: ["websocket", "polling"],
    reconnection: true,
    reconnectionDelay: 1000,
    reconnectionDelayMax: 5000,
    extraHeaders: currentApiKey() ? { "X-API-KEY": currentApiKey() } : undefined,
  });
  socket.on("connect", () => {
    sharedProgressConnected = true;
    progressSubscriptions.forEach(sub => sub.onConnection(true));
  });
  socket.on("disconnect", () => {
    sharedProgressConnected = false;
    progressSubscriptions.forEach(sub => sub.onConnection(false));
  });
  socket.on("connect_error", () => {
    sharedProgressConnected = false;
    progressSubscriptions.forEach(sub => sub.onConnection(false));
  });
  socket.on("backend_status", (event: { status?: string }) => {
    sharedProgressConnected = event.status === "connected";
    progressSubscriptions.forEach(sub => sub.onConnection(sharedProgressConnected));
  });
  socket.on("scan_progress", event => {
    if (
      event?.type === "complete"
      || event?.type === "failed"
      || event?.type === "cancelled"
      || event?.type === "error"
      || event?.type === "finding"
      || scanProgressPhase(event)
    ) {
      clearApiReadCache();
    }
    progressSubscriptions.forEach(sub => sub.onProgress(event));
  });
  sharedProgressSocket = socket;
  return socket;
}

export function connectProgress(
  onProgress: (event: ScanProgressEvent) => void,
  onConnection: (connected: boolean) => void,
): { disconnect: () => void } | null {
  const subscription: ProgressSubscription = { onProgress, onConnection };
  progressSubscriptions.add(subscription);
  const socket = ensureSharedProgressSocket();
  if (socket.connected || sharedProgressConnected) {
    sharedProgressConnected = true;
    onConnection(true);
  }
  return {
    disconnect: () => {
      progressSubscriptions.delete(subscription);
    },
  };
}

export function findingName(finding: FindingRecord): string {
  return String(finding.title || finding.type || finding.vuln_type || finding.name || "Finding");
}

export function findingId(finding: FindingRecord): string {
  return String(finding.finding_id || finding.id || finding._id || "");
}

export function fieldText(value: unknown): string {
  if (typeof value === "string" || typeof value === "number") return String(value);
  if (value == null) return "";
  if (Array.isArray(value)) return value.map(fieldText).filter(Boolean).join(", ");
  return JSON.stringify(value);
}

export function findingUrl(finding: FindingRecord): string {
  return fieldText(finding.url || finding.target_url || finding.normalized_endpoint);
}

export function findingParameter(finding: FindingRecord): string {
  return fieldText(finding.param || finding.parameter_name);
}

export function findingEvidence(finding: FindingRecord): string {
  return fieldText(finding.evidence || finding.discovery_evidence);
}

export function findingOwasp(finding: FindingRecord): string {
  return fieldText(finding.owasp || finding.owasp_category);
}
