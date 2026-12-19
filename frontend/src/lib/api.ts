import type {
  ApiKeyInfo,
  ApprovalInfo,
  McpDiscovery,
  McpServerInfo,
  McpSessionInfo,
  McpTool,
  AppSettings,
  AuditEvent,
  Decision,
  DetectorInfo,
  EvalResult,
  ModelInfo,
  PolicyDetail,
  PolicySummary,
  PolicyVersion,
  Profile,
  ProviderInfo,
  ProviderPreset,
  Stats,
} from "./types";

const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");
const KEY_STORAGE = "aegis_console_api_key";

export function getStoredKey(): string | null {
  return localStorage.getItem(KEY_STORAGE);
}

export function setStoredKey(key: string | null): void {
  if (key) localStorage.setItem(KEY_STORAGE, key);
  else localStorage.removeItem(KEY_STORAGE);
}

export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(message: string, status: number, code = "AEG-0000", details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

type RequestOptions = Omit<RequestInit, "body"> & { body?: unknown; raw?: boolean };

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const key = getStoredKey();
  const headers = new Headers(options.headers || {});
  if (key) headers.set("Authorization", `Bearer ${key}`);
  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(options.body);
  }
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, { ...options, headers, body });
  } catch (err) {
    throw new ApiError(err instanceof Error ? err.message : "Network request failed", 0, "AEG-NET");
  }
  if (options.raw) {
    if (!response.ok) await throwFromResponse(response);
    return response as unknown as T;
  }
  const text = await response.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!response.ok) {
    const envelope = data as { error?: { code?: string; message?: string } } | null;
    const code = envelope?.error?.code || `HTTP-${response.status}`;
    const message = envelope?.error?.message || response.statusText || "Request failed";
    throw new ApiError(message, response.status, code, data);
  }
  return data as T;
}

async function throwFromResponse(response: Response): Promise<never> {
  let data: unknown = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  const envelope = data as { error?: { code?: string; message?: string } } | null;
  throw new ApiError(
    envelope?.error?.message || response.statusText || "Request failed",
    response.status,
    envelope?.error?.code || `HTTP-${response.status}`,
    data,
  );
}

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  }
  const out = search.toString();
  return out ? `?${out}` : "";
}

export const api = {
  verify: () => request<Profile>("/v1/auth/verify"),
  logout: () => request<{ ok: boolean }>("/v1/auth/logout", { method: "POST" }),
  stats: (hours = 24) => request<Stats>(`/v1/stats${qs({ hours })}`),
  threats: (limit = 50) => request<AuditEvent[]>(`/v1/threats${qs({ limit })}`),
  auditEvents: (params: {
    limit?: number;
    offset?: number;
    action?: string;
    severity?: string;
    category?: string;
    rail?: string;
    q?: string;
    hours?: number;
  }) => request<{ items: AuditEvent[]; total: number; limit: number; offset: number }>(`/v1/audit/events${qs(params)}`),
  auditEvent: (id: string) => request<AuditEvent>(`/v1/audit/events/${id}`),
  verifyChain: () => request<{ valid: boolean; checked: number; broken_at: string | null; reason: string }>("/v1/audit/verify", { method: "POST" }),
  exportAudit: async (format: "jsonl" | "csv", params: Record<string, string | number | undefined> = {}) => {
    const response = await request<Response>(`/v1/audit/export${qs({ format, ...params })}`, { raw: true });
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegis-audit-${Date.now()}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  policies: () => request<PolicySummary[]>("/v1/admin/policies"),
  policy: (id: string) => request<PolicyDetail>(`/v1/admin/policies/${id}`),
  createPolicy: (body: { name: string; description?: string; yaml?: string; publish?: boolean }) =>
    request<PolicyDetail>("/v1/admin/policies", { method: "POST", body }),
  createVersion: (policyId: string) =>
    request<PolicyVersion>(`/v1/admin/policies/${policyId}/versions`, { method: "POST" }),
  updateVersion: (policyId: string, versionId: string, yaml: string) =>
    request<PolicyVersion>(`/v1/admin/policies/${policyId}/versions/${versionId}`, { method: "PUT", body: { yaml } }),
  publishVersion: (policyId: string, versionId: string) =>
    request<{ policy: PolicySummary; version: PolicyVersion }>(`/v1/admin/policies/${policyId}/versions/${versionId}/publish`, { method: "POST" }),
  rollbackVersion: (policyId: string, versionId: string) =>
    request<{ id: string; name: string; active_version_id: string; active_version: number }>(`/v1/admin/policies/${policyId}/rollback/${versionId}`, { method: "POST" }),
  lintPolicy: (yaml: string) =>
    request<{ valid: boolean; errors: string[]; warnings: string[]; rules: number; detectors: string[] }>("/v1/admin/policies/lint", { method: "POST", body: { yaml } }),
  simulatePolicy: (
    policyId: string,
    body: { yaml?: string; policy_version_id?: string; rail?: string; text: string; context?: string; system_prompt?: string; mode?: string },
  ) => request<EvalResult>(`/v1/admin/policies/${policyId}/simulate`, { method: "POST", body }),
  diffPolicy: (policyId: string, from: string, to: string) =>
    request<{ from_version: number; to_version: number; diff: string }>(`/v1/admin/policies/${policyId}/diff${qs({ from, to })}`),

  detectors: () => request<DetectorInfo[]>("/v1/admin/detectors"),
  updateDetector: (id: string, body: { enabled?: boolean; config?: Record<string, unknown> }) =>
    request<DetectorInfo>(`/v1/admin/detectors/${id}`, { method: "PATCH", body }),
  resetDetector: (id: string) => request<{ ok: boolean }>(`/v1/admin/detectors/${id}/override`, { method: "DELETE" }),

  providers: () => request<ProviderInfo[]>("/v1/admin/providers"),
  presets: () => request<ProviderPreset[]>("/v1/admin/provider-presets"),
  createProvider: (body: Record<string, unknown>) => request<ProviderInfo>("/v1/admin/providers", { method: "POST", body }),
  updateProvider: (id: string, body: Record<string, unknown>) => request<ProviderInfo>(`/v1/admin/providers/${id}`, { method: "PATCH", body }),
  deleteProvider: (id: string) => request<{ ok: boolean }>(`/v1/admin/providers/${id}`, { method: "DELETE" }),
  testProvider: (id: string) => request<{ ok: boolean; detail: string; models: string[]; latency_ms: number }>(`/v1/admin/providers/${id}/test`, { method: "POST" }),
  providerModels: (id: string) => request<{ models: string[]; default_model: string | null }>(`/v1/admin/providers/${id}/models`),
  models: () => request<{ object: string; data: ModelInfo[] }>("/v1/models"),

  keys: () => request<ApiKeyInfo[]>("/v1/admin/keys"),
  createKey: (body: { name: string; scopes: string[]; expires_at?: string | null }) =>
    request<ApiKeyInfo>("/v1/admin/keys", { method: "POST", body }),
  revokeKey: (id: string) => request<{ ok: boolean }>(`/v1/admin/keys/${id}`, { method: "DELETE" }),

  settings: () => request<AppSettings>("/v1/admin/settings"),
  updateSettings: (body: { tenant_name?: string; app_env?: string; retention_days?: number; content_capture?: boolean; allow_payload_storage?: boolean }) =>
    request<AppSettings>("/v1/admin/settings", { method: "PATCH", body }),

  oidcConfig: () => request<{ enabled: boolean; issuer?: string; client_id?: string; login_url?: string }>("/v1/auth/oidc/config"),
  approvals: (params: { status?: string; kind?: string } = {}) => request<ApprovalInfo[]>(`/v1/admin/approvals${qs(params)}`),
  approveApproval: (id: string, reason = "") => request<ApprovalInfo>(`/v1/admin/approvals/${id}/approve`, { method: "POST", body: { reason } }),
  rejectApproval: (id: string, reason = "") => request<ApprovalInfo>(`/v1/admin/approvals/${id}/reject`, { method: "POST", body: { reason } }),

  revealPayload: (auditId: string) =>
    request<{ audit_id: string; input: string; output: string; expires_at: string | null; legal_hold: boolean }>(
      `/v1/audit/events/${auditId}/payload`,
    ),
  archiveAudit: () =>
    request<{ manifest: Record<string, unknown>; events_path: string; manifest_path: string; verified: boolean }>(
      "/v1/admin/audit/archive",
      { method: "POST" },
    ),
  archives: () => request<Record<string, unknown>[]>("/v1/admin/audit/archives"),
  verifyArchive: (archiveId: string) =>
    request<{ valid: boolean; reason: string; event_count?: number }>(`/v1/admin/audit/archives/${archiveId}/verify`),
  purgePayloads: () => request<{ ok: boolean; removed: number }>("/v1/admin/audit/purge-payloads", { method: "POST" }),
  breakerStatus: () =>
    request<{ tripped: boolean; cooldown_remaining_seconds: number; requests_in_window: number; block_ratio: number }>("/v1/admin/breaker/status"),
  breakerReset: () => request<{ ok: boolean; tripped: boolean }>("/v1/admin/breaker/reset", { method: "POST" }),
  cacheStats: () => request<{ backend: string; hits: number; misses: number; errors: number; entries: number }>("/v1/admin/cache/stats"),
  cacheClear: () => request<{ ok: boolean }>("/v1/admin/cache/clear", { method: "POST" }),

  mcpServers: () => request<McpServerInfo[]>("/v1/admin/mcp/servers"),
  createMcpServer: (body: { name: string; url: string; api_key?: string; allowed_tools?: string[]; enabled?: boolean }) =>
    request<McpServerInfo>("/v1/admin/mcp/servers", { method: "POST", body }),
  updateMcpServer: (id: string, body: Record<string, unknown>) =>
    request<McpServerInfo>(`/v1/admin/mcp/servers/${id}`, { method: "PATCH", body }),
  deleteMcpServer: (id: string) => request<{ ok: boolean }>(`/v1/admin/mcp/servers/${id}`, { method: "DELETE" }),
  discoverMcpServer: (id: string) => request<McpDiscovery>(`/v1/admin/mcp/servers/${id}/discover`, { method: "POST" }),
  pinMcpServer: (id: string) => request<McpDiscovery>(`/v1/admin/mcp/servers/${id}/pin`, { method: "POST" }),
  mcpCreateSession: (server_id: string) => request<McpSessionInfo>("/v1/mcp/sessions", { method: "POST", body: { server_id } }),
  mcpSessionTools: (sessionId: string) =>
    request<{ session_id: string; server_id: string; manifest_hash: string; drift: boolean; tools: McpTool[] }>(`/v1/mcp/sessions/${sessionId}/tools`),

  railInput: (body: Record<string, unknown>) => request<Decision>("/v1/rails/input", { method: "POST", body }),
  railOutput: (body: Record<string, unknown>) => request<Decision>("/v1/rails/output", { method: "POST", body }),
  railRetrieval: (body: Record<string, unknown>) => request<Record<string, unknown>>("/v1/rails/retrieval", { method: "POST", body }),
  railToolCall: (body: Record<string, unknown>) => request<Decision>("/v1/rails/tool-call", { method: "POST", body }),
  chat: (body: Record<string, unknown>) => request<Record<string, any>>("/v1/chat/completions", { method: "POST", body }),
};

export function wsUrl(key: string): string {
  if (API_BASE) {
    const base = API_BASE.replace(/^http:/, "ws:").replace(/^https:/, "wss:");
    return `${base}/v1/stream/events?key=${encodeURIComponent(key)}`;
  }
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/v1/stream/events?key=${encodeURIComponent(key)}`;
}

export interface StreamHandlers {
  onDelta: (text: string) => void;
  onDone: (result: { action?: string; riskScore?: number; auditId?: string; provider?: string; blocked?: boolean; error?: string }) => void;
  onError?: (message: string) => void;
}

export async function streamChat(body: Record<string, unknown>, handlers: StreamHandlers, signal?: AbortSignal): Promise<void> {
  const key = getStoredKey();
  const response = await fetch(`${API_BASE}/v1/chat/completions`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(key ? { Authorization: `Bearer ${key}` } : {}),
    },
    body: JSON.stringify({ ...body, stream: true }),
    signal,
  });
  if (!response.ok) {
    await throwFromResponse(response);
  }
  const reader = response.body?.getReader();
  if (!reader) {
    handlers.onError?.("No response stream available");
    return;
  }
  const decoder = new TextDecoder();
  let buffer = "";
  let finishReason: string | undefined;
  let blocked = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (payload === "[DONE]") {
        handlers.onDone({
          action: blocked ? "block" : undefined,
          riskScore: response.headers.get("x-aegis-risk") ? Number(response.headers.get("x-aegis-risk")) : undefined,
          provider: response.headers.get("x-aegis-provider") || undefined,
          blocked,
        });
        return;
      }
      try {
        const chunk = JSON.parse(payload);
        const choice = chunk.choices?.[0];
        const content = choice?.delta?.content;
        if (typeof content === "string" && content) handlers.onDelta(content);
        if (choice?.finish_reason) {
          finishReason = choice.finish_reason;
          if (finishReason === "content_filter") blocked = true;
        }
      } catch {
        // ignore malformed keep-alive chunks
      }
    }
  }
  handlers.onDone({
    action: blocked ? "block" : undefined,
    riskScore: response.headers.get("x-aegis-risk") ? Number(response.headers.get("x-aegis-risk")) : undefined,
    provider: response.headers.get("x-aegis-provider") || undefined,
    blocked,
  });
}
