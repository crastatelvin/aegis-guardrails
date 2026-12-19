export type Severity = "none" | "low" | "medium" | "high" | "critical";
export type Action =
  | "allow"
  | "flag"
  | "redact"
  | "block"
  | "replace"
  | "require_approval"
  | "fallback"
  | "drop"
  | "quarantine"
  | "terminate_session";

export interface Finding {
  detector: string;
  detector_version: string;
  label: string;
  category?: string | null;
  score: number;
  severity: Severity;
  detail: string;
  spans: [number, number][];
  layer: string;
  degraded?: boolean;
  latency_ms?: number;
  metadata?: Record<string, unknown>;
}

export interface Decision {
  request_id: string;
  trace_id: string;
  rail: string;
  action: Action;
  risk_score: number;
  severity: Severity;
  categories: string[];
  findings: Finding[];
  reason: string;
  transformed: Record<string, unknown>;
  fail_mode_used?: string | null;
  degraded: boolean;
  policy_id?: string | null;
  policy_name?: string | null;
  policy_version?: string | null;
  latency_ms: Record<string, unknown>;
  timestamp: string;
  audit_id?: string | null;
  model?: string | null;
  provider?: string | null;
  usage?: Record<string, unknown>;
  metadata: Record<string, unknown>;
  approval_id?: string;
}

export interface Stats {
  total_requests: number;
  threats_detected: number;
  blocked: number;
  redacted: number;
  flagged: number;
  allowed: number;
  block_rate: number;
  threat_rate: number;
  avg_latency_ms: number;
  requests_by_hour: { hour: string; requests: number; threats: number; blocked: number; avg_latency_ms: number }[];
  by_type: Record<string, number>;
  by_action: Record<string, number>;
  by_severity: Record<string, number>;
  latency_series: { hour: string; avg_latency_ms: number }[];
}

export interface AuditEvent {
  id: string;
  tenant_id: string;
  app_id: string;
  ts: string;
  request_id: string;
  trace_id: string;
  rail: string;
  action: Action;
  severity: Severity;
  risk_score: number;
  categories: string[];
  findings: Finding[];
  reason: string;
  policy_name?: string | null;
  policy_version?: string | null;
  provider?: string | null;
  model?: string | null;
  latency_ms: Record<string, unknown>;
  fail_mode?: string | null;
  input_preview?: string | null;
  output_preview?: string | null;
  prev_hash?: string | null;
  hash?: string | null;
  metadata: Record<string, unknown>;
}

export interface Profile {
  key_id: string;
  name: string;
  tenant_id: string;
  app_id: string;
  scopes: string[];
  env: string;
  is_admin: boolean;
  tenant: { id: string; name: string; slug: string } | null;
  app: { id: string; name: string; env: string } | null;
  version: string;
  runtime_env: string;
  auth_method?: string;
  features?: FeatureFlags;
}

export interface FeatureFlags {
  require_policy_approval: boolean;
  oidc_enabled: boolean;
  scim_enabled: boolean;
  payload_store_enabled: boolean;
  cache_enabled: boolean;
  breaker_enabled: boolean;
}

export interface PolicySummary {
  id: string;
  name: string;
  description: string;
  status: string;
  active_version_id: string | null;
  active_version: number | null;
  active_sha256: string | null;
  version_count: number;
  created_at: string;
  updated_at: string;
}

export interface PolicyVersion {
  id: string;
  policy_id: string;
  version: number;
  yaml: string;
  status: string;
  sha256: string;
  created_by: string;
  created_at: string;
  published_at: string | null;
}

export interface PolicyDetail extends PolicySummary {
  versions: PolicyVersion[];
}

export interface DetectorInfo {
  id: string;
  name: string;
  version: string;
  description: string;
  stages: string[];
  cost_class: string;
  latency_budget_ms: number;
  supports_streaming: boolean;
  enabled: boolean;
  config: Record<string, unknown>;
  tenant_override: boolean;
}

export interface ProviderInfo {
  id: string;
  name: string;
  kind: string;
  base_url: string | null;
  key_configured: boolean;
  key_hint: string | null;
  default_model: string | null;
  models: string[];
  timeout_seconds: number;
  priority: number;
  enabled: boolean;
  config: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ProviderPreset {
  id: string;
  label: string;
  kind: string;
  base_url: string | null;
  requires_key: boolean;
  models: string[];
}

export interface ModelInfo {
  id: string;
  provider: string;
  provider_id: string;
  model: string;
  default: boolean;
}

export interface ApiKeyInfo {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  env: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  expires_at: string | null;
  secret?: string;
}

export interface AppSettings {
  tenant: { id: string; name: string; slug: string; settings: Record<string, unknown> };
  app: { id: string; name: string; env: string } | null;
  features?: FeatureFlags;
}

export interface ApprovalInfo {
  id: string;
  kind: string;
  status: string;
  subject_hash: string;
  requested_by: string;
  decided_by: string | null;
  reason: string;
  created_at: string;
  expires_at: string | null;
}

export interface McpServerInfo {
  id: string;
  name: string;
  url: string;
  transport: string;
  key_configured: boolean;
  key_hint: string | null;
  allowed_tools: string[];
  pinned_manifest_hash: string | null;
  manifest: McpTool[];
  manifest_hash: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface McpTool {
  name: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  description_findings?: { label: string; severity: string; detail: string }[];
  allowed?: boolean;
}

export interface McpDiscovery {
  server_id: string;
  name?: string;
  manifest_hash: string;
  pinned_manifest_hash: string | null;
  drift: boolean;
  pinned: boolean;
  tools: McpTool[];
  warnings: string[];
}

export interface McpSessionInfo {
  session_id: string;
  server_id: string;
  server_name?: string;
  manifest_hash: string;
  pinned_manifest_hash: string | null;
  drift: boolean;
  blocked_reason: string;
  tools: McpTool[];
  warnings: string[];
  expires_at: string | null;
}

export interface EvalResult {
  decision: Decision;
  policy: { name: string; sha256: string };
  simulated: boolean;
}
