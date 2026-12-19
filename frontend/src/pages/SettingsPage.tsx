import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, BookOpen, CheckCircle2, RefreshCw, Save, ShieldCheck, Trash2, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { Badge, Button, Card, Field, Input, PageHeader, Switch, Tabs, useToast } from "../components/ui";
import { formatDateTime, shortId } from "../lib/format";

type TabId = "general" | "security" | "about";

export default function SettingsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { profile } = useAuth();
  const [tab, setTab] = useState<TabId>("general");
  const [tenantName, setTenantName] = useState("");
  const [appEnv, setAppEnv] = useState("");
  const [retention, setRetention] = useState("30");
  const [allowPayload, setAllowPayload] = useState(false);
  const [saving, setSaving] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; checked: number; broken_at: string | null; reason: string } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [archiveResults, setArchiveResults] = useState<Record<string, { valid: boolean; reason: string; event_count?: number }>>({});
  const [busyAction, setBusyAction] = useState("");

  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: api.settings });
  const settings = settingsQuery.data;
  const features = settings?.features || profile?.features;

  const breakerQuery = useQuery({ queryKey: ["breaker"], queryFn: api.breakerStatus, refetchInterval: 10000, enabled: tab === "security" });
  const cacheQuery = useQuery({ queryKey: ["cache-stats"], queryFn: api.cacheStats, enabled: tab === "security" });
  const archivesQuery = useQuery({ queryKey: ["archives"], queryFn: api.archives, enabled: tab === "security" });

  useEffect(() => {
    if (!settings) return;
    setTenantName(settings.tenant?.name || "");
    setAppEnv(settings.app?.env || "");
    const days = settings.tenant?.settings?.retention_days;
    setRetention(days !== undefined ? String(days) : "30");
    setAllowPayload(Boolean(settings.tenant?.settings?.allow_payload_storage));
  }, [settings]);

  const save = async () => {
    setSaving(true);
    try {
      await api.updateSettings({
        tenant_name: tenantName,
        app_env: appEnv,
        retention_days: Number(retention) || 30,
        allow_payload_storage: allowPayload,
      });
      await queryClient.invalidateQueries({ queryKey: ["settings"] });
      toast.push("Settings saved", "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Save failed", "error");
    } finally {
      setSaving(false);
    }
  };

  const verify = async () => {
    setVerifying(true);
    try {
      setVerifyResult(await api.verifyChain());
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Verification failed", "error");
    } finally {
      setVerifying(false);
    }
  };

  const createArchive = async () => {
    setArchiving(true);
    try {
      const result = await api.archiveAudit();
      toast.push(`Signed archive created (${result.manifest.event_count as number} events)`, "success");
      await queryClient.invalidateQueries({ queryKey: ["archives"] });
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Archive failed", "error");
    } finally {
      setArchiving(false);
    }
  };

  const verifyArchive = async (archiveId: string) => {
    try {
      const result = await api.verifyArchive(archiveId);
      setArchiveResults((prev) => ({ ...prev, [archiveId]: result }));
      toast.push(result.valid ? "Archive verified" : `Archive invalid: ${result.reason}`, result.valid ? "success" : "error");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Archive verify failed", "error");
    }
  };

  const resetBreaker = async () => {
    setBusyAction("breaker");
    try {
      await api.breakerReset();
      await breakerQuery.refetch();
      toast.push("Circuit breaker reset", "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Reset failed", "error");
    } finally {
      setBusyAction("");
    }
  };

  const clearCache = async () => {
    setBusyAction("cache");
    try {
      await api.cacheClear();
      await cacheQuery.refetch();
      toast.push("Decision cache cleared", "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Cache clear failed", "error");
    } finally {
      setBusyAction("");
    }
  };

  const purgePayloads = async () => {
    setBusyAction("purge");
    try {
      const result = await api.purgePayloads();
      toast.push(`Purged ${result.removed} expired payload(s)`, "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Purge failed", "error");
    } finally {
      setBusyAction("");
    }
  };

  const breaker = breakerQuery.data;
  const cache = cacheQuery.data;

  return (
    <div className="page-stack">
      <PageHeader title="Settings" description="Tenant configuration, runtime security posture, and build information." />

      <Card>
        <Tabs<TabId>
          items={[
            { id: "general", label: "General" },
            { id: "security", label: "Security & Operations" },
            { id: "about", label: "About" },
          ]}
          value={tab}
          onChange={setTab}
        />

        {tab === "general" && (
          <div className="flex flex-col gap-4" style={{ maxWidth: 600 }}>
            <Field label="Tenant name">
              <Input value={tenantName} onChange={(e) => setTenantName(e.target.value)} disabled={settingsQuery.isLoading} />
            </Field>
            <Field label="Application environment" hint="Shown in audit metadata and UI badges">
              <Input value={appEnv} onChange={(e) => setAppEnv(e.target.value)} disabled={settingsQuery.isLoading} />
            </Field>
            <Field label="Audit retention (days)" hint="1–3650 days. Retention jobs archive or purge audit metadata according to policy.">
              <Input type="number" min={1} max={3650} value={retention} onChange={(e) => setRetention(e.target.value)} />
            </Field>
            <div style={{ padding: "12px 14px", border: "1px solid var(--border)", borderRadius: 10 }}>
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div>
                  <div className="text-sm" style={{ fontWeight: 600 }}>Allow encrypted payload storage</div>
                  <div className="text-xs text-faint mt-1">
                    When the server also enables payload storage, raw input/output are encrypted at rest and can be revealed per audited event from Live Audit.
                  </div>
                </div>
                <Switch checked={allowPayload} onChange={setAllowPayload} label={allowPayload ? "enabled" : "disabled"} />
              </div>
              {features?.payload_store_enabled ? (
                <div className="text-xs mt-2" style={{ color: "var(--success)" }}>Server payload store is online</div>
              ) : (
                <div className="text-xs mt-2 text-faint">Server payload store is disabled (AEGIS_PAYLOAD_STORE_ENABLED=false)</div>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button variant="primary" icon={<Save size={14} />} loading={saving} onClick={() => void save()}>Save settings</Button>
              <Button variant="secondary" icon={<Trash2 size={14} />} loading={busyAction === "purge"} onClick={() => void purgePayloads()}>Purge expired payloads</Button>
            </div>
          </div>
        )}

        {tab === "security" && (
          <div className="flex flex-col gap-5">
            <div className="split-2">
              <div>
                <div className="field-label mb-2">Authentication</div>
                <ul className="text-sm text-muted" style={{ paddingLeft: 18, margin: 0, lineHeight: 1.8 }}>
                  <li>API keys are hashed with HMAC-SHA256; session tokens are opaque and revocable.</li>
                  <li>OIDC SSO: <Badge tone={features?.oidc_enabled ? "success" : "neutral"}>{features?.oidc_enabled ? "enabled" : "disabled"}</Badge></li>
                  <li>SCIM 2.0 provisioning: <Badge tone={features?.scim_enabled ? "success" : "neutral"}>{features?.scim_enabled ? "enabled" : "disabled"}</Badge></li>
                  <li>Four-eyes policy approval: <Badge tone={features?.require_policy_approval ? "warning" : "neutral"}>{features?.require_policy_approval ? "required" : "off"}</Badge></li>
                </ul>
              </div>
              <div>
                <div className="field-label mb-2">Guardrail integrity</div>
                <ul className="text-sm text-muted" style={{ paddingLeft: 18, margin: 0, lineHeight: 1.8 }}>
                  <li>Every decision is appended to a SHA-256 hash chain.</li>
                  <li>Streaming output is scanned in a holdback window before release.</li>
                  <li>Policy versions are signed and immutable once published.</li>
                  <li>Provider/MCP credentials encrypted with AES-GCM and tenant-derived keys.</li>
                </ul>
              </div>
            </div>

            <div className="divider" style={{ margin: 0 }} />

            <div className="split-2">
              <div>
                <div className="flex items-center justify-between mb-2">
                  <div className="field-label">Block-rate circuit breaker</div>
                  {breaker && (
                    <Badge tone={breaker.tripped ? "danger" : "success"} dot>{breaker.tripped ? "tripped (log-only)" : "closed"}</Badge>
                  )}
                </div>
                {breaker && (
                  <div className="text-xs text-muted mb-3">
                    {breaker.requests_in_window} requests in window · {Math.round(breaker.block_ratio * 100)}% block ratio
                    {breaker.tripped ? ` · cooldown ${breaker.cooldown_remaining_seconds}s` : ""}
                  </div>
                )}
                <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={busyAction === "breaker"} onClick={() => void resetBreaker()}>
                  Reset breaker
                </Button>
              </div>
              <div>
                <div className="flex items-center justify-between mb-2">
                  <div className="field-label">Decision cache</div>
                  {cache && <Badge tone="accent">{cache.backend}</Badge>}
                </div>
                {cache && (
                  <div className="text-xs text-muted mb-3">
                    {cache.hits} hits · {cache.misses} misses · {cache.entries} entries · {cache.errors} errors
                  </div>
                )}
                <Button variant="secondary" size="sm" icon={<Trash2 size={13} />} loading={busyAction === "cache"} onClick={() => void clearCache()}>
                  Clear cache
                </Button>
              </div>
            </div>

            <div className="divider" style={{ margin: 0 }} />

            <div className="flex items-center gap-3 flex-wrap">
              <Button variant="secondary" icon={<ShieldCheck size={14} />} loading={verifying} onClick={() => void verify()}>Verify audit chain</Button>
              {verifyResult && (
                <span className={`alert ${verifyResult.valid ? "info" : "error"}`} style={{ padding: "6px 10px" }}>
                  {verifyResult.valid ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                  {verifyResult.valid ? `${verifyResult.checked} events verified` : `Chain broken at ${verifyResult.broken_at}`}
                </span>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between mb-3 gap-2 flex-wrap">
                <div>
                  <div className="field-label">WORM audit archive</div>
                  <div className="text-xs text-faint mt-1">Signed JSONL exports stored read-only under the archive directory (or S3 object lock when configured).</div>
                </div>
                <Button variant="primary" size="sm" icon={<Archive size={13} />} loading={archiving} onClick={() => void createArchive()}>Create signed archive</Button>
              </div>
              {(archivesQuery.data || []).length === 0 ? (
                <div className="text-sm text-faint">No archives created yet.</div>
              ) : (
                <div className="flex flex-col gap-2">
                  {(archivesQuery.data || []).map((item, idx) => {
                    const archive = item as { archive_id?: string; event_count?: number; generated_at?: string; region?: string; sha256?: string };
                    const id = String(archive.archive_id || idx);
                    const result = archiveResults[id];
                    return (
                      <div key={id} className="flex items-center justify-between gap-3 flex-wrap" style={{ padding: "8px 10px", border: "1px solid var(--border)", borderRadius: 8 }}>
                        <div>
                          <div className="mono text-xs" style={{ color: "var(--text)" }}>{shortId(id, 20)}</div>
                          <div className="text-xs text-faint">
                            {archive.event_count} events · {archive.generated_at ? formatDateTime(archive.generated_at) : "—"} · region {archive.region || "local"} · sha {shortId(archive.sha256, 12)}
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          {result && <Badge tone={result.valid ? "success" : "danger"}>{result.valid ? "verified" : "invalid"}</Badge>}
                          <Button size="sm" variant="secondary" onClick={() => void verifyArchive(id)}>Verify</Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "about" && (
          <div className="flex flex-col gap-4">
            <dl className="kv" style={{ maxWidth: 560 }}>
              <dt>version</dt><dd className="mono">{profile?.version}</dd>
              <dt>runtime</dt><dd className="mono">{profile?.runtime_env}</dd>
              <dt>auth method</dt><dd className="mono">{profile?.auth_method || "api_key"}</dd>
              <dt>tenant</dt><dd className="mono">{profile?.tenant_id}</dd>
              <dt>app</dt><dd className="mono">{profile?.app_id}</dd>
              <dt>key</dt><dd className="mono">{profile?.name}</dd>
              <dt>scopes</dt><dd className="mono">{profile?.scopes.join(", ")}</dd>
            </dl>
            <div className="divider" />
            <div className="flex items-center gap-2 flex-wrap">
              <a className="btn btn-secondary btn-sm" href="/docs" target="_blank" rel="noreferrer"><BookOpen size={13} /> API docs (OpenAPI)</a>
              <Badge tone="accent">AEGIS Guardrails v2</Badge>
              <span className="text-xs text-faint">Engine: FastAPI · detectors · policy DSL · hash-chained audit · streaming holdback</span>
              {settingsQuery.dataUpdatedAt > 0 && <span className="text-xs text-faint">loaded {formatDateTime(new Date(settingsQuery.dataUpdatedAt).toISOString())}</span>}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
