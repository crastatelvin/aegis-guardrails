import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, CheckCircle2, Save, ShieldCheck, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { Badge, Button, Card, Field, Input, PageHeader, Tabs, useToast } from "../components/ui";
import { formatDateTime } from "../lib/format";

type TabId = "general" | "security" | "about";

export default function SettingsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { profile } = useAuth();
  const [tab, setTab] = useState<TabId>("general");
  const [tenantName, setTenantName] = useState("");
  const [appEnv, setAppEnv] = useState("");
  const [retention, setRetention] = useState("30");
  const [saving, setSaving] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; checked: number; broken_at: string | null; reason: string } | null>(null);
  const [verifying, setVerifying] = useState(false);

  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: api.settings });
  const settings = settingsQuery.data;

  useEffect(() => {
    if (!settings) return;
    setTenantName(settings.tenant?.name || "");
    setAppEnv(settings.app?.env || "");
    const days = settings.tenant?.settings?.retention_days;
    setRetention(days !== undefined ? String(days) : "30");
  }, [settings]);

  const save = async () => {
    setSaving(true);
    try {
      await api.updateSettings({
        tenant_name: tenantName,
        app_env: appEnv,
        retention_days: Number(retention) || 30,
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

  return (
    <div className="page-stack">
      <PageHeader title="Settings" description="Tenant configuration, runtime security posture, and build information." />

      <Card>
        <Tabs<TabId>
          items={[
            { id: "general", label: "General" },
            { id: "security", label: "Security" },
            { id: "about", label: "About" },
          ]}
          value={tab}
          onChange={setTab}
        />

        {tab === "general" && (
          <div className="flex flex-col gap-4" style={{ maxWidth: 560 }}>
            <Field label="Tenant name">
              <Input value={tenantName} onChange={(e) => setTenantName(e.target.value)} disabled={settingsQuery.isLoading} />
            </Field>
            <Field label="Application environment" hint="Shown in audit metadata and UI badges">
              <Input value={appEnv} onChange={(e) => setAppEnv(e.target.value)} disabled={settingsQuery.isLoading} />
            </Field>
            <Field label="Audit retention (days)" hint="1–3650 days. Retention jobs archive or purge audit metadata according to policy.">
              <Input type="number" min={1} max={3650} value={retention} onChange={(e) => setRetention(e.target.value)} />
            </Field>
            <div className="flex items-center gap-2">
              <Button variant="primary" icon={<Save size={14} />} loading={saving} onClick={() => void save()}>Save settings</Button>
            </div>
          </div>
        )}

        {tab === "security" && (
          <div className="flex flex-col gap-4">
            <div className="split-2">
              <div>
                <div className="field-label mb-2">Authentication</div>
                <ul className="text-sm text-muted" style={{ paddingLeft: 18, margin: 0, lineHeight: 1.8 }}>
                  <li>API keys are hashed with HMAC-SHA256 and never stored in plaintext.</li>
                  <li>Scoped access: <span className="mono text-xs">rails:check</span>, <span className="mono text-xs">proxy:chat</span>, <span className="mono text-xs">audit:read</span>, admin.</li>
                  <li>Provider credentials are encrypted with AES-GCM using tenant-derived keys.</li>
                </ul>
              </div>
              <div>
                <div className="field-label mb-2">Guardrail integrity</div>
                <ul className="text-sm text-muted" style={{ paddingLeft: 18, margin: 0, lineHeight: 1.8 }}>
                  <li>Every decision is appended to a SHA-256 hash chain.</li>
                  <li>Streaming output is scanned in a holdback window before release.</li>
                  <li>Policy versions are signed and immutable once published.</li>
                </ul>
              </div>
            </div>
            <div className="divider" />
            <div className="flex items-center gap-3 flex-wrap">
              <Button variant="secondary" icon={<ShieldCheck size={14} />} loading={verifying} onClick={() => void verify()}>Verify audit chain</Button>
              {verifyResult && (
                <span className={`alert ${verifyResult.valid ? "info" : "error"}`} style={{ padding: "6px 10px" }}>
                  {verifyResult.valid ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                  {verifyResult.valid ? `${verifyResult.checked} events verified` : `Chain broken at ${verifyResult.broken_at}`}
                </span>
              )}
            </div>
          </div>
        )}

        {tab === "about" && (
          <div className="flex flex-col gap-4">
            <dl className="kv" style={{ maxWidth: 560 }}>
              <dt>version</dt><dd className="mono">{profile?.version}</dd>
              <dt>runtime</dt><dd className="mono">{profile?.runtime_env}</dd>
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
