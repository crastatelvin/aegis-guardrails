import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Cloud, Cpu, Edit3, Plus, RefreshCw, Server, Trash2, XCircle, Plug } from "lucide-react";
import { api } from "../lib/api";
import type { ProviderInfo, ProviderPreset } from "../lib/types";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  PageHeader,
  Select,
  Switch,
  useToast,
} from "../components/ui";

interface FormState {
  id?: string;
  preset: string;
  name: string;
  kind: string;
  base_url: string;
  api_key: string;
  default_model: string;
  models: string;
  timeout_seconds: string;
  priority: string;
  enabled: boolean;
}

const EMPTY_FORM: FormState = {
  preset: "ollama",
  name: "ollama",
  kind: "ollama",
  base_url: "http://localhost:11434/v1",
  api_key: "",
  default_model: "llama3.2",
  models: "",
  timeout_seconds: "60",
  priority: "10",
  enabled: true,
};

function isLocal(provider: { kind: string; base_url: string | null }): boolean {
  if (["ollama", "vllm", "llamacpp", "lmstudio", "local"].includes(provider.kind)) return true;
  try {
    const host = new URL(provider.base_url || "").hostname;
    return host === "localhost" || host === "127.0.0.1" || host === "0.0.0.0" || host.endsWith(".local");
  } catch {
    return false;
  }
}

export default function ProvidersPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<string>("");
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; detail: string; latency_ms: number }>>({});
  const [fetchingModels, setFetchingModels] = useState<string>("");
  const [deleting, setDeleting] = useState<ProviderInfo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const providersQuery = useQuery({ queryKey: ["providers"], queryFn: api.providers });
  const presetsQuery = useQuery({ queryKey: ["provider-presets"], queryFn: api.presets });
  const providers = providersQuery.data || [];
  const presets = presetsQuery.data || [];

  const presetMap = useMemo(() => {
    const map: Record<string, ProviderPreset> = {};
    for (const p of presets) map[p.id] = p;
    return map;
  }, [presets]);

  const openAdd = () => {
    setForm(EMPTY_FORM);
    setModalOpen(true);
  };

  const openEdit = (provider: ProviderInfo) => {
    setForm({
      id: provider.id,
      preset: provider.kind === "openai_compatible" ? "custom" : provider.kind,
      name: provider.name,
      kind: provider.kind,
      base_url: provider.base_url || "",
      api_key: "",
      default_model: provider.default_model || "",
      models: (provider.models || []).join(", "),
      timeout_seconds: String(provider.timeout_seconds || 60),
      priority: String(provider.priority ?? 100),
      enabled: provider.enabled,
    });
    setModalOpen(true);
  };

  const applyPreset = (presetId: string) => {
    const preset = presetMap[presetId];
    if (!preset) {
      setForm((prev) => ({ ...prev, preset: presetId, kind: "openai_compatible", base_url: prev.base_url || "", name: prev.name === "ollama" ? "custom" : prev.name }));
      return;
    }
    setForm((prev) => ({
      ...prev,
      preset: presetId,
      name: preset.id,
      kind: preset.kind,
      base_url: preset.base_url || "",
      default_model: preset.models[0] || "",
      models: preset.models.join(", "),
      api_key: "",
      priority: ["ollama", "vllm", "llamacpp", "lmstudio"].includes(preset.id) ? "10" : prev.priority,
    }));
  };

  const submit = async () => {
    if (!form.name.trim()) {
      toast.push("Provider name is required", "error");
      return;
    }
    setSaving(true);
    try {
      const models = form.models.split(",").map((m) => m.trim()).filter(Boolean);
      const payload: Record<string, unknown> = {
        name: form.name.trim(),
        kind: form.kind,
        base_url: form.base_url.trim() || null,
        default_model: form.default_model.trim() || null,
        models,
        timeout_seconds: Number(form.timeout_seconds) || 60,
        priority: Number(form.priority) || 100,
        enabled: form.enabled,
      };
      if (form.api_key.trim()) payload.api_key = form.api_key.trim();
      if (form.id) {
        if (form.kind !== (providers.find((p) => p.id === form.id)?.kind || "")) payload.kind = form.kind;
        await api.updateProvider(form.id, payload);
        toast.push(`Provider '${form.name}' updated`, "success");
      } else {
        await api.createProvider(payload);
        toast.push(`Provider '${form.name}' added`, "success");
      }
      await queryClient.invalidateQueries({ queryKey: ["providers"] });
      await queryClient.invalidateQueries({ queryKey: ["models"] });
      setModalOpen(false);
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Could not save provider", "error");
    } finally {
      setSaving(false);
    }
  };

  const testConnection = async (provider: ProviderInfo) => {
    setTesting(provider.id);
    try {
      const result = await api.testProvider(provider.id);
      setTestResults((prev) => ({ ...prev, [provider.id]: result }));
      toast.push(result.ok ? `${provider.name} connection OK (${result.latency_ms} ms)` : `${provider.name} test failed: ${result.detail}`, result.ok ? "success" : "error");
      await queryClient.invalidateQueries({ queryKey: ["providers"] });
      await queryClient.invalidateQueries({ queryKey: ["models"] });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Test failed";
      setTestResults((prev) => ({ ...prev, [provider.id]: { ok: false, detail: message, latency_ms: 0 } }));
      toast.push(message, "error");
    } finally {
      setTesting("");
    }
  };

  const fetchModels = async (provider: ProviderInfo) => {
    setFetchingModels(provider.id);
    try {
      const result = await api.providerModels(provider.id);
      toast.push(`Discovered ${result.models.length} model(s) on ${provider.name}`, "success");
      await queryClient.invalidateQueries({ queryKey: ["providers"] });
      await queryClient.invalidateQueries({ queryKey: ["models"] });
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Model discovery failed", "error");
    } finally {
      setFetchingModels("");
    }
  };

  const confirmDelete = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      await api.deleteProvider(deleting.id);
      toast.push(`Provider '${deleting.name}' removed`, "success");
      await queryClient.invalidateQueries({ queryKey: ["providers"] });
      await queryClient.invalidateQueries({ queryKey: ["models"] });
      setDeleting(null);
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Delete failed", "error");
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <div className="page-stack">
      <PageHeader
        title="Providers & Models"
        description="Connect any LLM backend: local runtimes (Ollama, vLLM, llama.cpp, LM Studio) and cloud providers (OpenAI, Anthropic, Gemini, Groq, Mistral, DeepSeek, OpenRouter, Together, xAI, Azure, or any OpenAI-compatible endpoint)."
        actions={<Button variant="primary" icon={<Plus size={14} />} onClick={openAdd}>Add provider</Button>}
      />

      <div className="alert info">
        <Plug size={15} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>
          <strong>Local-first:</strong> Ollama uses <span className="mono">http://localhost:11434/v1</span>, vLLM <span className="mono">http://localhost:8000/v1</span>, llama.cpp <span className="mono">http://localhost:8080/v1</span>, LM Studio <span className="mono">http://localhost:1234/v1</span>. API keys are encrypted at rest with tenant-scoped keys and never returned by the API.
        </span>
      </div>

      {providersQuery.isLoading ? (
        <div className="split-3">{[0, 1, 2].map((i) => <Card key={i}><div className="skeleton" style={{ height: 130 }} /></Card>)}</div>
      ) : providers.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Cloud size={18} />}
            title="No providers configured"
            description="Add a local model runtime or a cloud API key. Full-proxy guardrails and streaming work through any configured provider."
            action={<Button variant="primary" icon={<Plus size={14} />} onClick={openAdd}>Add your first provider</Button>}
          />
        </Card>
      ) : (
        <div className="split-2">
          {providers.map((provider) => {
            const local = isLocal(provider);
            const result = testResults[provider.id];
            return (
              <Card key={provider.id} className="provider-card">
                <div className="provider-head">
                  <div className="flex items-start gap-3">
                    <div className="stat-icon" style={{ width: 34, height: 34, color: local ? "var(--accent)" : "var(--info)" }}>
                      {local ? <Cpu size={17} /> : <Server size={17} />}
                    </div>
                    <div>
                      <div className="provider-name">{provider.name}</div>
                      <div className="provider-kind">{provider.kind} · priority {provider.priority}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge tone={local ? "accent" : "info"}>{local ? "local" : "cloud"}</Badge>
                    <Badge tone={provider.enabled ? "success" : "warning"} dot>{provider.enabled ? "enabled" : "disabled"}</Badge>
                  </div>
                </div>

                <dl className="kv">
                  <dt>base url</dt><dd className="mono text-xs break-all">{provider.base_url || "provider default"}</dd>
                  <dt>credential</dt>
                  <dd>
                    {provider.key_configured ? (
                      <span className="flex items-center gap-2"><Badge tone="success">configured</Badge><span className="mono text-xs text-faint">{provider.key_hint}</span></span>
                    ) : local ? (
                      <Badge tone="neutral">not required for local</Badge>
                    ) : (
                      <Badge tone="warning">missing API key</Badge>
                    )}
                  </dd>
                  <dt>default model</dt><dd className="mono text-xs">{provider.default_model || "—"}</dd>
                  <dt>timeout</dt><dd className="mono text-xs">{provider.timeout_seconds}s</dd>
                </dl>

                {provider.models?.length > 0 && (
                  <div>
                    <div className="field-label mb-2">Models ({provider.models.length})</div>
                    <div className="chip-list">
                      {provider.models.slice(0, 8).map((model) => <span key={model} className="chip">{model}</span>)}
                      {provider.models.length > 8 && <span className="chip">+{provider.models.length - 8} more</span>}
                    </div>
                  </div>
                )}

                {result && (
                  <div className={`alert ${result.ok ? "info" : "error"}`} style={{ padding: "7px 10px" }}>
                    {result.ok ? <CheckCircle2 size={14} style={{ flexShrink: 0, marginTop: 1 }} /> : <XCircle size={14} style={{ flexShrink: 0, marginTop: 1 }} />}
                    <span>{result.detail}{result.ok ? ` · ${result.latency_ms} ms` : ""}</span>
                  </div>
                )}

                <div className="flex items-center gap-2 flex-wrap" style={{ marginTop: "auto" }}>
                  <Button size="sm" variant="secondary" icon={<Plug size={12} />} loading={testing === provider.id} onClick={() => void testConnection(provider)}>Test</Button>
                  <Button size="sm" variant="secondary" icon={<RefreshCw size={12} />} loading={fetchingModels === provider.id} onClick={() => void fetchModels(provider)}>Fetch models</Button>
                  <Button size="sm" variant="ghost" icon={<Edit3 size={12} />} onClick={() => openEdit(provider)}>Edit</Button>
                  <Button size="sm" variant="ghost" icon={<Trash2 size={12} />} onClick={() => setDeleting(provider)} style={{ marginLeft: "auto", color: "var(--danger)" }}>Delete</Button>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={form.id ? `Edit provider` : "Add provider"}
        width={620}
        footer={
          <>
            <Button variant="ghost" onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button variant="primary" loading={saving} onClick={() => void submit()}>{form.id ? "Save changes" : "Add provider"}</Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          {!form.id && (
            <Select label="Provider preset" value={form.preset} onChange={(e) => applyPreset(e.target.value)} hint="Choose a preset to prefill endpoint and models, or custom for any OpenAI-compatible API">
              {presets.map((preset) => (
                <option key={preset.id} value={preset.id}>{preset.label}{preset.requires_key ? "" : " (local)"}</option>
              ))}
              <option value="custom">Custom OpenAI-compatible endpoint</option>
            </Select>
          )}
          <div className="split-2" style={{ gap: 12 }}>
            <Field label="Name" hint="Used as the provider prefix in model IDs">
              <Input value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder="openai" />
            </Field>
            <Select label="Kind" value={form.kind} onChange={(e) => setForm((f) => ({ ...f, kind: e.target.value }))}>
              {["openai_compatible", "anthropic", "gemini", "ollama", "vllm", "llamacpp", "lmstudio", "azure_openai", "openai", "anthropic", "gemini", "groq", "mistral", "deepseek", "openrouter", "together", "xai"].filter((v, i, arr) => arr.indexOf(v) === i).map((kind) => (
                <option key={kind} value={kind}>{kind}</option>
              ))}
            </Select>
          </div>
          <Field label="Base URL" hint="For cloud providers this defaults from the preset; local runtimes need a reachable URL">
            <Input value={form.base_url} onChange={(e) => setForm((f) => ({ ...f, base_url: e.target.value }))} placeholder="http://localhost:11434/v1" className="mono" />
          </Field>
          <Field label="API key" hint={form.id ? "Leave blank to keep the existing key" : "Stored encrypted; never returned by the API"}>
            <Input type="password" value={form.api_key} onChange={(e) => setForm((f) => ({ ...f, api_key: e.target.value }))} placeholder={form.id ? "•••••••• (unchanged)" : "sk-…"} className="mono" autoComplete="off" />
          </Field>
          <div className="split-2" style={{ gap: 12 }}>
            <Field label="Default model">
              <Input value={form.default_model} onChange={(e) => setForm((f) => ({ ...f, default_model: e.target.value }))} placeholder="llama3.2" className="mono" />
            </Field>
            <Field label="Models (comma separated)">
              <Input value={form.models} onChange={(e) => setForm((f) => ({ ...f, models: e.target.value }))} placeholder="model-a, model-b" className="mono" />
            </Field>
          </div>
          <div className="split-2" style={{ gap: 12 }}>
            <Field label="Timeout (seconds)">
              <Input type="number" min={2} max={600} value={form.timeout_seconds} onChange={(e) => setForm((f) => ({ ...f, timeout_seconds: e.target.value }))} />
            </Field>
            <Field label="Priority" hint="Lower runs first in failover order">
              <Input type="number" value={form.priority} onChange={(e) => setForm((f) => ({ ...f, priority: e.target.value }))} />
            </Field>
          </div>
          <Switch checked={form.enabled} onChange={(next) => setForm((f) => ({ ...f, enabled: next }))} label="Enabled for routing" />
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleting)}
        title="Delete provider"
        message={`Remove provider '${deleting?.name}'? Apps routing to this provider will fail until another provider is configured.`}
        confirmLabel="Delete provider"
        danger
        loading={deleteBusy}
        onConfirm={() => void confirmDelete()}
        onClose={() => setDeleting(null)}
      />
    </div>
  );
}
