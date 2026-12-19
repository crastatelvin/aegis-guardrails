import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, KeyRound, Plus, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import type { ApiKeyInfo } from "../lib/types";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
  EmptyState,
  Field,
  Input,
  Modal,
  PageHeader,
  useToast,
  type Column,
} from "../components/ui";
import { formatDateTime, shortId } from "../lib/format";

const SCOPES = [
  { id: "*", label: "Full admin access", hint: "Manage policies, providers, keys, audit" },
  { id: "rails:check", label: "rails:check", hint: "Call /v1/rails/* endpoints" },
  { id: "proxy:chat", label: "proxy:chat", hint: "Use /v1/chat/completions proxy" },
  { id: "models:read", label: "models:read", hint: "List available models" },
  { id: "audit:read", label: "audit:read", hint: "Read and export audit log" },
  { id: "mcp:call", label: "mcp:call", hint: "Create MCP sessions and call guarded tools" },
];

export default function KeysPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["rails:check", "proxy:chat", "models:read"]);
  const [expires, setExpires] = useState("");
  const [creating, setCreating] = useState(false);
  const [createdKey, setCreatedKey] = useState<ApiKeyInfo | null>(null);
  const [copied, setCopied] = useState(false);
  const [revoking, setRevoking] = useState<ApiKeyInfo | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  const keysQuery = useQuery({ queryKey: ["keys"], queryFn: api.keys });
  const keys = keysQuery.data || [];

  const toggleScope = (scope: string) => {
    setScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]));
  };

  const createKey = async () => {
    if (!name.trim()) {
      toast.push("Key name is required", "error");
      return;
    }
    setCreating(true);
    try {
      const payload: { name: string; scopes: string[]; expires_at?: string } = { name: name.trim(), scopes: scopes.length ? scopes : ["rails:check"] };
      if (expires) payload.expires_at = new Date(expires).toISOString();
      const created = await api.createKey(payload);
      setCreatedKey(created);
      setCreateOpen(false);
      setName("");
      setExpires("");
      await queryClient.invalidateQueries({ queryKey: ["keys"] });
      toast.push("API key created", "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Could not create key", "error");
    } finally {
      setCreating(false);
    }
  };

  const revokeKey = async () => {
    if (!revoking) return;
    setRevokeBusy(true);
    try {
      await api.revokeKey(revoking.id);
      toast.push(`Key '${revoking.name}' revoked`, "success");
      await queryClient.invalidateQueries({ queryKey: ["keys"] });
      setRevoking(null);
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Revoke failed", "error");
    } finally {
      setRevokeBusy(false);
    }
  };

  const copySecret = async () => {
    if (!createdKey?.secret) return;
    await navigator.clipboard.writeText(createdKey.secret);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  const columns: Column<ApiKeyInfo>[] = [
    {
      key: "name",
      header: "Key",
      render: (row) => (
        <div>
          <div className="cell-strong">{row.name}</div>
          <div className="mono text-xs text-faint">aegis_{row.prefix}_••••</div>
        </div>
      ),
    },
    {
      key: "scopes",
      header: "Scopes",
      render: (row) => <div className="chip-list">{row.scopes.map((scope) => <span key={scope} className="chip">{scope === "*" ? "full admin" : scope}</span>)}</div>,
    },
    { key: "env", header: "Env", width: "100px", render: (row) => <Badge tone="neutral">{row.env}</Badge> },
    { key: "created_at", header: "Created", width: "150px", render: (row) => <span className="mono text-xs">{formatDateTime(row.created_at)}</span> },
    { key: "last_used_at", header: "Last used", width: "150px", render: (row) => <span className="mono text-xs">{row.last_used_at ? formatDateTime(row.last_used_at) : "never"}</span> },
    {
      key: "status",
      header: "Status",
      width: "100px",
      render: (row) => <Badge tone={row.revoked_at ? "danger" : "success"} dot>{row.revoked_at ? "revoked" : "active"}</Badge>,
    },
    {
      key: "actions",
      header: "",
      width: "100px",
      align: "right",
      render: (row) =>
        row.revoked_at ? (
          <span className="text-xs text-faint">—</span>
        ) : (
          <Button size="sm" variant="ghost" icon={<Trash2 size={12} />} onClick={() => setRevoking(row)}>Revoke</Button>
        ),
    },
  ];

  return (
    <div className="page-stack">
      <PageHeader
        title="API Keys"
        description="Tenant-scoped credentials for the gateway, SDKs, and console access. Keys are hashed at rest and shown once on creation."
        actions={<Button variant="primary" icon={<Plus size={14} />} onClick={() => setCreateOpen(true)}>Create key</Button>}
      />

      <Card flush>
        <DataTable
          columns={columns}
          rows={keys}
          loading={keysQuery.isLoading}
          rowKey={(row) => row.id}
          empty={<EmptyState icon={<KeyRound size={18} />} title="No API keys" description="Create a scoped key for each app or environment." />}
        />
      </Card>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create API key"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button variant="primary" loading={creating} disabled={!name.trim() || scopes.length === 0} onClick={() => void createKey()}>Create key</Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Input label="Key name" value={name} onChange={(e) => setName(e.target.value)} placeholder="production-backend" hint="Use a descriptive name per service or environment" />
          <div>
            <div className="field-label mb-2">Scopes</div>
            <div className="flex flex-col gap-2">
              {SCOPES.map((scope) => (
                <label key={scope.id} className="flex items-center gap-2 cursor-pointer text-sm" style={{ padding: "6px 8px", borderRadius: 8, border: "1px solid var(--border)", background: scopes.includes(scope.id) ? "var(--accent-soft)" : "transparent" }}>
                  <input type="checkbox" checked={scopes.includes(scope.id)} onChange={() => toggleScope(scope.id)} />
                  <span className="mono text-xs" style={{ color: "var(--text)" }}>{scope.label}</span>
                  <span className="text-xs text-faint" style={{ marginLeft: "auto" }}>{scope.hint}</span>
                </label>
              ))}
            </div>
          </div>
          <Field label="Expiry (optional)" hint="Leave empty for no expiry">
            <Input type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} />
          </Field>
        </div>
      </Modal>

      <Modal
        open={Boolean(createdKey)}
        onClose={() => { setCreatedKey(null); setCopied(false); }}
        title="API key created"
        footer={<Button variant="primary" onClick={() => { setCreatedKey(null); setCopied(false); }}>Done</Button>}
      >
        {createdKey && (
          <div className="flex flex-col gap-4">
            <div className="alert warning">Copy this key now — it will not be shown again. Store it in your secret manager.</div>
            <div className="code-block">
              <div className="code-block-header">
                <span>secret</span>
                <button type="button" className="btn btn-ghost btn-sm" style={{ height: 24 }} onClick={() => void copySecret()}>
                  {copied ? <Check size={12} /> : <Copy size={12} />}
                  {copied ? "Copied" : "Copy"}
                </button>
              </div>
              <pre style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{createdKey.secret}</pre>
            </div>
            <dl className="kv">
              <dt>name</dt><dd>{createdKey.name}</dd>
              <dt>key id</dt><dd className="mono">{shortId(createdKey.id, 18)}</dd>
              <dt>scopes</dt><dd className="mono">{createdKey.scopes.join(", ")}</dd>
            </dl>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(revoking)}
        title="Revoke API key"
        message={`Revoke '${revoking?.name}'? Any client using this key will immediately receive 401 responses. This cannot be undone.`}
        confirmLabel="Revoke key"
        danger
        loading={revokeBusy}
        onConfirm={() => void revokeKey()}
        onClose={() => setRevoking(null)}
      />
    </div>
  );
}
