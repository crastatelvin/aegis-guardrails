import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Network, Pin, Plus, Radar, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import type { McpDiscovery, McpServerInfo, McpSessionInfo } from "../lib/types";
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
  Switch,
  useToast,
} from "../components/ui";
import { formatDateTime, shortId } from "../lib/format";

export default function McpPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [modalOpen, setModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [allowedTools, setAllowedTools] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState("");
  const [discoveries, setDiscoveries] = useState<Record<string, McpDiscovery>>({});
  const [sessions, setSessions] = useState<Record<string, McpSessionInfo>>({});
  const [deleting, setDeleting] = useState<McpServerInfo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const serversQuery = useQuery({ queryKey: ["mcp-servers"], queryFn: api.mcpServers });
  const servers = serversQuery.data || [];

  const createServer = async () => {
    if (!name.trim() || !url.trim()) {
      toast.push("Name and URL are required", "error");
      return;
    }
    setSaving(true);
    try {
      await api.createMcpServer({
        name: name.trim(),
        url: url.trim(),
        api_key: apiKey.trim() || undefined,
        allowed_tools: allowedTools.split(",").map((t) => t.trim()).filter(Boolean),
        enabled,
      });
      toast.push(`MCP server '${name.trim()}' registered`, "success");
      setModalOpen(false);
      setName("");
      setUrl("");
      setApiKey("");
      setAllowedTools("");
      setEnabled(true);
      await queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Could not register server", "error");
    } finally {
      setSaving(false);
    }
  };

  const discover = async (server: McpServerInfo) => {
    setBusy(`discover-${server.id}`);
    try {
      const result = await api.discoverMcpServer(server.id);
      setDiscoveries((prev) => ({ ...prev, [server.id]: result }));
      toast.push(`Discovered ${result.tools.length} tool(s); manifest ${shortId(result.manifest_hash, 12)}`, "success");
      await queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Discovery failed", "error");
    } finally {
      setBusy("");
    }
  };

  const pin = async (server: McpServerInfo) => {
    setBusy(`pin-${server.id}`);
    try {
      const result = await api.pinMcpServer(server.id);
      setDiscoveries((prev) => ({ ...prev, [server.id]: result }));
      toast.push(`Pinned manifest ${shortId(result.manifest_hash, 12)}`, "success");
      await queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Pin failed", "error");
    } finally {
      setBusy("");
    }
  };

  const startSession = async (server: McpServerInfo) => {
    setBusy(`session-${server.id}`);
    try {
      const result = await api.mcpCreateSession(server.id);
      setSessions((prev) => ({ ...prev, [server.id]: result }));
      if (result.drift) {
        toast.push(`Session created in drift mode: ${result.blocked_reason}`, "error");
      } else {
        toast.push("Guarded MCP session created; tools are allowed", "success");
      }
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Session creation failed", "error");
    } finally {
      setBusy("");
    }
  };

  const confirmDelete = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      await api.deleteMcpServer(deleting.id);
      toast.push(`MCP server '${deleting.name}' removed`, "success");
      await queryClient.invalidateQueries({ queryKey: ["mcp-servers"] });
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
        title="MCP Servers"
        description="Guard Model Context Protocol servers with manifest pinning, drift/rug-pull detection, tool allowlists, argument rails, approvals, and untrusted tool-output scanning."
        actions={<Button variant="primary" icon={<Plus size={14} />} onClick={() => setModalOpen(true)}>Register server</Button>}
      />

      <div className="alert info">
        <Network size={15} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>
          Register an HTTP MCP endpoint, run <strong>Discover tools</strong>, review descriptions for embedded instructions, then <strong>Pin manifest</strong> before creating guarded sessions. Any manifest change after pinning is flagged as drift and blocks calls until re-pinned by an admin.
        </span>
      </div>

      {serversQuery.isLoading ? (
        <div className="split-2">{[0, 1].map((i) => <Card key={i}><div className="skeleton" style={{ height: 150 }} /></Card>)}</div>
      ) : servers.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Network size={18} />}
            title="No MCP servers registered"
            description="Add an MCP HTTP endpoint to inspect its tools and enforce manifest-pinned tool calls."
            action={<Button variant="primary" icon={<Plus size={14} />} onClick={() => setModalOpen(true)}>Register server</Button>}
          />
        </Card>
      ) : (
        <div className="flex flex-col gap-4">
          {servers.map((server) => {
            const discovery = discoveries[server.id];
            const session = sessions[server.id];
            const tools = discovery?.tools || server.manifest || [];
            return (
              <Card key={server.id} className="provider-card">
                <div className="provider-head">
                  <div className="flex items-start gap-3">
                    <div className="stat-icon" style={{ width: 34, height: 34, color: "var(--accent)" }}><Network size={17} /></div>
                    <div>
                      <div className="provider-name">{server.name}</div>
                      <div className="provider-kind mono text-xs break-all">{server.url}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge tone={server.enabled ? "success" : "warning"} dot>{server.enabled ? "enabled" : "disabled"}</Badge>
                    <Badge tone={server.pinned_manifest_hash ? "accent" : "warning"}>{server.pinned_manifest_hash ? "pinned" : "unpinned"}</Badge>
                  </div>
                </div>

                <div className="split-2" style={{ gap: 12 }}>
                  <dl className="kv">
                    <dt>credentials</dt>
                    <dd>{server.key_configured ? <Badge tone="success">configured</Badge> : <span className="text-xs text-faint">none</span>}</dd>
                    <dt>pinned manifest</dt>
                    <dd className="mono text-xs">{server.pinned_manifest_hash ? shortId(server.pinned_manifest_hash, 20) : "—"}</dd>
                    <dt>allowed tools</dt>
                    <dd>{server.allowed_tools.length ? <div className="chip-list">{server.allowed_tools.map((t) => <span key={t} className="chip">{t}</span>)}</div> : <span className="text-xs text-faint">all manifest tools</span>}</dd>
                  </dl>
                  <div>
                    <div className="field-label mb-2">Actions</div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <Button size="sm" variant="secondary" icon={<Radar size={12} />} loading={busy === `discover-${server.id}`} onClick={() => void discover(server)}>Discover tools</Button>
                      <Button size="sm" variant="secondary" icon={<Pin size={12} />} loading={busy === `pin-${server.id}`} onClick={() => void pin(server)}>Pin manifest</Button>
                      <Button size="sm" variant="secondary" icon={<ShieldAlert size={12} />} loading={busy === `session-${server.id}`} onClick={() => void startSession(server)}>Create session</Button>
                      <Button size="sm" variant="ghost" icon={<Trash2 size={12} />} style={{ color: "var(--danger)" }} onClick={() => setDeleting(server)}>Delete</Button>
                    </div>
                  </div>
                </div>

                {discovery && (
                  <div className={`alert ${discovery.drift ? "error" : "info"}`}>
                    {discovery.drift ? <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} /> : <CheckCircle2 size={14} style={{ flexShrink: 0, marginTop: 1 }} />}
                    <span>
                      Manifest <span className="mono">{shortId(discovery.manifest_hash, 16)}</span> · {discovery.tools.length} tool(s)
                      {discovery.pinned ? " · pinned" : discovery.drift ? " · drift detected vs pinned hash" : " · not pinned yet"}
                      {discovery.warnings.length > 0 ? ` · ${discovery.warnings.length} warning(s): ${discovery.warnings[0]}` : ""}
                    </span>
                  </div>
                )}

                {session && (
                  <div className={`alert ${session.drift ? "error" : "info"}`}>
                    <span>
                      Guarded session <span className="mono">{shortId(session.session_id, 16)}</span> created · drift={String(session.drift)}
                      {session.blocked_reason ? ` · ${session.blocked_reason}` : ""} · {session.tools.length} tool(s) available through /v1/mcp/sessions/{shortId(session.session_id, 10)}/tools/call
                    </span>
                  </div>
                )}

                {tools.length > 0 && (
                  <div>
                    <div className="field-label mb-2">Discovered tools ({tools.length})</div>
                    <div className="flex flex-col gap-2">
                      {tools.map((tool) => (
                        <div key={tool.name} style={{ border: "1px solid var(--border)", borderRadius: 8, padding: "8px 10px" }}>
                          <div className="flex items-center justify-between gap-2">
                            <span className="mono text-xs" style={{ color: "var(--text)", fontWeight: 600 }}>{tool.name}</span>
                            {tool.description_findings?.length ? (
                              <Badge tone="danger">description flagged</Badge>
                            ) : (
                              <Badge tone="neutral">clean</Badge>
                            )}
                          </div>
                          <div className="text-xs text-muted mt-1">{tool.description || "No description"}</div>
                          {tool.description_findings?.map((finding, i) => (
                            <div key={i} className="text-xs mt-1" style={{ color: "var(--danger)" }}>⚠ {finding.detail || finding.label}</div>
                          ))}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="mono text-xs text-faint">updated {formatDateTime(server.updated_at)}</div>
              </Card>
            );
          })}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Register MCP server"
        footer={
          <>
            <Button variant="ghost" onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button variant="primary" loading={saving} disabled={!name.trim() || !url.trim()} onClick={() => void createServer()}>Register server</Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <Field label="Name">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="internal-tools" />
          </Field>
          <Field label="MCP endpoint URL" hint="HTTP streamable MCP endpoint (JSON-RPC 2.0)">
            <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://mcp.example.com/mcp" className="mono" />
          </Field>
          <Field label="Bearer token (optional)" hint="Encrypted at rest; never returned by the API">
            <Input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="token…" className="mono" autoComplete="off" />
          </Field>
          <Field label="Allowed tools (optional comma-separated allowlist)" hint="Leave empty to allow all manifest tools after manifest pinning">
            <Input value={allowedTools} onChange={(e) => setAllowedTools(e.target.value)} placeholder="search_docs, create_ticket" className="mono" />
          </Field>
          <Switch checked={enabled} onChange={setEnabled} label="Enabled for sessions" />
        </div>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleting)}
        title="Delete MCP server"
        message={`Remove MCP server '${deleting?.name}'? Existing sessions will stop working and pinned manifest data will be deleted.`}
        confirmLabel="Delete server"
        danger
        loading={deleteBusy}
        onConfirm={() => void confirmDelete()}
        onClose={() => setDeleting(null)}
      />
    </div>
  );
}
