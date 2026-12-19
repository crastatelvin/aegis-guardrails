import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RotateCcw, Settings2, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import type { DetectorInfo } from "../lib/types";
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  Modal,
  PageHeader,
  Switch,
  Textarea,
  useToast,
  type Column,
} from "../components/ui";

export default function DetectorsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState<DetectorInfo | null>(null);
  const [configText, setConfigText] = useState("{}");
  const [saving, setSaving] = useState(false);

  const detectorsQuery = useQuery({ queryKey: ["detectors"], queryFn: api.detectors });
  const detectors = detectorsQuery.data || [];

  const toggle = async (detector: DetectorInfo, enabled: boolean) => {
    try {
      await api.updateDetector(detector.id, { enabled });
      await queryClient.invalidateQueries({ queryKey: ["detectors"] });
      toast.push(`${detector.name} ${enabled ? "enabled" : "disabled"}`, "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Update failed", "error");
    }
  };

  const openConfig = (detector: DetectorInfo) => {
    setEditing(detector);
    setConfigText(JSON.stringify(detector.config || {}, null, 2));
  };

  const saveConfig = async () => {
    if (!editing) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(configText || "{}");
      if (typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Config must be a JSON object");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Invalid JSON", "error");
      return;
    }
    setSaving(true);
    try {
      await api.updateDetector(editing.id, { config: parsed });
      await queryClient.invalidateQueries({ queryKey: ["detectors"] });
      toast.push(`${editing.name} configuration saved`, "success");
      setEditing(null);
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Save failed", "error");
    } finally {
      setSaving(false);
    }
  };

  const resetOverride = async (detector: DetectorInfo) => {
    try {
      await api.resetDetector(detector.id);
      await queryClient.invalidateQueries({ queryKey: ["detectors"] });
      toast.push(`${detector.name} reset to defaults`, "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Reset failed", "error");
    }
  };

  const columns: Column<DetectorInfo>[] = [
    {
      key: "name",
      header: "Detector",
      render: (row) => (
        <div>
          <div className="cell-strong">{row.name}</div>
          <div className="mono text-xs text-faint">{row.id}@{row.version}</div>
        </div>
      ),
    },
    {
      key: "stages",
      header: "Rails",
      render: (row) => <div className="chip-list">{row.stages.map((stage) => <span key={stage} className="chip">{stage}</span>)}</div>,
    },
    { key: "cost_class", header: "Cost", width: "90px", render: (row) => <Badge tone={row.cost_class === "free" ? "success" : "warning"}>{row.cost_class}</Badge> },
    { key: "latency_budget_ms", header: "Budget", width: "90px", render: (row) => <span className="mono text-xs">{row.latency_budget_ms} ms</span> },
    { key: "streaming", header: "Streaming", width: "100px", render: (row) => <Badge tone={row.supports_streaming ? "info" : "neutral"}>{row.supports_streaming ? "incremental" : "buffered"}</Badge> },
    { key: "enabled", header: "Enabled", width: "90px", render: (row) => <Switch checked={row.enabled} onChange={(next) => void toggle(row, next)} /> },
    {
      key: "actions",
      header: "",
      width: "150px",
      align: "right",
      render: (row) => (
        <div className="flex items-center justify-end gap-1">
          {row.tenant_override && (
            <Button size="sm" variant="ghost" icon={<RotateCcw size={12} />} onClick={() => void resetOverride(row)} title="Reset tenant override">Reset</Button>
          )}
          <Button size="sm" variant="secondary" icon={<Settings2 size={12} />} onClick={() => openConfig(row)}>Config</Button>
        </div>
      ),
    },
  ];

  return (
    <div className="page-stack">
      <PageHeader
        title="Detectors"
        description="Pluggable detection engines across input, retrieval, execution, and output rails. Toggle detectors or override their configuration per tenant."
        actions={<Badge tone="accent">{detectors.filter((d) => d.enabled).length} / {detectors.length} enabled</Badge>}
      />

      <Card flush>
        <DataTable
          columns={columns}
          rows={detectors}
          loading={detectorsQuery.isLoading}
          rowKey={(row) => row.id}
          empty={<EmptyState icon={<ShieldCheck size={18} />} title="No detectors registered" description="The gateway exposes registered detectors from the engine registry." />}
        />
      </Card>

      <div className="split-2">
        <Card title="Detector notes" description="How detection layers combine">
          <ul className="text-sm text-muted" style={{ paddingLeft: 18, margin: 0, lineHeight: 1.8 }}>
            <li><strong style={{ color: "var(--text)" }}>Pattern & heuristic detectors</strong> are deterministic, fast, and dependency-free.</li>
            <li><strong style={{ color: "var(--text)" }}>PII & secrets</strong> use span-accurate redaction with Luhn/IBAN validation and entropy checks.</li>
            <li><strong style={{ color: "var(--text)" }}>Streaming support</strong> marks whether a detector can run inside the holdback window; non-streaming detectors force buffered output mode.</li>
            <li><strong style={{ color: "var(--text)" }}>Policy controls decisions</strong>: detectors emit findings and scores, policies map them to allow/flag/redact/block/approval.</li>
          </ul>
        </Card>
        <Card title="Configuration" description="Per-tenant detector overrides">
          <p className="text-sm text-muted" style={{ lineHeight: 1.7 }}>
            Use <strong style={{ color: "var(--text)" }}>Config</strong> to adjust thresholds or entity lists (for example PII entities, toxicity categories, blocked topics).
            Overrides are stored per tenant and take effect on the next request. Policy-level detector settings can be changed in the policy YAML editor.
          </p>
        </Card>
      </div>

      <Modal
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        title={editing ? `${editing.name} configuration` : "Configuration"}
        footer={
          <>
            <Button variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
            <Button variant="primary" loading={saving} onClick={() => void saveConfig()}>Save configuration</Button>
          </>
        }
      >
        {editing && (
          <div className="flex flex-col gap-3">
            <div className="mono text-xs text-faint">{editing.id}@{editing.version} · {editing.description}</div>
            <Textarea
              label="JSON configuration"
              value={configText}
              onChange={(e) => setConfigText(e.target.value)}
              rows={10}
              style={{ fontFamily: "var(--font-mono)", fontSize: 12 }}
            />
          </div>
        )}
      </Modal>
    </div>
  );
}
