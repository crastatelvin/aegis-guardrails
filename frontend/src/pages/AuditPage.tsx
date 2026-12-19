import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Download, Lock, RefreshCw, Search, ShieldCheck, XCircle } from "lucide-react";
import { api } from "../lib/api";
import type { AuditEvent } from "../lib/types";
import {
  ActionBadge,
  Badge,
  Button,
  Card,
  CopyButton,
  DataTable,
  Drawer,
  EmptyState,
  FindingList,
  Input,
  PageHeader,
  Select,
  SeverityBadge,
  useToast,
  type Column,
} from "../components/ui";
import { categoryLabel, formatDateTime, formatMs, shortId } from "../lib/format";

export default function AuditPage() {
  const toast = useToast();
  const [q, setQ] = useState("");
  const [action, setAction] = useState("");
  const [severity, setSeverity] = useState("");
  const [hours, setHours] = useState(24);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; checked: number; broken_at: string | null; reason: string } | null>(null);
  const [revealed, setRevealed] = useState<{ audit_id: string; input: string; output: string; expires_at: string | null; legal_hold: boolean } | null>(null);
  const [revealing, setRevealing] = useState(false);
  const limit = 25;

  const query = useQuery({
    queryKey: ["audit", { q, action, severity, hours, offset }],
    queryFn: () => api.auditEvents({ q: q || undefined, action: action || undefined, severity: severity || undefined, hours, limit, offset }),
    refetchInterval: autoRefresh ? 10000 : false,
  });

  const detailQuery = useQuery({
    queryKey: ["audit-event", selected?.id],
    queryFn: () => api.auditEvent(selected!.id),
    enabled: Boolean(selected?.id),
  });

  const detail = detailQuery.data || selected;
  const rows = query.data?.items || [];
  const total = query.data?.total || 0;

  const columns: Column<AuditEvent>[] = useMemo(
    () => [
      { key: "ts", header: "Time", width: "150px", render: (row) => <span className="mono text-xs" title={row.ts}>{formatDateTime(row.ts)}</span> },
      {
        key: "request_id",
        header: "Request",
        width: "150px",
        render: (row) => (
          <div>
            <div className="mono text-xs" style={{ color: "var(--text)" }}>{shortId(row.request_id, 14)}</div>
            <div className="text-xs text-faint" style={{ marginTop: 2 }}>{row.rail} rail</div>
          </div>
        ),
      },
      { key: "action", header: "Decision", width: "110px", render: (row) => <ActionBadge action={row.action} /> },
      { key: "severity", header: "Severity", width: "90px", render: (row) => <SeverityBadge severity={row.severity} /> },
      { key: "risk", header: "Risk", width: "55px", render: (row) => <span className="mono text-xs">{Math.round(row.risk_score * 100)}</span> },
      {
        key: "categories",
        header: "Categories",
        render: (row) =>
          row.categories?.length ? (
            <div className="chip-list">{row.categories.slice(0, 2).map((c) => <span key={c} className="chip">{categoryLabel(c)}</span>)}</div>
          ) : (
            <span className="text-faint">—</span>
          ),
      },
      {
        key: "preview",
        header: "Input preview",
        render: (row) => <span className="truncate" style={{ display: "block", maxWidth: 220 }} title={row.input_preview || ""}>{row.input_preview || "—"}</span>,
      },
      {
        key: "latency",
        header: "Latency",
        width: "85px",
        align: "right",
        render: (row) => <span className="mono text-xs">{formatMs(Number(row.latency_ms?.total ?? 0))}</span>,
      },
    ],
    [],
  );

  const runVerify = async () => {
    setVerifying(true);
    try {
      const result = await api.verifyChain();
      setVerifyResult(result);
      toast.push(result.valid ? `Chain verified (${result.checked} events)` : "Audit chain verification failed", result.valid ? "success" : "error");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : "Verification failed", "error");
    } finally {
      setVerifying(false);
    }
  };

  const resetFilters = () => {
    setQ("");
    setAction("");
    setSeverity("");
    setHours(24);
    setOffset(0);
  };

  return (
    <div className="page-stack">
      <PageHeader
        title="Live Audit"
        description="Tamper-evident, hash-chained record of every guardrail decision, with export and chain verification."
        actions={
          <>
            <Button variant="secondary" icon={<ShieldCheck size={14} />} loading={verifying} onClick={() => void runVerify()}>Verify chain</Button>
            <Button variant="secondary" icon={<Download size={14} />} onClick={() => void api.exportAudit("jsonl", { limit: 1000, action: action || undefined, severity: severity || undefined })}>Export JSONL</Button>
            <Button variant="secondary" icon={<Download size={14} />} onClick={() => void api.exportAudit("csv", { limit: 1000, action: action || undefined, severity: severity || undefined })}>Export CSV</Button>
          </>
        }
      />

      {verifyResult && (
        <div className={`alert ${verifyResult.valid ? "info" : "error"}`}>
          {verifyResult.valid ? <CheckCircle2 size={15} style={{ flexShrink: 0, marginTop: 1 }} /> : <XCircle size={15} style={{ flexShrink: 0, marginTop: 1 }} />}
          <span>
            {verifyResult.valid
              ? `Audit chain valid — ${verifyResult.checked} events verified with matching hashes and links.`
              : `Audit chain broken at ${verifyResult.broken_at}: ${verifyResult.reason}`}
          </span>
          <button type="button" className="btn btn-ghost btn-sm" style={{ marginLeft: "auto" }} onClick={() => setVerifyResult(null)}>Dismiss</button>
        </div>
      )}

      <Card flush>
        <div style={{ padding: "14px 16px 0" }}>
          <div className="filter-bar">
            <div className="field" style={{ flex: 1, minWidth: 220 }}>
              <label className="field-label">Search</label>
              <div style={{ position: "relative" }}>
                <Search size={13} style={{ position: "absolute", left: 10, top: 10, color: "var(--text-faint)" }} />
                <Input value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} placeholder="request id or preview text…" style={{ paddingLeft: 30 }} />
              </div>
            </div>
            <Select label="Action" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }}>
              <option value="">All actions</option>
              {["allow", "flag", "redact", "block", "replace", "require_approval", "drop", "terminate_session"].map((a) => (
                <option key={a} value={a}>{a.replace(/_/g, " ")}</option>
              ))}
            </Select>
            <Select label="Severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setOffset(0); }}>
              <option value="">All severities</option>
              {["none", "low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
            <Select label="Window" value={String(hours)} onChange={(e) => { setHours(Number(e.target.value)); setOffset(0); }}>
              <option value="1">Last hour</option>
              <option value="24">Last 24 hours</option>
              <option value="168">Last 7 days</option>
              <option value="720">Last 30 days</option>
            </Select>
            <label className="switch" style={{ height: 34 }}>
              <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
              <span className="switch-track" />
              <span>Auto refresh</span>
            </label>
            <Button variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>Refresh</Button>
            <Button variant="ghost" onClick={resetFilters}>Reset</Button>
          </div>
        </div>

        {query.isError && (
          <div style={{ padding: "0 16px 12px" }}>
            <div className="alert error"><AlertTriangle size={15} /> {query.error instanceof Error ? query.error.message : "Failed to load audit events"}</div>
          </div>
        )}

        <DataTable
          columns={columns}
          rows={rows}
          loading={query.isLoading}
          rowKey={(row) => row.id}
          onRowClick={(row) => { setSelected(row); setRevealed(null); }}
          empty={<EmptyState title="No audit events match" description="Adjust filters or send traffic through the Playground." action={<Button variant="secondary" size="sm" onClick={resetFilters}>Clear filters</Button>} />}
        />

        <div className="pagination">
          <span>Showing {rows.length ? offset + 1 : 0}–{offset + rows.length} of {total} events</span>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>Previous</Button>
            <Button size="sm" variant="secondary" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>Next</Button>
          </div>
        </div>
      </Card>

      <Drawer
        open={Boolean(selected)}
        onClose={() => { setSelected(null); setRevealed(null); }}
        title="Decision detail"
        headerExtra={detail && <ActionBadge action={detail.action} />}
      >
        {detail && (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={detail.severity} />
              <Badge tone="neutral">rail: {detail.rail}</Badge>
              <Badge tone="neutral">risk {Math.round(detail.risk_score * 100)}/100</Badge>
              {detail.provider && <Badge tone="accent">{detail.provider}</Badge>}
              {detail.model && <Badge tone="neutral">{detail.model}</Badge>}
            </div>
            {detail.reason && <div className="alert info">{detail.reason}</div>}

            <div>
              <div className="field-label mb-2">Input preview</div>
              <div className="output-box" style={{ maxHeight: 160 }}>{detail.input_preview || "—"}</div>
            </div>
            {detail.output_preview && (
              <div>
                <div className="field-label mb-2">Output preview</div>
                <div className="output-box" style={{ maxHeight: 160 }}>{detail.output_preview}</div>
              </div>
            )}

            {Boolean(detail.metadata?.payload_stored) && (
              <div>
                <div className="field-label mb-2">Encrypted payload store</div>
                {revealed ? (
                  <div className="flex flex-col gap-2">
                    <div>
                      <div className="text-xs text-faint mb-1">Input</div>
                      <div className="output-box">{revealed.input || "—"}</div>
                    </div>
                    {revealed.output && (
                      <div>
                        <div className="text-xs text-faint mb-1">Output</div>
                        <div className="output-box">{revealed.output}</div>
                      </div>
                    )}
                    <div className="text-xs text-faint">Expires: {revealed.expires_at ? formatDateTime(revealed.expires_at) : "—"} · access is recorded in admin audit</div>
                  </div>
                ) : (
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<Lock size={13} />}
                    loading={revealing}
                    onClick={async () => {
                      if (!detail) return;
                      setRevealing(true);
                      try {
                        setRevealed(await api.revealPayload(detail.id));
                      } catch (err) {
                        toast.push(err instanceof Error ? err.message : "Unable to reveal payload", "error");
                      } finally {
                        setRevealing(false);
                      }
                    }}
                  >
                    Reveal encrypted payload
                  </Button>
                )}
              </div>
            )}

            <div>
              <div className="field-label mb-2">Findings ({detail.findings.length})</div>
              <FindingList findings={detail.findings} />
            </div>

            <div>
              <div className="field-label mb-2">Decision metadata</div>
              <dl className="kv">
                <dt>audit id</dt><dd className="mono break-all">{detail.id} <CopyButton value={detail.id} label="" /></dd>
                <dt>request id</dt><dd className="mono break-all">{detail.request_id}</dd>
                <dt>trace id</dt><dd className="mono break-all">{detail.trace_id}</dd>
                <dt>timestamp</dt><dd className="mono">{formatDateTime(detail.ts)}</dd>
                <dt>policy</dt><dd className="mono">{detail.policy_version || "—"}</dd>
                <dt>latency</dt><dd className="mono">{JSON.stringify(detail.latency_ms)}</dd>
                <dt>fail mode</dt><dd className="mono">{detail.fail_mode || "none"}</dd>
                <dt>event hash</dt><dd className="mono break-all">{detail.hash}</dd>
                <dt>prev hash</dt><dd className="mono break-all">{detail.prev_hash || "genesis"}</dd>
              </dl>
            </div>

            {detail.findings.length > 0 || detail.metadata && Object.keys(detail.metadata).length > 0 ? (
              <div>
                <div className="field-label mb-2">Raw JSON</div>
                <pre className="output-box mono" style={{ fontSize: 11, maxHeight: 260 }}>{JSON.stringify(detail, null, 2)}</pre>
              </div>
            ) : null}
          </div>
        )}
      </Drawer>
    </div>
  );
}
