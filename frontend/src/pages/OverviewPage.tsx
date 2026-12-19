import { useCallback, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Ban,
  Clock,
  Radar,
  ShieldCheck,
  TrendingUp,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  PolarAngleAxis,
  PolarGrid,
  Radar as RadarShape,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../lib/api";
import type { AuditEvent } from "../lib/types";
import { useLiveEvents, type LiveEvent } from "../lib/ws";
import {
  ActionBadge,
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  PageHeader,
  StatCard,
  type Column,
} from "../components/ui";
import { categoryLabel, formatDateTime, formatMs, formatNumber, formatPercent, shortId, timeAgo } from "../lib/format";

const RANGES = [
  { id: 24, label: "24h" },
  { id: 168, label: "7d" },
  { id: 720, label: "30d" },
];

const DIST_COLORS = ["#4c8dff", "#ef4444", "#f59e0b", "#22d3ee", "#22c55e", "#f43f5e", "#a78bfa", "#fb923c"];

function eventFromAudit(event: AuditEvent): LiveEvent {
  return {
    id: event.id,
    audit_id: event.id,
    request_id: event.request_id,
    ts: event.ts,
    rail: event.rail,
    action: event.action,
    severity: event.severity,
    risk_score: event.risk_score,
    categories: event.categories || [],
    reason: event.reason,
    policy_version: event.policy_version,
    provider: event.provider,
    model: event.model,
    latency_ms: event.latency_ms || {},
    input_preview: event.input_preview,
  };
}

export default function OverviewPage() {
  const queryClient = useQueryClient();
  const [hours, setHours] = useState(24);
  const [liveFeed, setLiveFeed] = useState<LiveEvent[]>([]);
  const [paused, setPaused] = useState(false);

  const statsQuery = useQuery({ queryKey: ["stats", hours], queryFn: () => api.stats(hours), refetchInterval: 15000 });
  const threatsQuery = useQuery({ queryKey: ["threats", 12], queryFn: () => api.threats(12), refetchInterval: 15000 });
  const providersQuery = useQuery({ queryKey: ["providers"], queryFn: api.providers });

  const onLive = useCallback(
    (event: LiveEvent) => {
      if (paused) return;
      setLiveFeed((prev) => [event, ...prev].slice(0, 40));
      void queryClient.invalidateQueries({ queryKey: ["stats"] });
      void queryClient.invalidateQueries({ queryKey: ["threats"] });
    },
    [paused, queryClient],
  );
  useLiveEvents(onLive);

  const stats = statsQuery.data;
  const feed = useMemo(() => {
    const initial = (threatsQuery.data || []).map(eventFromAudit);
    const seen = new Set<string>();
    return [...liveFeed, ...initial].filter((item) => {
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    }).slice(0, 24);
  }, [liveFeed, threatsQuery.data]);

  const distribution = useMemo(() => {
    const entries = Object.entries(stats?.by_type || {}).sort((a, b) => b[1] - a[1]);
    const max = Math.max(...entries.map(([, v]) => v), 1);
    return entries.map(([name, count], index) => ({
      name,
      label: categoryLabel(name),
      count,
      pct: (count / max) * 100,
      color: DIST_COLORS[index % DIST_COLORS.length],
    }));
  }, [stats?.by_type]);

  const radarData = useMemo(() => {
    const byType = stats?.by_type || {};
    const entries = Object.entries(byType).sort((a, b) => b[1] - a[1]).slice(0, 9);
    const mapped = entries.map(([name, value]) => ({ threat: categoryLabel(name), value }));
    if (mapped.length >= 3) return mapped;
    const base = [
      { threat: "Injection", value: byType.injection || 0 },
      { threat: "PII", value: byType.pii || 0 },
      { threat: "Secrets", value: byType.secrets || 0 },
      { threat: "Toxicity", value: byType.toxicity || 0 },
      { threat: "Egress", value: byType.egress || 0 },
      { threat: "Schema", value: byType.schema || 0 },
    ];
    return base;
  }, [stats?.by_type]);

  const recentColumns: Column<AuditEvent>[] = [
    {
      key: "ts",
      header: "Time",
      width: "145px",
      render: (row) => <span className="mono text-xs" title={row.ts}>{formatDateTime(row.ts)}</span>,
    },
    { key: "action", header: "Decision", width: "125px", render: (row) => <ActionBadge action={row.action} /> },
    {
      key: "risk",
      header: "Risk",
      width: "80px",
      render: (row) => <span className="mono text-xs">{Math.round(row.risk_score * 100)}/100</span>,
    },
    {
      key: "preview",
      header: "Input",
      render: (row) => (
        <span className="truncate" style={{ display: "block", maxWidth: 230 }} title={row.input_preview || row.reason || ""}>
          {row.input_preview || row.reason || "—"}
        </span>
      ),
    },
  ];

  return (
    <div className="page-stack">
      <PageHeader
        title="Overview"
        description="Live guardrail telemetry across prompt, retrieval, tool, and response rails."
        actions={
          <div className="flex items-center gap-2">
            <div className="segmented">
              {RANGES.map((range) => (
                <button key={range.id} className={hours === range.id ? "active" : ""} onClick={() => setHours(range.id)}>
                  {range.label}
                </button>
              ))}
            </div>
            <Button variant="secondary" icon={<Zap size={14} />} onClick={() => { void statsQuery.refetch(); void threatsQuery.refetch(); }} loading={statsQuery.isFetching}>
              Refresh
            </Button>
          </div>
        }
      />

      {statsQuery.isError && (
        <div className="alert error"><AlertTriangle size={15} /> Unable to load statistics: {statsQuery.error instanceof Error ? statsQuery.error.message : "unknown error"}</div>
      )}

      <div className="stat-grid">
        <StatCard label="Total requests" value={formatNumber(stats?.total_requests ?? 0)} hint={`last ${hours === 24 ? "24 hours" : hours === 168 ? "7 days" : "30 days"}`} icon={<Activity size={14} />} />
        <StatCard label="Threats detected" value={formatNumber(stats?.threats_detected ?? 0)} hint={`${formatPercent(stats?.threat_rate ?? 0)} threat rate`} icon={<AlertTriangle size={14} />} accent="var(--warning)" />
        <StatCard label="Blocked" value={formatNumber(stats?.blocked ?? 0)} hint={`${formatPercent(stats?.block_rate ?? 0)} block rate`} icon={<Ban size={14} />} accent="var(--danger)" />
        <StatCard label="Redacted" value={formatNumber(stats?.redacted ?? 0)} hint="PII / secret transforms" icon={<ShieldCheck size={14} />} accent="var(--info)" />
        <StatCard label="Passed clean" value={formatNumber(stats?.allowed ?? 0)} hint="allow decisions" icon={<TrendingUp size={14} />} accent="var(--success)" />
        <StatCard label="Avg latency" value={formatMs(stats?.avg_latency_ms ?? 0)} hint="guardrail pipeline" icon={<Clock size={14} />} accent="var(--accent)" />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1.25fr 1fr", gap: 16 }} className="overview-grid">
        <Card
          title="Live decision feed"
          description={paused ? "Updates paused" : "Streaming from gateway WebSocket"}
          actions={
            <Button size="sm" variant="ghost" onClick={() => setPaused((p) => !p)}>
              {paused ? "Resume" : "Pause"}
            </Button>
          }
        >
          {feed.length === 0 ? (
            <EmptyState
              icon={<Radar size={18} />}
              title="No traffic yet"
              description="Send a prompt through the Playground or point an app at /v1/chat/completions to see live decisions."
              action={<Link to="/playground"><Button variant="primary" size="sm">Open Playground</Button></Link>}
            />
          ) : (
            <div className="feed">
              {feed.map((event) => (
                <div key={event.id} className={`feed-item ${event.action}`}>
                  <div className="feed-main">
                    <div className="feed-meta">
                      <ActionBadge action={event.action} />
                      <Badge tone="neutral">{event.rail}</Badge>
                      <span>{event.ts ? timeAgo(event.ts) : "now"}</span>
                      <span>risk {Math.round(event.risk_score * 100)}</span>
                    </div>
                    <div className="feed-text">{event.input_preview || event.reason || "No preview available"}</div>
                  </div>
                  <span className="mono text-xs text-faint">{shortId(event.request_id, 10)}</span>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title="Threat distribution" description="Findings by category">
          {distribution.length === 0 ? (
            <EmptyState title="No findings recorded" description="Categories appear after the first detected threat." />
          ) : (
            <div>
              {distribution.map((item) => (
                <div className="dist-row" key={item.name}>
                  <div className="dist-head">
                    <span>{item.label}</span>
                    <span className="mono">{item.count}</span>
                  </div>
                  <div className="dist-track">
                    <div className="dist-fill" style={{ width: `${item.pct}%`, background: item.color }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1.1fr", gap: 16 }} className="overview-grid">
        <Card title="Traffic & threats" description="Requests per hour">
          {stats?.requests_by_hour?.length ? (
            <ResponsiveContainer width="100%" height={220}>
              <AreaChart data={stats.requests_by_hour} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="reqFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#4c8dff" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#4c8dff" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="thrFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ef4444" stopOpacity={0.3} />
                    <stop offset="100%" stopColor="#ef4444" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(148,163,184,0.10)" vertical={false} />
                <XAxis dataKey="hour" tickFormatter={(v: string) => v.slice(11, 16)} tick={{ fill: "var(--text-faint)", fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "var(--text-faint)", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ background: "var(--bg-raised)", border: "1px solid var(--border-strong)", borderRadius: 8, fontSize: 12 }}
                  labelStyle={{ color: "var(--text-muted)" }}
                />
                <Area type="monotone" dataKey="requests" stroke="#4c8dff" strokeWidth={2} fill="url(#reqFill)" name="Requests" isAnimationActive={false} />
                <Area type="monotone" dataKey="threats" stroke="#ef4444" strokeWidth={2} fill="url(#thrFill)" name="Threats" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState title="No hourly traffic" description="Time-series data appears once decisions are recorded." />
          )}
        </Card>

        <Card title="Threat radar" description="Category concentration">
          {stats?.total_requests ? (
            <ResponsiveContainer width="100%" height={220}>
              <RadarChart data={radarData} outerRadius="72%">
                <PolarGrid stroke="rgba(148,163,184,0.12)" />
                <PolarAngleAxis dataKey="threat" tick={{ fill: "var(--text-faint)", fontSize: 10 }} />
                <RadarShape dataKey="value" stroke="#4c8dff" fill="#4c8dff" fillOpacity={0.18} isAnimationActive={false} />
                <Tooltip contentStyle={{ background: "var(--bg-raised)", border: "1px solid var(--border-strong)", borderRadius: 8, fontSize: 12 }} />
              </RadarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState title="Radar awaiting data" description="Send traffic to populate threat categories." />
          )}
        </Card>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1.45fr 1fr", gap: 16 }} className="overview-grid">
        <Card
          title="Recent decisions"
          description="Latest audited guardrail outcomes"
          flush
          actions={<Link to="/audit" className="btn btn-ghost btn-sm">View audit <ArrowUpRight size={13} /></Link>}
        >
          <DataTable
            columns={recentColumns}
            rows={(threatsQuery.data || []).slice(0, 8)}
            rowKey={(row) => row.id}
            loading={threatsQuery.isLoading}
            empty={<EmptyState title="No decisions yet" description="Your first guardrail check will appear here." />}
          />
        </Card>

        <Card title="Provider health" description="Configured LLM backends" actions={<Link to="/providers" className="btn btn-ghost btn-sm">Manage <ArrowUpRight size={13} /></Link>}>
          {providersQuery.isLoading ? (
            <div className="flex flex-col gap-2">
              {[0, 1, 2].map((i) => <div key={i} className="skeleton" style={{ height: 44 }} />)}
            </div>
          ) : (providersQuery.data || []).length === 0 ? (
            <EmptyState
              title="No providers configured"
              description="Connect a local model (Ollama, vLLM, llama.cpp) or a cloud provider to run proxied completions."
              action={<Link to="/providers"><Button variant="primary" size="sm">Add provider</Button></Link>}
            />
          ) : (
            <div className="flex flex-col gap-2">
              {(providersQuery.data || []).map((provider) => (
                <div key={provider.id} className="flex items-center justify-between gap-3" style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}>
                  <div className="min-w-0">
                    <div className="text-sm" style={{ fontWeight: 600 }}>{provider.name}</div>
                    <div className="mono text-xs text-faint truncate">{provider.base_url || provider.kind}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge tone={provider.enabled ? (provider.kind === "ollama" || provider.kind === "vllm" || provider.kind === "llamacpp" || provider.kind === "lmstudio" ? "accent" : "info") : "neutral"}>
                      {provider.kind}
                    </Badge>
                    <Badge tone={provider.enabled ? "success" : "warning"} dot>{provider.enabled ? "enabled" : "disabled"}</Badge>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
