import type { Action, Severity } from "./types";

export function formatNumber(value: number | undefined | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  return new Intl.NumberFormat("en-US").format(value);
}

export function formatPercent(value: number | undefined | null, digits = 1): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  return `${value.toFixed(digits)}%`;
}

export function formatMs(value: number | undefined | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  if (value < 1) return "<1 ms";
  if (value >= 1000) return `${(value / 1000).toFixed(2)} s`;
  return `${Math.round(value)} ms`;
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function timeAgo(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export function shortId(value: string | null | undefined, length = 12): string {
  if (!value) return "—";
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

export type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "critical" | "info";

export function severityTone(severity: string | null | undefined): Tone {
  switch ((severity || "").toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
      return "danger";
    case "medium":
      return "warning";
    case "low":
      return "info";
    default:
      return "neutral";
  }
}

export function actionTone(action: string | null | undefined): Tone {
  switch ((action || "").toLowerCase()) {
    case "block":
    case "drop":
    case "terminate_session":
      return "danger";
    case "redact":
    case "quarantine":
      return "info";
    case "flag":
    case "require_approval":
    case "replace":
    case "fallback":
      return "warning";
    case "allow":
      return "success";
    default:
      return "neutral";
  }
}

export function actionLabel(action: Action | string | null | undefined): string {
  const value = String(action || "allow");
  return value.replace(/_/g, " ");
}

export function riskColor(score: number): string {
  if (score >= 0.85) return "var(--critical)";
  if (score >= 0.65) return "var(--danger)";
  if (score >= 0.35) return "var(--warning)";
  if (score > 0) return "var(--info)";
  return "var(--success)";
}

export function riskLabel(score: number): string {
  if (score >= 0.85) return "critical";
  if (score >= 0.65) return "high";
  if (score >= 0.35) return "medium";
  if (score > 0) return "low";
  return "none";
}

export function categoryLabel(category: string): string {
  return category
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function scopeTone(scope: string): Tone {
  if (scope === "*" || scope === "admin") return "danger";
  return "neutral";
}

export function severityOfRisk(score: number): Severity {
  const label = riskLabel(score);
  return label === "none" ? "none" : (label as Severity);
}

export function parseJsonSafe<T>(value: string, fallback: T): T {
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}
