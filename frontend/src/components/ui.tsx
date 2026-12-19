import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { AlertTriangle, Check, Copy, Inbox, Loader2, X, XCircle } from "lucide-react";
import { actionLabel, actionTone, categoryLabel, formatMs, riskColor, riskLabel, severityTone } from "../lib/format";
import type { Finding } from "../lib/types";

export function cn(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

/* ---------- Toast ---------- */
type ToastVariant = "success" | "error" | "info";
interface ToastItem {
  id: number;
  message: string;
  variant: ToastVariant;
}
interface ToastContextValue {
  push: (message: string, variant?: ToastVariant) => void;
}
const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const counter = useRef(0);
  const push = useCallback((message: string, variant: ToastVariant = "success") => {
    const id = ++counter.current;
    setToasts((prev) => [...prev, { id, message, variant }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }, []);
  const value = useMemo(() => ({ push }), [push]);
  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="toast-stack" aria-live="polite">
        {toasts.map((toast) => (
          <div key={toast.id} className={cn("toast", toast.variant)}>
            {toast.variant === "success" ? (
              <Check size={15} style={{ color: "var(--success)", marginTop: 1 }} />
            ) : toast.variant === "error" ? (
              <XCircle size={15} style={{ color: "var(--danger)", marginTop: 1 }} />
            ) : (
              <AlertTriangle size={15} style={{ color: "var(--info)", marginTop: 1 }} />
            )}
            <span style={{ flex: 1 }}>{toast.message}</span>
            <button
              type="button"
              className="icon-btn"
              style={{ width: 20, height: 20 }}
              onClick={() => setToasts((prev) => prev.filter((t) => t.id !== toast.id))}
              aria-label="Dismiss notification"
            >
              <X size={13} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used inside ToastProvider");
  return ctx;
}

/* ---------- Badges ---------- */
export function Badge({
  children,
  tone = "neutral",
  dot = false,
}: {
  children: ReactNode;
  tone?: "neutral" | "accent" | "success" | "warning" | "danger" | "critical" | "info";
  dot?: boolean;
}) {
  return (
    <span className={cn("badge", tone !== "neutral" && `badge-${tone}`)}>
      {dot && <span className="badge-dot" />}
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  return <Badge tone={severityTone(severity)}>{severity || "none"}</Badge>;
}

export function ActionBadge({ action }: { action: string | null | undefined }) {
  return <Badge tone={actionTone(action)}>{actionLabel(action)}</Badge>;
}

/* ---------- Buttons ---------- */
interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
  loading?: boolean;
  icon?: ReactNode;
}

export function Button({ variant = "secondary", size = "md", loading, icon, children, className, disabled, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      className={cn("btn", `btn-${variant}`, size === "sm" && "btn-sm", className)}
      disabled={disabled || loading}
      {...rest}
    >
      {loading ? <Loader2 size={14} className="spin" style={{ animation: "spin 1s linear infinite" }} /> : icon}
      {children}
    </button>
  );
}

/* ---------- Layout ---------- */
export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) {
  return (
    <div className="page-header">
      <div>
        <h1 className="page-title">{title}</h1>
        {description && <p className="page-desc">{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

export function Card({
  title,
  description,
  actions,
  children,
  flush,
  className,
  style,
}: {
  title?: ReactNode;
  description?: string;
  actions?: ReactNode;
  children?: ReactNode;
  flush?: boolean;
  className?: string;
  style?: React.CSSProperties;
}) {
  return (
    <section className={cn("card", flush && "card-flush", className)} style={style}>
      {(title || actions) && (
        <div className="card-header" style={flush ? { padding: "14px 16px 0", marginBottom: 10 } : undefined}>
          <div>
            {title && <div className="card-title">{title}</div>}
            {description && <div className="card-desc">{description}</div>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  accent,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  icon?: ReactNode;
  accent?: string;
}) {
  return (
    <div className="stat-card">
      <div className="stat-top">
        <span className="stat-label">{label}</span>
        {icon && <span className="stat-icon" style={accent ? { color: accent } : undefined}>{icon}</span>}
      </div>
      <div className="stat-value" style={accent ? { color: accent } : undefined}>{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

/* ---------- Form controls ---------- */
export function Field({
  label,
  hint,
  error,
  children,
  style,
}: {
  label?: string;
  hint?: string;
  error?: string;
  children: ReactNode;
  style?: React.CSSProperties;
}) {
  return (
    <div className="field" style={style}>
      {label && <label className="field-label">{label}</label>}
      {children}
      {hint && !error && <span className="field-hint">{hint}</span>}
      {error && <span className="field-error">{error}</span>}
    </div>
  );
}

export function Input({ label, hint, error, className, style, ...rest }: InputHTMLAttributes<HTMLInputElement> & {
  label?: string;
  hint?: string;
  error?: string;
}) {
  const id = useId();
  if (label || hint || error) {
    return (
      <Field label={label} hint={hint} error={error}>
        <input id={id} className={cn("input", className)} {...rest} />
      </Field>
    );
  }
  return <input id={id} className={cn("input", className)} style={style} {...rest} />;
}

export function Textarea({ label, hint, error, className, style, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & {
  label?: string;
  hint?: string;
  error?: string;
}) {
  const id = useId();
  if (label || hint || error) {
    return (
      <Field label={label} hint={hint} error={error}>
        <textarea id={id} className={cn("textarea", className)} {...rest} />
      </Field>
    );
  }
  return <textarea id={id} className={cn("textarea", className)} style={style} {...rest} />;
}

export function Select({
  label,
  hint,
  error,
  children,
  className,
  style,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & { label?: string; hint?: string; error?: string }) {
  const id = useId();
  const select = (
    <select id={id} className={cn("select", className)} style={style} {...rest}>
      {children}
    </select>
  );
  if (label || hint || error) {
    return (
      <Field label={label} hint={hint} error={error}>
        {select}
      </Field>
    );
  }
  return select;
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  disabled?: boolean;
}) {
  return (
    <label className="switch">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="switch-track" />
      {label && <span>{label}</span>}
    </label>
  );
}

/* ---------- Tabs ---------- */
export function Tabs<T extends string>({
  items,
  value,
  onChange,
}: {
  items: { id: T; label: string; count?: number }[];
  value: T;
  onChange: (id: T) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {items.map((item) => (
        <button
          key={item.id}
          type="button"
          role="tab"
          aria-selected={value === item.id}
          className={cn("tab", value === item.id && "active")}
          onClick={() => onChange(item.id)}
        >
          {item.label}
          {item.count !== undefined && <span className="tab-count">{item.count}</span>}
        </button>
      ))}
    </div>
  );
}

/* ---------- Table ---------- */
export interface Column<T> {
  key: string;
  header: string;
  render?: (row: T) => ReactNode;
  width?: string;
  align?: "left" | "right" | "center";
}

export function DataTable<T>({
  columns,
  rows,
  loading,
  empty,
  rowKey,
  onRowClick,
  skeletonRows = 6,
}: {
  columns: Column<T>[];
  rows: T[];
  loading?: boolean;
  empty?: ReactNode;
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  skeletonRows?: number;
}) {
  if (loading) {
    return (
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>{columns.map((c) => <th key={c.key} style={{ width: c.width }}>{c.header}</th>)}</tr>
          </thead>
          <tbody>
            {Array.from({ length: skeletonRows }).map((_, i) => (
              <tr key={i}>
                {columns.map((c) => (
                  <td key={c.key}><div className="skeleton" style={{ height: 14, width: `${50 + ((i * 13 + c.key.length * 7) % 40)}%` }} /></td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  if (!rows.length) {
    return <>{empty ?? <EmptyState title="No data yet" description="Nothing to display for the current view." />}</>;
  }
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} style={{ width: c.width, textAlign: c.align || "left" }}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              className={cn(onRowClick && "row-clickable")}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
            >
              {columns.map((c) => (
                <td key={c.key} style={{ textAlign: c.align || "left" }}>
                  {c.render ? c.render(row) : String((row as Record<string, unknown>)[c.key] ?? "—")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ---------- Overlays ---------- */
function useEscape(open: boolean, onClose: () => void) {
  useEffect(() => {
    if (!open) return;
    const handler = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [open, onClose]);
}

export function Drawer({
  open,
  onClose,
  title,
  children,
  headerExtra,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
  headerExtra?: ReactNode;
}) {
  useEscape(open, onClose);
  if (!open) return null;
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="drawer-panel" role="dialog" aria-modal="true" aria-label={title}>
        <div className="drawer-header">
          <div className="flex items-center gap-2">
            <div className="drawer-title">{title}</div>
            {headerExtra}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close drawer">
            <X size={16} />
          </button>
        </div>
        <div className="drawer-body">{children}</div>
      </div>
    </div>
  );
}

export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  width,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  useEscape(open, onClose);
  if (!open) return null;
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal-panel" role="dialog" aria-modal="true" aria-label={title} style={width ? { width: `min(${width}px, calc(100% - 32px))` } : undefined}>
        <div className="modal-header">
          <div className="modal-title">{title}</div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close dialog">
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  danger = false,
  loading = false,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  loading?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={loading}>Cancel</Button>
          <Button variant={danger ? "danger" : "primary"} onClick={onConfirm} loading={loading}>{confirmLabel}</Button>
        </>
      }
    >
      <p className="text-sm text-muted" style={{ lineHeight: 1.6 }}>{message}</p>
    </Modal>
  );
}

/* ---------- Feedback / data display ---------- */
export function EmptyState({
  title,
  description,
  action,
  icon,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">{icon || <Inbox size={18} />}</div>
      <div className="empty-state-title">{title}</div>
      {description && <div className="empty-state-desc">{description}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function Skeleton({ height = 14, width = "100%" }: { height?: number; width?: string | number }) {
  return <div className="skeleton" style={{ height, width }} />;
}

export function CodeBlock({ code, language = "json", maxHeight }: { code: string; language?: string; maxHeight?: number }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };
  return (
    <div className="code-block">
      <div className="code-block-header">
        <span>{language}</span>
        <button type="button" className="btn btn-ghost btn-sm" style={{ height: 24, padding: "0 6px" }} onClick={copy}>
          {copied ? <Check size={12} /> : <Copy size={12} />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre style={maxHeight ? { maxHeight } : undefined}>{code}</pre>
    </div>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="btn btn-ghost btn-sm"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1400);
        } catch {
          /* ignore */
        }
      }}
      title="Copy to clipboard"
    >
      {copied ? <Check size={12} /> : <Copy size={12} />}
      {copied ? "Copied" : label}
    </button>
  );
}

export function RiskGauge({ score, label = "Risk" }: { score: number; label?: string }) {
  const pct = Math.min(100, Math.max(0, score * 100));
  const color = riskColor(score);
  return (
    <div className="risk-gauge">
      <div className="risk-gauge-head">
        <span>{label}</span>
        <span style={{ color }}>{Math.round(pct)} / 100 · {riskLabel(score)}</span>
      </div>
      <div className="risk-track">
        <div className="risk-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}

export function FindingList({ findings }: { findings: Finding[] }) {
  if (!findings.length) {
    return <div className="text-sm text-faint">No findings — all detectors returned clean results.</div>;
  }
  return (
    <div>
      {findings.map((finding, index) => {
        const color = riskColor(finding.score);
        return (
          <div className="finding" key={`${finding.detector}-${finding.label}-${index}`}>
            <div className="finding-top">
              <div className="flex items-center gap-2">
                <span className="finding-label">{categoryLabel(finding.label)}</span>
                <SeverityBadge severity={finding.severity} />
              </div>
              <span className="mono text-xs" style={{ color }}>{Math.round(finding.score * 100)}%</span>
            </div>
            {finding.detail && <div className="finding-detail">{finding.detail}</div>}
            <div className="finding-meta">
              <span>detector: {finding.detector}@{finding.detector_version}</span>
              <span>layer: {finding.layer}</span>
              {finding.category && <span>category: {finding.category}</span>}
              {typeof finding.latency_ms === "number" && <span>{formatMs(finding.latency_ms)}</span>}
              {finding.spans?.length > 0 && <span>spans: {finding.spans.length}</span>}
              {finding.degraded && <span style={{ color: "var(--warning)" }}>degraded</span>}
            </div>
            <div className="score-bar">
              <div className="score-fill" style={{ width: `${Math.min(100, finding.score * 100)}%`, background: color }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}
