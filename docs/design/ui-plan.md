# AEGIS Console — UI/UX Plan

## 1. Product intent

AEGIS Console is the control plane for the AEGIS guardrails engine. It is used by
security engineers, platform admins, and auditors to configure policies, test
and inspect rail decisions, monitor live traffic, manage model providers, and
audit every decision.

The UI must feel like a **modern security operations product**: calm, dense,
precise, and trustworthy. It is not a marketing site and not a demo dashboard.
Every screen connects to real APIs and persists real state.

## 2. Design language — "Obsidian"

### 2.1 Principles
1. **One visual system.** Every page uses the same shell, spacing scale, type
   ramp, card system, and interactive states.
2. **Data first, chrome second.** Neutral surfaces; color is reserved for
   status, severity, and the primary action.
3. **Predictable density.** 4px spacing grid; 8px base rhythm; tables and lists
   use consistent row heights and alignment.
4. **Quiet motion.** 150–200ms ease transitions for hover, drawers, toasts,
   tab switches. No decorative animation loops.
5. **Accessible by default.** WCAG AA contrast, visible focus rings, keyboard
   navigation, semantic landmarks, reduced-motion support.
6. **Honest states.** Loading skeletons, empty states with next action, inline
   errors, and retry affordances everywhere. No fake numbers.

### 2.2 Color tokens (dark theme, default)
| Token | Value | Use |
|---|---|---|
| `--bg-canvas` | `#070A11` | App background |
| `--bg-surface` | `#0D121D` | Cards, sidebar |
| `--bg-raised` | `#121A29` | Inputs, hover rows, popovers |
| `--bg-subtle` | `#0A0F19` | Table headers, code blocks |
| `--border` | `rgba(148,163,184,0.14)` | Default borders |
| `--border-strong` | `rgba(148,163,184,0.26)` | Hover/focus borders |
| `--text` | `#E8EEF9` | Primary text |
| `--text-muted` | `#8D9BB3` | Secondary text |
| `--text-faint` | `#5E6B82` | Metadata, placeholders |
| `--accent` | `#4C8DFF` | Primary actions, selection, links |
| `--accent-hover` | `#6BA1FF` | Accent hover |
| `--accent-soft` | `rgba(76,141,255,0.12)` | Active nav, soft chips |
| `--success` | `#22C55E` | Allow / healthy / passed |
| `--warning` | `#F59E0B` | Medium risk / degraded |
| `--danger` | `#EF4444` | Blocked / high risk / error |
| `--critical` | `#F43F5E` | Critical severity |
| `--info` | `#22D3EE` | Informational / neutral data |

Severity mapping is global: `low → info`, `medium → warning`,
`high → danger`, `critical → critical`, `allow/passed → success`.

### 2.3 Typography
- UI: `Inter`, system fallback. Weights 400/500/600/700.
- Mono: `JetBrains Mono`, ui-monospace fallback — code, IDs, payloads, metrics.
- Ramp: page title 22px/600, section title 14px/600 uppercase tracking
  `0.04em` muted, body 13–14px, table 12.5px, mono metadata 11–12px.
- Tabs, badges, buttons: 12px/600, letter-spacing `0.02em`.

### 2.4 Spacing, radius, elevation
- Spacing scale: 4, 8, 12, 16, 20, 24, 32, 40, 48.
- Radii: controls 8px, cards 12px, drawers/modals 16px, chips 999px.
- Elevation: cards use 1px border + soft shadow `0 1px 2px rgba(0,0,0,.4)`;
  popovers/drawers use `0 16px 48px rgba(0,0,0,.55)`.
- Grid: page max-width 1440px, 24px page padding, 16px card gap.

### 2.5 Motion
- Hover/pressed/focus: 150ms ease.
- Drawer/modal: 220ms cubic-bezier(0.2, 0.8, 0.2, 1).
- Respect `prefers-reduced-motion: reduce` (disable transforms/animations).
- Live activity pulse only for genuinely live states (WebSocket connected).

## 3. Layout system

```
┌─────────────┬──────────────────────────────────────────────────────────┐
│ Sidebar     │ Topbar: page title · env chip · provider health · account │
│ 248px       ├──────────────────────────────────────────────────────────┤
│ brand       │ Page content (max 1440, 24px padding)                     │
│ nav groups  │  PageHeader (title + description + actions)               │
│ footer:     │  Cards / tables / split panes                             │
│ env + ver   │                                                           │
└─────────────┴──────────────────────────────────────────────────────────┘
```

- Sidebar collapses to icon rail below 1100px; mobile uses a sheet menu.
- Navigation groups: **Monitor** (Overview, Live Audit), **Protect** (Playground,
  Policies, Detectors), **Configure** (Providers & Models, MCP Servers, API Keys,
  Settings).
- Topbar shows connection indicator (API + WebSocket), active environment badge,
  and account menu (logout).

## 4. Component inventory (single implementation each)

`AppShell`, `Sidebar`, `Topbar`, `PageHeader`, `Card`, `StatCard`, `Badge`
(variants: neutral, accent, success, warning, danger, critical, info),
`Button` (primary, secondary, ghost, danger; sizes sm/md; loading state),
`IconButton`, `Field` + `Input` / `Select` / `Textarea` (label, hint, error),
`Tabs`, `DataTable` (sticky header, loading skeleton, empty state, row actions),
`Drawer`, `Modal`, `Toast` stack, `Tooltip`, `CodeBlock`, `KeyValueList`,
`ProgressBar`, `RiskGauge`, `FindingList`, `JsonViewer`, `CopyButton`,
`ConfirmDialog`, `EmptyState`, `Skeleton`, `Pagination`, `FilterBar`.

## 5. Screen specifications

### 5.1 Sign in
- Centered card on canvas with product mark, "Sign in to AEGIS Console",
  API key input (password-style), environment hint, submit with inline error,
  link-free. Stores key in `sessionStorage`/`localStorage` (configurable) and
  verifies via `GET /v1/admin/me`.

### 5.2 Overview (Monitor)
- Header with range selector (24h/7d/30d — derived from audit data) and refresh.
- KPI row: total requests, threats detected, blocked, block rate, threat rate,
  p95 latency. Each StatCard shows delta/context.
- Row 2: Live decision feed (WebSocket, pause/resume, filter by action/severity)
  + Threat distribution bars (by category) and risk radar (recharts).
- Row 3: Recent high-risk decisions table (link to audit detail) + provider
  health list.
- Empty state before first request with CTA to open Playground.

### 5.3 Playground (Protect)
- Two-column workspace: left = request builder; right = decision inspector.
- Request builder: mode tabs (Input rails / Output rails / Full proxy), policy
  selector (published versions), model/provider selector (when calling a
  provider), prompt textarea, optional system prompt, schema toggle, session id,
  stream toggle, "Run check" primary button.
- Result inspector: verdict banner (allow/redact/block/flag) with risk gauge,
  latency breakdown, finding cards with spans highlighted in the original text,
  redacted prompt, model response (for proxy mode) streamed live, raw JSON
  toggle, audit link.
- Includes sample payload presets (injection, PII, jailbreak, benign) clearly
  labeled as quick inputs, not mock results.

### 5.4 Policies (Protect)
- Split layout: policy list (name, active version, status) + editor.
- Editor: Monaco-free accessible textarea with line numbers (lightweight
  CodeEditor component), YAML lint/simulate actions, publish flow with
  four-eyes/approval note, version history list, diff view between versions,
  activate/rollback action.
- Simulation panel: paste or pick a fixture, choose policy version, run, show
  decision + findings.

### 5.5 Live Audit (Monitor)
- Dense filter bar: search request id, action, severity, category, date range.
- Table: time, request id, action badge, severity, risk score, categories,
  policy version, latency, provider/model. Row click opens detail drawer.
- Detail drawer: decision JSON, findings, redacted preview, hash chain info,
  copy id, link to related policy.
- Header actions: Verify chain (calls verification endpoint, shows result),
  Export JSONL/CSV.
- Pagination + auto-refresh toggle.

### 5.6 Detectors (Protect)
- Grid/table of registered detectors: name, version, rail stages, cost class,
  latency budget, health/degraded state, enabled per tenant.
- Detail panel shows metadata, configuration schema, and recent latency/error
  metrics from API.
- Toggle enable/disable persists to detector config.

### 5.7 Providers & Models (Configure)
- Provider cards: name, type, base URL, credential status (configured/missing),
  health badge, test connection button, primary/fallback ordering.
- Add/edit provider modal: provider type presets (OpenAI, Anthropic, Google
  Gemini, Groq, Mistral, DeepSeek, OpenRouter, Together, xAI, Azure OpenAI,
  Ollama, vLLM, llama.cpp, custom OpenAI-compatible), base URL, API key (write
  only), default model, timeout, extra headers.
- Models section: model names per provider, context limits, defaults, and a
  live "list models" call where supported.
- Secrets never returned by the API; only `configured: true` and masked hint.

### 5.8 MCP Servers (Configure)
- Server cards: name, endpoint URL, credential status, allowlist, pinned
  manifest hash, enabled/pinned badges.
- Actions: Discover tools (fetches manifest, scans descriptions, shows warnings
  and discovered tool cards), Pin manifest, Create guarded session (shows drift
  status and session id), Delete with confirmation.
- Register modal: name, endpoint URL, bearer token (write only), allowed tools,
  enabled toggle.

### 5.9 API Keys (Configure)
- Table: name, prefix, scopes, environment, created, last used, status.
- Create key modal: name, scopes, expiry; secret shown once with copy button.
- Revoke with confirm dialog. Cannot delete the current session key without
  confirmation.

### 5.10 Settings (Configure)
- Tabs: **General** (tenant/app info, environment, retention, encrypted payload
  storage toggle, purge expired payloads), **Security & Operations** (auth/OIDC/
  SCIM/approval status, breaker status/reset, decision cache stats/clear, audit
  chain verify, WORM archive create/list/verify), **About** (version, runtime,
  auth method, docs).
- Policies page includes an admin-only approval queue card covering policy
  publish, tool-call, and MCP approvals; Live Audit drawer can reveal encrypted
  payloads for events flagged `payload_stored`.

## 6. States, errors, and feedback
- Loading: skeleton rows/cards, never spinners alone for full pages.
- Empty: icon, one-line explanation, primary CTA.
- Errors: inline field errors; toast for action failures; page-level error
  panel with retry; API errors surface `error.code` + message + request id.
- Destructive actions: confirm dialog with explicit consequence.
- Success: toast (2.5s) + optimistic or refetched data.
- Live updates: WebSocket with exponential reconnect; fallback 15s polling.

## 7. Accessibility & responsiveness
- All interactive elements reachable by keyboard; visible `:focus-visible`.
- Drawer/modal focus trap + Escape close; labels tied to inputs.
- Contrast ≥ 4.5:1 for text, ≥ 3:1 for large text/UI borders.
- Tables scroll horizontally on narrow screens; sidebar becomes sheet menu.
- Charts have textual/table equivalents (distribution bars + legend values).

## 8. Frontend stack
- React 18 + TypeScript + Vite.
- React Router for routes.
- TanStack Query for server state/caching/invalidation.
- Recharts for radar/area charts.
- lucide-react for icons.
- Custom design-system CSS (tokens + components) — no heavy UI kit, uniform
  look, small bundle, full control.
- Fetch-based typed API client with auth header, error normalization, SSE
  streaming reader for playground proxy mode.
- Vitest + Testing Library for component tests; Playwright for smoke journeys.

## 9. API surface consumed by the Console
- `POST /v1/auth/verify` (or `GET /v1/admin/me`)
- `GET /v1/stats`, `GET /v1/threats`, `GET /v1/audit/events`,
  `GET /v1/audit/verify`, `GET /v1/audit/export`
- `POST /v1/rails/input`, `POST /v1/rails/output`, `POST /v1/rails/retrieval`,
  `POST /v1/rails/tool-call`, `POST /v1/chat/completions`
- `GET/POST/PUT /v1/admin/policies`, `POST .../lint`, `.../simulate`,
  `.../publish`, `.../rollback`
- `GET /v1/admin/detectors`, `PATCH /v1/admin/detectors/{id}`
- `GET/POST/PATCH/DELETE /v1/admin/providers`, `POST .../test`,
  `GET .../models`
- `GET/POST/DELETE /v1/admin/keys`
- `GET/PATCH /v1/admin/settings`
- `WS /v1/stream/events`

## 10. Definition of done for the UI
- Every route renders real API data and every action persists.
- No placeholder pages, dead buttons, or fabricated metrics.
- Consistent component usage across all pages (no one-off styling).
- Responsive at 1440, 1280, 1024, and 390 widths.
- `npm run build` succeeds with zero TypeScript errors; key flows tested.
- Accessibility pass: keyboard-only navigation, focus states, labels.
- Visual QA screenshots captured for sign-off.
