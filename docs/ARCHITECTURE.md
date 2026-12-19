# AEGIS Architecture

## Request lifecycle

1. **Transport & middleware** — request id, CORS allowlist, rate limiting
   (per API key or IP), timing header.
2. **Authentication** — bearer/X-API-Key lookup by prefix, HMAC verification,
   revocation/expiry checks, scope enforcement.
3. **Policy resolution** — active (or pinned) published policy version for the
   tenant/app, falling back to the built-in default policy. Policy YAML is
   parsed into a validated `CompiledPolicy` with a content hash.
4. **Normalization** (`aegis/normalize.py`) — NFKC, invisible/bidi removal,
   homoglyph/leetspeak folding, bounded shadow decoding (base64, hex, URL,
   HTML entities, ROT13), segmentation, provenance tagging.
5. **Detector pipeline** (`aegis/pipeline.py`) — enabled detectors for the rail
   run concurrently with per-detector timeouts. Exceptions/timeouts become
   degraded findings; the decision records degraded detector names and the
   effective fail mode.
6. **Policy evaluation** (`aegis/policy/engine.py`) — structured matchers
   (`detector`, `detectors`, `min_score`, `label`, `category`, `always`,
   `any`, `all`, `not`). Deny-overrides chooses the highest-precedence action.
   Redaction spans are merged deterministically on original offsets.
7. **Transforms** — redaction placeholders, replacements/refusals, streaming
   mode selection (forced buffered when a matched detector is non-streaming).
8. **Audit** (`aegis/audit.py`) — hash-chained `AuditEvent` row, previews of
   redacted text, findings, latency, model/provider metadata. Optional
   encrypted full payloads are stored separately with expiry.
9. **Broadcast & metrics** — dashboard WebSocket event and Prometheus counters.

## Proxy flow (`/v1/chat/completions`)

1. Input rail runs per message with role provenance (`system`/`developer` =
   trusted, `user` = user, `tool` = untrusted, `assistant` = model).
2. Blocked input returns `403` with an error envelope and decision payload
   before any provider call.
3. Optional canary injection adds a random token to the system prompt for
   prompt-leak detection.
4. Provider router resolves `provider/model` or model match, ordered by
   priority, with failover on retryable provider errors.
5. Non-streaming: output rail runs on the completion; the response is
   redacted/replaced/blocked in an OpenAI-compatible envelope with
   `X-Aegis-*` headers.
6. Streaming:
   - **incremental** — a `HoldbackBuffer` holds back a tail of the stream.
     Released windows are scanned with the output rail before forwarding.
     Finalization scans the full text; violations abort the stream with a clean
     `finish_reason: content_filter` sequence.
   - **buffered** — full text is assembled and validated, then replayed as SSE.
     Forced for tool calls and JSON schema enforcement.

## Persistence model

- **PostgreSQL / SQLite (SQLAlchemy 2 async)** — tenants, apps, API keys,
  policies, policy versions, detector configs, providers, audit events,
  encrypted payloads, feedback, approvals, eval runs, session state.
- **Redis** — optional sliding-window rate limiter (falls back to in-memory if
  unavailable). Cache/limits are scoped by key/tenant.
- **SQLite** is the default for local development; schema uses portable types.

## Configuration & secrets

- `pydantic-settings` loads `AEGIS_*` variables from environment / `.env`.
- In development, a secret key is generated once and persisted to
  `data/.secret_key` so API key hashes survive restarts. Production must set
  `AEGIS_SECRET_KEY` explicitly (startup fails otherwise).
- Provider API keys are encrypted with AES-GCM using HKDF-derived keys bound
  to purpose and tenant; only a masked hint is returned by the API.
- Bootstrap admin key: env `AEGIS_BOOTSTRAP_API_KEY` or auto-generated to
  `data/bootstrap_key.txt` in development.

## Frontend architecture

- React 18 + TypeScript + Vite, React Router, TanStack Query, Recharts,
  lucide-react, custom CSS design system (tokens + components).
- `lib/api.ts` is the single typed HTTP/SSE client; `lib/ws.ts` manages the
  WebSocket with reconnect.
- `context/AuthContext.tsx` stores the API key locally and verifies it at boot.
- `components/ui.tsx` implements all shared primitives (buttons, badges,
  cards, fields, tabs, tables, drawers, modals, toasts, risk gauge, finding
  list, code block).
- Pages: Overview, Playground, Live Audit, Policies, Detectors, Providers &
  Models, API Keys, Settings.


## Extended components

- **Decision cache (`cache.py`)** — caches deterministic input/output rail
  decisions keyed by tenant, app, policy hash, detector/config signature, and
  input hashes; Redis when configured, TTL/LRU memory otherwise. Session and
  canary requests are never cached; every request is still audited.
- **Block-rate breaker (`breaker.py`)** — per-tenant sliding window; when block
  ratio crosses threshold with enough volume, blocking actions are downgraded to
  `flag` with `metadata.breaker_override` and cooldown, then auto-reset.
- **OIDC/SCIM (`gateway/oidc.py`, `routes/sso.py`, `routes/scim.py`)** — OIDC
  authorization-code login with JWKS verification creates AdminUser +
  AdminSession; session tokens authenticate as `sess_...` bearer credentials.
  SCIM 2.0 endpoints manage users and revoke sessions on deactivation.
- **Approvals (`routes/policies.py`, `routes/approvals.py`)** — when
  `require_policy_approval` is enabled, publish creates a pending approval bound
  to policy+version+sha256; a different admin approves/rejects; publish requires
  an approved record.
- **MCP gateway (`mcp.py`, `routes/mcp.py`)** — HTTP JSON-RPC MCP client,
  registry with encrypted auth tokens, discovery + description scanning,
  manifest hash pinning/drift detection, guarded sessions, tool-call rails,
  approvals, and untrusted output scanning.
- **Encrypted payloads & archives (`archive.py`, `routes/archive.py`)** —
  optional AES-GCM payload storage with audited reveal and expiry purge; signed
  JSONL archive creation with checksum/HMAC verification and optional S3 Object
  Lock upload.
- **Neural detectors (`detectors/neural.py`)** — optional Prompt Guard 2, Llama
  Guard, Presidio NER plugins with lazy loading and safe degradation.
