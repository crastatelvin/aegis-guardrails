# Architecture Decisions — AEGIS Guardrails v2

## Single core, multiple entry points
One Python engine (`aegis_core`-style packages under `backend/aegis`) powers the
HTTP rails, the OpenAI-compatible proxy, the CLI evaluator, and the Console.
Detectors implement a common manifest contract so they can be added or toggled
without touching the gateway.

## Structure policy as versioned YAML (aegis/v1)
Structured matchers (`detector`, `min_score`, `label`, `category`, `all`, `any`,
`not`, `always`) are validated with Pydantic (`extra=forbid`) and evaluated
deterministically. Deny-overrides selects the highest-precedence action.
Redaction spans merge on original offsets. Policies are immutable and signed
once published; drafts are editable; rollback activates a previously published
version.

## External LLM providers are pluggable; local is first-class
All providers normalize to OpenAI-compatible response shapes. Ollama, vLLM,
llama.cpp, and LM Studio use the OpenAI-compatible adapter with local presets;
Anthropic and Gemini have native adapters; any OpenAI-compatible endpoint works
through `openai_compatible`. Provider errors are retryable-aware and the router
fails over by priority.

## Streaming output is moderated with a holdback window
`HoldbackBuffer` holds back a configurable tail (default 256 chars). Released
windows are scanned before forwarding; finalization scans the full response.
Routes that require complete output (JSON schema, tool calls, transforms) use
buffered mode. Incremental mode cannot retract already-released tokens — this is
documented in `docs/LIMITATIONS.md`.

## Audit is a hash chain
Every decision appends an `AuditEvent` whose `hash = sha256(prev_hash + canonical_json(event))`.
Timestamps are canonicalized to UTC (`Z`) before hashing so verification works
across SQLite/Postgres sessions. Verification and JSONL/CSV export are exposed
via the API and Console.

## Persistence: SQLite for dev, PostgreSQL for production
SQLAlchemy 2 async models are portable between `sqlite+aiosqlite` and
`postgresql+asyncpg`. Redis is optional for rate limiting with a bounded
in-memory fallback. In development, the secret key is persisted to
`data/.secret_key` so API key hashes survive restarts; production requires an
explicit `AEGIS_SECRET_KEY`.

## Secrets and credentials
API keys are stored as HMAC-SHA256 hashes with an 8-hex lookup prefix and shown
once on creation. Provider credentials are encrypted with AES-GCM using
HKDF-derived per-tenant keys; only a masked hint is returned to clients.

## Console: one design system, typed API client
React + TypeScript + Vite, TanStack Query, Recharts, and a custom CSS token
system ("Obsidian"). All page UI is built from shared primitives in
`frontend/src/components/ui.tsx`, documented in `docs/design/`. The Console talks
only to real gateway endpoints and never fabricates metrics.

## Evaluation gates in CI
`aegis eval run` runs suites for injection, benign false positives, PII, secrets,
toxicity, prompt leak, output PII, and streaming boundary splits. Gates fail the
process (and CI) on regression. Suites are intentionally small, deterministic
fixtures; extend `backend/aegis/evals/datasets.py` with tenant golden sets and
realistic benign data before tightening blocking thresholds.

## Deployment
Docker Compose (Postgres + Redis + gateway + nginx Console) and a Helm chart
(gateway/web deployments, services, config map, existing-secret reference, HPA,
PDB, ingress). Health endpoints are excluded from rate limiting; `/metrics`
exposes Prometheus data.


## Decision cache: scoped, non-blocking only
Cache keys include tenant/app/rail/policy hash/detector+config signature and
input context hashes. Blocking and breaker-downgraded decisions are never cached
so the circuit breaker always observes block volume; session/canary requests
bypass the cache; every request is still audited.

## Circuit breaker semantics
The block-rate breaker intentionally downgrades blocking actions to `flag` with
metadata `breaker_override` during a cooldown window to prevent false-positive
DoS. Execution/tool rails bypass the breaker; admins can inspect/reset via API
and admin audit records the action.

## Approvals: exact-subject, second-person
Approvals bind to a subject hash (policy id+version+sha256 or tool name+args).
A different admin must approve; retrying an approved tool/MCP call is allowed
with `approval_satisfied`, and approvals expire. Tool rails rely on external
sandboxes; the gateway guards arguments/outputs only.

## MCP manifest pinning
MCP manifests are canonicalized and SHA-256 pinned. Until pinned, or after any
drift, sessions are marked drift and calls are blocked. Tool descriptions and
outputs are scanned as untrusted content; approved manifests are required for
calls.

## OIDC/SCIM single-tenant console
OIDC authorization-code + JWKS verification creates revocable opaque admin
sessions stored as hashes. SCIM 2.0 supports User CRUD with bearer token and
deactivation revokes sessions. Multi-tenant IdP mapping is intentionally minimal.

## Archives and payload store
Encrypted payloads require both server flag and tenant opt-in; access is
audited. Archives are signed JSONL + manifest files written read-only, with
optional S3 Object Lock upload; verification checks checksum and HMAC.

## Optional neural models
Neural detectors live behind the `neural` extra, default disabled, lazily loaded,
and degrade safely. They are not bundled to keep the base install lightweight
and license-clean.
