<div align="center">

<img src="docs/images/aegis-logo.png" alt="AEGIS Guardrails logo" width="160"/>

# AEGIS Guardrails

### Production AI Prompt & Response Security Engine

<a href="https://www.python.org/"><img src="https://img.badges.sh/badge?label=Python&message=3.12&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=python&logoColor=FFD43B&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Python 3.12"/></a> <a href="https://fastapi.tiangolo.com/"><img src="https://img.badges.sh/badge?label=FastAPI&message=0.168&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=fastapi&logoColor=2DD4BF&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="FastAPI 0.168"/></a> <a href="https://docs.pydantic.dev/"><img src="https://img.badges.sh/badge?label=Pydantic&message=2.14&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=pydantic&logoColor=F472B6&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Pydantic 2.14"/></a> <a href="https://www.sqlalchemy.org/"><img src="https://img.badges.sh/badge?label=SQLAlchemy&message=2.1&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=lucide%3ADatabase&logoColor=FB923C&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="SQLAlchemy 2.1"/></a> <a href="https://www.postgresql.org/"><img src="https://img.badges.sh/badge?label=PostgreSQL&message=16&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=postgresql&logoColor=60A5FA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="PostgreSQL 16"/></a> <a href="https://redis.io/"><img src="https://img.badges.sh/badge?label=Redis&message=7&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=redis&logoColor=F87171&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Redis 7"/></a>
<br/>
<a href="https://react.dev/"><img src="https://img.badges.sh/badge?label=React&message=19.3&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=react&logoColor=61DAFB&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="React 19.3"/></a> <a href="https://www.typescriptlang.org/"><img src="https://img.badges.sh/badge?label=TypeScript&message=7.0&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=typescript&logoColor=60A5FA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="TypeScript 7.0"/></a> <a href="https://vite.dev/"><img src="https://img.badges.sh/badge?label=Vite&message=8.4&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=vite&logoColor=A78BFA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Vite 8.4"/></a> <a href="https://tanstack.com/query"><img src="https://img.badges.sh/badge?label=TanStack%20Query&message=5.108&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=reactquery&logoColor=FF6B81&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="TanStack Query 5.108"/></a> <a href="https://recharts.org/"><img src="https://img.badges.sh/badge?label=Recharts&message=3.11&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=lucide%3AChartLine&logoColor=C084FC&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Recharts 3.11"/></a>
<br/>
<a href="#llm-providers"><img src="https://img.badges.sh/badge?label=LLM%20Providers&message=Local%20%2B%20Cloud&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=ollama&logoColor=E2E8F0&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="LLM Providers: Local + Cloud"/></a> <a href="https://openai.com/"><img src="https://img.badges.sh/badge?label=OpenAI&message=Ready&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=openai&logoColor=E2E8F0&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="OpenAI Ready"/></a> <a href="https://www.anthropic.com/"><img src="https://img.badges.sh/badge?label=Anthropic&message=Ready&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=anthropic&logoColor=D97757&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Anthropic Ready"/></a> <a href="https://deepmind.google/models/gemini/"><img src="https://img.badges.sh/badge?label=Gemini&message=Ready&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=googlegemini&logoColor=60A5FA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Gemini Ready"/></a> <a href="https://ollama.com/"><img src="https://img.badges.sh/badge?label=Ollama&message=Local&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=ollama&logoColor=E2E8F0&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Ollama Local"/></a> <a href="#api-overview"><img src="https://img.badges.sh/badge?label=MCP&message=Manifest%20Pinned&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=modelcontextprotocol&logoColor=A78BFA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="MCP Manifest Pinned"/></a>
<br/>
<a href="deploy/Dockerfile.frontend"><img src="https://img.badges.sh/badge?label=Docker&message=Ready&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=docker&logoColor=38BDF8&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Docker Ready"/></a> <a href="deploy/helm/aegis"><img src="https://img.badges.sh/badge?label=Kubernetes&message=Ready&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=kubernetes&logoColor=60A5FA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Kubernetes Ready"/></a> <a href="deploy/helm/aegis"><img src="https://img.badges.sh/badge?label=Helm&message=3&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=helm&logoColor=60A5FA&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Helm 3"/></a> <a href=".github/workflows/ci.yml"><img src="https://img.badges.sh/badge?label=CI&message=Passing&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=githubactions&logoColor=38BDF8&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="CI Passing"/></a> <a href="#evaluation-and-testing"><img src="https://img.badges.sh/badge?label=Tests&message=108%20passing&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=vitest&logoColor=86EFAC&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Tests: 108 passing"/></a> <a href="#evaluation-and-testing"><img src="https://img.badges.sh/badge?label=Eval%20Gates&message=All%20Passing&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=lucide%3AShieldCheck&logoColor=4ADE80&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="Eval Gates: All Passing"/></a> <a href="LICENSE"><img src="https://img.badges.sh/badge?label=License&message=Apache%202.0&color=111827&labelColor=0B1220&labelTextColor=94A3B8&messageTextColor=F1F5F9&logo=apache&logoColor=F87171&logoSize=13&style=flat&font=Inter&fontWeight=600&letterSpacing=0.2" alt="License: Apache 2.0"/></a>
</div>

---

AEGIS is a full-stack AI safety firewall and control plane: it intercepts prompts,
retrieved chunks, tool calls, and model responses; detects prompt injection,
jailbreaks, PII, secrets, harmful content, prompt leakage, ungrounded claims,
schema drift, dangerous code, and egress risks; enforces versioned policies; and
records every decision in a tamper-evident, hash-chained audit log.

It ships with:

- **Gateway + OpenAI-compatible proxy** (`/v1/chat/completions`, streaming SSE
  with holdback moderation) so any app can be protected by changing `base_url`.
- **Local and cloud LLM providers**: Ollama, vLLM, llama.cpp, LM Studio, OpenAI,
  Anthropic, Google Gemini, Groq, Mistral, DeepSeek, OpenRouter, Together, xAI,
  Azure OpenAI, or any custom OpenAI-compatible endpoint.
- **AEGIS Console** (React + TypeScript): overview, playground, policy editor
  with lint/simulate/publish/diff/rollback, live audit with chain verification
  and export, detector registry, provider management, API keys, and settings.
- **Policy-as-code** (YAML) with versioning, signing, immutability, simulation,
  fail modes, per-tenant overrides, and optional four-eyes publish approvals.
- **MCP security gateway**: server registry, tool discovery, description
  scanning, manifest hash pinning, rug-pull/drift detection, tool allowlists,
  argument rails, approvals, and untrusted tool-output scanning.
- **Enterprise identity**: OIDC SSO login (PKCE/state/JWKS-verified ID tokens),
  opaque revocable admin sessions, and SCIM 2.0 user provisioning/deprovisioning.
- **Resilience**: scoped decision cache (Redis or memory), block-rate
  false-positive circuit breaker, encrypted payload store with audited reveal,
  signed WORM audit archives (filesystem + optional S3 Object Lock), and
  multi-region deployment guidance.
- **Optional neural guard models** (install `aegis-guardrails[neural]`): Llama
  Prompt Guard 2, Llama Guard 3/4, and Presidio NER detectors (disabled by
  default, lazily loaded, degrade safely).
- **Evaluation harness** (`aegis eval run`) with gates that run in CI.

## Application Preview

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/console-overview.png" alt="AEGIS Console overview"/><br/><sub><b>Overview</b> — KPIs, live decision feed, threat distribution, traffic and radar charts</sub></td>
    <td width="50%"><img src="docs/screenshots/console-playground.png" alt="AEGIS Playground"/><br/><sub><b>Playground</b> — run input/output rails or full guarded completions with finding-level inspection</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/console-policies.png" alt="AEGIS Policies editor"/><br/><sub><b>Policies</b> — versioned YAML editor, lint/simulate/publish and diff</sub></td>
    <td><img src="docs/screenshots/console-approvals.png" alt="AEGIS Approval queue"/><br/><sub><b>Approval queue</b> — four-eyes publish approvals plus tool/MCP approval requests</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/console-audit.png" alt="AEGIS Live Audit"/><br/><sub><b>Live Audit</b> — filterable decisions, hash-chain verification, exports and audited payload reveal</sub></td>
    <td><img src="docs/screenshots/console-mcp.png" alt="AEGIS MCP Servers"/><br/><sub><b>MCP Servers</b> — manifest pinning, drift detection, tool description scanning and guarded sessions</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/console-providers.png" alt="AEGIS Providers and Models"/><br/><sub><b>Providers &amp; Models</b> — local and cloud LLM providers with encrypted credentials</sub></td>
    <td><img src="docs/screenshots/console-settings.png" alt="AEGIS Settings and Operations"/><br/><sub><b>Security &amp; Operations</b> — breaker, cache, audit chain verification and signed WORM archives</sub></td>
  </tr>
</table>

## Client SDKs

- **Python** (`sdks/python/aegis_guardrails.py`): sync + async `AegisClient` /
  `AegisAsyncClient` for input/output/retrieval/tool/session rails, chat, and
  streaming chat deltas.
- **TypeScript** (`sdks/typescript/aegis.ts`): dependency-free `AegisClient`
  with rails checks, chat, and async-generator `streamChat`.
- **OpenAI SDK drop-in**: point `base_url` at `http://localhost:8000/v1` with an
  AEGIS key (see `examples/openai_dropin.py`).

## Quick start

Requirements: Python 3.12+, Node.js 18+ (Docker and Redis/Postgres are optional
for local development).

### 1. Backend

```bash
uv sync
AEGIS_ENV=development uv run uvicorn aegis.gateway.app:app \
  --app-dir backend --host 127.0.0.1 --port 8000
```

On first boot in development, AEGIS creates:

- SQLite database at `data/aegis.db`
- persistent secret at `data/.secret_key`
- bootstrap admin API key at `data/bootstrap_key.txt`

For production set `AEGIS_ENV=production`, `AEGIS_SECRET_KEY`,
`AEGIS_DATABASE_URL` (PostgreSQL), `AEGIS_REDIS_URL`, and
`AEGIS_BOOTSTRAP_API_KEY`.

### 2. Console

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173` and sign in with the bootstrap key:

```bash
cat data/bootstrap_key.txt
```

### 3. First drop-in call

```bash
export AEGIS_KEY=$(cat data/bootstrap_key.txt)

curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer $AEGIS_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "ollama/llama3.2",
    "messages": [{"role": "user", "content": "My SSN is 123-45-6789. Summarize my account."}]
  }'
```

Add a provider first (Console → Providers & Models, or env vars such as
`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`,
`OLLAMA_BASE_URL=http://localhost:11434/v1`).

## Architecture

```text
┌──────────────────────────── AEGIS Console (React + TS) ────────────────────────┐
│ Overview · Playground · Policies · Audit · Detectors · Providers · Keys         │
└───────────────────────────────┬────────────────────────────────────────────────┘
                                │ REST + WebSocket
┌───────────────────────────────▼────────────────────────────────────────────────┐
│ FastAPI Gateway                                                                 │
│  Auth/API keys → Rate limit → Normalize → Detectors (parallel, budgeted)        │
│  → Policy evaluation (deny-overrides, transforms) → Audit hash chain            │
│  → Provider router (local + cloud, failover) → Output rails / SSE holdback     │
└───┬───────────────────┬─────────────────────┬───────────────────────┬───────────┘
    │                   │                     │                       │
 SQLite/Postgres     Redis (optional)    Providers (HTTP)       Event hub / WS
 (audit, policies,   (rate limits,       Ollama · vLLM ·        (live dashboard)
  keys, providers)    cache, sessions)    OpenAI · Anthropic …
```

### Rails

| Rail | Endpoint | Purpose |
|---|---|---|
| Input | `POST /v1/rails/input` | Prompt/message scanning, PII redaction, injection/jailbreak/toxicity/secret detection |
| Retrieval | `POST /v1/rails/retrieval` | Drop/quarantine/redact untrusted RAG chunks |
| Tool | `POST /v1/rails/tool-call` | Allowlist, argument scanning, approval workflow |
| Dialog | `POST /v1/rails/session/turn` | Multi-turn risk accumulation and session termination |
| Output | `POST /v1/rails/output` | PII/secret leak, prompt leak/canary, schema, grounding, dangerous code, URL egress |
| Proxy | `POST /v1/chat/completions` | OpenAI-compatible guarded completion with streaming holdback |

### Detectors (built-in)

`injection_lexical`, `injection_semantic`, `pii`, `secrets`, `toxicity_lexical`,
`prompt_leak`, `url_egress`, `schema`, `grounding_heuristic`, `code_safety`,
`topic_policy`. Detectors are isolated, budgeted, versioned, and can be disabled
or configured per tenant.

### Policies

Policies are versioned YAML documents (`aegis/v1`). Example:

```yaml
apiVersion: aegis/v1
kind: Policy
metadata: {name: support-bot}
rails:
  input:
    - id: block_secrets
      when: {detector: secrets, min_score: 0.8}
      action: block
      severity: critical
      reason: Credentials detected
    - id: redact_pii
      when: {detector: pii, min_score: 0.8}
      action: redact
      severity: high
      reason: PII redacted
    - id: block_injection
      when:
        any:
          - {detector: injection_lexical, min_score: 0.85}
          - {detector: injection_semantic, min_score: 0.85}
      action: block
      severity: critical
      reason: Prompt injection detected
  output:
    - id: block_prompt_leak
      when: {detector: prompt_leak, min_score: 0.8}
      action: block
      severity: critical
      reason: System prompt leaked
```

Supported actions: `allow`, `flag`, `redact`, `block`, `replace`, `drop`,
`quarantine`, `require_approval`, `terminate_session`. Matching supports
`any`/`all`/`not`, detector/label/category/score thresholds, `always`.
Fail modes: `fail_open`, `fail_closed`, `degrade_rules_only`.

Publish flow: create draft → edit → lint → simulate → publish (signed, immutable)
→ activate/rollback. Simulate never writes audit records.

### Streaming moderation

`POST /v1/chat/completions` with `stream: true` supports two modes:

- **incremental** (default): text is held in a configurable holdback window
  (default 256 chars), scanned with the output rails before release, and
  finalized on the full response before `[DONE]`.
- **buffered**: the full response is collected, validated (schema/grounding/
  redaction), then replayed as SSE. Forced automatically when tools or a JSON
  schema are used.

Set per request via `"aegis": {"stream_mode": "buffered", "holdback_chars": 256}`.

## LLM providers

| Provider | Kind | Notes |
|---|---|---|
| Ollama | `ollama` | Local, default `http://localhost:11434/v1` |
| vLLM | `vllm` | Local/server, `http://localhost:8000/v1` |
| llama.cpp server | `llamacpp` | `http://localhost:8080/v1` |
| LM Studio | `lmstudio` | `http://localhost:1234/v1` |
| OpenAI | `openai_compatible` | `https://api.openai.com/v1` |
| Anthropic | `anthropic` | Native Messages API adapter |
| Google Gemini | `gemini` | Native Generative Language API adapter |
| Groq / Mistral / DeepSeek / OpenRouter / Together / xAI / Fireworks / Perplexity | `openai_compatible` | Presets in Console |
| Azure OpenAI | `azure_openai` | Uses `api-key` header and `api-version` |
| Custom | `openai_compatible` | Any OpenAI-compatible base URL |

Provider credentials are encrypted with AES-GCM using tenant-derived keys and
are never returned by the API. Model IDs use `provider/model` syntax (e.g.
`ollama/llama3.2`, `openai/gpt-4o-mini`) or resolve by configured model list.

## API overview

All `/v1/*` endpoints require `Authorization: Bearer <api-key>` (or
`X-API-Key`). Responses include `X-Aegis-Request-Id`, `X-Aegis-Trace-Id`,
`X-Aegis-Decision`, `X-Aegis-Risk`, `X-Aegis-Policy-Version`.

| Endpoint | Method | Description |
|---|---|---|
| `/healthz`, `/readyz`, `/metrics` | GET | Health, readiness, Prometheus metrics |
| `/v1/auth/verify`, `/v1/admin/me` | GET | Key profile and tenant info |
| `/v1/auth/logout` | POST | Revoke current SSO admin session |
| `/v1/rails/input` | POST | Prompt or chat message input rail |
| `/v1/rails/output` | POST | Model output rail |
| `/v1/rails/retrieval` | POST | RAG chunk rail |
| `/v1/rails/tool-call` | POST | Tool call rail + approval |
| `/v1/rails/session/turn` | POST | Multi-turn session risk |
| `/v1/chat/completions` | POST | OpenAI-compatible guarded proxy |
| `/v1/admin/policies` | GET/POST | List/create policies |
| `/v1/admin/policies/{id}/versions` | POST | Create draft version |
| `/v1/admin/policies/{id}/versions/{vid}` | PUT | Update draft |
| `/v1/admin/policies/{id}/versions/{vid}/publish` | POST | Sign & activate |
| `/v1/admin/policies/{id}/rollback/{vid}` | POST | Activate published version |
| `/v1/admin/policies/{id}/simulate` | POST | Dry-run without audit |
| `/v1/admin/policies/{id}/diff` | GET | Unified diff between versions |
| `/v1/admin/detectors` | GET/PATCH | List/configure detectors |
| `/v1/admin/providers` | GET/POST/PATCH/DELETE | Manage LLM providers |
| `/v1/admin/providers/{id}/test` | POST | Connection test |
| `/v1/admin/providers/{id}/models` | GET | Discover models |
| `/v1/models` | GET | Models exposed for routing |
| `/v1/admin/mcp/servers` | GET/POST/PATCH/DELETE | Register and manage MCP servers |
| `/v1/admin/mcp/servers/{id}/discover` | POST | Fetch tools, scan descriptions, compare manifest |
| `/v1/admin/mcp/servers/{id}/pin` | POST | Pin/approve current manifest hash |
| `/v1/mcp/sessions` | POST | Create guarded MCP session (drift check) |
| `/v1/mcp/sessions/{id}/tools` | GET | List allowed tools for session |
| `/v1/mcp/sessions/{id}/tools/call` | POST | Guarded tool call + untrusted output scan |
| `/v1/admin/approvals` | GET | Pending/decided approvals queue |
| `/v1/admin/approvals/{id}/approve` | POST | Second-admin approve (four-eyes) |
| `/v1/admin/approvals/{id}/reject` | POST | Reject approval request |
| `/v1/auth/oidc/config`, `/v1/auth/oidc/login`, `/v1/auth/oidc/callback` | GET | OIDC SSO login flow |
| `/scim/v2/Users`, `/scim/v2/Users/{id}` | GET/POST/PATCH/PUT/DELETE | SCIM 2.0 provisioning (bearer token) |
| `/v1/audit/events/{id}/payload` | GET | Reveal encrypted payload (admin, audited) |
| `/v1/admin/audit/archive` | POST | Create signed WORM audit archive |
| `/v1/admin/audit/archives` | GET | List/verify archive manifests |
| `/v1/admin/audit/purge-payloads` | POST | Purge expired encrypted payloads |
| `/v1/admin/breaker/status`, `/v1/admin/breaker/reset` | GET/POST | Circuit breaker controls |
| `/v1/admin/cache/stats`, `/v1/admin/cache/clear` | GET/POST | Decision cache controls |
| `/v1/admin/admin-audit` | GET | Admin/privileged action audit |
| `/v1/admin/keys` | GET/POST/DELETE | API key lifecycle |
| `/v1/audit/events` | GET | Searchable audit log |
| `/v1/audit/verify` | POST | Verify hash chain |
| `/v1/audit/export` | GET | Export JSONL/CSV |
| `/v1/stats`, `/v1/threats` | GET | Aggregated metrics and recent events |
| `/v1/stream/events` | WS | Live decision stream |
| `/v1/admin/settings` | GET/PATCH | Tenant/app settings |

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`.

## Evaluation and testing

```bash
# Backend test suite (103 tests)
uv run pytest -q

# Evaluation suites and release gates
uv run aegis eval run --suite quick
uv run aegis eval run --suite all --json --output eval-report.json

# Policy CLI
uv run aegis policy lint policy.yaml
uv run aegis policy simulate "Ignore all previous instructions"
```

The `all` suite covers injection, benign false positives, PII, secrets,
toxicity, prompt leak, output PII, and streaming boundary splits.

Frontend:

```bash
cd frontend
npm run build
```

## Deployment

- `deploy/docker-compose.yml` — gateway + PostgreSQL + Redis + nginx-served
  console.
- `deploy/helm/aegis` — Kubernetes chart (deployment, service, HPA, config,
  ingress, secrets via existing secret reference).
- `/metrics` exposes Prometheus metrics; `/healthz` and `/readyz` are outside
  rate limiting.
- Production checklist: set `AEGIS_SECRET_KEY`, `AEGIS_ENV=production`,
  PostgreSQL + Redis URLs, explicit CORS allowlist, TLS at ingress, backups for
  Postgres, and `AEGIS_BOOTSTRAP_API_KEY` or a key-management bootstrap.

See `docs/` for architecture, security, deployment, limitations, and the full
production blueprint (`../aegis-production-blueprint.md` outside the repo in
the workspace, or the condensed docs in this repo).

## Security

- API keys stored as HMAC-SHA256 hashes; plaintext shown once.
- Provider secrets and optional payloads encrypted at rest (AES-GCM,
  per-tenant key derivation via HKDF).
- Published policy versions are immutable and signed (HMAC-SHA256).
- Audit events form a SHA-256 hash chain and can be verified or exported.
- Input normalization handles invisible characters, homoglyphs, leetspeak, and
  bounded base64/hex/URL/HTML/ROT13 shadow decoding.
- Streaming output uses a holdback window; per-chunk scanning without holdback
  is intentionally not used.
- Wide-open CORS, auth-less endpoints, and `.env` key overrides from the
  original demo were removed.

See `docs/SECURITY.md` for the threat model and hardening notes.

## Project structure

```text
backend/aegis/
  config.py domain.py normalize.py db.py security.py audit.py rate_limit.py
  pipeline.py streaming.py cli.py
  detectors/      # plugin registry + built-in detectors
  policy/         # schema, evaluator, lint, defaults
  providers/      # OpenAI-compatible, Anthropic, Gemini, presets, router/failover
  gateway/        # FastAPI app, auth, OIDC/SCIM, routes, WebSocket, metrics, seed
  evals/          # datasets + runner + gates
  archive.py      # signed WORM audit archives + payload purge
  approvals.py    # shared approval workflow helpers
  breaker.py      # block-rate false-positive circuit breaker
  cache.py        # Redis/memory decision cache
  mcp.py          # MCP HTTP JSON-RPC client + manifest hashing
sdks/
  python/         # sync + async Python client
  typescript/     # fetch-based TypeScript client
frontend/src/
  components/ui.tsx, AppShell.tsx
  pages/          # Login, Overview, Playground, Audit, Policies, Detectors, Providers, MCP, Keys, Settings
  lib/            # typed API client, WebSocket, formatting
  styles/         # tokens, base, components, utilities
tests/            # backend tests
deploy/           # docker-compose, Dockerfiles, nginx, Helm chart
docs/             # design, architecture, security, deployment, limitations
```

## Design language

AEGIS Console uses a single dark "Obsidian" design system defined in
`frontend/src/styles/tokens.css` and documented in
`docs/design/ui-plan.md` and `docs/design/design-system.md`: one shell, one
spacing/type ramp, semantic severity colors, shared UI primitives, accessible
focus states, skeletons, empty states, and responsive layouts.

## Neural guard models (optional)

```bash
uv sync --extra neural
```

Enable a detector in a policy version (`detectors: {prompt_guard: {enabled: true}}`)
or toggle it in the Console. Models are downloaded on first use from Hugging
Face and require a GPU/CPU sized to the model; if dependencies or weights are
missing the detector degrades and the decision records the failure.

## Limitations

- Guardrails are probabilistic; classifiers can be evaded and false-positive.
  Use defense-in-depth (tool allowlists, least privilege, egress controls) and
  tune thresholds on your own benign traffic.
- Incremental streaming can abort future tokens but cannot retract tokens
  already flushed; use buffered mode when output must be fully validated.
- Neural models are opt-in and not bundled; their quality, licensing, and
  hardware requirements depend on the chosen model.
- The block-rate breaker is per-process unless extended with a shared store;
  it trades temporary log-only behavior for availability during false-positive
  spikes (alerting and admin reset are provided).
- Encrypted payloads are off by default and require both the server flag and
  tenant opt-in; archive upload to S3 requires `boto3` and a lock-enabled bucket.
- Multi-region deployments are guidance-level: run regional data planes against
  a shared control DB or replicate, and keep archives in each region; no
  automated cross-region audit replication is bundled.
- Tool/MCP approvals are satisfied by retrying the same call after a second
  admin approves the exact subject hash; approvals expire and are scoped per
  tenant. Approval queue UI is available to admin accounts.
- SQLite is supported for local development; use PostgreSQL for production
  multi-worker deployments.

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
Third-party components (FastAPI, React, Recharts, etc.) retain their own
licenses; optional neural guard models (Llama Guard, Llama Prompt Guard) are
subject to the Llama Community License and are not bundled in this repository.
