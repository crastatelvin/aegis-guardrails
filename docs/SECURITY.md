# Security Guide

## Threat model

AEGIS sits between untrusted content and LLM providers/tools. Untrusted inputs
include user prompts, retrieved documents, tool outputs, web content, and model
responses. The control plane (admin API + Console) is a separate trust domain
protected by admin-scoped API keys.

## Controls implemented

| Area | Control |
|---|---|
| Authentication | API keys with lookup prefix + HMAC-SHA256 hash (secret key pepper), scopes, expiry, revocation, last-used tracking |
| Authorization | Scope checks per route; admin-only mutations; tenant isolation on every query |
| Secrets at rest | Provider credentials encrypted with AES-GCM; HKDF key derivation bound to purpose + tenant; masked hints only in API responses |
| Secret key | Development key persisted to `data/.secret_key` (0600); production requires explicit `AEGIS_SECRET_KEY` or startup fails |
| Policy integrity | YAML validated by Pydantic (`extra=forbid`), unknown detectors rejected by lint, published versions immutable and HMAC-signed, rollback only to published versions |
| Audit | SHA-256 hash chain over canonical event payload; verification endpoint; JSONL/CSV export; UTC-normalized timestamps for cross-session verification |
| Input hardening | Unicode NFKC, invisible/bidi stripping, homoglyph/leet folding, bounded decode shadows (base64/hex/url/html/rot13), input size caps, max segments |
| Redaction | Span-accurate PII/secrets redaction; previews stored redacted; raw payloads not stored by default |
| Streaming | Holdback window scanned before release; buffered mode for transforms/schema/grounding; clean `content_filter` termination |
| Rate limits | Sliding window per token/IP; health endpoints exempt; optional Redis backend with in-memory fallback |
| Errors | Unified error envelope with codes; no stack traces or secrets in responses; request IDs for correlation |
| CORS | Explicit allowlist from `AEGIS_CORS_ORIGINS` (no wildcard) |
| Headers | `X-Aegis-*` decision headers, response timing; Streamlit-free custom frontend |
| Frontend | API key stored in localStorage by explicit user action; no secrets embedded in bundle; no `dangerouslySetInnerHTML` |

## Additional controls added in v2

- **OIDC SSO**: authorization-code flow with state + nonce, discovery document,
  JWKS-verified ID tokens, email allowlist option, revocable opaque admin
  sessions (`sess_...`, HMAC-hashed at rest).
- **SCIM 2.0**: bearer-token protected user CRUD, deactivation revokes active
  sessions, admin audit entries for provisioning actions.
- **Four-eyes policy publish approval**: optional second-admin approval bound to
  the exact policy version content hash; self-approval blocked.
- **Encrypted payload store**: AES-GCM at rest with tenant-derived keys, off by
  default, tenant opt-in, expiry + purge, audited reveal endpoint.
- **Decision cache**: tenant/app/policy/detector/config-scoped keys; never
  caches session or canary-bearing requests; Redis optional with memory fallback.
- **Block-rate circuit breaker**: per-tenant sliding window; downgrades blocking
  to log-only when a false-positive spike is detected; admin status/reset and
  admin audit entry.
- **MCP manifest pinning**: SHA-256 manifest hashes, drift detection, risky tool
  description flagging, tool allowlists, untrusted output scanning, approvals.
- **Signed WORM audit archives**: JSONL + signed manifest, read-only files,
  checksum and HMAC verification, optional S3 Object Lock upload.
- **Admin audit trail** for privileged actions (payload reveal, breaker/cache
  resets, MCP changes, SCIM provisioning, approval decisions).

## Residual hardening backlog

- mTLS between gateway and provider/model/MCP servers
- Multi-region replication, external managed KMS/Vault integrations
- Malware scanning and sandboxed document ingestion
- Per-tool/agent capability tokens and sandboxed tool execution runtime
- Distributed breaker state and shared decision cache metrics across pods

## Operational recommendations

1. Run production with `AEGIS_ENV=production`, PostgreSQL, Redis, TLS ingress, and
   a secrets manager for `AEGIS_SECRET_KEY`, provider keys, and DB credentials.
2. Rotate the bootstrap key after creating scoped keys; never commit `.env`.
3. Keep `/metrics` internal; only expose `/healthz` and `/readyz` to load balancers.
4. Enable bot/edge rate limits in addition to gateway limits.
5. Export audit events to a SIEM or WORM bucket and schedule `POST /v1/audit/verify`.
6. Re-calibrate thresholds on your own benign traffic before blocking.
7. Treat model outputs as untrusted: enforce JSON schema, sanitize markdown/URLs,
   and keep tool allowlists/egress controls outside the LLM.

## Reporting a vulnerability

Do not open a public issue for security vulnerabilities. Contact the repository
owner privately with reproduction steps and impact.
