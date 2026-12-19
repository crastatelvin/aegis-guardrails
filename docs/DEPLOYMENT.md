# Deployment Guide

## Local development

```bash
uv sync
AEGIS_ENV=development uv run uvicorn aegis.gateway.app:app --app-dir backend --host 127.0.0.1 --port 8000
cd frontend && npm install && npm run dev
```

## Docker Compose (single host)

```bash
cd deploy
export AEGIS_SECRET_KEY=$(openssl rand -base64 48)
export AEGIS_BOOTSTRAP_API_KEY="<bootstrap-admin-key-aegis-prefix-secret>"
docker compose up --build -d
```

Services:

- `gateway` — FastAPI on internal `8000`
- `postgres` — persistent data volume
- `redis` — rate limiting backend
- `web` — nginx serving the Console and reverse-proxying `/v1`, `/docs`,
  `/openapi.json`, `/healthz`, `/readyz`, and WebSocket `/v1/stream/events`

Console: `http://localhost:8080`. First login key: value of
`AEGIS_BOOTSTRAP_API_KEY`.

## Kubernetes (Helm)

```bash
kubectl create secret generic aegis-secrets \
  --from-literal=AEGIS_SECRET_KEY=$(openssl rand -base64 48)" \
  --from-literal=AEGIS_BOOTSTRAP_API_KEY="<bootstrap-admin-key-aegis-prefix-secret>" \
  --from-literal=AEGIS_DATABASE_URL="postgresql+asyncpg://aegis:aegis@postgres:5432/aegis" \
  --from-literal=AEGIS_REDIS_URL="redis://redis:6379/0"

helm upgrade --install aegis deploy/helm/aegis \
  --set ingress.enabled=true \
  --set ingress.host=aegis.example.com \
  --set existingSecret=aegis-secrets
```

The chart deploys gateway + web deployments, services, ConfigMap, HPA
(optional), and ingress. Point `AEGIS_DATABASE_URL` at a managed PostgreSQL
instance and `AEGIS_REDIS_URL` at managed Redis for HA. Run at least 2 gateway
replicas; data plane is stateless (policy/keys/audit in Postgres).

## Configuration reference

| Variable | Default | Notes |
|---|---|---|
| `AEGIS_ENV` | `development` | Set `production` to require explicit secret key |
| `AEGIS_SECRET_KEY` | generated (dev) | Required in production; pepper for key hashes, policy signatures, encryption |
| `AEGIS_BOOTSTRAP_API_KEY` | generated in dev | Initial admin key (`aegis_<prefix>_<secret>`) |
| `AEGIS_AUTO_GENERATE_KEY` | `true` | Disable in production to forbid auto-generation |
| `AEGIS_DATABASE_URL` | `sqlite+aiosqlite:///./data/aegis.db` | Use `postgresql+asyncpg://…` in production |
| `AEGIS_REDIS_URL` | empty | Optional; enables Redis rate limiter |
| `AEGIS_CORS_ORIGINS` | localhost dev origins | Comma-separated allowlist |
| `AEGIS_RATE_LIMIT_PER_MINUTE` | `600` | Per API key / IP |
| `AEGIS_MAX_INPUT_BYTES` | `262144` | Input size cap |
| `AEGIS_MAX_SEGMENTS` | `64` | Normalization segment cap |
| `AEGIS_HOLD_BACK_CHARS` | `256` | Default streaming holdback window |
| `AEGIS_ENABLE_DOCS` | `true` | Disable `/docs` in production if desired |

Provider env seeding (optional): `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
`GEMINI_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `DEEPSEEK_API_KEY`,
`OPENROUTER_API_KEY`, `TOGETHER_API_KEY`, `XAI_API_KEY`, `OLLAMA_BASE_URL`,
plus matching `*_BASE_URL` and `*_MODEL` overrides.

## Backups and operations

- Back up PostgreSQL (PITR recommended). SQLite dev DB lives under `data/`.
- Export audit events to a WORM bucket or SIEM on a schedule; call
  `POST /v1/audit/verify` as a scheduled check.
- Monitor `/metrics` (Prometheus format): request counts/latency, provider
  status, block counts.
- Restart behavior: API key hashes depend on `AEGIS_SECRET_KEY`; never rotate it
  without re-issuing keys.
