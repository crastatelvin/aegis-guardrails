# AEGIS Client SDKs

- `python/aegis_guardrails.py` — sync + async Python client (httpx) for rails,
  chat, streaming, tool-call, session, and output checks. Only requires `httpx`
  (already a gateway dependency).
- `typescript/aegis.ts` — dependency-free TypeScript client using `fetch`,
  including an async-generator streaming chat helper.

The gateway also exposes an OpenAI-compatible endpoint, so any OpenAI SDK can be
used as a guardrail proxy by changing `base_url` to `http://localhost:8000/v1`
and using an AEGIS API key. See `examples/openai_dropin.py`.
