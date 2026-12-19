# AEGIS Console

React + TypeScript + Vite control plane for the AEGIS Guardrails engine.

## Commands

```bash
npm install
npm run dev      # http://127.0.0.1:5173 (proxies /v1, /scim, health endpoints to :8000)
npm run build    # type-check + production build
npm test         # Vitest unit tests
npm run lint     # oxlint
```

## Structure

- `src/pages/` — Login, Overview, Playground, Live Audit, Policies, Detectors,
  Providers & Models, MCP Servers, API Keys, Settings.
- `src/components/ui.tsx` — shared design-system primitives.
- `src/components/AppShell.tsx` — sidebar/topbar shell and live stream status.
- `src/lib/api.ts` — typed REST/SSE client; `src/lib/ws.ts` — WebSocket manager.
- `src/styles/` — design tokens, base, components, utilities.

See `../docs/design/ui-plan.md` and `../docs/design/design-system.md`.
