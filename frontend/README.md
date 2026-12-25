# CyberSentinel AI — Enterprise SIEM Frontend (`frontend/`)

React + TypeScript + Vite enterprise SIEM console for the CyberSentinel AI FastAPI backend.

## Architecture

- **Top-Navigation Charcoal SIEM Shell**: No permanent left sidebar; horizontal top navigation (`#171A21`, active `#26364B`) across Dashboard, Logs & Events, Threats, AI Agents, Intelligence, Reports, and Settings.
- **API Proxy**: Vite dev (`5173`) and preview (`4173`) proxy `/api/*` and `/reports/eda/*` to `http://127.0.0.1:8012` (configurable via `VITE_BACKEND_URL`).
- **RBAC & Security**: Enforces login/bootstrap via `useAuth` (`/api/auth/*`), transmits `X-CSRF-Token` on authenticated mutations (`frontend/src/api/client.ts`), never renders `GEMINI_API_KEY` or password hashes, handles `401` session expiration gracefully, and marks all human-approved defensive actions as simulation-only (`executed=false`).
- **Bundle & Runtime Optimization (Phase 7)**: Route-level `React.lazy` + `Suspense`, lazy `AgentWorkflowGraph`, manual vendor chunk splitting in `vite.config.ts` (`43.61 kB` entry chunk across `18` JS chunks), `useEventStream` exponential backoff + ID deduplication, and `React.memo` on `SeverityCard`.
- **Test Environment**: Vitest runs with an isolated in-memory `Storage` polyfill in `src/test/setup.ts` (`26/26` tests passing across `siem.test.tsx` and `phase7.test.tsx`).

## Development & Verification Commands

Run inside `frontend/`:

```powershell
npm install
npm run dev        # http://127.0.0.1:5173 (expects FastAPI on 127.0.0.1:8012)
npm run typecheck  # tsc --noEmit
npm run lint       # eslint src
npm run test       # vitest run (mocked API unit tests)
npm run build      # production bundle in frontend/dist/
npm run preview    # http://127.0.0.1:4173
```

To run the full-stack live browser E2E verification and screenshot capture from the repo root:

```powershell
.\.venv\Scripts\python.exe scripts/verify_phase6_e2e.py
```
