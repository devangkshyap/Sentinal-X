# Technology implementation audit

## Baseline and scope

Audited the active project at `C:\projects\Sentinal_X\Sentinal_Scanner` before
implementation changes. The Python API entry point is
`backend/api_server.py`; the React application is under `frontend/src`.
`backend_fastapi_backup` is a separate, non-active scaffold.

Baseline verification:

- Python: `python -m pytest -q` — 389 passed, 2 skipped, 45 warnings.
- TypeScript: `pnpm exec tsc --noEmit` — passed.
- Frontend workflows: `pnpm run test:workflow` — 3 passed.
- Frontend build: `pnpm run build` — passed; main JS 334.32 kB, React vendor
  JS 189.63 kB, terminal JS 349.28 kB.
- Runtime versions observed: Python 3.13.14, Flask 3.1.3,
  Flask-SocketIO 5.6.1, python-socketio 5.17.0, FastAPI 0.115.6,
  SQLite 3.50.4, React 19.2.4, TypeScript 5.9.3, Vite 8.0.5, and
  Tailwind CSS 4.2.2.
- The project has no Git metadata. The baseline and final change record are
  maintained in this audit and `TECHNOLOGY_IMPLEMENTATION_REPORT.md`.

## Technology inventory and current status

| Technology | Dependency/configuration | Active source and runtime evidence | Current status |
|---|---|---|---|
| React.js | `react` and `react-dom` 19.2.4 in `frontend/package.json` and `frontend/pnpm-lock.yaml`. | `frontend/src/main.tsx` mounts `App` with `createRoot`; `frontend/src/App.tsx` renders the application and owns UI state. | Implemented and used |
| TypeScript | TypeScript 5.9.3 in frontend dev dependencies; strict compiler options in `frontend/tsconfig.json`. | Application, API, terminal, route, and visualization source is TS/TSX and included by `tsconfig.json`. `pnpm exec tsc --noEmit` passed. | Implemented and used |
| Vite | Vite 8.0.5 and React/Tailwind plugins are locked. | `frontend/package.json` scripts use Vite; `frontend/vite.config.ts` configures plugins and package-aware chunk groups. Production build passed. | Implemented and used |
| Tailwind CSS | Tailwind CSS 4.2.2 and `@tailwindcss/vite` are locked. | `frontend/src/index.css` imports Tailwind; `frontend/vite.config.ts` enables its plugin. | Implemented and used |
| React Router | React Router DOM 7.18.4 is in the manifest and lockfile. | `frontend/src/main.tsx` mounts `BrowserRouter`; `frontend/src/App.tsx` uses `useRoutes`, `useNavigate`, and `Link`; `frontend/src/routes.ts` defines paths and preserves legacy query/hash routes. Route tests and a local browser smoke test passed for direct routes, refresh, legacy privacy, and not-found behavior. | Implemented and used |
| Lucide React | Lucide React 1.59.0 is in the manifest and lockfile. | `frontend/src/App.tsx` imports Lucide components and renders the typed icon map for UI controls. | Implemented and used |
| Three.js | Three.js 0.186.1 and its type definitions are in the manifest and lockfile. | `frontend/src/AttackSurface3D.tsx` imports Three.js geometry primitives. `frontend/src/App.tsx` lazy-loads the component; it consumes scanner-provided nodes and relationships through `frontend/src/attackSurfaceGraph.ts`, with tests preventing invented edges. | Implemented and used |
| React Three Fiber | React Three Fiber 9.8.2 and Drei 10.7.9 are in the manifest and lockfile. | `frontend/src/AttackSurface3D.tsx` renders `<Canvas>`, observed node meshes, relationship lines, labels, and controls; it retains a 2D fallback. The view is loaded only when requested. | Implemented and used |
| Python | Python 3.13.14 in the verification environment. | `backend/api_server.py` is the active API/scanner entry point; the full pytest suite exercises backend routes, scanner, storage, reports, and Socket.IO integration. | Implemented and used |
| FastAPI | FastAPI 0.115.6 is installed in the environment and required by `backend_fastapi_backup/requirements.txt`, not by active `backend/requirements.txt`. | Only `backend_fastapi_backup/app/main.py` and its routers define the scaffold. Active runtime remains Flask in `backend/api_server.py`; Flask has 78 route decorators while the backup exposes 10 router endpoints and a 501 cancellation response. The backup does not establish CORS, auth, scan lifecycle, reporting, or event parity. | Partially implemented (inactive backup scaffold) |
| SQLite | Python standard-library SQLite; default database path is `reports/secprobe.sqlite3`. | `backend/scanner/storage/db.py` opens SQLite, enables foreign keys/WAL, and creates schema; `backend/scanner/storage/repository.py` uses it. PostgreSQL requires both `DATABASE_URL` and `SECPROBE_A_ENABLE_POSTGRES`. Temporary-database tests verify persistence, constraints, rollback, and concurrent writes. | Implemented and used |
| WebSocket / Socket.IO | `socket.io-client` 4.8.4 and Flask-SocketIO 5.6.1 are present. | `frontend/src/api.ts` configures WebSocket and polling transports; `frontend/src/TerminalPage.tsx` uses socket events. `backend/api_server.py` authenticates socket connections and scopes progress by tenant; its WSGI export uses Flask-SocketIO-installed middleware. Local network tests confirmed WebSocket negotiation, polling fallback, auth, tenant isolation, and reconnect. However, the running browser UI logged connection-closed warnings, and `setRuntimeApiKey` has no call site in frontend source, so authenticated browser transport is unverified. Ordinary `fetch` remains HTTP, not WebSocket. | Partially implemented |

## Current verification

- Python full suite: 394 passed, 2 skipped, 45 warnings.
- Focused environment/auth/Socket.IO/workflow regressions: 11 passed.
- Frontend TypeScript: `pnpm exec tsc --noEmit` passed.
- Frontend workflows, route mapping, and observed graph tests: 11 passed.
- Frontend production build passed without the >500 kB chunk warning. The 3D view is loaded on demand; its built chunks are `three-core` 377.53 kB, `three-vendor` 379.38 kB, and `react-three-vendor` 185.87 kB (uncompressed).
- Local browser smoke checks verified direct `/dashboard` and `/scans` routes, route selection after refresh, `/privacy`, legacy `#/privacy`, and the not-found page. No scan was started.
- The running frontend and backend returned HTTP 200 at `127.0.0.1:8443/` and `127.0.0.1:5001/health`. The browser emitted Socket.IO connection-closed warnings; authentication/key injection between the running UI and backend remains unverified.
- Frontend dependencies were restored from the existing pnpm lockfile into `.node_modules-isolated`; the pre-existing `frontend/node_modules` directory was not replaced.

## FastAPI migration decision

The backup app is not a compatible alternate entry point. The active Flask
backend has 78 route decorators plus security-sensitive behavior, scan state,
reports, and Socket.IO events. The backup contains 10 router endpoints,
different CORS configuration, and an unimplemented cancellation response.
Replacing Flask now would drop functionality and violate API/authentication
parity. Flask remains active; the report lists the concrete migration blockers.
