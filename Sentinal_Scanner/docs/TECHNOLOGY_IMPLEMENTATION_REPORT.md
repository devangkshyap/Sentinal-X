# Technology implementation report

## Implemented and verified

- React Router DOM 7.18.4 now maps the existing views to application paths,
  preserves legacy query and privacy/terms hash routes, and displays a
  not-found page. The application shell remains mounted while route content
  changes. See [routes.ts](../frontend/src/routes.ts), [App.tsx](../frontend/src/App.tsx),
  and [routes.test.ts](../frontend/src/routes.test.ts).
- Lucide React 1.59.0 supplies the shared UI icon map in
  [App.tsx](../frontend/src/App.tsx).
- Three.js 0.186.1, React Three Fiber 9.8.2, and Drei 10.7.9 power a
  lazy-loaded attack-surface view. Nodes and edges are derived only from
  scanner-provided data; an accessible asset selector and the existing 2D
  graph remain available. See [AttackSurface3D.tsx](../frontend/src/AttackSurface3D.tsx)
  and [attackSurfaceGraph.ts](../frontend/src/attackSurfaceGraph.ts).
- Vite 8.0.5 uses package-aware Rolldown groups for React, Three.js core,
  Three.js vendor modules, and React Three Fiber dependencies. This separates
  the formerly 941.58 kB 3D chunk without raising the warning threshold.
- The active SQLite configuration is exercised using temporary databases for
  persistence, constraints, rollback, and concurrent writes.
- The dashboard derives AI availability from the shared provider-status check,
  so configured Ollama is not incorrectly treated as missing Gemini credentials.
- The active Flask-SocketIO WSGI integration uses Flask-SocketIO's installed
  middleware. Local network tests verified authenticated WebSocket transport,
  polling fallback, tenant isolation, and reconnection. In-process
  Flask-SocketIO test clients now restore global callbacks/flags so they do not
  break later network tests.
- `get_product_env` now ignores stale `unittest.mock.patch.dict` values that
  no longer match the current environment, while retaining precedence for
  active case-variant test overrides. A regression test covers stopped
  patches.

FastAPI remains an inactive backup scaffold, not the active backend. The
backup has 10 router endpoints versus 78 Flask route decorators and returns
501 for cancellation; switching would require API, authorization, lifecycle,
reporting, CORS, and event parity first.

## Dependency restoration

The frontend packages were resolved from the repository's pnpm lockfile into
`frontend/.node_modules-isolated`. The pre-existing `frontend/node_modules`
directory was not deleted, replaced, renamed, or rebuilt; the earlier safe
restore used additive package links to the isolated store. No package manifest
or lockfile changes were made to address the build warning.

## Verification

| Command/check | Result |
|---|---|
| `pnpm exec tsc --noEmit` from `frontend` | Passed |
| `pnpm run test:workflow` from `frontend` | 11 passed |
| `pnpm run build` from `frontend` | Passed; no >500 kB chunk warning |
| `python -m pytest -q tests/test_rebranding_compatibility.py tests/test_socketio_transport.py tests/test_workflow_center.py` (with `PYTHONPATH` including `backend`) | 11 passed |
| `python -m pytest -q tests/test_reporting_exports.py::ReportingExportTests::test_socket_progress_requires_authentication_and_is_tenant_scoped tests/test_socketio_transport.py` (with `PYTHONPATH` including `backend`) | 3 passed |
| Current dashboard/AI regression check: `python -m pytest -q tests/test_dashboard_summary.py tests/test_ai_security_analyst.py` (with `PYTHONPATH` including `backend`) | 40 passed |
| Final `python -m pytest -q` | 394 passed, 2 skipped, 45 warnings |
| Browser route smoke test | Direct routes and refresh, legacy privacy route, not-found, dashboard link navigation, and browser back verified |
| Local service checks | Frontend `127.0.0.1:8443/` and backend `127.0.0.1:5001/health` returned HTTP 200 |

The built 3D-related JavaScript chunks are:

| Chunk | Minified size | Gzip size |
|---|---:|---:|
| `three-core` | 377.53 kB | 100.72 kB |
| `three-vendor` | 379.38 kB | 93.40 kB |
| `react-three-vendor` | 185.87 kB | 59.29 kB |
| `AttackSurface3D` loader | 4.44 kB | 1.94 kB |

All production JavaScript chunks are below Vite's 500 kB warning threshold.
The global CSS bundle remains 402.27 kB (70.99 kB gzip).

The first full-suite run exposed test-order problems: a stopped mocked
environment value could leak into later auth checks, and Flask-SocketIO's
in-process test client replaced server-global send callbacks. Both were
addressed; the final full suite passed. Existing third-party deprecation and
dependency warnings remain.

## Limitations and scope

- The local browser loaded and navigated the frontend, but emitted
  Socket.IO connection-closed warnings against the running backend. Backend
  WebSocket and polling transports passed authenticated local integration
  tests; end-to-end browser authentication/key provisioning is not verified.
  `setRuntimeApiKey` currently has no call site in frontend source.
- The 3D component builds and its graph mapping is unit-tested; rendering a
  populated live attack-surface graph with a real WebGL browser was not
  verified.
- No live/public-target scans were run, and the protected Sentinal reference
  directory was not modified.
- The workspace has no Git metadata, so `git diff --check` and a Git-based
  diff review are unavailable. The source changes and focused test output were
  reviewed directly.

## Files changed

Frontend:

- `frontend/package.json`
- `frontend/pnpm-lock.yaml`
- `frontend/vite.config.ts`
- `frontend/src/main.tsx`
- `frontend/src/App.tsx`
- `frontend/src/routes.ts`
- `frontend/src/routes.test.ts`
- `frontend/src/AttackSurface3D.tsx`
- `frontend/src/attackSurfaceGraph.ts`
- `frontend/src/attackSurfaceGraph.test.ts`
- `frontend/src/command-center.css`

Backend and tests:

- `backend/api_server.py`
- `backend/scanner/core/config.py`
- `tests/test_backend_storage_configuration.py`
- `tests/test_socketio_transport.py`
- `tests/test_rebranding_compatibility.py`
- `tests/test_reporting_exports.py`

Documentation:

- `docs/TECHNOLOGY_IMPLEMENTATION_AUDIT.md`
- `docs/TECHNOLOGY_IMPLEMENTATION_REPORT.md`
