# Sentinal Scanner Performance Audit

**Measured:** 2026-10-18  
**Scope:** All 41 routes in `frontend/src/routes.ts`, the shared frontend/API loading path, relevant Flask endpoints, and the existing SQLite read paths.

## Method and limits

- Opened every registered route directly in the local Vite development server (`127.0.0.1:8443`) and measured time from navigation start until visible `<main>` content. The browser and Vite development server were already warm; this is not a cold-device benchmark.
- Captured browser `PerformanceResourceTiming` entries for backend requests started within 900 ms after each page's main content became visible. API duration is `responseEnd - requestStart`; it includes local transport and response transfer, not a database-only measurement. Query strings and scan identifiers are omitted below.
- Repeated a direct-route smoke sweep against the local production preview (`127.0.0.1:4173`): all 41 routes returned HTTP 200 and rendered without the not-found page. Main content appeared within 183 ms in that warm run.
- Measured SPA navigation, browser back/forward, and a direct refresh in the production preview. The navigation timing entry count remained one across SPA transitions.
- No external targets were scanned. No response bodies, credentials, or sensitive query values were captured.
- The browser tool did not expose React Profiler data. Component mount time, individual render counts, paint/LCP, database query time, serialization time, and true cold-cache/device performance are therefore **not measured**. Main-content visibility is a browser-observed proxy, not a component-mount measurement.
- Follow-up production trace: rebuilt and served the production frontend at `127.0.0.1:4173` against a fresh backend loaded from the updated source at `127.0.0.1:5001`. Each of the 41 routes was loaded directly. First useful content is the time until visible `<main>` text; API-settled time is navigation-to-last observed `/api/` response plus a 200 ms API-quiet window. This is not a React data-render timestamp.
- A separate first dashboard navigation during backend restart verification took 2.9 seconds to visible main content; a subsequent direct dashboard reload took 235 ms with the summary API returning HTTP 200. The isolated first-navigation delay was not decomposed and is not a representative steady-state measurement.

## Confirmed backend bottleneck and follow-up results

The earlier conclusion below that the multi-second delay did not reproduce is superseded by this follow-up. Requests to the previously running backend were measured at roughly 1.7–1.9 seconds for several shared dashboard/report endpoints and 3.3 seconds for Nuclei status. Profiling tied the shared delay to the Windows compatibility branch in `backend/scanner/core/config.py`: when `unittest.mock` had been imported, each `get_product_env()` call traversed all GC-tracked objects to find active `patch.dict` test values. The affected process had roughly 325,000 tracked objects, and an individual lookup took about 70–95 ms; handlers call this helper multiple times.

The scan was only compensating for `patch.dict`'s case-insensitive behavior in Windows tests; the actual Windows environment cannot expose those case-only duplicate names as distinct settings. The GC traversal has been removed. Tests now use an isolated case-sensitive environment mapping to verify new-name precedence, and a regression test asserts that environment lookup never calls `gc.get_objects`. The final full Python suite completed in 40.72 seconds; a prior run with the repeated scan took 626.54 seconds and timed out the crawler latency regression.

| Endpoint | Previous running backend median (ms) | Updated backend samples (ms) | Updated median (ms) | Payload bytes |
|---|---:|---|---:|---:|
| `/api/dashboard/summary` | 1751.8 | 262, 128, 127 | 128 | 12,292 |
| `/api/attack-surface` | 1703.2 | 283, 313, 288 | 288 | 122,337 |
| `/api/threat-map` | 1910.8 | 388, 454, 406 | 406 | 202,522 |
| `/api/overview` | 1786.6 | 69, 57, 62 | 62 | 3,959 |
| `/api/reports/recent` | 1880.7 | 35, 45, 73 | 45 | 2,357 |
| `/api/integrations/nuclei/status` | 3300.4 | 1041, 273, 254 | 273 | 1,558 |

All requests returned HTTP 200, with payload sizes unchanged in the comparison. The old values are medians from the prior running server; updated values are three direct HTTP samples against the final server loaded from the GC-traversal removal. Nuclei's first sample included a cold version-check invocation; subsequent samples were 273 ms and 254 ms. This is a local backend comparison, not a client-device benchmark.

The production browser displayed first useful main content on all 41 routes in 132–195 ms. For routes with `/api/` requests, the API-settled values below include the 200 ms quiet-window heuristic; routes without an observed API request are marked N/A rather than assigned a fabricated data-ready time. Every observed route API returned HTTP 200, no duplicate endpoint request or failed API request was observed within a route, and no public-target scans were run.

## Route baseline

Development measurements below are one warm direct-document-navigation sample per route. The API column lists page-specific GETs observed in the first 900 ms after main content appeared; the shared `/health` check is listed separately. `—` means no page-specific GET was observed in that interval (it does not assert that a page has no backend capability).

| Route | Main content visible (ms) | Page API GETs observed within 900 ms (endpoint: ms) | Still showed loading text at 900 ms |
|---|---:|---|:---:|
| `/dashboard` | 299 | `/api/dashboard/summary`: 397 | No |
| `/attack-surface` | 337 | `/api/attack-surface`: 447 | No |
| `/threat-map` | 279 | `/api/threat-map`: 421 | No |
| `/attack-paths` | 297 | `/api/scan/:id/attack-paths`: 165 | No |
| `/new-scan` | 373 | `/api/integrations/nuclei/status`: 691 | No |
| `/scan-orbit` | 288 | `/api/overview`: 838; `/api/scan/:id`: 348; `/api/scan/:id/risk`: 329; `/api/corpus/:id/findings`: 204 | No |
| `/workflows` | 284 | `/api/workflows`: 221; `/api/workflows/history`: 227 | No |
| `/api-scan` | 408 | — | No |
| `/sast-scan` | 253 | — | No |
| `/scans` | 230 | `/api/overview`: 362 | No |
| `/nuclei-scanner` | 282 | `/api/overview`: 743 | Yes |
| `/findings` | 271 | `/api/v1/findings`: 132 | No |
| `/ai-security-analyst` | 278 | `/api/ai/status`: 258; `/api/overview`: 586; `/api/scan/:id`: 433 | No |
| `/secure-terminal` | 210 | — (a terminal session is created only after user action) | No |
| `/compliance` | 235 | `/api/reports/recent`: 537; `/api/scan/:id/compliance`: 351 | No |
| `/reports` | 287 | `/api/reports/recent`: 457 | No |
| `/settings` | 235 | — | No |
| `/privacy` | 210 | — | No |
| `/terms` | 251 | — | No |
| `/asset-detail` | 240 | — | No |
| `/finding-detail` | 228 | — | No |
| `/scan-detail` | 321 | `/api/scan/:id`: 215; `/api/scan/:id/risk`: 120; `/api/corpus/:id/findings`: 179 | No |
| `/attack-path-detail` | 228 | — | No |
| `/exposure-detail` | 328 | — | No |
| `/sast` | 307 | — | No |
| `/dast` | 290 | — | No |
| `/sca-dependencies` | 240 | — | No |
| `/github-repositories` | 258 | — | No |
| `/repository-scans` | 238 | — | No |
| `/code-findings` | 248 | — | No |
| `/secrets` | 262 | — | No |
| `/cve-intelligence` | 304 | — | No |
| `/threat-intelligence` | 247 | — | No |
| `/remediation` | 324 | — | No |
| `/sla-risk` | 252 | — | No |
| `/exceptions` | 244 | — | No |
| `/security-cases` | 316 | — | No |
| `/security-operations` | 234 | — | No |
| `/continuous-monitoring` | 249 | — | No |
| `/security-baselines` | 302 | — | No |
| `/notifications` | 207 | — | No |

The preceding table is the historical warm development-server sample, captured before the backend fix. The production follow-up is:

| Route | First useful content (ms) | API-settled from navigation (ms) | Slowest observed API | Duplicate endpoint requests | Failed API requests |
|---|---:|---:|---|---:|---:|
| `/dashboard` | 165 | 472 | `/api/dashboard/summary` (122 ms) | 0 | 0 |
| `/attack-surface` | 191 | 492 | `/api/attack-surface` (101 ms) | 0 | 0 |
| `/threat-map` | 162 | 487 | `/api/threat-map` (115 ms) | 0 | 0 |
| `/attack-paths` | 172 | 395 | `/api/scan/:id/attack-paths` (27 ms) | 0 | 0 |
| `/new-scan` | 178 | 655 | `/api/integrations/nuclei/status` (259 ms) | 0 | 0 |
| `/scan-orbit` | 173 | 491 | `/api/overview` (116 ms) | 0 | 0 |
| `/workflows` | 150 | 374 | `/api/workflows` (37 ms) | 0 | 0 |
| `/api-scan` | 148 | N/A | — | 0 | 0 |
| `/sast-scan` | 159 | N/A | — | 0 | 0 |
| `/scans` | 144 | 402 | `/api/overview` (36 ms) | 0 | 0 |
| `/nuclei-scanner` | 166 | 623 | `/api/integrations/nuclei/status` (256 ms) | 0 | 0 |
| `/findings` | 159 | 412 | `/api/v1/findings` (34 ms) | 0 | 0 |
| `/ai-security-analyst` | 152 | 435 | `/api/overview` (79 ms) | 0 | 0 |
| `/secure-terminal` | 172 | N/A | — | 0 | 0 |
| `/compliance` | 162 | 431 | `/api/reports/recent` (62 ms) | 0 | 0 |
| `/reports` | 166 | 403 | `/api/reports/recent` (50 ms) | 0 | 0 |
| `/settings` | 143 | N/A | — | 0 | 0 |
| `/privacy` | 137 | N/A | — | 0 | 0 |
| `/terms` | 143 | N/A | — | 0 | 0 |
| `/asset-detail` | 138 | N/A | — | 0 | 0 |
| `/finding-detail` | 143 | N/A | — | 0 | 0 |
| `/scan-detail` | 142 | 451 | `/api/scan/:id` (48 ms) | 0 | 0 |
| `/attack-path-detail` | 195 | N/A | — | 0 | 0 |
| `/exposure-detail` | 149 | N/A | — | 0 | 0 |
| `/sast` | 157 | N/A | — | 0 | 0 |
| `/dast` | 142 | N/A | — | 0 | 0 |
| `/sca-dependencies` | 147 | N/A | — | 0 | 0 |
| `/github-repositories` | 162 | N/A | — | 0 | 0 |
| `/repository-scans` | 155 | N/A | — | 0 | 0 |
| `/code-findings` | 136 | N/A | — | 0 | 0 |
| `/secrets` | 137 | N/A | — | 0 | 0 |
| `/cve-intelligence` | 147 | N/A | — | 0 | 0 |
| `/threat-intelligence` | 149 | N/A | — | 0 | 0 |
| `/remediation` | 153 | N/A | — | 0 | 0 |
| `/sla-risk` | 149 | N/A | — | 0 | 0 |
| `/exceptions` | 163 | N/A | — | 0 | 0 |
| `/security-cases` | 148 | N/A | — | 0 | 0 |
| `/security-operations` | 166 | N/A | — | 0 | 0 |
| `/continuous-monitoring` | 132 | N/A | — | 0 | 0 |
| `/security-baselines` | 159 | N/A | — | 0 | 0 |
| `/notifications` | 149 | N/A | — | 0 | 0 |

`/health` was requested once per direct document load (41 calls). The development sweep observed 64 total backend requests in its capture window: those 41 health checks plus 23 page-specific GETs. No identical page-specific endpoint was observed more than once within a route's sample. Later requests can fall outside the 900 ms capture window.

The Nuclei route was the only route still showing loading text at that sample point. A separate settled production-preview sample showed it ready, with `/api/integrations/nuclei/status` completing in 1003 ms. Loading indicators remained visible until real responses arrived; they were not hidden to improve the timings.

## Production and SPA observations

- All 41 production-preview direct routes returned HTTP 200 and rendered the application instead of the not-found page. In this warm run the slowest main-content visibility was 183 ms.
- A production dashboard document navigation had TTFB 13 ms, DOMContentLoaded 132 ms, and load 133 ms.
- SPA transitions across eight routes took 30–96 ms each. `PerformanceNavigationTiming` remained at one entry during those transitions; browser back and forward returned to `/findings` and `/reports` without document navigation.
- A direct `/reports` refresh took 54 ms until DOMContentLoaded and rendered the main region.
- The production dashboard requested the shared JavaScript, React vendor, and CSS assets; it did not request the terminal or Three.js chunks.
- No Google Fonts resources were requested after the external font import was removed from `frontend/src/index.css`.
- The production build emitted `index` JavaScript 383.11 kB (100.27 kB gzip), React vendor 193.16 kB (60.95 kB gzip), and CSS 402.17 kB (70.96 kB gzip). Terminal and Three.js dependencies are separate chunks. The build emitted no large-chunk warning.
- A bounded production browser sample over dashboard, attack surface, workflows, and reports recorded no JavaScript exceptions, console errors/warnings, or failed requests. Earlier local development navigation intermittently logged Socket.IO WebSocket connection-close warnings; this was not shown to delay HTTP page rendering and is not considered resolved by the bounded production sample.

## Code and backend observations

- One `BrowserRouter` wraps the app in `frontend/src/main.tsx`; route selection uses React Router `useRoutes` and the route registry in `frontend/src/routes.ts`. Sidebar navigation uses router navigation. Direct refresh, back/forward, root/legacy path behavior, and unknown-route handling have existing route unit coverage.
- The app keeps the shared shell at the router level. Page state is local to each active page; cross-page selected scan/finding state is lifted into `App` and the selected scan is persisted in `sessionStorage`.
- There is no frontend session-loading route guard or repeated session-fetch effect in the route setup. The API helper attaches the current runtime API key when present, and protected Flask handlers apply their existing role checks. This audit measured loading behavior, not a separate authorization review.
- `TerminalPage` and `AttackSurface3D` are dynamically imported. Workflow list and history requests already run concurrently with `Promise.all`. The API helper deduplicates eligible in-flight GETs by path; the route samples found no same-endpoint duplicates within a page.
- Several page effects use a mounted flag to ignore results after unmount, but the public GET wrappers do not expose `AbortSignal`; navigating away therefore does not consistently cancel the underlying HTTP request. This did not produce stale visible updates in the smoke run, but it remains a request-lifecycle limitation.
- Several lower-level views render designed empty/demo states without issuing a page-specific request. Their fast route time is not evidence that those views provide live backend data.
- The active HTTP server is Flask. The inspected dashboard/report reads use the configured SQLite repository; `dashboard_snapshot()` reads all persisted scan-state and finding rows, while recent reports use a bounded list for the normal non-tenant-scoped path. Existing indexes include `scan_states(status)`, `scan_states(updated_at)`, and workflow tenant/update indexes.
- The earlier browser timings of `/api/overview` (362–855 ms), `/api/integrations/nuclei/status` (691–1003 ms), and recent reports (457–552 ms) were captured against the slow backend process. Final direct HTTP medians after removing the config scan are 62 ms, 273 ms, and 45 ms respectively. They remain end-to-end measurements, not SQL timings. SQLite repository open/list timing was previously measured at roughly 3–8 ms; no query plan or DB-only profile was collected, and no index/storage change was justified.
- The frontend package does not configure a Playwright test runner. Route browser checks in this report were performed with the shared browser tool, not as repeatable CI browser tests. Existing Node tests validate route registration/resolution, workflow form behavior, and 3D graph mapping.

## Conclusion

The multi-second delay was reproduced in backend API responses and traced to repeated GC traversal in the Windows environment compatibility helper. Removing the traversal reduced the six compared endpoint medians from 1.7–3.3 seconds to 45–406 ms, with status and payload size preserved. In the production browser, all 41 routes displayed useful main content in 132–195 ms; observed route API responses settled within 374–655 ms for API-backed pages. A visible SPA navigation took 109 ms, kept the document-navigation count at one, and browser back/forward worked.

Remaining limitations: timings are local, and a single first dashboard navigation during server restart took 2.9 seconds before a 235 ms subsequent reload; that transient was not decomposed. The report does not separate database, Python transformation, serialization, and transport. The production browser emitted an intermittent Socket.IO WebSocket-close warning that did not block navigation. The client machine/network may still behave differently; no device-side cold-load or React Profiler trace was captured.
