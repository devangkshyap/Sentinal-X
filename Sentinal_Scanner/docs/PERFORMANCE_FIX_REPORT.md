# Sentinal Scanner Performance Fix Report

**Date:** 2026-10-18

## Outcome

The earlier browser-only pass did not detect why the pages were slow. A follow-up compared the previously running API process with a fresh process loaded from the updated backend source and reproduced the reported multi-second waits. The root cause was a Windows-only environment compatibility path in `get_product_env()` that traversed all GC-tracked objects on each call when `unittest.mock` was imported. This path existed to preserve case-sensitive `patch.dict` values during Windows tests; it was unnecessarily active in the long-running API process.

The traversal has been removed; tests use a case-sensitive environment mapping to simulate aliases without changing real Windows environment behavior. The six measured endpoint medians fell from 1.7–3.3 seconds to 45–406 ms, with all requests still HTTP 200 and payload sizes unchanged.

Production verification after the fix:

- Directly loaded all 41 registered routes; visible useful main content appeared in 132–195 ms.
- Route API requests were tracked through response completion; routes with observed API calls settled in 374–655 ms from navigation start. The API-settled measure includes a 200 ms API-quiet window and is not a React render timestamp.
- Repeated API timings on the final backend: dashboard 128 ms median, attack surface 288 ms, threat map 406 ms, overview 62 ms, recent reports 45 ms, and Nuclei status 273 ms. The first Nuclei version-check request was a cold 1041 ms sample; the next two were 273 and 254 ms.
- A visible “Explore attack surface” in-app navigation completed in 109 ms with one document-navigation entry before and after. Back and forward returned to the expected routes.
- The production dashboard did not request the Three.js/React Three Fiber chunks.

React Router was not the cause: it correctly handles in-app route changes without reloading the document, but it cannot shorten API requests. A direct refresh still remounts the route and triggers its data requests.

## Changes

- `backend/scanner/core/config.py` — removed a GC scan that existed only to handle case-only `patch.dict` aliases in Windows tests.
- `tests/test_rebranding_compatibility.py` and `tests/test_backend_cors.py` — replaced OS-environment patching with an isolated case-sensitive mapping for alias-precedence scenarios and asserted that lookups never call `gc.get_objects`.
- `docs/PERFORMANCE_AUDIT.md` — documented the confirmed cause, before/after endpoint timings, and the production all-route trace.
- `docs/PERFORMANCE_FIX_REPORT.md` — corrected the earlier inconclusive conclusion and recorded the verified backend fix and remaining limits.
- `frontend/src/index.css` — the external Google Fonts import was removed in the earlier performance pass; system and monospace fallbacks remain. This file was not changed in this follow-up.

No API contract, authentication behavior, scanner behavior, database schema/data, or protected Sentinal reference files were changed.

## Existing protections and loading behavior verified

- Router integration is already in place and direct routes remain usable. Internal SPA navigation preserves the document and browser history.
- Workflow and workflow-history reads run concurrently. The API helper deduplicates eligible in-flight GETs. No repeated page-specific endpoint was observed within the measured route samples.
- The app renders page headings and loading/error states while primary API reads are pending; those indicators are not replaced with fake data.
- Terminal and 3D code are already split into separate dynamic chunks. The production dashboard did not request either chunk.
- The local production build completed without a large-chunk-size warning. The build did report plugin timing (Tailwind CSS, Vite CSS, and module resolution); that is separate from emitted chunk size. The largest application entry is 383.11 kB raw / 100.27 kB gzip, and 3D/terminal dependencies remain in separate chunks.

## Validation

- `$env:PYTHONPATH='backend'; python -m pytest tests\test_attack_surface.py::AttackSurfaceTests::test_browser_crawl_does_not_wait_for_background_request_idle tests\test_backend_cors.py tests\test_rebranding_compatibility.py -q` — **11 passed** (44 warnings).
- `$env:PYTHONPATH='backend'; python -m pytest -q --tb=short` — **395 passed, 2 skipped, 45 warnings** in 40.72 seconds. Warnings include the unset pytest-asyncio fixture-loop-scope option, requests dependency compatibility, and third-party deprecations.
- `pnpm run test:workflow` — **11 passed, 0 failed**.
- `pnpm exec tsc --noEmit` — passed.
- `pnpm run build` — passed; no emitted-chunk size warning. Entry JS was 383.11 kB raw / 100.27 kB gzip; CSS was 402.17 kB raw / 70.96 kB gzip. The build reported plugin execution-time diagnostics.
- Production browser — **41/41** direct routes rendered; route/API measurements are documented in `docs/PERFORMANCE_AUDIT.md`.
- One dashboard navigation during server restart verification took 2.9 seconds to visible main content; a subsequent direct reload took 235 ms with the summary endpoint returning HTTP 200. This isolated cold/restart-time outlier was not decomposed and remains unverified on the user's machine.
- SPA browser check — one in-app navigation measured 109 ms, the document-navigation entry count remained one, and back/forward worked.
- Production dashboard — no Three.js or React Three Fiber resource was requested.
- One Socket.IO WebSocket close-before-connect warning appeared during route navigation. It did not prevent the route change or observed API responses; it is not claimed fixed.
- `git diff --check` is unavailable because this workspace has no `.git` directory.

## Remaining work and limitations

1. Verify cold-cache timings on the user's affected machine/network; the isolated 2.9-second first dashboard navigation during server restart was not analyzed into browser, network, and backend stages.
2. The endpoint measurements do not decompose time into SQLite query, Python transformation, serialization, and transport. Keep the database schema unchanged absent query-plan evidence.
3. Nuclei status remains the slowest warm sampled endpoint at about 254–273 ms; it includes the local Nuclei version check. One initial cold sample was 1041 ms; neither reproduces the reported 10–15 seconds.
4. The production browser tool run is manual, not a repeatable CI browser test. The frontend package has no Playwright test runner.
5. React render counts and true cold-load/LCP metrics were not captured. No blanket memoization or route-component extraction was made.
6. The intermittent Socket.IO close-before-connect warning remains uninvestigated; the observed API and page navigation remained usable.
7. Public GET wrappers do not consistently expose `AbortSignal`; page navigation therefore does not always cancel underlying requests. This is separate from the measured shared backend delay.
