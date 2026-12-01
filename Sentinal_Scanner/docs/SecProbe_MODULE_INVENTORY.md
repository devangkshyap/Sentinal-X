# SecProbe A Scanner Module Integration Inventory

This inventory separates mirrored module files from actual entry-point reachability. A module is **INTEGRATED** only when a SecProbe API/profile calls it and its output enters the standard finding pipeline. Code presence or import alone is not evidence of integration.

## Execution contexts

- **DAST** — `backend/api_server.py:run_scan`, using the existing crawler, async engine, normalization/deduplication, Risk Engine, storage, and reports.
- **SAST** — `POST /api/scan/repo`, which clones an authorized HTTP(S) repository, invokes source analyzers, then uses the canonical finding/risk/report pipeline. Semgrep is optional; absence does not fail the other analyzers.
- **Deep DOM XSS** — deep/full profiles enable the existing Playwright DOM path in `XSSScanner`; the standalone `DOMXSSScanner` is not the runtime implementation.
- **GraphQL advanced** — API/full profiles run advanced checks only against discovered/imported, same-origin GraphQL URLs that pass target policy.
- **gRPC** — opt-in through `SECPROBE_ENABLE_GRPC_DAST=1` (legacy alias:
  `SECPROBE_ENABLE_GRPC_DAST`); `grpcurl` is required.

`Executed` below describes a reachable implementation path and test evidence; it does not claim that every module produced a finding or ran in a live scan during this inventory update.

## Complete executable module inventory

| Module | Category | Mode/Profile | Imported | Registered | Reachable | Executed | Finding | Normalization | Dedup | Risk | Reporting | Test | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `cloud_exposure_scanner` | Cloud exposure | None; held pending safe contract | No | No | No | No | No | No | No | No | No | No safe-scope test | PARTIAL |
| `cloud_secret_scanner` | Secrets / SAST | SAST | Yes | SAST scan config | Yes | SAST source pipeline | Yes | Yes | Yes | Yes | JSON/PDF | `test_secprobe_module_integration.py`; SAST path | INTEGRATED |
| `cmdi_scanner` | Injection DAST | Quick/standard/deep/api/full | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `component_scanner` | Component exposure | All DAST profiles | Yes | DAST | Yes | Passive scan | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `container_scanner` | Container image CVEs | Separate image target | No | No | No | No | No | No | No | No | No | Not applicable to web/API target input; requires an image name and Trivy | NOT_APPLICABLE |
| `crypto_scanner` | Transport/crypto | All DAST profiles | Yes | DAST | Yes | Passive scan | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `csrf_scanner` | Web/API request integrity | All DAST profiles | Yes | DAST | Yes | Form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `dependency_scanner` | Lockfile/SCA inventory | SAST | Yes | SAST source pipeline | Yes | Lock-file scan | Yes | Yes | Yes | Yes | JSON/PDF | SAST source path | INTEGRATED |
| `dom_xss_scanner` | Browser DOM XSS | Capability owned by XSSScanner; deep/full | No | No standalone registration | Through XSSScanner only | Standalone module not executed | Yes through XSSScanner | Yes | Yes | Yes | JSON/PDF | Deep-profile DOM gate test | NOT_APPLICABLE |
| `flag_hunter` | CTF flag discovery | CTF tooling only | No | No | No | No | No | No | No | No | No | CTF flag collection is not a vulnerability assessment mode | NOT_APPLICABLE |
| `graphql_advanced_scanner` | GraphQL API security | API/full | Yes | DAST/API mode | Yes, same-origin GraphQL endpoints only | Async advanced query checks | Yes | Yes | Yes | Yes | JSON/PDF | Mocked execution and profile-gate tests | INTEGRATED |
| `graphql_scanner` | GraphQL API security | Quick/standard/deep/api/full | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing API/GraphQL tests | INTEGRATED |
| `grpc_scanner` | gRPC reflection | Explicit `SECPROBE_ENABLE_GRPC_DAST=1`(legacy `SECPROBE_ENABLE_GRPC_DAST`) | Yes | Conditional | Yes, when enabled | Scanner adapter tested; no live fixture run | On reflection response | Yes | Yes | Yes | JSON/PDF | Mocked grpcurl response | PARTIAL |
| `header_scanner` | HTTP security headers | All DAST profiles | Yes | DAST | Yes | Passive scan | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `hpp_scanner` | Parameter pollution | All DAST profiles | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | `test_secprobe_module_integration.py` | INTEGRATED |
| `iac_scanner` | Infrastructure-as-code | SAST | Yes | SAST source pipeline | Yes | Terraform source checks | Yes | Yes | Yes | Yes | JSON/PDF | SAST source path | INTEGRATED |
| `idor_scanner` | Authorization | All DAST profiles | Yes | DAST | Yes | URL/form engine and auth-aware path | Yes | Yes | Yes | Yes | JSON/PDF | Existing authorization tests | INTEGRATED |
| `jwt_scanner` | Token configuration | Authenticated API/full | Yes | DAST/API mode | Yes, supplied auth configuration only | Offline structure/algorithm/signature checks | Yes | Yes | Yes | Yes | JSON/PDF | Valid/invalid token unit tests | INTEGRATED |
| `k8s_manifest_scanner` | Kubernetes manifest configuration | SAST | Yes | SAST source pipeline | Yes | YAML manifest checks | Yes | Yes | Yes | Yes | JSON/PDF | SAST source path | INTEGRATED |
| `mass_assignment_scanner` | API object assignment | All DAST profiles | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing module tests | INTEGRATED |
| `path_traversal_scanner` | File/path injection | All DAST profiles | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `race_scanner` | Request race conditions | All DAST profiles | Yes | DAST | Yes | Async form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing concurrency tests | INTEGRATED |
| `redirect_scanner` | Open redirect | All DAST profiles | Yes | DAST | Yes | URL engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `sast_scanner` | Secrets/config/dependencies | SAST | Yes | SAST scan config | Yes | Repository source pipeline | Yes | Yes | Yes | Yes | JSON/PDF | Local source fixture test | INTEGRATED |
| `sca_scanner` | Alternate pip-audit/npm-audit wrapper | None; superseded in current SAST path | No | No | No | No | No | No | No | No | No | Current SAST uses its OSV/dependency scanners; this optional wrapper duplicates checks and is not part of the selected pipeline | NOT_APPLICABLE |
| `semgrep_scanner` | AST SAST | SAST, optional | Yes | SAST source pipeline | Yes | Runs only if Semgrep is installed | Yes | Yes | Yes | Yes | JSON/PDF | Mocked engine mapping and absent-tool tests | INTEGRATED |
| `sqli_scanner` | SQL injection | All DAST profiles | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `ssrf_scanner` | Server-side request forgery | All DAST profiles | Yes | DAST | Yes | URL/form engine with target protections | Yes | Yes | Yes | Yes | JSON/PDF | Safe-target/SSRF tests | INTEGRATED |
| `ssti_scanner` | Template injection | All DAST profiles | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |
| `taint_analyzer` | Cross-file source taint | SAST | Yes | SAST source pipeline | Yes | Repository source analysis | Yes | Yes | Yes | Yes | JSON/PDF | Local vulnerable-source fixture test | INTEGRATED |
| `timing_sqli_scanner` | Timing SQL injection | Deep/full | Yes | Conditional DAST | Yes | Async URL engine | Yes | Yes | Yes | Yes | JSON/PDF | Threshold tests in `test_secprobe_module_integration.py` | INTEGRATED |
| `websocket_scanner` | WebSocket security | All DAST profiles | Yes | DAST | Yes | Discovery/live scan hook | Yes | Yes | Yes | Yes | JSON/PDF | Existing WebSocket tests | INTEGRATED |
| `wordpress_scanner` | CMS-specific checks | All DAST profiles | Yes | DAST | Yes | Pre-crawl scan | Yes | Yes | Yes | Yes | JSON/PDF | Existing WordPress tests | INTEGRATED |
| `xss_scanner` | Reflected/stored/DOM XSS | All profiles; DOM only deep/full | Yes | DAST | Yes | URL/form and pooled Playwright DOM checks | Yes | Yes | Yes | Yes | JSON/PDF | Existing XSS tests plus DOM profile gate | INTEGRATED |
| `xxe_scanner` | XML external entities | All DAST profiles | Yes | DAST | Yes | URL/form engine | Yes | Yes | Yes | Yes | JSON/PDF | Existing DAST tests | INTEGRATED |

`secprobe/scanner/scanner/modules/` contains 36 Python files: 35 executable scanner modules plus `__init__.py`. Every executable module has a corresponding file under `backend/scanner/modules/`.

## Status totals

| Status | Count |
|---|---:|
| INTEGRATED | 29 |
| PARTIAL | 2 |
| NOT_APPLICABLE | 4 |
| **TOTAL executable modules** | **35** |

The totals reconcile: `29 + 2 + 4 = 35`. The package initializer is excluded from the executable-module total.

## Remaining partial modules

- **cloud_exposure_scanner** — it has no `scan_target` method (the prior conditional call could not invoke it). Its S3 takeover check contacts a derived `*.s3.amazonaws.com` host outside the authorized target origin; its metadata-SSRF method is a stub. It remains excluded until there is an explicit ownership/authorization and outbound-target policy contract.
- **grpc_scanner** — the API scan can invoke it only after
  `SECPROBE_ENABLE_GRPC_DAST=1` (legacy alias: `SECPROBE_ENABLE_GRPC_DAST`), and
  the environment must provide `grpcurl`. The adapter was tested with a mocked
  reflection result, but no local gRPC fixture/tool was available for live
  validation; no live execution is claimed.

## DOM XSS ownership

The standalone `DOMXSSScanner` is not wired into the runtime path. SecProbe's actual DOM-XSS implementation is `XSSScanner._scan_param_dom`, which uses the pooled Playwright browser and reports evidence from browser execution/sinks. The API orchestration enables this implementation only for `deep` and `full`; it is not duplicated by launching the weaker standalone scanner. The standard Finding conversion, deduplication, Risk Engine, storage, and JSON/PDF reporting remain downstream in `run_scan`.

## Source-scanning path

`POST /api/scan/repo` is the existing explicit SAST entry point. It runs the SAST scanner, optional Semgrep adapter, taint analysis, IaC/Kubernetes checks, cloud-secret detection, and lockfile inventory; findings flow into `deduplicate_and_group`, `findings_from_legacy`, the existing Risk Engine, storage, and JSON/PDF report generation. Semgrep absence records a skip and leaves the remaining SAST analyzers running. No Gemini or AI processing is part of these integrations.

## DAST path and profile gating

`CLI/API → run_scan → WebCrawler/Playwright discovery → AsyncScanEngine and passive/live hooks → selected SecProbe modules → finding normalization/dedup → Finding model → Risk Engine → storage → JSON/PDF/frontend`.

- **quick/standard** run the existing core DAST set; DOM XSS and timing SQLi are excluded.
- **deep** enables deeper crawling, timing SQLi, and DOM XSS.
- **api** enables the API DAST path and advanced GraphQL checks; JWT checks run only when auth configuration is supplied.
- **full** enables deep/browser checks, timing SQLi, advanced GraphQL, and optional Nuclei; JWT still requires supplied auth configuration.
- **SAST** is the existing repository scan endpoint, separate from HTTP DAST.
- **gRPC** is opt-in through `SECPROBE_ENABLE_GRPC_DAST=1` (legacy alias:
  `SECPROBE_ENABLE_GRPC_DAST`); the regular DAST scan may continue other checks if
  gRPC is unavailable.

Profile selection does not fabricate findings. The GraphQL advanced adapter validates same-origin/policy-approved endpoints before making requests, and JWT checks inspect only explicitly supplied auth tokens without retaining or reporting the token value.
