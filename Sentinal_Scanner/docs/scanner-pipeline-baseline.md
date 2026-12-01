# Scanner Pipeline Accuracy Baseline

## Scope and evidence

This baseline traces the canonical finding model, normalization, scoring, compliance
mapping, and JSON/PDF export paths in `backend/scanner/`. It is based on source
inspection and existing regression tests; it is not a claim that every scanner
rule or every output format has completed end-to-end validation.

## Confirmed defects

1. **Unknown CVSS is fabricated.** `scanner/utils/cvss_calculator.py` assigns an
   unrelated vulnerability a generic 5.0 CVSS 3.1 score/vector, and scales a
   base CVSS score by confidence without changing its vector. `Finding.from_legacy`
   uses that result when a finding has no explicit score. The PDF helper can
   independently repeat this fallback.
2. **Unknown CVSS becomes zero risk.** `scanner/security/risk_engine.py` converts
   a missing or invalid CVSS value to `0.0`, then scores and aggregates it as a
   measured zero rather than an unavailable value.
3. **Overall risk can be diluted.** Overall risk is derived from an
   occurrence-weighted mean. Many low-risk observations can therefore lower the
   displayed overall risk despite a separate critical/high finding.
4. **Report calculations are not fully canonical.** JSON accepts the provided
   risk assessment, while PDF may recalculate it and separately derives overall
   risk from CVSS. This creates independent paths that can disagree with the
   risk engine and with each other.
5. **Coverage needs executed-check evidence.** The compliance engine builds
   finding-linked mappings; category-level execution state is not part of the
   inspected mapping input. The current engine does not report a pass when
   evidence is absent, but it cannot claim execution-backed category coverage.

## Implemented corrections

- Missing or invalid CVSS stays unavailable; unknown vulnerability types no
  longer receive a generic vector or score. Confidence does not alter CVSS.
- CVSS v3.1 base vectors are scored from their metrics. When a supplied score
  conflicts with a valid v3.1 vector, the score is retained and the conflicting
  vector is omitted rather than presenting inconsistent values.
- Risk score and priority are not computed without a defensible CVSS score.
  Unassessed findings are excluded from the numeric security-score denominator,
  and an assessment with no scored findings has no numeric security score.
- Overall risk now reports the highest assessed finding risk, so numerous
  lower-risk findings cannot dilute an individual critical/high risk.
- JSON and PDF reports recalculate through the same risk engine. SARIF, JUnit,
  the CLI, API report text, and frontend represent missing scores as
  not-assessed rather than substituting a severity or score.
- Compliance remains finding-backed. No finding or missing control evidence
  remains `NOT_ASSESSED`; module execution is reported separately and is not
  treated as proof that a compliance control passed.

## Performance measurements and limitations

The crawler no longer waits for `networkidle` or fixed multi-second hydration
delays on every route. Navigation is bounded to 10 seconds by default, an
interactive-element readiness wait is bounded to 1.2 seconds, and lazy-content
and hash-route waits are bounded separately. These waits can be configured
with `SECPROBE_PAGE_TIMEOUT_MS`, `SECPROBE_READINESS_TIMEOUT_MS`,
`SECPROBE_LAZY_CONTENT_WAIT_MS`, and `SECPROBE_HASH_ROUTE_WAIT_MS`; the former
`SECPROBE_*` names remain supported as fallback aliases.

The scan profiles now apply explicit crawl budgets as well as their existing
depth and Nuclei defaults: quick (depth 1, 4 pages, 3 hash routes), standard
(depth 3, 12 pages, 8 hash routes), deep (depth 5, 24 pages, 15 hash routes),
API (depth 3, 16 pages, 8 hash routes), and full (depth 5, 40 pages, 15 hash
routes). `SECPROBE_MAX_CRAWL_PAGES` remains an explicit deployment override
(the legacy `SECPROBE_MAX_CRAWL_PAGES` alias is supported),
bounded to 1–100 pages.

The crawler records navigation samples without target URLs or query strings,
navigation/readiness timeouts, redirects, failed browser requests, queue wait,
discovery-probe time, page counts, and cleanup completion in scan performance
data. Browser interaction no longer clicks navigation or modal buttons; HTML
links are extracted directly, avoiding accidental state-changing actions.
Client-side privilege-state mutation and wizard exploration run only when the
scan uses the explicitly non-safe `intrusive` or `lab` safety mode.

### Controlled local profile benchmark

Four full scans per profile were run against the same authorized local fixture.
The first run is shown separately; warm values summarize the remaining three
runs. The harness imported the application before timing. Seconds are wall-clock
unless the column says crawler or report generation.

| Profile | First wall | Warm wall median (range) | Warm crawler median (range) | Warm report median | Visited routes / discovered URLs | DAST modules executed |
|---|---:|---:|---:|---:|---:|---:|
| Quick | 13.049 | 11.405 (11.400–11.503) | 2.881 (2.758–2.952) | 0.200 | 4 / 8 | 14 |
| Standard | 14.842 | 15.195 (14.549–15.329) | 6.291 (5.493–6.429) | 0.197 | 12 / 16 | 14 |
| Deep | 19.011 | 17.870 (17.787–17.901) | 9.136 (9.078–9.164) | 0.191 | 24 / 28 | 15 |
| API | 15.225 | 15.271 (15.244–15.311) | 6.574 (6.550–6.651) | 0.191 | 16 / 20 | 14 |
| Full | 18.693 | 20.010 (19.653–20.034) | 11.019 (10.743–11.046) | 0.188 | 26 / 30 | 15 |

A separate, smaller-fixture telemetry pass ran each profile once to verify
scan-level counters. Each run completed with 2 intercepted API operations,
3 visited routes, 8 findings with non-empty `discovery_evidence`, 3 discovered
forms skipped by safe mode, zero POST submissions, zero failed browser
requests, and successful cleanup. The fixture's intentionally slow background
request caused one bounded readiness-wait timeout per run; there were no
navigation timeouts. These supplemental counts are not substitutes for
per-profile counts from the larger timing fixture.

The original timing harness did not retain per-profile API-operation counts.
Its evidence count also checked the legacy `evidence` field rather than the
canonical `discovery_evidence`; therefore it cannot support an evidence count
for those 20 runs. The separate telemetry pass above confirms evidence for its
own eight findings only. Both scan summary and detail API payloads expose
`scan_performance`, including `api_request_count`, crawler metrics, stage
durations, and module metrics.

| Profile (supplemental fixture) | API operations | Visited routes | Findings with evidence | Readiness timeouts | Failed requests | Forms discovered / skipped | POSTs | Cleanup |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Quick | 2 | 3 | 8 / 8 | 1 | 0 | 3 / 3 | 0 | Completed |
| Standard | 2 | 3 | 8 / 8 | 1 | 0 | 3 / 3 | 0 | Completed |
| Deep | 2 | 3 | 8 / 8 | 1 | 0 | 3 / 3 | 0 | Completed |
| API | 2 | 3 | 8 / 8 | 1 | 0 | 3 / 3 | 0 | Completed |
| Full | 2 | 3 | 8 / 8 | 1 | 0 | 3 / 3 | 0 | Completed |

All main benchmark scans completed. Navigation/readiness timeouts, failed
browser requests, and module errors were zero in those runs. The fixture
contained three forms; safe mode reported all three as discovered but skipped
without sending action requests. No workflows were configured or matched.
External OAST registration/polling was disabled to avoid third-party traffic,
so timings do not include OAST. Nuclei was enabled for Standard and Full and
available as v3.11.1, but exited with code 1, zero findings, and empty error
text; that outcome is reported as indeterminate, not as a successful scan.

A separate route-budget fixture reached the configured hash-route caps:
Quick 3, Standard 8, Deep 15, API 8, and Full 15. Normal-page visits in that
fixture were respectively 1, 10, 21, 14, and 30; Full did not reach its
40-page maximum. A cancellation regression confirms Playwright cleanup also
completes when a crawl is cancelled.

These are local-fixture measurements, not a comparable reproduction of the
historical ~2,175-second scan. No before/after speedup claim is supported. The
most apparent remaining cost is scan work outside report generation: reports
took about 0.19–0.20 seconds, while wall time exceeded crawler time by about
8.5–9.0 seconds in the warm timing runs. The fixture does not establish which
individual modules dominate that remainder. The slow-request telemetry pass
also confirms readiness-wait timeouts can occur under background network
activity, although they are bounded and did not prevent completion.

## Affected components and focused regression coverage

- Finding construction and normalization: `core/models.py`,
  `utils/cvss_calculator.py`, `utils/deduplication.py`;
  `tests/test_finding_normalization.py`.
- Risk semantics: `security/risk_engine.py`; `tests/test_risk_engine.py`.
- Compliance state/mappings: `reporting/compliance_engine.py`;
  `tests/test_compliance_engine.py`.
- Cross-format outputs: `reporting/json_export.py`, `reporting/pdf_generator.py`,
  `reporting/sarif_exporter.py`, `reporting/junit_exporter.py`;
  `tests/test_reporting_exports.py` and `tests/test_pdf_report_layout.py`.
- Scan timing and discovery behavior: `api_server.py`, `core/crawler.py`,
  `core/async_engine.py`; local-fixture coverage in
  `tests/test_deep_discovery_and_safe_policy.py` and
  `tests/test_attack_surface.py`.

## Validation performed

Focused crawler/profile/report regression suites: **44 passed**.

Complete Python suite: **293 passed, 2 skipped**.

Frontend production build (`npm run build`) and TypeScript check
(`npx tsc --noEmit`): **passed**.

Executed compliance coverage remains finding-backed rather than
control-execution-backed. The local benchmark does not reproduce the historical
35-minute scan and does not establish a before/after timing comparison.
