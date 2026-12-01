# Scanner Accuracy and Reporting Audit

## Findings and root causes

| Area | Root cause | Repair / disposition |
|---|---|---|
| Mixed content | The crypto scanner used a regular expression over `href`, `src`, and `action`, treating navigation links as loaded resources and asserting load without browser evidence. | Parse browser-loaded HTML resource elements by type. Anchor navigation is excluded; static references are potential observations with request/final URL and status explicitly unobserved. Duplicate resource occurrences survive finding grouping. |
| Security headers | Missing-header observations received one generic CVSS vector. X-Frame-Options absence was reported without checking enforced CSP `frame-ancestors`; server version disclosure was medium by default. | Frame protection recognizes enforced `frame-ancestors`; missing controls and disclosures have explicit low/informational observation classifications and stable rule IDs. No generic CVSS is assigned. |
| CSP | A generic `default-src` heuristic and unconditional `unsafe-inline` / `unsafe-eval` claims ignored effective script directives and application context. | Only relevant script source directives are inspected; nonce/hash tokens are accounted for. Remaining observations are potential/low and do not claim confirmed exploitation. |
| CORS | `Access-Control-Allow-Origin: *` was treated as a vulnerability based on headers or cookie presence alone; reflected origin plus credentials implied data access. | Wildcard is informational absent demonstrated exposure. Credentialed reflection is a potential low-severity observation; sensitive cross-origin data access is not claimed. |
| CVSS / risk | Rule metadata supplied fixed scores/vectors for generic header, CORS, and static mixed-content observations. The score engine itself is deterministic and separates risk from CVSS, but its documentation did not fully state assumptions and rounding. | Unsupported generic mappings were removed. Internal risk and Security Score formulas, CVSS v3.1, half-up rounding, occurrence cap, confidence treatment, and unassessed behavior are documented in `RISK_ENGINE.md`. Existing historical score-only records remain readable. |
| Report filenames | The report stem included path-derived target data and used `SecProbeA_`; SARIF/JUnit used a scan-only global pattern. | Shared hostname-only `SecProbe_<host>_scan_<id>` generation for PDF, JSON, SARIF, JUnit/XML and CLI export; extensions and scan IDs are sanitized. Existing stored report paths remain valid. |
| Report writes | JSON/PDF/SARIF/JUnit writes could expose partial replacement output if generation was interrupted. | New outputs are written to a sibling temporary file and atomically replaced after successful generation. |
| Request telemetry | The report combined browser requests into `http_request_count`, while max concurrency came only from the async HTTP engine. A browser-only scan could therefore show a positive HTTP total and zero async-engine concurrency. | HTTP engine requests, browser requests, navigations, and observed API requests are represented separately. Top-level stage durations are wall-clock spans; nested browser/module durations may overlap and must not be summed. |
| Coverage and compliance | Compliance mappings are finding-linked, not an execution-based certification. Module coverage already derives outcomes from execution telemetry and does not use discovered URL counts to mark checks clean. | Preserve existing `tested_clean`, `findings_detected`, `not_tested`, `skipped`, `failed`, `timed_out`, and `not_applicable` module outcomes. Framework mappings remain explicitly partial; no compliance certification or clean category is inferred from absent findings. |
| Finding identity | Existing canonical identities include vulnerability type, normalized endpoint, method, parameter/location and relevant SAST/CVE identity; occurrence records preserve evidence. | Kept the existing canonical identity behavior; added resource URL and occurrence index to mixed-content occurrence keys so repeated references remain countable. |

## Changed files

- `backend/api_server.py`
- `backend/scanner/core/models.py`
- `backend/scanner/modules/crypto_scanner.py`
- `backend/scanner/modules/header_scanner.py`
- `backend/scanner/manual/passive.py`
- `backend/scanner/utils/cvss_calculator.py`
- `backend/scanner/utils/deduplication.py`
- `backend/scanner/reporting/report_filenames.py`
- `backend/scanner/reporting/file_output.py`
- `backend/scanner/reporting/json_export.py`
- `backend/scanner/reporting/pdf_generator.py`
- `backend/scanner/reporting/sarif_exporter.py`
- `backend/scanner/reporting/junit_exporter.py`
- `cli/commands.py`
- `docs/RISK_ENGINE.md`
- `docs/REPORTING.md`
- `tests/test_crypto_mixed_content.py`
- `tests/test_finding_normalization.py`
- `tests/test_header_scanner.py`
- `tests/test_reporting_exports.py`
- `tests/test_risk_engine.py`
- `tests/test_report_filenames.py`
- `tests/test_scan_telemetry.py`
- `tests/test_cli.py`

## Verification

Baseline was established before changes. The project-scoped Python suite had
325 passing tests, two failures, and two skipped tests. The failures were:

- `test_cli.CliTests.test_legacy_report_files_migrate_to_secprobe_filenames`
- `test_finding_normalization.FindingNormalizationTests.test_legacy_findings_without_fingerprint_still_parse_and_persist`

Both were resolved: legacy CLI reports now migrate using the shared filename
convention, and findings without an explicit engine use the canonical
`PRODUCT_ID` rather than the display name.

The frontend production build passed at baseline. Final focused and full-suite
verification: 131 focused tests passed; the project-scoped Python suite passed
with 349 tests and two skipped. The frontend production build and TypeScript
check also passed after the changes.

## Remaining limitations

- Static mixed-content detection cannot establish whether a browser attempted,
  upgraded, completed, or blocked a resource. Such evidence remains potential
  until browser request instrumentation is available.
- Header/CSP/CORS observations do not establish application-sensitive impact
  without context or reproduced data exposure. Their CVSS remains unassessed.
- Compliance output maps recognized findings to a subset of controls; it is
  not an OWASP coverage certificate or PCI/NIST/ISO assessment.
- No before/after benchmark on the same controlled fixture/profile was
  available in this audit. No performance improvement is claimed.
- The original `secprobe/` reference directory was not edited.
