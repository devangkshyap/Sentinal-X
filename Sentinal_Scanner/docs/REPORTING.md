# Reporting

All report formats use normalized and deduplicated stored findings. Risk data
comes from the deterministic Risk Engine. Exporters must not create a separate
vulnerability model or invent evidence.

## Formats

- **JSON**: generated with each completed scan; includes scan state, coverage,
  canonical findings, risk, attack paths, optional AI state, and metadata.
- **PDF**: generated with each completed scan; includes executive/risk
  information, findings, remediation and references, with other sections when
  the scan has corresponding data.
- **SARIF 2.1.0**: generated from stored findings for code-scanning/CI
  consumers. Findings map to results/rules/locations; remediation and CWE/OWASP
  data are included when present.
- **JUnit XML**: each vulnerability finding is represented as a failed test;
  scanner failure is represented as an error, not a vulnerability failure.
  A clean completed scan has a passing scan testcase.

CLI examples:

```text
secprobe report <scan_id> --format json
secprobe report <scan_id> --format pdf
secprobe report <scan_id> --format sarif --output results.sarif
secprobe report <scan_id> --format junit --output results.junit.xml
```

The React Reports page downloads PDF, JSON, SARIF, and JUnit from the backend.
Secret-like values are redacted at report boundaries. Missing evidence is
reported as unavailable, never synthesized.

PDF OWASP Top 10 coverage is inferred from finding mappings and per-module
execution telemetry. A category is `Tested — Clean` only when every mapped
check has a clean execution record; incomplete or failed checks remain partial,
not tested, or error. Framework coverage is not a compliance assessment.

PDF risk summaries distinguish an unassessed score from a numeric zero. When
no findings have a valid CVSS score, security score and overall risk remain
`Not assessed`; the report states CVSS coverage and does not substitute a score
based only on a finding label. Available CVE IDs are collected from explicit
finding metadata and references and shown with per-finding CVE coverage.
The PDF always includes a CVE coverage section, including an explicit zero-CVE
result when no CVE identifiers were found. Enrichment fields such as EPSS and
KEV are shown only when an enrichment record exists.

Crawler URL outcome telemetry is available in the scan API response, progress
events, PDF report, and JSON `coverage.url_telemetry` object. Counts use unique
normalized HTTP(S) endpoint identities: host/scheme/default-port are normalized,
query values are excluded, and SPA hash routes remain distinct. The six outcome
counters are:

- **Discovered**: endpoint candidates found by crawling, browser network
  capture, API definitions, or scan inputs.
- **Attempted**: endpoints on which navigation, an observed API request, or a
  security check was started.
- **Navigated**: endpoints for which a crawler navigation or discovery request
  received a final response; this is not proof of security testing.
- **Successfully tested**: endpoints for which at least one applicable scanner
  completed without an execution error.
- **Skipped**: endpoints for which at least one test path was omitted due to a
  recorded scope, safety, limit, or applicability reason.
- **Failed**: endpoints with at least one failed navigation, HTTP request, or
  scanner execution. A partial failure can also be successfully tested when
  another applicable scanner completed.

Skip and failure reasons are fixed non-sensitive codes; they contain no URL,
request body, response body, or exception text. Counter categories may overlap
because distinct scan paths for the same endpoint can have different outcomes.
Query values are excluded from endpoint identity so payload variation does not
inflate counts or expose token-like values.

The `check_outcomes` member records attempted, completed, and failed scanner
checks per normalized endpoint and scanner name. Its failure reasons use the
same fixed non-sensitive codes. Discovered, navigated, or skipped endpoints
are not counted as successfully tested unless an applicable scanner completes.

Newly generated scan reports use
`SecProbe_<target-hostname>_scan_<scan-id>.<extension>`. The hostname is
lowercase and filesystem-safe; URL credentials, scheme, port, path, query,
and fragment are excluded. Exports for a scan reuse its existing scan ID.
Historical stored report paths remain valid.
