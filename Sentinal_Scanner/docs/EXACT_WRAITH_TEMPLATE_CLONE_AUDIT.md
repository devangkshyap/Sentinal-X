# TestASP Sentinal Template Comparison Audit

Date: 2026-11-02

## Result

The comparison used the requested **TestASP** report, not the Juice Shop
report. The Sentinal report follows the reference's core section order and
two-page finding-detail flow, and its Letter page geometry and 72-point margins
match. **The visual result is not an exact clone.** Differences remain in the
distribution of summary content, additional Sentinal finding metadata, and the
Sentinal-only risk/telemetry appendix. Those differences are recorded below;
no exact-parity claim is made.

## Verification inputs

The exact requested basename ending in `(2).pdf` was not present. The available
read-only file used was
`Sentinal_scan_0a0a1c82-0e49-4e90-9bc9-7c7e243c22ec_testasp.vulnweb.com.pdf`
at the workspace root. An identical copy exists under `Sentinal-scanner-main`.
The copies have SHA-256
`1cbe7defb728d119cf4c8dfa5ae246943758d1da3c0dff3fbbcf8194b5ef3693`.
The reference was verified as `http://testasp.vulnweb.com/`, 38 Letter-portrait
pages, and 15 findings. No Sentinal source or PDF was modified.

The fresh Sentinal PDF was generated from saved scan
`f25d97cd-a1ee-4161-9d82-e8e64f390d12` using the active report generator. Its
finding and coverage data came from the saved Sentinal JSON export; finalized
scan status and duration reflect the saved scan's later `timed_out` state:

- [Sentinal report](./Sentinal_sentinal_pdf_comparison/testasp_reference/Sentinal_X_testasp_latest.pdf)
- Target: `http://testasp.vulnweb.com/`
- Status: `timed_out` (shown in the report; the saved scan is partial)
- 32 URLs, 10 forms, 20 findings, approximately 435.87 seconds
- Recorded severity distribution: 3 medium, 3 low, 4 informational, 10 unknown
- Risk assessment: `NOT_ASSESSED`; CVSS assessed for 0 of 20 findings

No finding was removed to force a matching page or finding count. Missing
CVSS/risk values remain `Not assessed`. HTTP request/response evidence is
reported as unavailable where the saved scan did not contain a capture; it is
not synthesized.

## Rendered visual comparison

The correct reference's 38 pages and the final Sentinal report's 52 pages were
rendered at 1.5x and visually inspected page by page. All 38 corresponding
page-index pairs and Sentinal-only pages 39-52 were saved, along with 13
contact sheets:

- Reference pages: `./Sentinal_sentinal_pdf_comparison/testasp_reference/reference_pages/`
- Sentinal pages: `./Sentinal_sentinal_pdf_comparison/testasp_reference/sentinal_pages/`
- Side-by-side pairs: `./Sentinalal_sentinal_pdf_comparison/testasp_reference/side_by_side/`
- Contact sheets: `./Sentinal_sentinal_pdf_comparison/testasp_reference/comparison_contact_01.png` through `comparison_contact_13.png`

### Page-by-page results

For pages 8 onward, the reference and Sentinal findings are different. The
same-index comparison below documents what appears on each rendered page; it
does not imply that Sentinal finding data was copied into Sentinal.

| Page | Sentinal reference | Sentinal same-index page | Visual result |
|---:|---|---|---|
| 1 | Cover and executive summary | Cover and executive summary | Same overall hierarchy and footer; Sentinal adds scan ID, profile, status, and engine metadata and uses its own logo. Not pixel-identical. |
| 2 | Risk/distribution continuation, OWASP, findings summary begins | Severity distribution continuation, overall risk, OWASP Top 10, findings summary begins | Section order and table flow now match; the 20-row Sentinal summary occupies more of the page. |
| 3 | Findings summary continuation (15th finding) | Findings summary continuation (20th finding) | Six-column table structure and continuation behavior match; the final row differs. |
| 4 | Methodology, scope, compliance reference | Methodology, scope, compliance reference | Section order and table placement closely match. |
| 5 | Potential attack scenarios | Potential attack scenarios | Section placement and layout closely match; content reflects the scan. |
| 6 | Confidence calculation methodology | Confidence calculation methodology | Main table and placement match; Sentinal retains an evidence-quality caveat rather than claiming exploitation was confirmed. |
| 7 | Table of contents (15 entries) | Table of contents (20 entries) | Same placement; entries and resulting text density differ. |
| 8 | Crypto failure — form-action (`/Login.asp`) | Missing `X-Content-Type-Options` | Same finding-detail skeleton; titles/data differ. |
| 9 | Reproduction/remediation continuation for page 8 | Continuation for `X-Content-Type-Options` | Same continuation flow; actual evidence differs. |
| 10 | Crypto failure — form-action (`/Register.asp`) | Missing `X-Frame-Options` | Same finding-detail skeleton; titles/data differ. |
| 11 | Continuation for page 10 | Continuation for `X-Frame-Options` | Same continuation flow. |
| 12 | Crypto failure — scheme (`/`) | Missing `Content-Security-Policy` | Same finding-detail skeleton; titles/data differ. |
| 13 | Continuation for page 12 | Continuation for `Content-Security-Policy` | Same continuation flow. |
| 14 | SSRF — `RetURL` (`/Register.asp`) | Missing `Referrer-Policy` | Same finding-detail skeleton; titles/data differ. |
| 15 | Continuation for page 14 | Continuation for `Referrer-Policy` | Same continuation flow. |
| 16 | SQL injection — `id` (`/showforum.asp`) | Missing `Permissions-Policy` | Same finding-detail skeleton; titles/data differ. |
| 17 | Continuation for page 16 | Continuation for `Permissions-Policy` | Same continuation flow. |
| 18 | SSRF — `RetURL` (`/Login.asp`) | Server version disclosure | Same finding-detail skeleton; titles/data differ. |
| 19 | Continuation for page 18 | Continuation for server version disclosure | Same continuation flow. |
| 20 | Missing `X-Content-Type-Options` | Informational `X-Powered-By` header | Same finding-detail skeleton; titles/data differ. |
| 21 | Continuation for page 20 | Continuation for `X-Powered-By` | Same continuation flow. |
| 22 | Missing `X-Frame-Options` | Crypto failure — scheme (`/`) | Same finding-detail skeleton; titles/data differ. |
| 23 | Continuation for page 22 | Continuation for crypto failure | Same continuation flow. |
| 24 | Missing Content-Security-Policy | Crypto failure — session cookie | Same finding-detail skeleton; titles/data differ. |
| 25 | Continuation for page 24 | Continuation for crypto failure | Same continuation flow. |
| 26 | Missing `Referrer-Policy` | Crypto failure — scheme (`/Register.asp`) | Same finding-detail skeleton; titles/data differ. |
| 27 | Continuation for page 26 | Continuation for crypto failure | Same continuation flow. |
| 28 | Missing `Permissions-Policy` | Crypto failure — response body (`/Register.asp`) | Same finding-detail skeleton; titles/data differ. |
| 29 | Continuation for page 28 | Continuation for crypto failure | Same continuation flow. |
| 30 | Missing `X-XSS-Protection` | Crypto failure — scheme (`/showthread.asp`) | Same finding-detail skeleton; titles/data differ. |
| 31 | Continuation for page 30 | Continuation for crypto failure | Same continuation flow. |
| 32 | Server version disclosure | Crypto failure — scheme (`/Login.asp`) | Same finding-detail skeleton; titles/data differ. |
| 33 | Continuation for page 32 | Continuation for crypto failure | Same continuation flow. |
| 34 | Informational `X-Powered-By` header | Crypto failure — response body (`/Login.asp`) | Same finding-detail skeleton; titles/data differ. |
| 35 | Continuation for page 34 | Continuation for crypto failure | Same continuation flow. |
| 36 | Crypto failure — session cookie | Crypto failure — scheme (`/showforum.asp`) | Same finding-detail skeleton; titles/data differ. |
| 37 | Continuation for page 36 | Continuation for crypto failure | Same continuation flow. |
| 38 | Disclaimer | Crypto failure — scheme (`/Search.asp`) | Not a same-index section match; the Sentinal disclaimer follows its findings and appendix on page 52. |
| 39 | No reference counterpart | Continuation for crypto failure (`/Search.asp`) | Sentinal-only finding detail. |
| 40 | No reference counterpart | Parameter finding — `id` (`/showthread.asp`) | Sentinal-only finding detail. |
| 41 | No reference counterpart | Continuation for page 40 | Sentinal-only continuation. |
| 42 | No reference counterpart | SQL injection — `id` (`/showforum.asp`) | Sentinal-only finding detail. |
| 43 | No reference counterpart | Continuation for page 42 | Sentinal-only continuation. |
| 44 | No reference counterpart | Parameter finding — `id` (`/showforum.asp`) | Sentinal-only finding detail. |
| 45 | No reference counterpart | Continuation for page 44 | Sentinal-only continuation. |
| 46 | No reference counterpart | Parameter finding — `item` (`/Templatize.asp`) | Sentinal-only finding detail. |
| 47 | No reference counterpart | Continuation for page 46 | Sentinal-only continuation. |
| 48 | No reference counterpart | Scan coverage, risk overview, per-finding risk table | Sentinal-only appendix; preserves recorded risk assessment. |
| 49 | No reference counterpart | Risk table continuation, CVSS assessment reasons, module coverage | Sentinal-only assessment and telemetry appendix. |
| 50 | No reference counterpart | Module coverage continuation, scan performance, URL outcomes, CVE/Nuclei and API coverage | Sentinal-only telemetry and validation appendix. |
| 51 | No reference counterpart | Finding-backed compliance mapping | Sentinal-only compliance appendix. |
| 52 | No reference counterpart | Disclaimer | Sentinal disclaimer; section order is preserved after additional findings and appendices. |

### Observed layout differences

- Both documents use Letter portrait pages (`612 x 792` points), 72-point
  margins, and similarly placed headers, footers, and page numbers.
- Cover, methodology, attack-scenario, confidence, and TOC sections appear in
  the same core order. The first seven pages are close in placement but not an
  exact clone: Sentinal includes its actual status, profile, engine, and
  unassessed severity count, and its 20-row summary is denser than Sentinal's.
- Sentinal keeps its actual risk and scan telemetry in an appendix after the
  finding details (pages 48-51), rather than inserting those tables into the
  reference's core sections.
- Finding details retain the heading, at-a-glance severity/CVSS table,
  severity bar, OWASP/CWE mapping, description, impact, affected-data table,
  HTTP-evidence section, reproduction steps, remediation, and references.
  Sentinal's affected-data table also includes its CVE IDs and detector fields.
- The six-column findings summary shortens long type labels and uses compact
  severity labels to preserve the reference's table width; the full finding
  descriptions remain in the individual detail pages.
- The reference contains captured HTTP request/response examples. The saved
  Sentinal scan lacks those captures, so the report explicitly says
  `Evidence: Not available`; it does not invent a request or response.
- The Sentinal report contains 20 findings and is 14 pages longer (52 versus
  38), including five additional findings and the Sentinal-only appendix.

## Automated verification

- `py_compile` passed for `backend/scanner/reporting/pdf_generator.py` and
  `tests/test_pdf_report_layout.py`.
- Final focused regression run: **73 tests passed** across
  `test_pdf_report_layout`, `test_reporting_exports`,
  `test_rebranding_compatibility`, `test_priority_scanner_regressions`, and
  `test_scan_telemetry`; no tests failed in the final run.
- A prior intermediate assertion still expected the older risk-table header;
  it was updated to match the final seven-column risk table.
- All 52 Sentinal pages have Letter geometry. Text-bound inspection found
  zero words outside page bounds.
- Extracted Sentinal PDF text contains zero `Sentinal` matches. PDF metadata is
  titled/attributed to Sentinal X.
- Visual inspection covered all 38 reference pages, all 52 Sentinal pages,
  and every refreshed contact sheet. No clipping or out-of-page text was
  observed. The differing first-seven-page density, scan-specific detail
  content, and Sentinal-only appendix remain visible parity differences.

**Parity decision: partial, not exact.** The corrected TestASP reference was
used and every page was rendered and visually compared, but the remaining
data-driven differences and Sentinal-only assessment appendix mean the
acceptance criterion “same visual design” is not fully met.

## Juice Shop Migration Follow-up

This is a separate comparison of the migrated report against the Sentinal
Juice Shop reference. It does not replace or reuse the TestASP comparison
above.

### Verification inputs and results

- Read-only reference:
  `Sentinal_scan_dac8199b-6479-4fd4-9b61-3b274acb3754_juice-shophub.io.pdf`
  from `Sentinal-scanner-main/reports/`
- Reference: 25 Letter-portrait pages, target `https://juice-shop.github.io/`,
  9 findings.
- Fresh Sentinal output:
  `backend/reports/Sentinal_X_juice-shop-github-io_PDF_Sentinal-migrated-layoutfix-70cdfba6.pdf`
- Sentinal: 33 Letter-portrait pages, 9 findings from saved scan
  `70cdfba6-b436-47ae-b7b6-4b506859c654`.
- The report retains the scan's recorded severities and unassessed CVSS
  states. The sensitive-data sample is redacted. Extracted report text and
  metadata contain no Sentinal branding.
- All 25 reference pages and all 33 Sentinal pages were rendered; all 33
  same-index pairs were visually reviewed. The comparison files are in
  `Sentinal_sentinal_pdf_comparison/juice_shop_reference/`:
  `reference_pages/`, `sentinal_pages/`, `side_by_side/`, and
  `contact_01.png` through `contact_09.png`.

### Page-by-page visual results

| Page | Sentinal reference | Sentinal report | Result |
|---:|---|---|---|
| 1 | Cover, summary statistics, executive summary, risk breakdown and distribution | Same cover and summary sections, including Sentinal's Not Assessed category | Same hierarchy and page composition; Sentinal includes scan metadata and its own logo. |
| 2 | Overall risk, OWASP coverage and findings summary | Overall risk, OWASP coverage and findings summary | Section order and table flow align; all Sentinal summary rows fit on this page. |
| 3 | Methodology, scope and compliance reference | Same sections | Core layout and section placement align. |
| 4 | Potential attack scenarios | Same section; states that no evidence-backed paths were recorded | Same section position; no attack path is fabricated. |
| 5 | Confidence methodology | Confidence methodology | Same section position and table structure. |
| 6 | Table of contents | Table of contents for the 9 Sentinal findings | Same section position and list structure. |
| 7 | First finding detail | Missing X-Content-Type-Options detail | Same detail-page start and general template; finding data differs. |
| 8 | First finding continuation | First finding continuation | Same continuation position; Sentinal includes its CVSS assessment state and validation fields. |
| 9 | Second finding detail | Missing X-Frame-Options detail | Same detail template; finding data differs. |
| 10 | Second finding continuation | Second finding continuation | Same continuation position. |
| 11 | Third finding detail | Missing Content-Security-Policy detail | Same detail template; finding data differs. |
| 12 | Third finding continuation | Third finding continuation | Same continuation position. |
| 13 | Fourth finding detail | Missing Referrer-Policy detail | Same detail template; finding data differs. |
| 14 | Fourth finding continuation | Fourth finding continuation | Same continuation position. |
| 15 | Fifth finding detail | Missing Permissions-Policy detail | Same detail template; finding data differs. |
| 16 | Fifth finding continuation | Fifth finding continuation | Same continuation position. |
| 17 | Sixth finding detail | Generic Server disclosure detail | Same detail template; finding data differs. |
| 18 | Sixth finding continuation | Sixth finding continuation | Same continuation position. |
| 19 | Seventh finding detail | Wildcard CORS origin detail | Same detail template; finding data differs. |
| 20 | Seventh finding continuation | Seventh finding continuation | Same continuation position. |
| 21 | Eighth finding detail | Crypto Missing HSTS detail | Same detail template; finding data differs. |
| 22 | Eighth finding continuation | Eighth finding continuation | Same continuation position. |
| 23 | Ninth finding detail | Crypto Sensitive Data Exposure detail | Same detail template; redacted sample preserved. |
| 24 | Ninth finding continuation | Ninth finding continuation | Same continuation position. |
| 25 | Disclaimer | Sentinal scan-data appendix and risk summary | Sentinal-only appendix; Sentinal's disclaimer is on page 33. |
| 26 | No counterpart | Finding risk table continuation and module coverage | Sentinal-only scan data retained. |
| 27 | No counterpart | Module coverage and URL outcome telemetry | Sentinal-only scan data retained. |
| 28 | No counterpart | Telemetry continuation and scan-stage performance | Sentinal-only scan data retained. |
| 29 | No counterpart | Finding-backed compliance mapping continuation | Sentinal-only compliance data retained. |
| 30 | No counterpart | Finding-backed compliance mapping continuation | Sentinal-only compliance data retained. |
| 31 | No counterpart | Finding-backed compliance mapping continuation | Sentinal-only compliance data retained. |
| 32 | No counterpart | Finding-backed compliance mapping continuation | Sentinal-only compliance data retained. |
| 33 | No counterpart | Disclaimer | Sentinal closing page. |

### Changes and validation

The Sentinal core sequence now occupies pages 1-6, with vulnerability details
starting on page 7 as in the reference. Repeated risk summaries, module
coverage, telemetry, and finding-backed compliance details are retained in a
Sentinal appendix after the finding pages instead of displacing the core
sections. Cover metadata spacing was compacted to keep the overview together.

- Sentinal reporting sources inspected under
  `Sentinalal-scanner-main/scanner/reporting/`:
  `compliance_engine.py`, `json_export.py`, `junit_exporter.py`,
  `pdf_generator.py`, `pdf_generator_sast_patch.py`, and `sarif_exporter.py`.
- The Sentinal PDF and SAST renderers were ported/adapted into Sentinal's active
  `backend/scanner/reporting/pdf_generator.py` and
  `backend/scanner/reporting/pdf_generator_sast_patch.py`. Existing Sentinal
  JSON, JUnit, SARIF, and compliance modules were reused rather than replaced.
- `backend/scanner/reporting/sentinal_report_adapter.py` maps actual scan data
  into the migrated renderer. The three active PDF integrations in
  `backend/api_server.py` call this shared entry point. Sentinal's own logo
  asset is used; there is no runtime import or path dependency on Sentinal.
- No dependencies were added. ReportLab was already declared in
  `backend/requirements.txt`; the temporary rendering tools are not runtime
  dependencies.
- `py_compile` passed for the renderer, adapter, SAST renderer, and layout tests.
- PDF layout regression tests: **22 passed**, including checks for appendix
  ordering and long HTTP-evidence line wrapping.
- Report-export tests: **39 passed**; compliance-engine tests: **25 passed**.
  All **86 focused reporting tests passed** under the available Python 3.14
  environment.
- The updated PDF was generated successfully and visually inspected at
  1.5x scale. All pages use Letter geometry; extracted text has no Sentinal
  branding, and no text words fall outside the page bounds.

**Parity decision: close structural match, not pixel-identical.** The cover
metadata, Sentinal branding, unassessed severity row, additional finding
fields, scan-data appendix, actual finding content, and Sentinal-only
disclaimer pagination necessarily differ from the reference. The Sentinal
source and PDFs remain unchanged.
