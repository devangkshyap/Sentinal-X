# Sentinal X Final PDF Visual Parity Audit

Date: 2026-11-02

## Scope and comparison inputs

The audit compared the original Sentinalal PDF reports against independently
generated Sentinal X reports. Sentinalal was read-only throughout.

- Sentinalal reference 1: Sentinalinal_scan_dac8199b-6479-4fd4-9b61-3b274acb3754_juice-shophub.io.pdf`](..Sentinalntinal-scanner-main/reSentinalSentinal_scan_dac8199b-6479-4fd4-9b61-3b274acb3754_juice-shophub.io.pdf)
- Sentinalal reference 2: Sentinalinal_scan_39fb97c5-1da7-40ad-892d-bd23c38e7d90_juice-shophub.io.pdf`](..Sentinalntinal-scanner-main/reSentinalSentinal_scan_39fb97c5-1da7-40ad-892d-bd23c38e7d90_juice-shophub.io.pdf)
- Sentinal X comparison report: [`Sentinal_X_sample_severity_levels.pdf`](./samples/Sentinal_X_sample_severity_levels.pdf)
- Sentinal X long-report report: [`Sentinal_X_sample_multi_page.pdf`](./samples/Sentinal_X_sample_multi_page.pdf)

Both Sentinalal references rendered at Letter size with 25 pages and the same
visual structure. Sentinal X rendered at Letter size with 19 pages for the
four-finding comparison report and 72 pages for the 30-finding multi-page
report. The page count difference is caused by different fixture data and
Sentinal's additional telemetry/compliance sections, not a missing page-size
or pagination mode.

Rendered page images are available under
[`docs/visual_audit`](./visual_audit). Sentinalal images are retained as
read-only audit inputs; Sentinal images were regenerated after the final
layout fix.

## Page-by-page comparison

| Sentinalal page | Sentinal X comparison | Result |
|---:|---|---|
| 1 | Sentinal page 1 | Both present a branded cover, target, scan metadata, duration, and summary content. Sentinal X uses its own dark branded header and logo; Sentinalal uses a whitSentinalinal logo block. Sentinal now keeps overview content on the cover instead of forcing an empty second page. |
| 2 | Sentinal pages 2-3 | Both show executive risk posture, severity distribution, and OWASP coverage. Sentinal splits the denser risk and severity content across pages because it includes score-assessment detail and explicit unassessed states. |
| 3 | Sentinal pages 1-2 and 6 | Both include methodology and scope. Sentinal places scan/API/module/URL telemetry before methodology, which is an intentional additional scan-overview section. |
| 4 | Sentinal page 5 or 9 | Both include potential attack scenarios when findings exist. Sentinal preserves evidence-based scenario text and does not invent findings. |
| 5 | Sentinal page 10 | Both include confidence methodology. Sentinal's wording distinguishes confidence from validation and exploitability. |
| 6 | Sentinal page 11 | Both include a table of contents before detailed findings. |
| 7-24 | Sentinal finding-detail pages 12-18 and multi-page sample pages | Both use finding cards with severity, CVSS, affected URL, parameters, evidence, reproduction, remediation, and references. Sentinal additionally displays CVSS assessment status, risk score, priority, occurrence data, and source engine. |
| 25 | Sentinal final page 19 | Both end with a disclaimer page using the same left-aligned heading/body treatment and bottom page number. Sentinal replaces Sentinalal footer text with Sentinal X. |

The page mapping is structural rather than content-identical: the reports use
different targets, findings, and available telemetry. The six final Sentinal
sample PDFs cover no findings, mixed severities, critical/high findings,
partial failure, timeout, and long multi-page findings.

## Component audit

| Component | Match assessment | Notes |
|---|---|---|
| Cover layout and positioning | **Matched structurally** | Letter page, consistent margins, branded header, target/scan metadata, score/risk, and summary content. |
| Logo size and placement | **Matched proportionally** | Sentinal uses the existing `sentinal-mark.png` asset in the header; no replacement or Sentinalal asset is used. |
| Header and footer | **Matched structurally** | Target header appears after the first page; footer contains product identity and page number on every page. |
| Typography and spacing | **Close, not pixel-identical** | Both use ReportLab Helvetica-style typography and comparable hierarchy. Sentinal has more dense telemetry tables and additional labels. |
| Executive summary | **Matched and expanded** | Sentinal includes security score, risk status, score breakdown, CVSS coverage, highest severity, and attack-path state. |
| Severity dashboard | **Matched functionally** | Counts and colored distribution rows are present for critical, high, medium, low, and informational. Sentinal retains “Not assessed” where appropriate. |
| Scan overview tables | **Sentinal exceeds reference** | URL outcomes, API observations, scan performance, and module metrics are explicit. |
| Vulnerability finding cards | **Matched and expanded** | The same visual pattern is used: severity badge, metadata table, evidence block, reproduction, remediation, and references. |
| CVSS score/vector | **Safer Sentinal implementation** | Validated vectors and supported scores are shown; unsupported values remain “Not assessed.” |
| Evidence/remediation | **Matched** | HTTP evidence, payloads, confidence, reproduction steps, remediation, and references are rendered from scan data. |
| Module coverage | **Sentinal exceeds reference** | Status, executions, findings, errors, timeouts, and duration are shown. Statuses do not claim success for unexecuted modules. |
| Page numbering/page breaks | **Matched structurally** | Numbered pages, repeatable footer, clean section breaks, and multi-page flowables are present. |
| Multi-page findings | **Validated** | The 30-finding sample rendered over 72 pages without clipped pages or missing page numbers. |
| Appendix/final pages | **Equivalent content, different label** | Methodology, limitations, compliance, CVE coverage, confidence, and disclaimer are present. Sentinal does not add a literal “Appendix” heading because these sections are rendered as named report sections. |

## Remaining visual differences

1. **Branding:** Sentinalal's white logo treatment is intentionally replaced by
   the Sentinal X dark header and Sentinal mark.
2. **Information density:** Sentinal reports contain more telemetry and risk
   provenance, so summary sections can occupy more pages than the compact Sentinalal
   report.
3. **Charts:** Both use table-based severity visualizations. Sentinalal uses a
   compact black block bar treatment; Sentinal uses severity-colored bars and
   explicit count tables.
4. **Finding summary columns:** Sentinal includes risk, level, priority,
   occurrence, parameter, and URL columns. Unavailable summary values are
   intentionally abbreviated as `N/A` to prevent broken word wrapping; the
   detailed finding card retains `Not assessed`.
5. **Metadata:** Sentinal PDF properties identify Sentinal X, while the
   original Sentinalal PDFs have anonymous/unspecified PDF metadata.

## Missing sections and correctness checks

- No core Sentinalal report section was missing from the Sentinal DAST report.
- Sentinal adds scan overview, URL telemetry, module coverage, API coverage,
  CVSS assessment rationale, compliance, and CVE/Nuclei availability sections.
- No benchmark findings or hardcoded fixture data are embedded in the
  production generator.
- Partial, failed, skipped, and timed-out module outcomes remain distinguishable.
- Risk and CVSS logic remains Sentinal's validated implementation.
- No Sentinalal text occurs in the active Sentinal report generator or generated
  Sentinal sample PDFs.

## Branding verification

All six final sample PDFs were checked for:

- `Sentinal X Security Assessment Report` title.
- `Sentinal X` creator and footer identity.
- `Sentinal X Security Team` author metadata.
- Absence of the byte sequence `Sentinalal`.
- Existing Sentinal logo asset only.

All checks passed. Sentinalal source files and reference PDFs were not modified.

## Final parity assessment

**Result: structurally and functionally at parity, with intentional visual
branding and data-density differences.**

Sentinal X now follows the reference report's information architecture,
ReportLab page model, hierarchy, finding-card presentation, footer/page-number
behavior, and multi-page flow. It intentionally does not copy Sentinalal branding,
unsupported CVSS behavior, or unverified risk claims. Pixel-identical parity is
neither appropriate nor claimed because Sentinal X has a different product
identity and more complete execution telemetry.
